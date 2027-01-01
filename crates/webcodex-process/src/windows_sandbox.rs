//! Raw Windows sandbox spawn backends: ephemeral AppContainer profiles with
//! merge-safe ACL grants and low-integrity restricted tokens.
//!
//! Both backends create explicit inheritable pipes, pass a restricted handle
//! list via `STARTUPINFOEXW`, create the process suspended, assign it to the
//! caller's kill-on-close Job Object, and only then resume its initial thread.

use std::collections::hash_map::RandomState;
use std::ffi::{c_void, OsStr, OsString};
use std::fs;
use std::hash::{BuildHasher, Hasher};
use std::io;
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::path::{Path, PathBuf};
use std::process::{ChildStderr, ChildStdin, ChildStdout, Command, ExitStatus};
use std::ptr::null;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use windows_sys::core::{HRESULT, PWSTR};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, SetHandleInformation, ERROR_INVALID_PARAMETER, FILETIME,
    GENERIC_READ, GENERIC_WRITE, HANDLE, HANDLE_FLAG_INHERIT, HLOCAL, INVALID_HANDLE_VALUE,
    STILL_ACTIVE, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::Authorization::{
    GetExplicitEntriesFromAclW, GetSecurityInfo, SetEntriesInAclW, SetSecurityInfo, DENY_ACCESS,
    EXPLICIT_ACCESS_W, GRANT_ACCESS, NO_MULTIPLE_TRUSTEE, REVOKE_ACCESS, SE_FILE_OBJECT,
    TRUSTEE_IS_SID, TRUSTEE_IS_USER, TRUSTEE_W,
};
use windows_sys::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeleteAppContainerProfile, DeriveAppContainerSidFromAppContainerName,
};
use windows_sys::Win32::Security::{
    AllocateAndInitializeSid, CopySid, CreateRestrictedToken, EqualSid, FreeSid, GetLengthSid,
    SetTokenInformation, TokenIntegrityLevel, ACL, DACL_SECURITY_INFORMATION,
    DISABLE_MAX_PRIVILEGE, LUA_TOKEN, PSECURITY_DESCRIPTOR, PSID, SECURITY_CAPABILITIES,
    SID_AND_ATTRIBUTES, SID_IDENTIFIER_AUTHORITY, SUB_CONTAINERS_AND_OBJECTS_INHERIT,
    TOKEN_ALL_ACCESS, TOKEN_MANDATORY_LABEL,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, DELETE,
    FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OPEN_REPARSE_POINT, FILE_FLAG_OVERLAPPED,
    FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_READ_ATTRIBUTES,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING, PIPE_ACCESS_INBOUND,
    PIPE_ACCESS_OUTBOUND, READ_CONTROL, SECURITY_ANONYMOUS, SECURITY_SQOS_PRESENT, WRITE_DAC,
};
use windows_sys::Win32::System::Pipes::{
    CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
};
use windows_sys::Win32::System::SystemServices::{SECURITY_MANDATORY_LOW_RID, SE_GROUP_INTEGRITY};
use windows_sys::Win32::System::Threading::{
    CreateProcessAsUserW, CreateProcessW, DeleteProcThreadAttributeList, GetCurrentProcess,
    GetExitCodeProcess, GetProcessTimes, InitializeProcThreadAttributeList, OpenProcess,
    OpenProcessToken, ResumeThread, TerminateProcess, UpdateProcThreadAttribute,
    WaitForSingleObject, CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT,
    EXTENDED_STARTUPINFO_PRESENT, LPPROC_THREAD_ATTRIBUTE_LIST, PROCESS_INFORMATION,
    PROCESS_QUERY_LIMITED_INFORMATION, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
    PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, STARTF_USESTDHANDLES, STARTUPINFOEXW,
};

use crate::windows::JobObject;
use crate::{
    ProcessSandboxCapabilities, ProcessSandboxEnforcementLevel, ProcessSandboxSpec, SpawnOptions,
    ISOLATED_ENV_MARKER,
};

/// Probed once per process (and explicitly at Runner startup).
static PROBED_CAPABILITIES: std::sync::OnceLock<ProcessSandboxCapabilities> =
    std::sync::OnceLock::new();

/// Probe the real host sandbox capabilities instead of trusting compile-time
/// assumptions: create+derive+delete an ephemeral AppContainer profile and
/// check whether this token holds the privilege needed for
/// `CreateProcessAsUserW` with a restricted token.
pub(crate) fn probe_host_sandbox_capabilities() -> ProcessSandboxCapabilities {
    *PROBED_CAPABILITIES.get_or_init(|| {
        let appcontainer_ok = probe_appcontainer();
        let restricted_token_ok = probe_restricted_token();
        ProcessSandboxCapabilities {
            os_sandbox_supported: appcontainer_ok,
            restricted_token_supported: restricted_token_ok,
            resource_limits_supported: true,
            kernel_deny_all_egress_supported: appcontainer_ok,
            kernel_allowlist_egress_supported: false,
        }
    })
}

fn probe_appcontainer() -> bool {
    let name = format!("wc_sbx_probe_{}", std::process::id());
    let name_w = wide(&name);
    let display = wide("WebCodex Sandbox Probe");
    let description = wide("WebCodex ephemeral probe profile");
    let mut raw_sid: PSID = std::ptr::null_mut();
    // SAFETY: NUL-terminated strings, valid out pointer.
    let hr = unsafe {
        CreateAppContainerProfile(
            name_w.as_ptr(),
            display.as_ptr(),
            description.as_ptr(),
            std::ptr::null(),
            0,
            &mut raw_sid,
        )
    };
    if hr < 0 || raw_sid.is_null() {
        return false;
    }
    let sid = OwnedSid::from_raw(raw_sid);
    let mut derived: PSID = std::ptr::null_mut();
    // SAFETY: NUL-terminated name and valid out pointer.
    let derived_hr =
        unsafe { DeriveAppContainerSidFromAppContainerName(name_w.as_ptr(), &mut derived) };
    let derived_ok = derived_hr >= 0 && !derived.is_null();
    if !derived.is_null() {
        // SAFETY: allocated by DeriveAppContainerSidFromAppContainerName.
        unsafe { FreeSid(derived) };
    }
    drop(sid);
    // SAFETY: NUL-terminated profile name.
    unsafe { DeleteAppContainerProfile(name_w.as_ptr()) };
    derived_ok
}

/// Real capability probe: attempt a minimal `CreateProcessAsUserW` with a
/// derived low-integrity restricted token. A hardcoded privilege assumption
/// misreports hosts differently across Windows builds/elevation.
fn probe_restricted_token() -> bool {
    let mut command = Command::new("cmd.exe");
    command.args(["/C", "exit 0"]);
    match spawn_restricted_token(&mut command, &SpawnOptions::default()) {
        Ok(raw) => {
            // Dropping RawProcess closes its kill-on-close Job Object.
            drop(raw);
            true
        }
        Err(_) => false,
    }
}

/// Serializes DACL mutations performed by this process so concurrent spawns
/// never race a read-modify-write of the same path's DACL.
static ACL_MUTEX: Mutex<()> = Mutex::new(());

/// Per-process ephemeral profile sequence.
static SANDBOX_SEQUENCE: AtomicU64 = AtomicU64::new(0);

const SECURITY_MANDATORY_LABEL_AUTHORITY_VALUE: [u8; 6] = [0, 0, 0, 0, 0, 16];
const SECURITY_APP_PACKAGE_AUTHORITY_VALUE: [u8; 6] = [0, 0, 0, 0, 0, 15];
const SE_GROUP_ENABLED_VALUE: u32 = 0x0000_0004;
const TASK_TEMP_PREFIX: &str = "wc_task_";

// ---------------------------------------------------------------------------
// Raw process wrapper
// ---------------------------------------------------------------------------

pub(crate) struct RawProcess {
    pub(crate) job: Option<JobObject>,
    pub(crate) process: OwnedHandle,
    pub(crate) pid: u32,
    exit_status: Option<ExitStatus>,
    pub(crate) stdin: Option<ChildStdin>,
    pub(crate) stdout: Option<ChildStdout>,
    pub(crate) stderr: Option<ChildStderr>,
}

impl RawProcess {
    fn try_wait_inner(&mut self) -> io::Result<Option<ExitStatus>> {
        if let Some(status) = self.exit_status {
            return Ok(Some(status));
        }
        // SAFETY: the owned process handle is valid for the call.
        match unsafe { WaitForSingleObject(self.process.as_raw_handle(), 0) } {
            WAIT_OBJECT_0 => {
                let mut code: u32 = 0;
                // SAFETY: valid process handle and out pointer.
                let ok = unsafe { GetExitCodeProcess(self.process.as_raw_handle(), &mut code) };
                if ok == 0 {
                    return Err(io::Error::last_os_error());
                }
                let status =
                    <ExitStatus as std::os::windows::process::ExitStatusExt>::from_raw(code);
                self.exit_status = Some(status);
                Ok(Some(status))
            }
            WAIT_TIMEOUT => Ok(None),
            status => Err(io::Error::other(format!(
                "WaitForSingleObject returned {status}"
            ))),
        }
    }

    pub(crate) fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        self.try_wait_inner()
    }

    pub(crate) fn wait(&mut self) -> io::Result<ExitStatus> {
        if let Some(status) = self.exit_status {
            return Ok(status);
        }
        // SAFETY: the owned process handle is valid for the call.
        let result = unsafe { WaitForSingleObject(self.process.as_raw_handle(), u32::MAX) };
        if result != WAIT_OBJECT_0 {
            return Err(io::Error::other(format!(
                "WaitForSingleObject returned {result}"
            )));
        }
        match self.try_wait_inner()? {
            Some(status) => Ok(status),
            None => Err(io::Error::other("process signaled without exit status")),
        }
    }
}

// ---------------------------------------------------------------------------
// Teardown state
// ---------------------------------------------------------------------------

pub(crate) struct SandboxTeardown {
    pub(crate) level: ProcessSandboxEnforcementLevel,
    inner: Option<TeardownInner>,
}

enum TeardownInner {
    AppContainer {
        name_w: Vec<u16>,
        sid: OwnedSid,
        grants: Vec<PathBuf>,
        journal: Option<PathBuf>,
        temp_dirs: Vec<PathBuf>,
    },
}

// SAFETY: every non-Send field is exclusively owned (the SID wrapper has its
// own Send impl); cleanup requires exclusive &mut access and the ManagedChild
// owner serializes it.
unsafe impl Send for SandboxTeardown {}

impl SandboxTeardown {
    pub(crate) fn restricted_token() -> Self {
        Self {
            level: ProcessSandboxEnforcementLevel::RestrictedTokenLowIntegrity,
            inner: None,
        }
    }

    pub(crate) fn cleanup(&mut self) {
        let Some(inner) = self.inner.take() else {
            return;
        };
        match inner {
            TeardownInner::AppContainer {
                name_w,
                sid,
                grants,
                journal,
                temp_dirs,
            } => {
                let mut revoke_failed = false;
                {
                    let _guard = ACL_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
                    for path in &grants {
                        if revoke_path_acl(path, sid.raw()).is_err() {
                            // Keep the journal so startup sweep can retry; never
                            // silently drop a still-present ACE from the record.
                            revoke_failed = true;
                        }
                    }
                }
                // SAFETY: name_w is a NUL-terminated profile name.
                let profile_hr = unsafe { DeleteAppContainerProfile(name_w.as_ptr()) };
                let profile_failed = profile_hr < 0;
                drop(sid);
                if revoke_failed || profile_failed {
                    // Leave the journal on disk for the next startup sweep.
                    return;
                }
                for dir in &temp_dirs {
                    let _ = fs::remove_dir_all(dir);
                }
                if let Some(journal) = journal {
                    let _ = fs::remove_file(journal);
                }
            }
        }
    }
}

impl Drop for SandboxTeardown {
    fn drop(&mut self) {
        self.cleanup();
    }
}

// ---------------------------------------------------------------------------
// Win32 helpers
// ---------------------------------------------------------------------------

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

fn wide_os(value: &OsStr) -> Vec<u16> {
    value.encode_wide().chain(std::iter::once(0)).collect()
}

fn win_error(context: &'static str) -> io::Error {
    io::Error::new(
        io::Error::last_os_error().kind(),
        format!("{context}: {}", io::Error::last_os_error()),
    )
}

struct LocalAllocGuard(*mut c_void);

impl Drop for LocalAllocGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: allocated by a Win32 API using LocalAlloc.
            unsafe { LocalFree(self.0 as HLOCAL) };
        }
    }
}

struct OwnedRawHandle(HANDLE);

impl OwnedRawHandle {
    fn new(handle: HANDLE) -> Option<Self> {
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            None
        } else {
            Some(Self(handle))
        }
    }
    fn raw(&self) -> HANDLE {
        self.0
    }
    fn into_handle(self) -> HANDLE {
        let handle = self.0;
        std::mem::forget(self);
        handle
    }
}

impl Drop for OwnedRawHandle {
    fn drop(&mut self) {
        // SAFETY: exclusively owned handle.
        unsafe { CloseHandle(self.0) };
    }
}

/// Exclusively owned SID allocated by `AllocateAndInitializeSid` or
/// `CreateAppContainerProfile` / `DeriveAppContainerSidFromAppContainerName`.
/// Freed exactly once on drop, including error paths. Stored as an address
/// value so the exclusive owner is auto `Send + Sync`; shared references only
/// expose read-only pointer reads while mutation/free requires `&mut self`.
struct OwnedSid(usize);

impl OwnedSid {
    fn from_raw(sid: PSID) -> Option<Self> {
        if sid.is_null() {
            None
        } else {
            Some(Self(sid as usize))
        }
    }

    fn allocate(
        authority: &SID_IDENTIFIER_AUTHORITY,
        count: u8,
        subauthorities: [u32; 8],
    ) -> io::Result<Self> {
        let mut sid: PSID = std::ptr::null_mut();
        // SAFETY: valid authority and output pointer.
        let ok = unsafe {
            AllocateAndInitializeSid(
                authority,
                count,
                subauthorities[0],
                subauthorities[1],
                subauthorities[2],
                subauthorities[3],
                subauthorities[4],
                subauthorities[5],
                subauthorities[6],
                subauthorities[7],
                &mut sid,
            )
        };
        if ok == 0 {
            return Err(win_error("AllocateAndInitializeSid"));
        }
        Self::from_raw(sid).ok_or_else(|| io::Error::other("AllocateAndInitializeSid null SID"))
    }

    fn raw(&self) -> PSID {
        self.0 as PSID
    }
}

impl Drop for OwnedSid {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: allocated by AllocateAndInitializeSid or an AppContainer
            // SID API; freed exactly once here.
            unsafe { FreeSid(self.0 as PSID) };
        }
    }
}

fn quote_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.contains([' ', '\t', '"']) {
        return arg.to_string();
    }
    let mut out = String::from("\"");
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            out.push_str(&"\\".repeat(backslashes * 2 + 1));
            out.push('"');
            backslashes = 0;
        } else {
            out.push_str(&"\\".repeat(backslashes));
            backslashes = 0;
            out.push(ch);
        }
    }
    out.push_str(&"\\".repeat(backslashes * 2));
    out.push('"');
    out
}

/// Strip the Windows verbatim drive prefix (`\\?\C:\...`) for standard-length
/// paths passed as `CreateProcessW`'s `lpCurrentDirectory` so `cmd.exe` does
/// not treat canonicalized project roots as UNC paths.
fn strip_verbatim_disk_prefix(path: &Path) -> PathBuf {
    use std::path::{Component, Prefix};
    let mut comps = path.components();
    if let Some(Component::Prefix(prefix)) = comps.next() {
        if matches!(prefix.kind(), Prefix::VerbatimDisk(_)) {
            if let Some(raw) = path.to_str() {
                if let Some(stripped) = raw.strip_prefix(r"\\?\") {
                    if stripped.len() <= 259 {
                        return PathBuf::from(stripped);
                    }
                }
            }
        }
    }
    path.to_path_buf()
}

/// Open the final path component with a pinned handle after walking EVERY
/// component from the volume/drive root down to the leaf. Each component is
/// opened with `FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS`
/// and rejected when `FILE_ATTRIBUTE_REPARSE_POINT` is set, so a parent
/// junction/symlink can never redirect a later component or the ACL write.
fn open_pinned_path_no_reparse(path: &Path, final_access: u32) -> io::Result<OwnedRawHandle> {
    use std::path::Component;

    let absolute = std::path::absolute(path)?;
    let mut current = PathBuf::new();
    let components: Vec<Component<'_>> = absolute.components().collect();
    let mut leaf_handle: Option<OwnedRawHandle> = None;
    let mut saw_root = false;
    for (index, component) in components.iter().enumerate() {
        let is_last = index + 1 == components.len();
        match component {
            Component::Prefix(prefix) => {
                use std::path::Prefix;
                match prefix.kind() {
                    Prefix::Disk(drive) | Prefix::VerbatimDisk(drive) => {
                        let drive_char = char::from(drive).to_ascii_uppercase();
                        if !drive_char.is_ascii_alphabetic() {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidInput,
                                format!(
                                    "unsupported sandbox path prefix ({}): {}",
                                    absolute.display(),
                                    prefix.as_os_str().to_string_lossy()
                                ),
                            ));
                        }
                        current.push(format!("{drive_char}:"));
                    }
                    _ => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!(
                                "unsupported sandbox path prefix ({}): {}",
                                absolute.display(),
                                prefix.as_os_str().to_string_lossy()
                            ),
                        ));
                    }
                }
                continue;
            }
            Component::RootDir => {
                current.push(std::path::MAIN_SEPARATOR_STR);
                saw_root = true;
                continue;
            }
            Component::CurDir | Component::ParentDir => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "sandbox path must not contain relative traversal components: {}",
                        absolute.display()
                    ),
                ));
            }
            Component::Normal(part) => {
                current.push(part);
            }
        }
        if !saw_root {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("sandbox path is not rooted: {}", absolute.display()),
            ));
        }
        let w = wide_os(current.as_os_str());
        let access = if is_last && final_access != 0 {
            final_access | FILE_READ_ATTRIBUTES
        } else {
            FILE_READ_ATTRIBUTES
        };
        // SAFETY: valid NUL-terminated path; handle checked before RAII wrap.
        let raw = unsafe {
            CreateFileW(
                w.as_ptr(),
                access,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                null(),
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
                std::ptr::null_mut(),
            )
        };
        if raw == INVALID_HANDLE_VALUE {
            let error = io::Error::last_os_error();
            return Err(io::Error::new(
                error.kind(),
                format!(
                    "sandbox root open failed ({}): {}",
                    current.display(),
                    error
                ),
            ));
        }
        let handle = OwnedRawHandle::new(raw).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "CreateFileW returned null handle",
            )
        })?;
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { zeroed() };
        // SAFETY: handle valid, info valid out pointer.
        let ok = unsafe { GetFileInformationByHandle(handle.raw(), &mut info) };
        if ok == 0 {
            return Err(win_error("GetFileInformationByHandle"));
        }
        if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "reparse_point_rejected: refusing sandbox ACL on reparse point {}",
                    current.display()
                ),
            ));
        }
        if is_last {
            leaf_handle = Some(handle);
        }
    }
    leaf_handle.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("sandbox path has no leaf component: {}", absolute.display()),
        )
    })
}

/// Reject any reparse point on the leaf OR any ancestor by walking and
/// pinning each component with `FILE_FLAG_OPEN_REPARSE_POINT`.
fn reject_reparse_via_handle(path: &Path) -> io::Result<()> {
    let _leaf = open_pinned_path_no_reparse(path, 0)?;
    Ok(())
}

/// Apply a DACL grant/revoke directly on an already-open pinned HANDLE.
/// Never resolves the path again, eliminating path-based TOCTOU.
fn modify_pinned_dacl(
    handle: HANDLE,
    sid: PSID,
    mask: u32,
    inheritance: u32,
    mode: i32,
) -> Result<(), String> {
    let mut old_dacl: *mut ACL = std::ptr::null_mut();
    let mut security_descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: valid handle and output pointers; descriptor freed by guard.
    let err = unsafe {
        GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut old_dacl,
            std::ptr::null_mut(),
            &mut security_descriptor,
        )
    };
    if err != 0 {
        return Err(format!("GetSecurityInfo error {err}"));
    }
    let _descriptor_guard = LocalAllocGuard(security_descriptor);
    if old_dacl.is_null() {
        // A NULL DACL grants Everyone full control. Replacing it with an
        // ACE-only DACL would lock out the owner/other principals; fail closed.
        return Err(
            "null_dacl_rejected: object has a NULL DACL granting Everyone full control; refusing to mutate inherited security"
                .to_string(),
        );
    }

    // SAFETY: EXPLICIT_ACCESS_W is plain-old-data.
    let mut explicit: EXPLICIT_ACCESS_W = unsafe { zeroed() };
    explicit.grfAccessPermissions = mask;
    explicit.grfAccessMode = mode;
    explicit.grfInheritance = inheritance;
    explicit.Trustee = TRUSTEE_W {
        pMultipleTrustee: std::ptr::null_mut(),
        MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
        TrusteeForm: TRUSTEE_IS_SID,
        TrusteeType: TRUSTEE_IS_USER,
        ptstrName: sid as PWSTR,
    };

    let mut new_dacl: *mut ACL = std::ptr::null_mut();
    // SAFETY: explicit initialized; old_dacl non-null and valid.
    let err = unsafe { SetEntriesInAclW(1, &explicit, old_dacl, &mut new_dacl) };
    if err != 0 {
        return Err(format!("SetEntriesInAclW error {err}"));
    }
    let _new_dacl_guard = LocalAllocGuard(new_dacl as *mut c_void);
    if new_dacl.is_null() {
        return Err("SetEntriesInAclW returned NULL DACL".to_string());
    }

    // SAFETY: new_dacl allocated by SetEntriesInAclW; handle still pinned.
    let err = unsafe {
        SetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            new_dacl,
            std::ptr::null_mut(),
        )
    };
    if err != 0 {
        return Err(format!("SetSecurityInfo error {err}"));
    }
    Ok(())
}

/// Walk + pin the leaf and apply a DACL mutation to that exact handle.
fn modify_path_dacl(
    path: &Path,
    sid: PSID,
    mask: u32,
    inheritance: u32,
    mode: i32,
) -> Result<(), String> {
    let handle =
        open_pinned_path_no_reparse(path, READ_CONTROL | WRITE_DAC).map_err(|e| e.to_string())?;
    // SAFETY: handle is pinned to the verified non-reparse leaf; SID valid.
    modify_pinned_dacl(handle.raw(), sid, mask, inheritance, mode)
}

fn revoke_path_acl(path: &Path, sid: PSID) -> io::Result<()> {
    if !path.exists() {
        return Ok(());
    }
    let handle = open_pinned_path_no_reparse(path, READ_CONTROL | WRITE_DAC)?;
    // SAFETY: pinned handle and valid SID.
    modify_pinned_dacl(handle.raw(), sid, 0, 0, REVOKE_ACCESS)
        .map_err(|message| io::Error::new(io::ErrorKind::Other, message))
}

/// Return true when `path`'s existing DACL already grants
/// `ALL APPLICATION PACKAGES` (`S-1-15-2-1`) full Read+Execute without any
/// matching Deny ACE. This lets AppContainer spawn `TrustedInstaller`-owned
/// system executables (`C:\Windows\System32\cmd.exe`, `powershell.exe`, etc.)
/// without attempting a `WRITE_DAC` mutation as an unprivileged user.
fn path_already_allows_all_app_packages_rx(path: &Path) -> bool {
    const GENERIC_READ_BIT: u32 = 0x8000_0000;
    const GENERIC_EXECUTE_BIT: u32 = 0x2000_0000;
    const GENERIC_ALL_BIT: u32 = 0x1000_0000;

    let Ok(handle) = open_pinned_path_no_reparse(path, READ_CONTROL) else {
        return false;
    };
    let app_pkg_authority = SID_IDENTIFIER_AUTHORITY {
        Value: [0, 0, 0, 0, 0, 15],
    };
    let Ok(all_app_packages_sid) =
        OwnedSid::allocate(&app_pkg_authority, 2, [2, 1, 0, 0, 0, 0, 0, 0])
    else {
        return false;
    };
    let world_authority = SID_IDENTIFIER_AUTHORITY {
        Value: [0, 0, 0, 0, 0, 1],
    };
    let Ok(everyone_sid) = OwnedSid::allocate(&world_authority, 1, [0; 8]) else {
        return false;
    };

    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut security_descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: pinned handle with READ_CONTROL; outputs checked before dereference.
    let err = unsafe {
        GetSecurityInfo(
            handle.raw(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut dacl,
            std::ptr::null_mut(),
            &mut security_descriptor,
        )
    };
    if err != 0 || security_descriptor.is_null() || dacl.is_null() {
        if !security_descriptor.is_null() {
            let _ = LocalAllocGuard(security_descriptor);
        }
        return false;
    }
    let _descriptor_guard = LocalAllocGuard(security_descriptor);

    let mut count: u32 = 0;
    let mut raw_entries: *mut EXPLICIT_ACCESS_W = std::ptr::null_mut();
    // SAFETY: valid DACL from GetSecurityInfo; returned buffer freed via LocalFree.
    let list_err = unsafe { GetExplicitEntriesFromAclW(dacl, &mut count, &mut raw_entries) };
    if list_err != 0 || raw_entries.is_null() {
        return false;
    }
    let _entries_guard = LocalAllocGuard(raw_entries as *mut c_void);
    // SAFETY: `raw_entries` has `count` initialized `EXPLICIT_ACCESS_W` items.
    let entries = unsafe { std::slice::from_raw_parts(raw_entries, count as usize) };
    let required = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;
    let mut granted: u32 = 0;
    for entry in entries {
        if entry.Trustee.TrusteeForm != TRUSTEE_IS_SID || entry.Trustee.ptstrName.is_null() {
            continue;
        }
        let sid = entry.Trustee.ptstrName as PSID;
        // SAFETY: SID pointers from GetExplicitEntriesFromAclW and OwnedSid are valid.
        let is_all_app_packages = unsafe { EqualSid(sid, all_app_packages_sid.raw()) != 0 };
        let is_everyone = unsafe { EqualSid(sid, everyone_sid.raw()) != 0 };
        let mut mask = entry.grfAccessPermissions;
        if (mask & GENERIC_ALL_BIT) != 0 {
            mask |= required;
        }
        if (mask & GENERIC_READ_BIT) != 0 {
            mask |= FILE_GENERIC_READ;
        }
        if (mask & GENERIC_EXECUTE_BIT) != 0 {
            mask |= FILE_GENERIC_EXECUTE;
        }
        if entry.grfAccessMode == DENY_ACCESS
            && (is_all_app_packages || is_everyone)
            && (mask & required) != 0
        {
            return false;
        }
        if entry.grfAccessMode == GRANT_ACCESS && is_all_app_packages {
            granted |= mask;
        }
    }
    (granted & required) == required
}

fn merge_grant(path: &Path, sid: PSID, mask: u32, inheritance: u32) -> io::Result<()> {
    let _guard = ACL_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    modify_path_dacl(path, sid, mask, inheritance, GRANT_ACCESS)
        .map_err(|message| io::Error::new(io::ErrorKind::Other, message))
}

// ---------------------------------------------------------------------------
// Command preparation (program/args/cwd/env)
// ---------------------------------------------------------------------------

struct PreparedCommand {
    exe: PathBuf,
    exe_w: Vec<u16>,
    cmd_line_w: Vec<u16>,
    cwd_w: Option<Vec<u16>>,
    env_block: Vec<u16>,
    env_entries: Vec<(String, OsString)>,
    extra_flags: u32,
}

impl PreparedCommand {
    /// Ensure AppContainer-required Windows environment variables exist without
    /// ever leaking the host operator's `%USERPROFILE%` or `%LOCALAPPDATA%`.
    /// When a Runner launches in `environment_mode = "isolated"`, `CreateProcessW`
    /// with `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES` fails with
    /// `ERROR_ENVVAR_NOT_FOUND` (203) if required profile/temp keys are absent.
    fn ensure_appcontainer_env(&mut self, sandbox_dir: &Path) {
        let dir_os = strip_verbatim_disk_prefix(sandbox_dir).into_os_string();
        let mut changed = false;
        for key in ["USERPROFILE", "LOCALAPPDATA", "APPDATA", "TEMP", "TMP"] {
            if !self
                .env_entries
                .iter()
                .any(|(existing, _)| existing.eq_ignore_ascii_case(key))
            {
                self.env_entries.push((key.to_string(), dir_os.clone()));
                changed = true;
            }
        }
        if !self
            .env_entries
            .iter()
            .any(|(existing, _)| existing.eq_ignore_ascii_case("SystemRoot"))
        {
            if let Some(root) = std::env::var_os("SystemRoot") {
                self.env_entries.push(("SystemRoot".to_string(), root));
                changed = true;
            }
        }
        if changed {
            self.env_entries
                .sort_by(|a, b| a.0.to_ascii_uppercase().cmp(&b.0.to_ascii_uppercase()));
            self.env_block.clear();
            for (key, value) in &self.env_entries {
                self.env_block.extend(key.encode_utf16());
                self.env_block.push('=' as u16);
                self.env_block.extend(value.encode_wide());
                self.env_block.push(0);
            }
            if self.env_block.is_empty() {
                self.env_block.push(0);
            }
            self.env_block.push(0);
        }
    }
}

fn resolve_program_for_sandbox(command: &Command) -> io::Result<PathBuf> {
    let child_path = command.get_envs().find_map(|(key, value)| {
        key.to_str()
            .filter(|key| key.eq_ignore_ascii_case("PATH"))
            .and(value)
    });
    let exe = crate::resolve_windows_managed_program(
        command.get_program(),
        child_path,
        std::env::var_os("PATH").as_deref(),
    )?;
    if let Some(ext) = exe.extension().and_then(|ext| ext.to_str()) {
        if ext.eq_ignore_ascii_case("cmd") || ext.eq_ignore_ascii_case("bat") {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "batch scripts cannot be executed directly inside the OS sandbox",
            ));
        }
    }
    Ok(exe)
}

/// Mirror of the core WebCodex-internal sensitive key taxonomy. The raw
/// sandbox spawner never lets these flow to a child even when a caller did not
/// mark its environment as isolated.
fn is_webcodex_internal_secret_key(key: &str) -> bool {
    let upper = key.trim().to_ascii_uppercase();
    upper.starts_with("WEBCODEX_DESKTOP_MCP_")
        || matches!(
            upper.as_str(),
            "WEBCODEX_TOKEN"
                | "WEBCODEX_PAT"
                | "WEBCODEX_AGENT_TOKEN"
                | "WEBCODEX_USER_TOKEN"
                | "AUTHORIZATION"
        )
}

/// Ambient cloud, AI, registry, and credential-bearing environment keys that
/// must not leak into a child process through inherited environment.
fn is_ambient_secret_env_key(key: &str) -> bool {
    let upper = key.trim().to_ascii_uppercase();
    if upper.is_empty() {
        return false;
    }
    const PREFIXES: &[&str] = &["OPENAI_", "ANTHROPIC_", "GEMINI_", "AWS_", "AZURE_", "GCP_"];
    if PREFIXES.iter().any(|prefix| upper.starts_with(prefix)) {
        return true;
    }
    const EXACT: &[&str] = &[
        "GITHUB_TOKEN",
        "GH_TOKEN",
        "NPM_TOKEN",
        "NODE_AUTH_TOKEN",
        "HF_TOKEN",
    ];
    if EXACT.contains(&upper.as_str()) {
        return true;
    }
    const SUFFIXES: &[&str] = &[
        "_API_KEY",
        "_SECRET_KEY",
        "_CLIENT_SECRET",
        "_ACCESS_TOKEN",
        "_PRIVATE_KEY",
        "_PASSWORD",
    ];
    SUFFIXES.iter().any(|suffix| upper.ends_with(suffix))
}

fn prepare_command(command: &Command, options: &SpawnOptions) -> io::Result<PreparedCommand> {
    let exe = resolve_program_for_sandbox(command)?;
    let exe_w = wide_os(exe.as_os_str());

    let exe_text = exe.to_string_lossy();
    let mut line = quote_arg(&exe_text);
    let program_text = command.get_program().to_string_lossy();
    let args: Vec<OsString> = command.get_args().map(|arg| arg.to_os_string()).collect();
    // Preserve argv[0] separately from the resolved image path.
    if program_text != exe_text {
        // std's Windows spawn passes the program path as argv[0] unless the
        // caller supplied args explicitly; CreateProcessW uses lpApplicationName
        // for the image and the first command-line token as argv[0].
    }
    for arg in &args {
        line.push(' ');
        line.push_str(&quote_arg(&arg.to_string_lossy()));
    }
    if args.is_empty() {
        // Keep argv[0] only.
    }
    let cmd_line_w = wide(&line);

    let cwd_w = command.get_current_dir().map(|dir| {
        let normalized = strip_verbatim_disk_prefix(dir);
        wide_os(normalized.as_os_str())
    });

    let entries: Vec<(OsString, Option<OsString>)> = command
        .get_envs()
        .map(|(key, value)| (key.to_os_string(), value.map(|v| v.to_os_string())))
        .collect();
    let isolated = entries.iter().any(|(key, value)| {
        value.is_some()
            && key
                .to_str()
                .is_some_and(|key| key.eq_ignore_ascii_case(ISOLATED_ENV_MARKER))
    });
    let mut env: Vec<(String, OsString)> = Vec::new();
    if !isolated {
        for (key, value) in std::env::vars_os() {
            if let Some(key) = key.to_str() {
                if !key.eq_ignore_ascii_case(ISOLATED_ENV_MARKER)
                    && !is_webcodex_internal_secret_key(key)
                    && !is_ambient_secret_env_key(key)
                {
                    env.push((key.to_string(), value));
                }
            }
        }
    }
    for (key, value) in entries {
        let key_text = key.to_string_lossy().into_owned();
        if key_text.eq_ignore_ascii_case(ISOLATED_ENV_MARKER) {
            continue;
        }
        if is_webcodex_internal_secret_key(&key_text) {
            continue;
        }
        let upper = key_text.to_ascii_uppercase();
        match value {
            Some(value) => {
                if let Some(existing) = env
                    .iter_mut()
                    .find(|(k, _)| k.to_ascii_uppercase() == upper)
                {
                    existing.1 = value;
                } else {
                    env.push((key_text, value));
                }
            }
            None => {
                env.retain(|(k, _)| k.to_ascii_uppercase() != upper);
            }
        }
    }
    env.sort_by(|a, b| a.0.to_ascii_uppercase().cmp(&b.0.to_ascii_uppercase()));
    let mut env_block: Vec<u16> = Vec::new();
    for (key, value) in &env {
        env_block.extend(key.encode_utf16());
        env_block.push('=' as u16);
        env_block.extend(value.encode_wide());
        env_block.push(0);
    }
    if env_block.is_empty() {
        env_block.push(0);
    }
    env_block.push(0);

    Ok(PreparedCommand {
        exe,
        exe_w,
        cmd_line_w,
        cwd_w,
        env_block,
        env_entries: env,
        extra_flags: options.windows_creation_flags,
    })
}

// ---------------------------------------------------------------------------
// Pipes / attribute list
// ---------------------------------------------------------------------------

struct ChildPipes {
    child_stdin_read: OwnedRawHandle,
    parent_stdin_write: OwnedHandle,
    child_stdout_write: OwnedRawHandle,
    parent_stdout_read: OwnedHandle,
    child_stderr_write: OwnedRawHandle,
    parent_stderr_read: OwnedHandle,
}

/// Match Rust stdlib's `ChildPipe` contract on Windows:
/// - The parent end wrapped in `ChildStdin`/`ChildStdout`/`ChildStderr` MUST be
///   opened with `FILE_FLAG_OVERLAPPED` because `ChildPipe::read`/`write` use
///   overlapped APC I/O (`ReadFileEx`/`WriteFileEx`). Passing a synchronous
///   `CreatePipe` handle deadlocks on multi-chunk streaming reads (e.g. Windows
///   PowerShell `Write-Output`).
/// - The child end passed via `STARTUPINFOEXW` MUST be synchronous (no
///   `FILE_FLAG_OVERLAPPED`) and inheritable (`HANDLE_FLAG_INHERIT`) so child
///   console/CRT I/O works normally.
fn create_overlapped_child_pipe(
    parent_reads: bool,
    kind: &str,
) -> io::Result<(OwnedHandle, OwnedRawHandle)> {
    const PIPE_BUFFER_CAPACITY: u32 = 64 * 1024;
    static PIPE_SEQ: AtomicU64 = AtomicU64::new(0);

    let seq = PIPE_SEQ.fetch_add(1, Ordering::Relaxed);
    // `RandomState::new()` seeds each SipHash state from the Windows OS CSPRNG
    // (`BCryptGenRandom`), giving 128 bits of unpredictable entropy without
    // adding a crate dependency.
    let rand_hi = RandomState::new().build_hasher().finish();
    let rand_lo = RandomState::new().build_hasher().finish();
    let pipe_name = format!(
        r"\\.\pipe\webcodex-sbx-{}-{}-{rand_hi:016x}{rand_lo:016x}-{kind}",
        std::process::id(),
        seq,
    );
    let pipe_name_w = wide(&pipe_name);

    let open_mode = if parent_reads {
        PIPE_ACCESS_INBOUND | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE
    } else {
        PIPE_ACCESS_OUTBOUND | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE
    };
    let pipe_mode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;

    // SAFETY: `pipe_name_w` is NUL-terminated. `FILE_FLAG_FIRST_PIPE_INSTANCE`,
    // `nMaxInstances = 1`, `PIPE_REJECT_REMOTE_CLIENTS`, and the 128-bit random
    // name prevent remote clients, extra client connections, and name
    // prediction; any collision or race fails closed (`ERROR_ACCESS_DENIED` on
    // `CreateNamedPipeW` or `ERROR_PIPE_BUSY` on `CreateFileW`).
    let server = unsafe {
        CreateNamedPipeW(
            pipe_name_w.as_ptr(),
            open_mode,
            pipe_mode,
            1,
            PIPE_BUFFER_CAPACITY,
            PIPE_BUFFER_CAPACITY,
            50,
            null(),
        )
    };
    if server.is_null() || server == INVALID_HANDLE_VALUE {
        return Err(win_error("CreateNamedPipeW"));
    }
    let server = OwnedRawHandle::new(server)
        .ok_or_else(|| io::Error::other("CreateNamedPipeW returned invalid handle"))?;

    let client_access = if parent_reads {
        GENERIC_WRITE | FILE_READ_ATTRIBUTES
    } else {
        GENERIC_READ
    };
    // SAFETY: `pipe_name_w` is NUL-terminated. Synchronous handle (without
    // `FILE_FLAG_OVERLAPPED`) for the child process; anonymous SQOS avoids any
    // pipe impersonation side effects. Because `nMaxInstances = 1`, if another
    // caller raced to open the name, this call fails closed with ERROR_PIPE_BUSY.
    let client = unsafe {
        CreateFileW(
            pipe_name_w.as_ptr(),
            client_access,
            0,
            null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL | SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS,
            std::ptr::null_mut(),
        )
    };
    if client.is_null() || client == INVALID_HANDLE_VALUE {
        return Err(win_error("CreateFileW(sandbox pipe client)"));
    }
    let client = OwnedRawHandle::new(client)
        .ok_or_else(|| io::Error::other("CreateFileW returned invalid pipe client handle"))?;

    // SAFETY: `client` is owned and valid; only the inherit flag changes.
    if unsafe { SetHandleInformation(client.raw(), HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) } == 0
    {
        return Err(win_error("SetHandleInformation(sandbox pipe client)"));
    }

    // SAFETY: `server` is a valid non-inheritable handle transferred once.
    let parent = unsafe { OwnedHandle::from_raw_handle(server.into_handle() as RawHandle) };
    Ok((parent, client))
}

impl ChildPipes {
    fn new() -> io::Result<Self> {
        let (parent_stdin_write, child_stdin_read) = create_overlapped_child_pipe(false, "in")?;
        let (parent_stdout_read, child_stdout_write) = create_overlapped_child_pipe(true, "out")?;
        let (parent_stderr_read, child_stderr_write) = create_overlapped_child_pipe(true, "err")?;
        Ok(Self {
            child_stdin_read,
            parent_stdin_write,
            child_stdout_write,
            parent_stdout_read,
            child_stderr_write,
            parent_stderr_read,
        })
    }
}

struct AttrList {
    buffer: Vec<u8>,
    initialized: bool,
}

impl AttrList {
    fn new(count: u32) -> io::Result<Self> {
        let mut size = 0usize;
        // SAFETY: size query with null list.
        unsafe {
            InitializeProcThreadAttributeList(std::ptr::null_mut(), count, 0, &mut size);
        }
        if size == 0 {
            return Err(win_error("InitializeProcThreadAttributeList(size)"));
        }
        let mut buffer = vec![0u8; size];
        // SAFETY: buffer has at least `size` bytes.
        let ok = unsafe {
            InitializeProcThreadAttributeList(
                buffer.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST,
                count,
                0,
                &mut size,
            )
        };
        if ok == 0 {
            return Err(win_error("InitializeProcThreadAttributeList"));
        }
        Ok(Self {
            buffer,
            initialized: true,
        })
    }

    fn raw(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.buffer.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST
    }

    fn update(&mut self, attribute: usize, value: *const c_void, size: usize) -> io::Result<()> {
        // SAFETY: attribute list initialized; value stays alive through spawn.
        let ok = unsafe {
            UpdateProcThreadAttribute(
                self.buffer.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST,
                0,
                attribute,
                value,
                size,
                std::ptr::null_mut(),
                std::ptr::null(),
            )
        };
        if ok == 0 {
            return Err(win_error("UpdateProcThreadAttribute"));
        }
        Ok(())
    }
}

impl Drop for AttrList {
    fn drop(&mut self) {
        if self.initialized {
            // SAFETY: only initialized lists may be deleted.
            unsafe {
                DeleteProcThreadAttributeList(
                    self.buffer.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST
                );
            }
        }
    }
}

enum RawSpawnKind {
    AppContainer(PSID),
}

/// Create the process suspended, assign it to the job, resume it, and wrap
/// the owned handles in a [`RawProcess`].
fn create_raw_process(
    prepared: &PreparedCommand,
    job: JobObject,
    pipes: ChildPipes,
    kind: RawSpawnKind,
    allow_network: bool,
) -> io::Result<RawProcess> {
    let inherited: [HANDLE; 3] = [
        pipes.child_stdin_read.raw(),
        pipes.child_stdout_write.raw(),
        pipes.child_stderr_write.raw(),
    ];

    let mut capability_sids: Vec<OwnedSid> = Vec::new();
    let mut capability_entries: Vec<SID_AND_ATTRIBUTES> = Vec::new();
    let mut security_capabilities = SECURITY_CAPABILITIES::default();

    let result: io::Result<PROCESS_INFORMATION> = (|| {
        match kind {
            RawSpawnKind::AppContainer(sid) => {
                let mut attributes = AttrList::new(2)?;
                if allow_network {
                    // S-1-15-3-1 (internetClient) and S-1-15-3-3
                    // (privateNetworkClientServer). Never used for DenyAll.
                    let authority = SID_IDENTIFIER_AUTHORITY {
                        Value: SECURITY_APP_PACKAGE_AUTHORITY_VALUE,
                    };
                    for subauthority in [1u32, 3u32] {
                        let capability =
                            OwnedSid::allocate(&authority, 2, [3, subauthority, 0, 0, 0, 0, 0, 0])?;
                        capability_entries.push(SID_AND_ATTRIBUTES {
                            Sid: capability.raw(),
                            Attributes: SE_GROUP_ENABLED_VALUE,
                        });
                        capability_sids.push(capability);
                    }
                }
                security_capabilities.AppContainerSid = sid;
                security_capabilities.Capabilities = if capability_entries.is_empty() {
                    std::ptr::null_mut()
                } else {
                    capability_entries.as_mut_ptr()
                };
                security_capabilities.CapabilityCount = capability_entries.len() as u32;
                security_capabilities.Reserved = 0;

                attributes.update(
                    PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES as usize,
                    &security_capabilities as *const SECURITY_CAPABILITIES as *const c_void,
                    size_of::<SECURITY_CAPABILITIES>(),
                )?;
                attributes.update(
                    PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                    inherited.as_ptr() as *const c_void,
                    size_of::<[HANDLE; 3]>(),
                )?;

                let mut startup = STARTUPINFOEXW::default();
                startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
                startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
                startup.StartupInfo.hStdInput = inherited[0];
                startup.StartupInfo.hStdOutput = inherited[1];
                startup.StartupInfo.hStdError = inherited[2];
                startup.lpAttributeList = attributes.raw();

                let mut command_line = prepared.cmd_line_w.clone();
                let mut pi: PROCESS_INFORMATION = PROCESS_INFORMATION::default();
                // SAFETY: all pointers reference live buffers for the call.
                // Keep CREATE_NO_WINDOW (never DETACHED_PROCESS: Windows PowerShell
                // 5.1 exits silently with empty stdout/stderr under DETACHED_PROCESS).
                let creation_flags = EXTENDED_STARTUPINFO_PRESENT
                    | CREATE_SUSPENDED
                    | CREATE_NO_WINDOW
                    | CREATE_UNICODE_ENVIRONMENT
                    | prepared.extra_flags;
                let ok = unsafe {
                    CreateProcessW(
                        prepared.exe_w.as_ptr(),
                        command_line.as_mut_ptr(),
                        std::ptr::null(),
                        std::ptr::null(),
                        1,
                        creation_flags,
                        prepared.env_block.as_ptr() as *const c_void,
                        prepared
                            .cwd_w
                            .as_ref()
                            .map_or(std::ptr::null(), |cwd| cwd.as_ptr()),
                        &startup.StartupInfo,
                        &mut pi,
                    )
                };
                if ok == 0 {
                    return Err(win_error("CreateProcessW(os_sandbox)"));
                }
                Ok(pi)
            }
        }
    })();

    let pi = result?;
    finish_created_process(pi, job, pipes)
}

fn finish_created_process(
    pi: PROCESS_INFORMATION,
    job: JobObject,
    pipes: ChildPipes,
) -> io::Result<RawProcess> {
    let process = unsafe {
        // SAFETY: non-null handle returned by CreateProcessW.
        OwnedHandle::from_raw_handle(pi.hProcess as RawHandle)
    };
    let thread = OwnedRawHandle::new(pi.hThread)
        .ok_or_else(|| io::Error::other("CreateProcess returned null thread handle"))?;

    if let Err(error) = job
        .assign(process.as_raw_handle() as HANDLE)
        .and_then(|()| {
            // SAFETY: suspended thread handle valid.
            let previous = unsafe { ResumeThread(thread.raw()) };
            if previous == u32::MAX {
                return Err(win_error("ResumeThread"));
            }
            Ok(())
        })
    {
        // Best-effort termination of the suspended child.
        unsafe { TerminateProcess(process.as_raw_handle(), 1) };
        return Err(error);
    }
    drop(thread);

    // Close the parent copies of the child-side ends.
    let ChildPipes {
        child_stdin_read,
        parent_stdin_write,
        child_stdout_write,
        parent_stdout_read,
        child_stderr_write,
        parent_stderr_read,
    } = pipes;
    drop(child_stdin_read);
    drop(child_stdout_write);
    drop(child_stderr_write);

    let stdin = ChildStdin::from(parent_stdin_write);
    let stdout = ChildStdout::from(parent_stdout_read);
    let stderr = ChildStderr::from(parent_stderr_read);

    Ok(RawProcess {
        job: Some(job),
        process,
        pid: pi.dwProcessId,
        exit_status: None,
        stdin: Some(stdin),
        stdout: Some(stdout),
        stderr: Some(stderr),
    })
}

fn new_job_with_limits(options: &SpawnOptions) -> io::Result<JobObject> {
    let job = JobObject::create()?;
    job.set_limits_with(
        options.windows_silent_child_breakaway,
        options.resource_limits.as_ref(),
    )?;
    Ok(job)
}

// ---------------------------------------------------------------------------
// AppContainer backend
// ---------------------------------------------------------------------------

fn unique_profile_name() -> String {
    let seq = SANDBOX_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos() as u64)
        .unwrap_or(0);
    format!(
        "wc_sbx_{}_{}",
        std::process::id(),
        (seq & 0xfff) | ((nanos & 0xffff) << 12)
    )
}

fn write_journal(
    journal_dir: &Path,
    profile_name: &str,
    entries: &[(char, PathBuf)],
    temp_dirs: &[PathBuf],
) -> io::Result<PathBuf> {
    fs::create_dir_all(journal_dir)?;
    let path = journal_dir.join(format!("{profile_name}.journal"));
    let mut body = String::new();
    body.push_str("version=2\n");
    body.push_str(&format!("profile={}\n", escape_journal_value(profile_name)));
    body.push_str(&format!("pid={}\n", std::process::id()));
    if let Some(start_time) = creator_process_start_time() {
        body.push_str(&format!("start_time={start_time}\n"));
    }
    for (kind, entry) in entries {
        body.push_str(&format!(
            "ace={}|{}\n",
            kind,
            escape_journal_value(&entry.display().to_string())
        ));
    }
    for dir in temp_dirs {
        body.push_str(&format!(
            "temp={}\n",
            escape_journal_value(&dir.display().to_string())
        ));
    }
    // Write synchronously before any ACE is granted so a crash cannot leave an
    // untracked DACL entry behind.
    fs::write(&path, body)?;
    Ok(path)
}

pub(crate) fn spawn_appcontainer(
    command: &mut Command,
    options: &SpawnOptions,
    spec: &ProcessSandboxSpec,
) -> io::Result<(RawProcess, SandboxTeardown)> {
    // Preflight every path BEFORE creating a profile or granting any ACE.
    let mut prepared = prepare_command(command, options)?;
    let exe = prepared.exe.clone();
    let mut writable_roots: Vec<PathBuf> = Vec::new();
    for root in &spec.writable_roots {
        let absolute = std::path::absolute(root)?;
        reject_reparse_via_handle(&absolute)?;
        if !absolute.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("writable root is not a directory: {}", absolute.display()),
            ));
        }
        writable_roots.push(absolute);
    }
    let mut readonly_roots: Vec<PathBuf> = Vec::new();
    for root in &spec.readonly_roots {
        let absolute = std::path::absolute(root)?;
        reject_reparse_via_handle(&absolute)?;
        readonly_roots.push(absolute);
    }
    reject_reparse_via_handle(&exe)?;

    let profile_name = unique_profile_name();
    let name_w = wide(&profile_name);
    let display = wide("WebCodex Sandbox");
    let description = wide("WebCodex ephemeral OS sandbox profile");
    let mut raw_sid: PSID = std::ptr::null_mut();
    // SAFETY: NUL-terminated strings, zero capabilities at profile level.
    let hr: HRESULT = unsafe {
        CreateAppContainerProfile(
            name_w.as_ptr(),
            display.as_ptr(),
            description.as_ptr(),
            std::ptr::null(),
            0,
            &mut raw_sid,
        )
    };
    if hr < 0 || raw_sid.is_null() {
        return Err(io::Error::other(format!(
            "CreateAppContainerProfile({profile_name}) failed: HRESULT=0x{:08X}",
            hr as u32
        )));
    }
    // Wrap immediately so every later error path frees the SID exactly once.
    let sid = OwnedSid::from_raw(raw_sid)
        .ok_or_else(|| io::Error::other("CreateAppContainerProfile returned null SID"))?;

    let temp_dirs: Vec<PathBuf> = writable_roots
        .iter()
        .filter(|root| {
            root.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with(TASK_TEMP_PREFIX))
        })
        .cloned()
        .collect();
    if let Some(sandbox_env_dir) = temp_dirs.first().or_else(|| writable_roots.first()) {
        prepared.ensure_appcontainer_env(sandbox_env_dir);
    }

    let exe_needs_ace = !path_already_allows_all_app_packages_rx(&exe);
    let mut journal_entries: Vec<(char, PathBuf)> = Vec::new();
    for root in &readonly_roots {
        journal_entries.push(('r', root.clone()));
    }
    if exe_needs_ace {
        journal_entries.push(('r', exe.clone()));
    }
    for root in &writable_roots {
        journal_entries.push(('w', root.clone()));
    }

    let journal_dir = spec
        .journal_dir
        .clone()
        .unwrap_or_else(|| std::env::temp_dir().join("webcodex-sandbox-journal"));
    let journal = match write_journal(&journal_dir, &profile_name, &journal_entries, &temp_dirs) {
        Ok(path) => path,
        Err(error) => {
            // SAFETY: best-effort profile cleanup (SID freed by OwnedSid drop).
            unsafe {
                DeleteAppContainerProfile(name_w.as_ptr());
            }
            return Err(io::Error::new(
                error.kind(),
                format!("sandbox journal write failed: {error}"),
            ));
        }
    };

    let mut grants: Vec<PathBuf> = Vec::new();
    let mut teardown = SandboxTeardown {
        level: ProcessSandboxEnforcementLevel::WindowsAppContainer,
        inner: Some(TeardownInner::AppContainer {
            name_w: name_w.clone(),
            sid,
            grants: Vec::new(),
            journal: Some(journal.clone()),
            temp_dirs: temp_dirs.clone(),
        }),
    };
    let profile_sid: PSID = match teardown.inner.as_ref() {
        Some(TeardownInner::AppContainer { sid, .. }) => sid.raw(),
        _ => unreachable!(),
    };

    let grant_result: io::Result<()> = (|| {
        let rx_mask = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;
        let rw_mask = FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE | DELETE;
        for root in &readonly_roots {
            let inheritance = if root.is_dir() {
                SUB_CONTAINERS_AND_OBJECTS_INHERIT
            } else {
                0
            };
            merge_grant(root, profile_sid, rx_mask, inheritance)?;
            grants.push(root.clone());
        }
        // Direct RX ACE on the resolved executable when it is not already
        // granted to ALL APPLICATION PACKAGES (e.g. user-owned helper binaries).
        // System binaries under C:\Windows\System32 already carry S-1-15-2-1 RX
        // and cannot be mutated with WRITE_DAC by unprivileged operators.
        if exe_needs_ace {
            merge_grant(&exe, profile_sid, rx_mask, 0)?;
            grants.push(exe.clone());
        }
        for root in &writable_roots {
            let inheritance = if root.is_dir() {
                SUB_CONTAINERS_AND_OBJECTS_INHERIT
            } else {
                0
            };
            merge_grant(root, profile_sid, rw_mask, inheritance)?;
            grants.push(root.clone());
        }
        Ok(())
    })();
    if let Some(TeardownInner::AppContainer {
        grants: recorded, ..
    }) = teardown.inner.as_mut()
    {
        *recorded = grants;
    }
    if let Err(error) = grant_result {
        teardown.cleanup();
        return Err(io::Error::new(
            error.kind(),
            format!("ACL grant failed: {error}"),
        ));
    }

    let job = match new_job_with_limits(options) {
        Ok(job) => job,
        Err(error) => {
            teardown.cleanup();
            return Err(error);
        }
    };
    let pipes = match ChildPipes::new() {
        Ok(pipes) => pipes,
        Err(error) => {
            teardown.cleanup();
            return Err(error);
        }
    };
    match create_raw_process(
        &prepared,
        job,
        pipes,
        RawSpawnKind::AppContainer(profile_sid),
        spec.allow_network,
    ) {
        Ok(raw) => Ok((raw, teardown)),
        Err(error) => {
            teardown.cleanup();
            Err(error)
        }
    }
}

// ---------------------------------------------------------------------------
// Restricted token backend (low integrity)
// ---------------------------------------------------------------------------

pub(crate) fn spawn_restricted_token(
    command: &mut Command,
    options: &SpawnOptions,
) -> io::Result<RawProcess> {
    let prepared = prepare_command(command, options)?;
    let job = new_job_with_limits(options)?;
    let pipes = ChildPipes::new()?;

    // Open our own token, derive a restricted low-integrity token.
    let mut raw_token: HANDLE = std::ptr::null_mut();
    // SAFETY: GetCurrentProcess pseudo-handle, valid out pointer.
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &mut raw_token) };
    if ok == 0 {
        return Err(win_error("OpenProcessToken"));
    }
    let token = OwnedRawHandle::new(raw_token)
        .ok_or_else(|| io::Error::other("OpenProcessToken returned null"))?;

    let mut raw_restricted: HANDLE = std::ptr::null_mut();
    // SAFETY: valid token handle and out pointer; no disabled SIDs/privileges.
    let ok = unsafe {
        CreateRestrictedToken(
            token.raw(),
            DISABLE_MAX_PRIVILEGE | LUA_TOKEN,
            0,
            std::ptr::null(),
            0,
            std::ptr::null(),
            0,
            std::ptr::null(),
            &mut raw_restricted,
        )
    };
    if ok == 0 {
        return Err(win_error("CreateRestrictedToken"));
    }
    let restricted = OwnedRawHandle::new(raw_restricted)
        .ok_or_else(|| io::Error::other("CreateRestrictedToken returned null"))?;

    // Low integrity label S-1-16-4096.
    let label_authority = SID_IDENTIFIER_AUTHORITY {
        Value: SECURITY_MANDATORY_LABEL_AUTHORITY_VALUE,
    };
    let low_sid = OwnedSid::allocate(
        &label_authority,
        1,
        [SECURITY_MANDATORY_LOW_RID as u32, 0, 0, 0, 0, 0, 0, 0],
    )?;
    // SAFETY: valid SID.
    let sid_length = unsafe { GetLengthSid(low_sid.raw()) };
    let label_size = size_of::<TOKEN_MANDATORY_LABEL>() + sid_length as usize;
    let mut label_buffer = vec![0u64; label_size.div_ceil(8)];
    // SAFETY: buffer is aligned and large enough; layout TOKEN_MANDATORY_LABEL
    // followed by the SID bytes.
    unsafe {
        let label = label_buffer.as_mut_ptr() as *mut TOKEN_MANDATORY_LABEL;
        (*label).Label.Attributes = SE_GROUP_INTEGRITY as u32;
        let label_sid = (label as *mut u8).add(size_of::<TOKEN_MANDATORY_LABEL>()) as PSID;
        if CopySid(sid_length, label_sid, low_sid.raw()) == 0 {
            return Err(win_error("CopySid"));
        }
        (*label).Label.Sid = label_sid;
        let ok = SetTokenInformation(
            restricted.raw(),
            TokenIntegrityLevel,
            label as *const c_void,
            label_size as u32,
        );
        if ok == 0 {
            return Err(win_error("SetTokenInformation(TokenIntegrityLevel)"));
        }
    }

    // Handle list restricted spawn.
    let inherited: [HANDLE; 3] = [
        pipes.child_stdin_read.raw(),
        pipes.child_stdout_write.raw(),
        pipes.child_stderr_write.raw(),
    ];
    let mut attributes = AttrList::new(1)?;
    attributes.update(
        PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
        inherited.as_ptr() as *const c_void,
        size_of::<[HANDLE; 3]>(),
    )?;
    let mut startup = STARTUPINFOEXW::default();
    startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = inherited[0];
    startup.StartupInfo.hStdOutput = inherited[1];
    startup.StartupInfo.hStdError = inherited[2];
    startup.lpAttributeList = attributes.raw();

    let mut command_line = prepared.cmd_line_w.clone();
    let mut pi: PROCESS_INFORMATION = PROCESS_INFORMATION::default();
    // SAFETY: all pointers reference live buffers for the call.
    let ok = unsafe {
        CreateProcessAsUserW(
            restricted.raw(),
            prepared.exe_w.as_ptr(),
            command_line.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            1,
            EXTENDED_STARTUPINFO_PRESENT
                | CREATE_SUSPENDED
                | CREATE_NO_WINDOW
                | CREATE_UNICODE_ENVIRONMENT
                | prepared.extra_flags,
            prepared.env_block.as_ptr() as *const c_void,
            prepared
                .cwd_w
                .as_ref()
                .map_or(std::ptr::null(), |cwd| cwd.as_ptr()),
            &startup.StartupInfo,
            &mut pi,
        )
    };
    if ok == 0 {
        return Err(win_error("CreateProcessAsUserW"));
    }
    drop(attributes);
    finish_created_process(pi, job, pipes)
}

// ---------------------------------------------------------------------------
// Crash-recovery sweep
// ---------------------------------------------------------------------------

fn escape_journal_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '%' => out.push_str("%25"),
            '\n' => out.push_str("%0A"),
            '\r' => out.push_str("%0D"),
            other => out.push(other),
        }
    }
    out
}

fn unescape_journal_value(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = String::with_capacity(value.len());
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            let hex = &value[index + 1..index + 3];
            if let Ok(byte) = u8::from_str_radix(hex, 16) {
                if byte == b'%' || byte == b'\n' || byte == b'\r' {
                    out.push(byte as char);
                    index += 3;
                    continue;
                }
            }
        }
        let ch = value[index..].chars().next().unwrap_or('\u{fffd}');
        out.push(ch);
        index += ch.len_utf8();
    }
    out
}

fn creator_process_start_time() -> Option<u64> {
    let mut creation = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let mut exit = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let mut kernel = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let mut user = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    // SAFETY: pseudo handle and valid out pointers.
    let ok = unsafe {
        GetProcessTimes(
            GetCurrentProcess(),
            &mut creation,
            &mut exit,
            &mut kernel,
            &mut user,
        )
    };
    if ok == 0 {
        return None;
    }
    Some(((creation.dwHighDateTime as u64) << 32) | creation.dwLowDateTime as u64)
}

fn process_creation_time(handle: HANDLE) -> Option<u64> {
    let mut creation = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let mut exit = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let mut kernel = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let mut user = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    // SAFETY: valid handle and out pointers.
    let ok = unsafe { GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user) };
    if ok == 0 {
        return None;
    }
    Some(((creation.dwHighDateTime as u64) << 32) | creation.dwLowDateTime as u64)
}

fn process_alive(pid: u32, expected_start_time: Option<u64>) -> bool {
    if pid == std::process::id() {
        return true;
    }
    // SAFETY: query only; handle closed below.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        // ERROR_INVALID_PARAMETER proves the PID does not exist. Any other
        // failure (notably ERROR_ACCESS_DENIED for an elevated or different
        // integrity sandbox owner) MUST be treated as alive so a live sandbox
        // is never swept out from under its owner.
        return unsafe { GetLastError() } != ERROR_INVALID_PARAMETER;
    }
    let mut code: u32 = 0;
    // SAFETY: valid handle and out pointer.
    let ok = unsafe { GetExitCodeProcess(handle, &mut code) };
    if ok == 0 {
        // SAFETY: handle owned by this function.
        unsafe { CloseHandle(handle) };
        return true;
    }
    if code != STILL_ACTIVE as u32 {
        // SAFETY: handle owned by this function.
        unsafe { CloseHandle(handle) };
        return false;
    }
    if let Some(expected_start_time) = expected_start_time {
        let creation_matches = process_creation_time(handle)
            .map(|actual| actual == expected_start_time)
            .unwrap_or(true);
        if !creation_matches {
            // PID was recycled by an unrelated process; the original creator
            // is gone, so its journal is stale.
            // SAFETY: handle owned by this function.
            unsafe { CloseHandle(handle) };
            return false;
        }
    }
    // SAFETY: handle owned by this function.
    unsafe { CloseHandle(handle) };
    true
}

fn parse_journal(
    body: &str,
) -> (
    Option<String>,
    Option<u32>,
    Option<u64>,
    Vec<(char, String)>,
    Vec<String>,
) {
    let mut profile = None;
    let mut pid = None;
    let mut start_time = None;
    let mut aces = Vec::new();
    let mut temps = Vec::new();
    for line in body.lines() {
        if let Some(value) = line.strip_prefix("profile=") {
            profile = Some(unescape_journal_value(value.trim()));
        } else if let Some(value) = line.strip_prefix("pid=") {
            pid = value.trim().parse::<u32>().ok();
        } else if let Some(value) = line.strip_prefix("start_time=") {
            start_time = value.trim().parse::<u64>().ok();
        } else if let Some(value) = line.strip_prefix("ace=") {
            if let Some((kind, path)) = value.split_once('|') {
                if let Some(kind) = kind.chars().next() {
                    aces.push((kind, unescape_journal_value(path)));
                }
            }
        } else if let Some(value) = line.strip_prefix("temp=") {
            temps.push(unescape_journal_value(value));
        }
    }
    (profile, pid, start_time, aces, temps)
}

fn cleanup_orphaned_journal(path: &Path, body: &str) -> bool {
    let (profile, _pid, _start_time, aces, temps) = parse_journal(body);
    let Some(profile) = profile else {
        let _ = fs::remove_file(path);
        return false;
    };
    let name_w = wide(&profile);
    let mut raw_sid: PSID = std::ptr::null_mut();
    // SAFETY: NUL-terminated name and valid out pointer.
    let hr = unsafe { DeriveAppContainerSidFromAppContainerName(name_w.as_ptr(), &mut raw_sid) };
    let sid = if hr >= 0 {
        OwnedSid::from_raw(raw_sid)
    } else {
        None
    };
    let mut all_ok = sid.is_some();
    if let Some(sid) = &sid {
        let _guard = ACL_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        for (_kind, path_text) in &aces {
            let acl_path = Path::new(path_text);
            if !acl_path.exists() {
                continue;
            }
            // open_pinned_path_no_reparse walks EVERY ancestor before any DACL
            // mutation; any reparse or error is a failure that keeps the journal.
            match revoke_path_acl(acl_path, sid.raw()) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(_) => all_ok = false,
            }
        }
    }
    // SAFETY: NUL-terminated profile name.
    let profile_hr = unsafe { DeleteAppContainerProfile(name_w.as_ptr()) };
    if profile_hr < 0 {
        all_ok = false;
    }
    drop(sid);
    if all_ok {
        for temp in &temps {
            let temp_path = Path::new(temp);
            let looks_like_task_temp = temp_path
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with(TASK_TEMP_PREFIX));
            if looks_like_task_temp
                && temp_path.is_dir()
                && reject_reparse_via_handle(temp_path).is_ok()
            {
                let _ = fs::remove_dir_all(temp_path);
            }
        }
        let _ = fs::remove_file(path);
        true
    } else {
        // Leave journal for a later sweep retry instead of losing track of an
        // unreclaimed ACE or profile.
        false
    }
}

pub(crate) fn sweep_orphaned_sandboxes(journal_dir: &Path) -> io::Result<usize> {
    let entries = match fs::read_dir(journal_dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(error) => return Err(error),
    };
    let mut swept = 0usize;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("journal") {
            continue;
        }
        let Ok(body) = fs::read_to_string(&path) else {
            continue;
        };
        let (_profile, pid, start_time, _aces, _temps) = parse_journal(&body);
        let creator_alive = pid.is_some_and(|pid| process_alive(pid, start_time));
        if creator_alive {
            continue;
        }
        if cleanup_orphaned_journal(&path, &body) {
            swept += 1;
        }
    }
    Ok(swept)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prepare_command_filters_webcodex_secrets_and_honors_creation_flags() {
        let mut command = Command::new("cmd.exe");
        command
            .env("WEBCODEX_TOKEN", "secret-token")
            .env("WEBCODEX_PAT", "secret-pat")
            .env("WEBCODEX_DESKTOP_MCP_DEMO", "secret-desktop")
            .arg("/C")
            .arg("exit 0");
        let options = SpawnOptions {
            windows_creation_flags: 0x0000_0200,
            ..SpawnOptions::default()
        };
        let prepared = prepare_command(&command, &options).expect("prepare_command");
        assert_eq!(prepared.extra_flags, 0x0000_0200);
        let env_text = String::from_utf16_lossy(&prepared.env_block);
        for forbidden in [
            "WEBCODEX_TOKEN",
            "WEBCODEX_PAT",
            "WEBCODEX_DESKTOP_MCP_DEMO",
        ] {
            assert!(
                !env_text.contains(forbidden),
                "sandbox env block must filter {forbidden}"
            );
        }
    }

    struct EnvVarGuard {
        key: &'static str,
        previous: Option<OsString>,
    }

    impl EnvVarGuard {
        fn set(key: &'static str, value: &str) -> Self {
            let previous = std::env::var_os(key);
            std::env::set_var(key, value);
            Self { key, previous }
        }
    }

    impl Drop for EnvVarGuard {
        fn drop(&mut self) {
            match &self.previous {
                Some(value) => std::env::set_var(self.key, value),
                None => std::env::remove_var(self.key),
            }
        }
    }

    #[test]
    fn prepare_command_filters_inherited_ambient_secrets() {
        let sentinels = [
            ("OPENAI_API_KEY", "test-openai-key"),
            ("AWS_ACCESS_KEY_ID", "test-aws-key"),
            ("GITHUB_TOKEN", "test-github-token"),
            ("WC_SANDBOX_SENTINEL_API_KEY", "test-custom-api-key"),
            ("WC_SANDBOX_SENTINEL_CLIENT_SECRET", "test-client-secret"),
            ("WC_SANDBOX_SENTINEL_PASSWORD", "test-password"),
        ];
        let guards: Vec<EnvVarGuard> = sentinels
            .iter()
            .map(|(key, value)| EnvVarGuard::set(key, value))
            .collect();
        let visible = EnvVarGuard::set("WC_SANDBOX_SENTINEL_VISIBLE", "visible-value");

        let mut command = Command::new("cmd.exe");
        command.arg("/C").arg("exit 0");
        let prepared =
            prepare_command(&command, &SpawnOptions::default()).expect("prepare_command");
        let env_text = String::from_utf16_lossy(&prepared.env_block);
        for (key, _) in sentinels {
            assert!(
                !env_text.contains(key),
                "sandbox env block must filter inherited ambient secret {key}"
            );
        }
        assert!(
            env_text.contains("WC_SANDBOX_SENTINEL_VISIBLE"),
            "non-secret inherited environment must still reach the child"
        );

        drop(visible);
        drop(guards);
    }
}
