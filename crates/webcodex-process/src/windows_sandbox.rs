//! Raw Windows sandbox spawn backends: ephemeral AppContainer profiles with
//! merge-safe ACL grants and low-integrity restricted tokens.
//!
//! Both backends create explicit inheritable pipes, pass a restricted handle
//! list via `STARTUPINFOEXW`, create the process suspended, assign it to the
//! caller's kill-on-close Job Object, and only then resume its initial thread.

use std::collections::hash_map::RandomState;
use std::collections::BTreeMap;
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
    EXPLICIT_ACCESS_W, GRANT_ACCESS, NO_MULTIPLE_TRUSTEE, SE_FILE_OBJECT, TRUSTEE_IS_SID,
    TRUSTEE_IS_USER, TRUSTEE_W,
};
use windows_sys::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeleteAppContainerProfile, DeriveAppContainerSidFromAppContainerName,
};
use windows_sys::Win32::Security::{
    AllocateAndInitializeSid, CopySid, CreateRestrictedToken, EqualSid, FreeSid, GetAce,
    GetLengthSid, GetSecurityDescriptorControl, SetTokenInformation, TokenIntegrityLevel,
    ACE_HEADER, ACL, DACL_SECURITY_INFORMATION, DISABLE_MAX_PRIVILEGE, LUA_TOKEN,
    PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_CAPABILITIES,
    SE_DACL_PROTECTED, SID_AND_ATTRIBUTES, SID_IDENTIFIER_AUTHORITY,
    SUB_CONTAINERS_AND_OBJECTS_INHERIT, TOKEN_ALL_ACCESS, TOKEN_MANDATORY_LABEL,
    UNPROTECTED_DACL_SECURITY_INFORMATION,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, DELETE,
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_DELETE_CHILD, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_FIRST_PIPE_INSTANCE,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_FLAG_OVERLAPPED, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ,
    FILE_GENERIC_WRITE, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    OPEN_EXISTING, PIPE_ACCESS_INBOUND, PIPE_ACCESS_OUTBOUND, READ_CONTROL, SECURITY_ANONYMOUS,
    SECURITY_SQOS_PRESENT, WRITE_DAC,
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

#[derive(Clone)]
struct GitProtectionSnapshot {
    dacl_words: Vec<u32>,
    was_protected: bool,
}

struct GitProtectionState {
    refs: usize,
    snapshot: GitProtectionSnapshot,
}

/// Process-wide reference counts and original DACL snapshots for protected
/// Git metadata paths. Concurrent sandboxes share the same source `.git`;
/// only the last release restores the pre-existing DACL and control bit.
static GIT_PROTECTION_STATES: Mutex<BTreeMap<PathBuf, GitProtectionState>> =
    Mutex::new(BTreeMap::new());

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
        protected: Vec<PathBuf>,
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
                protected,
                journal,
                temp_dirs,
            } => {
                let mut revoke_failed = false;
                let mut failed_grants: Vec<PathBuf> = Vec::new();
                let mut failed_protected: Vec<PathBuf> = Vec::new();
                {
                    let journal_dir = journal.as_deref().and_then(Path::parent);
                    let _guard = ACL_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
                    for path in &grants {
                        if revoke_path_acl(path, sid.raw()).is_err() {
                            // Keep the journal so startup sweep can retry; never
                            // silently drop a still-present ACE from the record.
                            revoke_failed = true;
                            failed_grants.push(path.clone());
                        }
                    }
                    for path in &protected {
                        if release_git_protection(path, sid.raw(), journal_dir, journal.as_deref())
                            .is_err()
                        {
                            revoke_failed = true;
                            failed_protected.push(path.clone());
                        }
                    }
                }
                // SAFETY: name_w is a NUL-terminated profile name.
                let profile_hr = unsafe { DeleteAppContainerProfile(name_w.as_ptr()) };
                let profile_failed = profile_hr < 0;
                drop(sid);
                if revoke_failed || profile_failed {
                    // Leave only still-outstanding entries on disk. Already
                    // revoked/restored or untouched paths must never be replayed
                    // by a later sweep against a pre-existing DACL.
                    if let Some(journal_path) = journal.as_deref() {
                        let _ = rewrite_journal_remaining(
                            journal_path,
                            &failed_grants,
                            &failed_protected,
                        );
                    }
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

    // SetEntriesInAclW merges entries but does not guarantee canonical
    // deny-before-allow ordering relative to pre-existing ACEs. Sort the
    // resulting ACL deterministically so explicit deny ACEs always evaluate
    // first (and inherited ACEs follow explicit ones).
    let canonical = canonicalize_dacl_order(new_dacl)?;
    // SAFETY: canonical buffer owns a valid copied ACL for the duration of the call.
    let err = unsafe {
        SetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            canonical.as_ptr() as *const ACL,
            std::ptr::null_mut(),
        )
    };
    if err != 0 {
        return Err(format!("SetSecurityInfo error {err}"));
    }
    Ok(())
}

fn canonicalize_dacl_order(dacl: *const ACL) -> Result<Vec<u32>, String> {
    const INHERITED_ACE_FLAG: u8 = 0x10;
    // SAFETY: dacl is a valid ACL returned by SetEntriesInAclW.
    let count = unsafe { (*dacl).AceCount };
    let mut aces: Vec<(u8, Vec<u8>)> = Vec::with_capacity(count as usize);
    let mut total = size_of::<ACL>();
    for index in 0..u32::from(count) {
        let mut ace: *mut c_void = std::ptr::null_mut();
        // SAFETY: dacl valid and ace output pointer valid.
        let ok = unsafe { GetAce(dacl, index, &mut ace) };
        if ok == 0 || ace.is_null() {
            return Err(format!("GetAce failed at index {index}"));
        }
        // SAFETY: ACE header is at least 4 bytes; size at offset 2.
        let header = unsafe { *(ace as *const ACE_HEADER) };
        let size = usize::from(header.AceSize);
        if size < size_of::<ACE_HEADER>() {
            return Err(format!("invalid ACE size {size} at index {index}"));
        }
        total = total
            .checked_add(size)
            .ok_or_else(|| "ACL size overflow".to_string())?;
        let inherited = (header.AceFlags & INHERITED_ACE_FLAG) != 0;
        let is_deny = matches!(header.AceType, 1 | 6 | 10);
        let score = (u8::from(inherited) << 1) | u8::from(!is_deny);
        // SAFETY: ACE has `size` readable bytes.
        let bytes = unsafe { std::slice::from_raw_parts(ace as *const u8, size) }.to_vec();
        aces.push((score, bytes));
    }
    if total > usize::from(u16::MAX) {
        return Err("ACL exceeds u16 size limit".to_string());
    }
    aces.sort_by_key(|(score, _)| *score);
    let words = total.div_ceil(size_of::<u32>());
    let mut buffer = vec![0u32; words];
    let ptr = buffer.as_mut_ptr() as *mut ACL;
    // SAFETY: `buffer` is word-aligned and large enough for header + ACEs.
    unsafe {
        std::ptr::write(
            ptr,
            ACL {
                AclRevision: (*dacl).AclRevision,
                Sbz1: (*dacl).Sbz1,
                AclSize: total as u16,
                AceCount: count,
                Sbz2: (*dacl).Sbz2,
            },
        );
        let mut offset = size_of::<ACL>();
        let base = ptr as *mut u8;
        for (_, ace_bytes) in &aces {
            std::ptr::copy_nonoverlapping(ace_bytes.as_ptr(), base.add(offset), ace_bytes.len());
            offset += ace_bytes.len();
        }
    }
    Ok(buffer)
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
    remove_trustee_from_pinned_dacl(handle.raw(), sid)
}

/// Remove every simple Allow/Deny ACE for `sid` directly from a pinned DACL.
/// `SetEntriesInAcl(REVOKE_ACCESS)` only revokes Allow ACEs on current Windows,
/// so explicit Deny ACEs must be removed explicitly to keep teardown and sweep
/// deterministic for both kinds.
fn remove_trustee_from_pinned_dacl(handle: HANDLE, sid: PSID) -> io::Result<()> {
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
        return Err(io::Error::other(format!("GetSecurityInfo error {err}")));
    }
    let _descriptor_guard = LocalAllocGuard(security_descriptor);
    if old_dacl.is_null() {
        return Err(io::Error::other(
            "null_dacl_rejected: refusing to mutate NULL DACL",
        ));
    }
    // SAFETY: old_dacl valid.
    let ace_count = unsafe { (*old_dacl).AceCount };
    let mut aces: Vec<Vec<u8>> = Vec::with_capacity(usize::from(ace_count));
    let mut removed = false;
    for index in 0..u32::from(ace_count) {
        let mut ace_ptr: *mut c_void = std::ptr::null_mut();
        // SAFETY: valid ACL and index.
        let ok = unsafe { GetAce(old_dacl, index, &mut ace_ptr) };
        if ok == 0 || ace_ptr.is_null() {
            return Err(io::Error::other(format!("GetAce(revoke, {index}) failed")));
        }
        // SAFETY: ace_ptr points to a valid ACE header in the ACL buffer.
        let header = unsafe { std::ptr::read_unaligned(ace_ptr as *const ACE_HEADER) };
        let size = usize::from(header.AceSize);
        if size < size_of::<ACE_HEADER>() {
            return Err(io::Error::other(format!(
                "DACL has invalid ACE size {size}"
            )));
        }
        if matches!(header.AceType, 0 | 1) && size >= 8 {
            let ace_sid = unsafe { (ace_ptr as *const u8).add(8) } as PSID;
            // SAFETY: ACE size validated by OS; inline SID valid.
            let sid_len = unsafe { GetLengthSid(ace_sid) } as usize;
            if sid_len == 0 || size < 8 + sid_len {
                return Err(io::Error::other("DACL has invalid ACE SID length"));
            }
            // SAFETY: valid SIDs for comparison.
            if unsafe { EqualSid(ace_sid, sid) } != 0 {
                removed = true;
                continue;
            }
        }
        // SAFETY: ACE has `size` readable bytes.
        let bytes = unsafe { std::slice::from_raw_parts(ace_ptr as *const u8, size) }.to_vec();
        aces.push(bytes);
    }
    if !removed {
        // Strict no-op: an untouched path must not be rewritten or reordered.
        return Ok(());
    }
    write_sorted_dacl(handle, old_dacl, aces, DACL_SECURITY_INFORMATION)
}

fn write_sorted_dacl(
    handle: HANDLE,
    source_dacl: *const ACL,
    mut aces: Vec<Vec<u8>>,
    security_information: u32,
) -> io::Result<()> {
    // SAFETY: source_dacl valid.
    let revision = unsafe { (*source_dacl).AclRevision };
    // SAFETY: source_dacl valid.
    let sbz1 = unsafe { (*source_dacl).Sbz1 };
    // SAFETY: source_dacl valid.
    let sbz2 = unsafe { (*source_dacl).Sbz2 };
    aces.sort_by_key(|bytes| {
        let flags = bytes[1];
        let inherited = (flags & INHERITED_ACE_FLAG) != 0;
        let is_deny = matches!(bytes[0], 1 | 6 | 10);
        (u8::from(inherited) << 1) | u8::from(!is_deny)
    });
    let mut total = size_of::<ACL>();
    for bytes in &aces {
        total = total
            .checked_add(bytes.len())
            .ok_or_else(|| io::Error::other("ACL size overflow"))?;
    }
    if total > usize::from(u16::MAX) || aces.len() > usize::from(u16::MAX) {
        return Err(io::Error::other("ACL exceeds u16 size limit"));
    }
    let words = total.div_ceil(size_of::<u32>());
    let mut buffer = vec![0u32; words];
    let ptr = buffer.as_mut_ptr() as *mut ACL;
    // SAFETY: buffer word-aligned and large enough for ACL header + ACEs.
    unsafe {
        std::ptr::write(
            ptr,
            ACL {
                AclRevision: revision,
                Sbz1: sbz1,
                AclSize: total as u16,
                AceCount: aces.len() as u16,
                Sbz2: sbz2,
            },
        );
        let mut offset = size_of::<ACL>();
        let base = ptr as *mut u8;
        for bytes in &aces {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), base.add(offset), bytes.len());
            offset += bytes.len();
        }
        let err = SetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            security_information,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            ptr,
            std::ptr::null_mut(),
        );
        if err != 0 {
            return Err(io::Error::other(format!("SetSecurityInfo error {err}")));
        }
    }
    Ok(())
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

fn merge_deny(path: &Path, sid: PSID, mask: u32, inheritance: u32) -> io::Result<()> {
    let _guard = ACL_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    modify_path_dacl(path, sid, mask, inheritance, DENY_ACCESS)
        .map_err(|message| io::Error::new(io::ErrorKind::Other, message))
}

const GIT_METADATA_DENY_MASK: u32 = 0x001f_01ff;
const GENERIC_ALL_BIT: u32 = 0x1000_0000;
const INHERITED_ACE_FLAG: u8 = 0x10;
const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
const ACCESS_DENIED_ACE_TYPE: u8 = 1;
const OBJECT_INHERIT_ACE_FLAG: u8 = 0x01;
const CONTAINER_INHERIT_ACE_FLAG: u8 = 0x02;
const INHERIT_ONLY_ACE_FLAG: u8 = 0x04;
const NO_PROPAGATE_INHERIT_ACE_FLAG: u8 = 0x08;

fn appcontainer_broad_package_sids() -> io::Result<(OwnedSid, OwnedSid)> {
    let authority = SID_IDENTIFIER_AUTHORITY {
        Value: [0, 0, 0, 0, 0, 15],
    };
    let all = OwnedSid::allocate(&authority, 2, [2, 1, 0, 0, 0, 0, 0, 0])
        .map_err(|_| io::Error::other("AllocateAndInitializeSid(S-1-15-2-1) failed"))?;
    let restricted = OwnedSid::allocate(&authority, 2, [2, 2, 0, 0, 0, 0, 0, 0])
        .map_err(|_| io::Error::other("AllocateAndInitializeSid(S-1-15-2-2) failed"))?;
    Ok((all, restricted))
}

/// AppContainer packages are evaluated allow-only by `SeAccessCheck`: a
/// `DENY_ACCESS` ACE targeting an AppContainer package SID does not override a
/// matching Allow ACE. To make `.git` inaccessible, break inheritance with a
/// protected DACL that removes every Allow/Deny ACE for the ephemeral profile
/// SID and the broad `ALL [RESTRICTED] APPLICATION PACKAGES` SIDs, while
/// materializing the existing non-package ACEs as explicit inheritable ACEs.
fn protect_git_pinned_dacl(handle: HANDLE, profile_sid: PSID, is_dir: bool) -> io::Result<()> {
    let (all_packages, restricted_packages) = appcontainer_broad_package_sids()?;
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
        return Err(io::Error::other(format!(
            "GetSecurityInfo(git metadata) error {err}"
        )));
    }
    let _descriptor_guard = LocalAllocGuard(security_descriptor);
    if old_dacl.is_null() {
        return Err(io::Error::other(
            "null_dacl_rejected: git metadata has a NULL DACL",
        ));
    }
    // SAFETY: old_dacl valid.
    let ace_count = unsafe { (*old_dacl).AceCount };
    // SAFETY: old_dacl valid.
    let revision = unsafe { (*old_dacl).AclRevision };
    let mut aces: Vec<(u8, Vec<u8>)> = Vec::with_capacity(usize::from(ace_count) + 1);
    for index in 0..u32::from(ace_count) {
        let mut ace_ptr: *mut c_void = std::ptr::null_mut();
        // SAFETY: valid ACL and index.
        let ok = unsafe { GetAce(old_dacl, index, &mut ace_ptr) };
        if ok == 0 || ace_ptr.is_null() {
            return Err(io::Error::other(format!(
                "GetAce(git metadata, {index}) failed"
            )));
        }
        // SAFETY: ace_ptr points to a valid ACE header in the ACL buffer.
        let header = unsafe { std::ptr::read_unaligned(ace_ptr as *const ACE_HEADER) };
        let size = usize::from(header.AceSize);
        if size < size_of::<ACE_HEADER>() {
            return Err(io::Error::other(format!(
                "git metadata ACL has invalid ACE size {size}"
            )));
        }
        let mut skip = false;
        if header.AceType == ACCESS_ALLOWED_ACE_TYPE || header.AceType == ACCESS_DENIED_ACE_TYPE {
            if size < 8 {
                return Err(io::Error::other(
                    "git metadata ACL has truncated access ACE",
                ));
            }
            let sid = unsafe { (ace_ptr as *const u8).add(8) } as PSID;
            // SAFETY: ACE size validated; SID inline in ACE.
            let sid_len = unsafe { GetLengthSid(sid) } as usize;
            if sid_len == 0 || size < 8 + sid_len {
                return Err(io::Error::other(
                    "git metadata ACL has invalid ACE SID length",
                ));
            }
            // SAFETY: valid SIDs for comparison.
            let matches = unsafe {
                EqualSid(sid, profile_sid) != 0
                    || EqualSid(sid, all_packages.raw()) != 0
                    || EqualSid(sid, restricted_packages.raw()) != 0
            };
            if matches {
                skip = true;
            }
        }
        if skip {
            continue;
        }
        // SAFETY: ace_ptr has `size` readable bytes within the ACL buffer.
        let mut bytes = unsafe { std::slice::from_raw_parts(ace_ptr as *const u8, size) }.to_vec();
        // Materialize inherited ACEs as explicit so the protected DACL keeps
        // normal user/SYSTEM/Administrators access while inheritance stays off.
        bytes[1] &= !INHERITED_ACE_FLAG;
        let is_deny = matches!(header.AceType, 1 | 6 | 10);
        let score = u8::from(!is_deny);
        aces.push((score, bytes));
    }
    // SAFETY: profile_sid valid.
    let sid_len = unsafe { GetLengthSid(profile_sid) } as usize;
    if sid_len == 0 {
        return Err(io::Error::other("invalid profile SID length"));
    }
    let deny_size = 8 + sid_len;
    let mut deny = vec![0u8; deny_size];
    deny[0] = ACCESS_DENIED_ACE_TYPE;
    deny[1] = if is_dir {
        SUB_CONTAINERS_AND_OBJECTS_INHERIT as u8
    } else {
        0
    };
    deny[2..4].copy_from_slice(&(deny_size as u16).to_le_bytes());
    deny[4..8].copy_from_slice(&GIT_METADATA_DENY_MASK.to_le_bytes());
    // SAFETY: profile_sid has sid_len readable bytes.
    unsafe {
        std::ptr::copy_nonoverlapping(profile_sid as *const u8, deny.as_mut_ptr().add(8), sid_len);
    }
    aces.push((0, deny));
    aces.sort_by_key(|(score, _)| *score);
    let mut total = size_of::<ACL>();
    for (_, bytes) in &aces {
        total = total
            .checked_add(bytes.len())
            .ok_or_else(|| io::Error::other("git metadata ACL size overflow"))?;
    }
    if total > usize::from(u16::MAX) {
        return Err(io::Error::other("git metadata ACL exceeds u16 size limit"));
    }
    let mut buffer = vec![0u32; total.div_ceil(size_of::<u32>())];
    let ptr = buffer.as_mut_ptr() as *mut ACL;
    // SAFETY: buffer word-aligned and large enough for ACL header + ACEs.
    unsafe {
        std::ptr::write(
            ptr,
            ACL {
                AclRevision: revision,
                Sbz1: 0,
                AclSize: total as u16,
                AceCount: aces.len() as u16,
                Sbz2: 0,
            },
        );
        let mut offset = size_of::<ACL>();
        let base = ptr as *mut u8;
        for (_, bytes) in &aces {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), base.add(offset), bytes.len());
            offset += bytes.len();
        }
        let err = SetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            ptr,
            std::ptr::null_mut(),
        );
        if err != 0 {
            return Err(io::Error::other(format!(
                "SetSecurityInfo(protected git metadata) error {err}"
            )));
        }
    }
    Ok(())
}

fn git_protection_key(path: &Path) -> io::Result<PathBuf> {
    let absolute = std::path::absolute(path)?;
    if let Ok(canonical) = std::fs::canonicalize(&absolute) {
        return Ok(canonical);
    }
    if let (Some(parent), Some(name)) = (absolute.parent(), absolute.file_name()) {
        if let Ok(canonical_parent) = std::fs::canonicalize(parent) {
            return Ok(canonical_parent.join(name));
        }
    }
    Ok(absolute)
}

fn snapshot_git_dacl(handle: HANDLE) -> io::Result<GitProtectionSnapshot> {
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut security_descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: valid handle and output pointers; descriptor freed by guard.
    let err = unsafe {
        GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut dacl,
            std::ptr::null_mut(),
            &mut security_descriptor,
        )
    };
    if err != 0 {
        return Err(io::Error::other(format!(
            "GetSecurityInfo(git snapshot) error {err}"
        )));
    }
    let _descriptor_guard = LocalAllocGuard(security_descriptor);
    if security_descriptor.is_null() || dacl.is_null() {
        return Err(io::Error::other(
            "null_dacl_rejected: git metadata has a NULL DACL",
        ));
    }
    let mut control: u16 = 0;
    let mut revision: u32 = 0;
    // SAFETY: descriptor is valid; control/revision output pointers are valid.
    let ok =
        unsafe { GetSecurityDescriptorControl(security_descriptor, &mut control, &mut revision) };
    if ok == 0 {
        // SAFETY: query last error only.
        let err = unsafe { GetLastError() };
        return Err(io::Error::other(format!(
            "GetSecurityDescriptorControl error {err}"
        )));
    }
    // SAFETY: dacl is a valid ACL from GetSecurityInfo.
    let size = usize::from(unsafe { (*dacl).AclSize });
    if size < size_of::<ACL>() {
        return Err(io::Error::other(
            "git metadata ACL has invalid size for snapshot",
        ));
    }
    let mut dacl_words = vec![0u32; size.div_ceil(size_of::<u32>())];
    // SAFETY: dacl has `size` readable bytes; destination is word-aligned and
    // large enough for `size` bytes.
    unsafe {
        std::ptr::copy_nonoverlapping(dacl as *const u8, dacl_words.as_mut_ptr() as *mut u8, size);
    }
    Ok(GitProtectionSnapshot {
        dacl_words,
        was_protected: (control & SE_DACL_PROTECTED) != 0,
    })
}

fn restore_git_dacl_snapshot(handle: HANDLE, snapshot: &GitProtectionSnapshot) -> io::Result<()> {
    let security_information = DACL_SECURITY_INFORMATION
        | if snapshot.was_protected {
            PROTECTED_DACL_SECURITY_INFORMATION
        } else {
            UNPROTECTED_DACL_SECURITY_INFORMATION
        };
    // SAFETY: handle is valid; snapshot.dacl_words owns a word-aligned copy of
    // the original ACL bytes for the duration of the call.
    let err = unsafe {
        SetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            security_information,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            snapshot.dacl_words.as_ptr() as *const ACL,
            std::ptr::null_mut(),
        )
    };
    if err != 0 {
        return Err(io::Error::other(format!(
            "SetSecurityInfo(restore git metadata snapshot) error {err}"
        )));
    }
    Ok(())
}

fn protect_pinned_git_path(path: &Path, profile_sid: PSID, is_dir: bool) -> io::Result<bool> {
    let absolute = std::path::absolute(path)?;
    let key = git_protection_key(&absolute)?;
    let _guard = ACL_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    {
        let mut states = GIT_PROTECTION_STATES
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(state) = states.get_mut(&key) {
            let was_protected = state.snapshot.was_protected;
            state.refs = state
                .refs
                .checked_add(1)
                .ok_or_else(|| io::Error::other("git protection refcount overflow"))?;
            return Ok(was_protected);
        }
    }
    let handle = open_pinned_path_no_reparse(&absolute, READ_CONTROL | WRITE_DAC)?;
    let snapshot = snapshot_git_dacl(handle.raw())?;
    let was_protected = snapshot.was_protected;
    protect_git_pinned_dacl(handle.raw(), profile_sid, is_dir)?;
    let mut states = GIT_PROTECTION_STATES
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    states.insert(key, GitProtectionState { refs: 1, snapshot });
    Ok(was_protected)
}

/// Release one claimant's hold on protected Git metadata. Caller must hold
/// `ACL_MUTEX`. The original DACL/control bit is restored only when the last
/// in-process claimant releases and no other live process's journal still
/// claims the same protected path. Untouched paths are a no-op.
fn release_git_protection(
    path: &Path,
    _profile_sid: PSID,
    journal_dir: Option<&Path>,
    own_journal: Option<&Path>,
) -> io::Result<()> {
    let key = git_protection_key(path)?;
    let snapshot = {
        let mut states = GIT_PROTECTION_STATES
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        match states.get_mut(&key) {
            Some(state) if state.refs > 1 => {
                state.refs -= 1;
                return Ok(());
            }
            Some(state) => Some(state.snapshot.clone()),
            None => None,
        }
    };
    let Some(snapshot) = snapshot else {
        return Ok(());
    };
    if let Some(journal_dir) = journal_dir {
        if journal_protects_key_live(journal_dir, own_journal, &key) {
            let mut states = GIT_PROTECTION_STATES
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            states.remove(&key);
            return Ok(());
        }
    }
    let result = if path.exists() {
        let absolute = std::path::absolute(path)?;
        match open_pinned_path_no_reparse(&absolute, READ_CONTROL | WRITE_DAC) {
            Ok(handle) => restore_git_dacl_snapshot(handle.raw(), &snapshot),
            Err(error) => Err(error),
        }
    } else {
        Ok(())
    };
    if result.is_ok() {
        let mut states = GIT_PROTECTION_STATES
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if states.get(&key).is_some_and(|state| state.refs <= 1) {
            states.remove(&key);
        }
    }
    result
}

/// Remove the temporary protected DACL and restore inheritance from the
/// parent directory. `SetSecurityInfo(UNPROTECTED)` does not re-materialize
/// parent ACEs on an existing object, so rebuild the inheritance explicitly:
/// copy applicable parent ACEs with inherited flags, merge with any remaining
/// non-package explicit ACEs, and clear the protected flag.
fn restore_unprotected_git_dacl(path: &Path, profile_sid: PSID) -> io::Result<()> {
    let absolute = std::path::absolute(path)?;
    let handle = open_pinned_path_no_reparse(&absolute, READ_CONTROL | WRITE_DAC)?;
    let is_dir = pinned_handle_is_directory(&handle)?;

    let mut current_dacl: *mut ACL = std::ptr::null_mut();
    let mut current_sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: valid pinned handle and output pointers.
    let err = unsafe {
        GetSecurityInfo(
            handle.raw(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut current_dacl,
            std::ptr::null_mut(),
            &mut current_sd,
        )
    };
    if err != 0 {
        return Err(io::Error::other(format!(
            "GetSecurityInfo(restore git metadata) error {err}"
        )));
    }
    let _current_guard = LocalAllocGuard(current_sd);
    if current_dacl.is_null() {
        return Err(io::Error::other(
            "null_dacl_rejected: git metadata has a NULL DACL",
        ));
    }

    let mut current_aces: Vec<Vec<u8>> = Vec::new();
    // SAFETY: current_dacl valid.
    let current_count = unsafe { (*current_dacl).AceCount };
    for index in 0..u32::from(current_count) {
        let mut ace_ptr: *mut c_void = std::ptr::null_mut();
        // SAFETY: valid ACL and index.
        let ok = unsafe { GetAce(current_dacl, index, &mut ace_ptr) };
        if ok == 0 || ace_ptr.is_null() {
            return Err(io::Error::other(format!("GetAce(restore, {index}) failed")));
        }
        // SAFETY: valid ACE header in ACL buffer.
        let header = unsafe { std::ptr::read_unaligned(ace_ptr as *const ACE_HEADER) };
        let size = usize::from(header.AceSize);
        if size < size_of::<ACE_HEADER>() {
            return Err(io::Error::other("invalid ACE size in git metadata DACL"));
        }
        if matches!(header.AceType, 0 | 1) && size >= 8 {
            let ace_sid = unsafe { (ace_ptr as *const u8).add(8) } as PSID;
            // SAFETY: ACE size validated; inline SID valid.
            let sid_len = unsafe { GetLengthSid(ace_sid) } as usize;
            if sid_len == 0 || size < 8 + sid_len {
                return Err(io::Error::other("invalid SID in git metadata DACL"));
            }
            // SAFETY: valid SIDs for comparison.
            if unsafe { EqualSid(ace_sid, profile_sid) } != 0 {
                continue;
            }
        }
        // SAFETY: ACE has `size` readable bytes.
        current_aces
            .push(unsafe { std::slice::from_raw_parts(ace_ptr as *const u8, size) }.to_vec());
    }

    let parent = absolute.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("git metadata path has no parent: {}", absolute.display()),
        )
    })?;
    let parent_handle = open_pinned_path_no_reparse(parent, READ_CONTROL)?;
    let mut parent_dacl: *mut ACL = std::ptr::null_mut();
    let mut parent_sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: valid pinned parent handle and output pointers.
    let err = unsafe {
        GetSecurityInfo(
            parent_handle.raw(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut parent_dacl,
            std::ptr::null_mut(),
            &mut parent_sd,
        )
    };
    if err != 0 {
        return Err(io::Error::other(format!(
            "GetSecurityInfo(parent) error {err}"
        )));
    }
    let _parent_guard = LocalAllocGuard(parent_sd);
    if parent_dacl.is_null() {
        return Err(io::Error::other("parent has a NULL DACL"));
    }
    let mut parent_derived: Vec<Vec<u8>> = Vec::new();
    // SAFETY: parent_dacl valid.
    let parent_count = unsafe { (*parent_dacl).AceCount };
    for index in 0..u32::from(parent_count) {
        let mut ace_ptr: *mut c_void = std::ptr::null_mut();
        // SAFETY: valid ACL and index.
        let ok = unsafe { GetAce(parent_dacl, index, &mut ace_ptr) };
        if ok == 0 || ace_ptr.is_null() {
            return Err(io::Error::other(format!("GetAce(parent, {index}) failed")));
        }
        // SAFETY: valid ACE header in ACL buffer.
        let header = unsafe { std::ptr::read_unaligned(ace_ptr as *const ACE_HEADER) };
        let size = usize::from(header.AceSize);
        if size < size_of::<ACE_HEADER>() {
            return Err(io::Error::other("invalid ACE size in parent DACL"));
        }
        let inheritable = if is_dir {
            header.AceFlags & CONTAINER_INHERIT_ACE_FLAG != 0
        } else {
            header.AceFlags & OBJECT_INHERIT_ACE_FLAG != 0
        };
        if !inheritable {
            continue;
        }
        // SAFETY: ACE has `size` readable bytes.
        let mut bytes = unsafe { std::slice::from_raw_parts(ace_ptr as *const u8, size) }.to_vec();
        let mut flags = header.AceFlags & !INHERITED_ACE_FLAG;
        if flags & NO_PROPAGATE_INHERIT_ACE_FLAG != 0 || !is_dir {
            flags &= !(OBJECT_INHERIT_ACE_FLAG
                | CONTAINER_INHERIT_ACE_FLAG
                | INHERIT_ONLY_ACE_FLAG
                | NO_PROPAGATE_INHERIT_ACE_FLAG);
        } else {
            flags &= !NO_PROPAGATE_INHERIT_ACE_FLAG;
        }
        flags |= INHERITED_ACE_FLAG;
        bytes[1] = flags;
        parent_derived.push(bytes);
    }

    fn ace_identity(ace: &[u8]) -> Option<(u8, u8, u32, Vec<u8>)> {
        if ace.len() < 8 + 8 || !matches!(ace[0], 0 | 1) {
            return None;
        }
        let size = u16::from_le_bytes([ace[2], ace[3]]) as usize;
        if size > ace.len() || size < 8 + 8 {
            return None;
        }
        let mask = u32::from_le_bytes([ace[4], ace[5], ace[6], ace[7]]);
        let flags = ace[1] & !INHERITED_ACE_FLAG;
        Some((ace[0], flags, mask, ace[8..size].to_vec()))
    }
    let parent_identities: Vec<_> = parent_derived
        .iter()
        .filter_map(|ace| ace_identity(ace))
        .collect();
    let mut combined: Vec<Vec<u8>> = current_aces
        .into_iter()
        .filter(|ace| {
            ace_identity(ace).is_none_or(|identity| !parent_identities.contains(&identity))
        })
        .collect();
    combined.extend(parent_derived);
    write_sorted_dacl(
        handle.raw(),
        current_dacl,
        combined,
        DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION,
    )
}

fn pinned_dacl_broad_package_grants_delete_child(handle: HANDLE) -> io::Result<bool> {
    let (all_packages, restricted_packages) = appcontainer_broad_package_sids()?;
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut security_descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: valid handle and output pointers.
    let err = unsafe {
        GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut dacl,
            std::ptr::null_mut(),
            &mut security_descriptor,
        )
    };
    if err != 0 {
        return Err(io::Error::other(format!("GetSecurityInfo error {err}")));
    }
    let _descriptor_guard = LocalAllocGuard(security_descriptor);
    if dacl.is_null() {
        return Err(io::Error::other("NULL DACL grants broad access"));
    }
    // SAFETY: dacl valid.
    let ace_count = unsafe { (*dacl).AceCount };
    for index in 0..u32::from(ace_count) {
        let mut ace_ptr: *mut c_void = std::ptr::null_mut();
        // SAFETY: valid ACL and index.
        let ok = unsafe { GetAce(dacl, index, &mut ace_ptr) };
        if ok == 0 || ace_ptr.is_null() {
            return Err(io::Error::other(format!("GetAce({index}) failed")));
        }
        // SAFETY: ace_ptr valid.
        let header = unsafe { std::ptr::read_unaligned(ace_ptr as *const ACE_HEADER) };
        if header.AceType != ACCESS_ALLOWED_ACE_TYPE || usize::from(header.AceSize) < 8 {
            continue;
        }
        // SAFETY: access ACE has mask at offset 4 and inline SID at offset 8.
        let mask = unsafe { std::ptr::read_unaligned((ace_ptr as *const u8).add(4) as *const u32) };
        if mask & (FILE_DELETE_CHILD | GENERIC_ALL_BIT) == 0 {
            continue;
        }
        let sid = unsafe { (ace_ptr as *const u8).add(8) } as PSID;
        // SAFETY: valid inline SID and allocated SIDs.
        let matches = unsafe {
            EqualSid(sid, all_packages.raw()) != 0 || EqualSid(sid, restricted_packages.raw()) != 0
        };
        if matches {
            return Ok(true);
        }
    }
    Ok(false)
}

fn worktree_isolation_unverified(message: impl std::fmt::Display) -> io::Error {
    io::Error::other(format!(
        "os_sandbox_worktree_isolation_unverified: {message}"
    ))
}

fn open_pinned_if_exists(path: &Path, final_access: u32) -> io::Result<Option<OwnedRawHandle>> {
    match open_pinned_path_no_reparse(path, final_access) {
        Ok(handle) => Ok(Some(handle)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn pinned_handle_is_directory(handle: &OwnedRawHandle) -> io::Result<bool> {
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { zeroed() };
    // SAFETY: handle valid, info valid out pointer.
    let ok = unsafe { GetFileInformationByHandle(handle.raw(), &mut info) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0)
}

/// Inspect the DACL through an already-open pinned handle and report whether
/// either `ALL APPLICATION PACKAGES` (`S-1-15-2-1`) or
/// `ALL RESTRICTED APPLICATION PACKAGES` (`S-1-15-2-2`) holds any allow ACE.
/// This inspects the raw ACL so inherited ACEs are covered as well as explicit
/// ones. Never opens or mutates the path again.
fn pinned_dacl_allows_appcontainer_broad_packages(handle: HANDLE) -> io::Result<bool> {
    let app_pkg_authority = SID_IDENTIFIER_AUTHORITY {
        Value: [0, 0, 0, 0, 0, 15],
    };
    let all_app_packages_sid = OwnedSid::allocate(&app_pkg_authority, 2, [2, 1, 0, 0, 0, 0, 0, 0])
        .map_err(|_| io::Error::other("AllocateAndInitializeSid(S-1-15-2-1) failed"))?;
    let restricted_app_packages_sid =
        OwnedSid::allocate(&app_pkg_authority, 2, [2, 2, 0, 0, 0, 0, 0, 0])
            .map_err(|_| io::Error::other("AllocateAndInitializeSid(S-1-15-2-2) failed"))?;

    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut security_descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: pinned handle with READ_CONTROL; outputs checked before dereference.
    let err = unsafe {
        GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut dacl,
            std::ptr::null_mut(),
            &mut security_descriptor,
        )
    };
    if err != 0 {
        return Err(io::Error::other(format!("GetSecurityInfo error {err}")));
    }
    if security_descriptor.is_null() {
        return Err(io::Error::other("GetSecurityInfo returned NULL descriptor"));
    }
    let _descriptor_guard = LocalAllocGuard(security_descriptor);
    if dacl.is_null() {
        return Err(io::Error::other("NULL DACL grants broad access"));
    }
    // SAFETY: dacl is a valid ACL returned by GetSecurityInfo.
    let ace_count = unsafe { (*dacl).AceCount };
    for index in 0..u32::from(ace_count) {
        let mut ace_ptr: *mut c_void = std::ptr::null_mut();
        // SAFETY: valid ACL and index; returns pointer into the ACL buffer.
        let ok = unsafe { GetAce(dacl, index, &mut ace_ptr) };
        if ok == 0 || ace_ptr.is_null() {
            return Err(io::Error::other(format!("GetAce({index}) failed")));
        }
        // SAFETY: GetAce guarantees a valid ACE header at ace_ptr.
        let header = unsafe { std::ptr::read_unaligned(ace_ptr as *const ACE_HEADER) };
        const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
        if header.AceType != ACCESS_ALLOWED_ACE_TYPE {
            continue;
        }
        if usize::from(header.AceSize) < 8 + 8 {
            continue;
        }
        // SAFETY: inline SID follows the ACE header + mask; AceSize validated.
        let sid = unsafe { (ace_ptr as *const u8).add(8) } as PSID;
        // SAFETY: inline SID is valid for the lifetime of the ACL buffer.
        let matches_all = unsafe { EqualSid(sid, all_app_packages_sid.raw()) != 0 };
        let matches_restricted = unsafe { EqualSid(sid, restricted_app_packages_sid.raw()) != 0 };
        if matches_all || matches_restricted {
            return Ok(true);
        }
    }
    Ok(false)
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

fn append_journal_deny_entry(journal_path: &Path, path: &Path) -> io::Result<()> {
    let body = fs::read_to_string(journal_path)?;
    let escaped = escape_journal_value(&path.display().to_string());
    let entry = format!("ace=d|{escaped}");
    if body.lines().any(|line| line == entry) {
        return Ok(());
    }
    let mut updated = body;
    if !updated.ends_with('\n') {
        updated.push('\n');
    }
    updated.push_str(&entry);
    updated.push('\n');
    fs::write(journal_path, updated)
}

/// Append `p|<orig_protected>|<path>` only after protection actually succeeded.
/// Untouched paths must not persist in the journal: a later sweep would
/// otherwise replay restoration against a pre-existing DACL.
fn append_journal_protection_entry(
    journal_path: &Path,
    path: &Path,
    orig_protected: bool,
) -> io::Result<()> {
    let body = fs::read_to_string(journal_path)?;
    let escaped = escape_journal_value(&path.display().to_string());
    let flag = u8::from(orig_protected);
    let entry = format!("ace=p|{flag}|{escaped}");
    if body.lines().any(|line| {
        line == entry
            || line == format!("ace=p|{escaped}")
            || line.starts_with("ace=p|") && line.ends_with(&format!("|{escaped}"))
    }) {
        return Ok(());
    }
    let mut updated = body;
    if !updated.ends_with('\n') {
        updated.push('\n');
    }
    updated.push_str(&entry);
    updated.push('\n');
    fs::write(journal_path, updated)
}

/// Rewrite an existing journal after a failed teardown so only outstanding
/// grants and successfully-protected paths that failed restoration remain.
fn rewrite_journal_remaining(
    journal_path: &Path,
    failed_grants: &[PathBuf],
    failed_protected: &[PathBuf],
) -> io::Result<()> {
    let body = fs::read_to_string(journal_path)?;
    let (profile, pid, start_time, aces, temps) = parse_journal(&body);
    let Some(profile) = profile else {
        return Ok(());
    };
    let failed_grants: std::collections::HashSet<String> = failed_grants
        .iter()
        .map(|path| path.display().to_string())
        .collect();
    let failed_protected: std::collections::HashSet<String> = failed_protected
        .iter()
        .map(|path| path.display().to_string())
        .collect();
    let mut updated = String::new();
    updated.push_str("version=2\n");
    updated.push_str(&format!("profile={}\n", escape_journal_value(&profile)));
    if let Some(pid) = pid {
        updated.push_str(&format!("pid={pid}\n"));
    }
    if let Some(start_time) = start_time {
        updated.push_str(&format!("start_time={start_time}\n"));
    }
    for ace in aces {
        let keep = if ace.kind == 'p' {
            failed_protected.contains(&ace.path)
        } else {
            failed_grants.contains(&ace.path)
        };
        if keep {
            if ace.kind == 'p' {
                updated.push_str(&format!(
                    "ace=p|{}|{}\n",
                    u8::from(ace.orig_protected.unwrap_or(true)),
                    escape_journal_value(&ace.path)
                ));
            } else {
                updated.push_str(&format!(
                    "ace={}|{}\n",
                    ace.kind,
                    escape_journal_value(&ace.path)
                ));
            }
        }
    }
    for dir in temps {
        updated.push_str(&format!("temp={}\n", escape_journal_value(&dir)));
    }
    fs::write(journal_path, updated)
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
    if let Some(error) = &spec.git_protection_error {
        return Err(worktree_isolation_unverified(format!(
            "git metadata protection configuration is invalid: {error}"
        )));
    }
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

    // Preflight protected Git metadata before creating a profile or writing
    // any journal/ACL entry. Protected roots are non-temp writable roots.
    let mut protected_git_roots: Vec<(PathBuf, Option<(PathBuf, bool)>)> = Vec::new();
    if spec.protect_git_metadata {
        for root in &writable_roots {
            let is_task_temp = root
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with(TASK_TEMP_PREFIX));
            if is_task_temp {
                continue;
            }
            let root_handle = open_pinned_path_no_reparse(root, READ_CONTROL).map_err(|error| {
                worktree_isolation_unverified(format!(
                    "writable root {} ACL inspection failed: {error}",
                    root.display()
                ))
            })?;
            let root_broad_delete = pinned_dacl_broad_package_grants_delete_child(
                root_handle.raw(),
            )
            .map_err(|error| {
                worktree_isolation_unverified(format!(
                    "writable root {} ACL inspection failed: {error}",
                    root.display()
                ))
            })?;
            if root_broad_delete {
                return Err(worktree_isolation_unverified(format!(
                    "writable root {} grants broad AppContainer package delete-child access",
                    root.display()
                )));
            }
            let git_path = root.join(".git");
            match open_pinned_if_exists(&git_path, READ_CONTROL | WRITE_DAC) {
                Ok(Some(handle)) => {
                    let is_dir = pinned_handle_is_directory(&handle).map_err(|error| {
                        worktree_isolation_unverified(format!(
                            "git metadata {} type inspection failed: {error}",
                            git_path.display()
                        ))
                    })?;
                    protected_git_roots.push((root.clone(), Some((git_path, is_dir))));
                }
                Ok(None) => {
                    protected_git_roots.push((root.clone(), None));
                }
                Err(error) => {
                    return Err(worktree_isolation_unverified(format!(
                        "git metadata {} is not pinnable/writable: {error}",
                        git_path.display()
                    )));
                }
            }
        }
    }
    let journal_dir = spec
        .journal_dir
        .clone()
        .unwrap_or_else(|| std::env::temp_dir().join("webcodex-sandbox-journal"));
    let source_git_deny: Option<(PathBuf, bool)> = match &spec.source_git_dir {
        Some(source) => {
            let absolute = std::path::absolute(source).map_err(|error| {
                worktree_isolation_unverified(format!(
                    "source git path {} is not absolute: {error}",
                    source.display()
                ))
            })?;
            let handle = open_pinned_path_no_reparse(&absolute, READ_CONTROL).map_err(|error| {
                worktree_isolation_unverified(format!(
                    "source git metadata {} cannot be opened: {error}",
                    absolute.display()
                ))
            })?;
            let is_dir = pinned_handle_is_directory(&handle).map_err(|error| {
                worktree_isolation_unverified(format!(
                    "source git metadata {} type inspection failed: {error}",
                    absolute.display()
                ))
            })?;
            let protection_key = git_protection_key(&absolute).map_err(|error| {
                worktree_isolation_unverified(format!(
                    "source git metadata {} key resolution failed: {error}",
                    absolute.display()
                ))
            })?;
            let (broad_allow, already_protected) = {
                let _guard = ACL_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
                let already_protected = GIT_PROTECTION_STATES
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .contains_key(&protection_key)
                    || journal_protects_key_live(&journal_dir, None, &protection_key);
                let broad_allow = pinned_dacl_allows_appcontainer_broad_packages(handle.raw())
                    .map_err(|error| {
                        worktree_isolation_unverified(format!(
                            "source git metadata {} ACL inspection failed: {error}",
                            absolute.display()
                        ))
                    })?;
                (broad_allow, already_protected)
            };
            if broad_allow || already_protected {
                if !already_protected {
                    // Fail closed before profile creation when the source .git
                    // cannot take the protected DACL mutation.
                    open_pinned_path_no_reparse(&absolute, READ_CONTROL | WRITE_DAC).map_err(
                        |error| {
                            worktree_isolation_unverified(format!(
                                "source git metadata {} lacks WRITE_DAC: {error}",
                                absolute.display()
                            ))
                        },
                    )?;
                }
                Some((absolute, is_dir))
            } else {
                None
            }
        }
        None => None,
    };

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
    for (root, _) in &protected_git_roots {
        journal_entries.push(('d', root.clone()));
    }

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
    let mut protected_paths: Vec<PathBuf> = Vec::new();
    let mut teardown = SandboxTeardown {
        level: ProcessSandboxEnforcementLevel::WindowsAppContainer,
        inner: Some(TeardownInner::AppContainer {
            name_w: name_w.clone(),
            sid,
            grants: Vec::new(),
            protected: Vec::new(),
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
        let rw_mask = (FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE | DELETE)
            & !FILE_DELETE_CHILD;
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
            if let Some((_, git_info)) = protected_git_roots
                .iter()
                .find(|(protected_root, _)| protected_root == root)
            {
                // Block deleting/renaming direct children through the root
                // directory itself, so `.git` cannot be unlinked or moved and
                // then recreated even if its own DACL is replaced.
                merge_deny(root, profile_sid, FILE_DELETE_CHILD, 0)?;
                if let Some((git_path, git_is_dir)) = git_info {
                    append_journal_deny_entry(&journal, git_path).map_err(|error| {
                        worktree_isolation_unverified(format!(
                            "git metadata {} journal update failed: {error}",
                            git_path.display()
                        ))
                    })?;
                    let orig_protected =
                        protect_pinned_git_path(git_path, profile_sid, *git_is_dir).map_err(
                            |error| {
                                worktree_isolation_unverified(format!(
                                    "git metadata {} protection failed: {error}",
                                    git_path.display()
                                ))
                            },
                        )?;
                    protected_paths.push(git_path.clone());
                    append_journal_protection_entry(&journal, git_path, orig_protected).map_err(
                        |error| {
                            worktree_isolation_unverified(format!(
                                "git metadata {} journal update failed: {error}",
                                git_path.display()
                            ))
                        },
                    )?;
                }
            }
        }
        if let Some((source_git, source_is_dir)) = &source_git_deny {
            append_journal_deny_entry(&journal, source_git).map_err(|error| {
                worktree_isolation_unverified(format!(
                    "source git metadata {} journal update failed: {error}",
                    source_git.display()
                ))
            })?;
            let orig_protected = protect_pinned_git_path(source_git, profile_sid, *source_is_dir)
                .map_err(|error| {
                worktree_isolation_unverified(format!(
                    "source git metadata {} protection failed: {error}",
                    source_git.display()
                ))
            })?;
            protected_paths.push(source_git.clone());
            append_journal_protection_entry(&journal, source_git, orig_protected).map_err(
                |error| {
                    worktree_isolation_unverified(format!(
                        "source git metadata {} journal update failed: {error}",
                        source_git.display()
                    ))
                },
            )?;
        }
        Ok(())
    })();
    grants.sort();
    grants.dedup();
    if let Some(TeardownInner::AppContainer {
        grants: recorded,
        protected: recorded_protected,
        ..
    }) = teardown.inner.as_mut()
    {
        *recorded = grants;
        *recorded_protected = protected_paths;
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

#[derive(Clone, Debug)]
struct JournalAce {
    kind: char,
    path: String,
    orig_protected: Option<bool>,
}

fn parse_journal(
    body: &str,
) -> (
    Option<String>,
    Option<u32>,
    Option<u64>,
    Vec<JournalAce>,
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
            if let Some((kind, rest)) = value.split_once('|') {
                if let Some(kind) = kind.chars().next() {
                    if kind == 'p' {
                        let (orig_protected, path) = if let Some(path) = rest.strip_prefix("0|") {
                            (Some(false), path)
                        } else if let Some(path) = rest.strip_prefix("1|") {
                            (Some(true), path)
                        } else {
                            // Legacy `p|<path>` is conservatively protected.
                            (Some(true), rest)
                        };
                        aces.push(JournalAce {
                            kind,
                            path: unescape_journal_value(path),
                            orig_protected,
                        });
                    } else {
                        aces.push(JournalAce {
                            kind,
                            path: unescape_journal_value(rest),
                            orig_protected: None,
                        });
                    }
                }
            }
        } else if let Some(value) = line.strip_prefix("temp=") {
            temps.push(unescape_journal_value(value));
        }
    }
    (profile, pid, start_time, aces, temps)
}

fn journal_paths_equal(a: &Path, b: &Path) -> bool {
    let a = std::path::absolute(a).unwrap_or_else(|_| a.to_path_buf());
    let b = std::path::absolute(b).unwrap_or_else(|_| b.to_path_buf());
    #[cfg(windows)]
    {
        a.to_string_lossy()
            .eq_ignore_ascii_case(&b.to_string_lossy())
    }
    #[cfg(not(windows))]
    {
        a == b
    }
}

fn journal_protects_key_live(journal_dir: &Path, exclude: Option<&Path>, key: &Path) -> bool {
    let entries = match fs::read_dir(journal_dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return false,
        // Fail closed on unexpected journal directory read errors so teardown
        // or orphan sweep never unprotects `.git` while liveness is uncertain.
        Err(_) => return true,
    };
    for entry in entries {
        let Ok(entry) = entry else {
            return true;
        };
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("journal") {
            continue;
        }
        if exclude.is_some_and(|excluded| journal_paths_equal(&path, excluded)) {
            continue;
        }
        let body = match fs::read_to_string(&path) {
            Ok(body) => body,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            // Fail closed on unreadable live journal files.
            Err(_) => return true,
        };
        let (_profile, pid, start_time, aces, _temps) = parse_journal(&body);
        if !pid.is_some_and(|pid| process_alive(pid, start_time)) {
            continue;
        }
        for ace in aces.iter().filter(|ace| ace.kind == 'p') {
            if git_protection_key(Path::new(&ace.path)).is_ok_and(|candidate| candidate == key) {
                return true;
            }
        }
    }
    false
}

fn cleanup_orphaned_journal(
    path: &Path,
    body: &str,
    live_protected: &std::collections::HashSet<PathBuf>,
) -> bool {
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
        let mut seen_paths = std::collections::HashSet::new();
        for ace in &aces {
            if ace.kind == 'p' {
                continue;
            }
            if !seen_paths.insert(ace.path.as_str()) {
                continue;
            }
            let acl_path = Path::new(&ace.path);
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
        let mut seen_protected = std::collections::HashSet::new();
        for ace in &aces {
            if ace.kind != 'p' || !seen_protected.insert(ace.path.as_str()) {
                continue;
            }
            let acl_path = Path::new(&ace.path);
            if !acl_path.exists() {
                continue;
            }
            let key = match git_protection_key(acl_path) {
                Ok(key) => key,
                Err(_) => {
                    all_ok = false;
                    continue;
                }
            };
            let state_present = GIT_PROTECTION_STATES
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains_key(&key);
            if live_protected.contains(&key) || state_present {
                // Active live sandbox or in-process protection owns this path;
                // an orphan sweep must never unprotect or decrement it.
                continue;
            }
            if ace.orig_protected.unwrap_or(true) {
                // Pre-existing protected DACL (or conservative legacy record)
                // must never be converted into an unprotected inherited DACL.
                continue;
            }
            match restore_unprotected_git_dacl(acl_path, sid.raw()) {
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
    let mut journals: Vec<(PathBuf, String, bool)> = Vec::new();
    let mut live_protected: std::collections::HashSet<PathBuf> = std::collections::HashSet::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("journal") {
            continue;
        }
        let Ok(body) = fs::read_to_string(&path) else {
            continue;
        };
        let (_profile, pid, start_time, aces, _temps) = parse_journal(&body);
        let creator_alive = pid.is_some_and(|pid| process_alive(pid, start_time));
        if creator_alive {
            for ace in aces.iter().filter(|ace| ace.kind == 'p') {
                if let Ok(key) = git_protection_key(Path::new(&ace.path)) {
                    live_protected.insert(key);
                }
            }
        }
        journals.push((path, body, creator_alive));
    }
    let mut swept = 0usize;
    for (path, body, creator_alive) in journals {
        if creator_alive {
            continue;
        }
        if cleanup_orphaned_journal(&path, &body, &live_protected) {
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
