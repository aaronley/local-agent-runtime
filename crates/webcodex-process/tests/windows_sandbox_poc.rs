#![cfg(windows)]
//! Wave 0 PoC for Windows kernel security primitives (U-1, U-2, U-4).
//!
//! These tests are empirical capability probes run unprivileged on the host
//! Windows machine. They use only `windows-sys` (no new crates) and clean up
//! every ephemeral AppContainer profile, ACL grant, canary file and temp
//! directory via RAII guards.

use std::ffi::c_void;
use std::fs;
use std::io::Read;
use std::mem::{size_of, zeroed};
use std::net::TcpListener;
use std::os::windows::fs::MetadataExt;
use std::os::windows::io::{FromRawHandle, RawHandle};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use windows_sys::core::{HRESULT, PWSTR};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, SetHandleInformation, ERROR_ACCESS_DENIED,
    ERROR_PRIVILEGE_NOT_HELD, HANDLE, HANDLE_FLAG_INHERIT, HLOCAL, INVALID_HANDLE_VALUE,
    STILL_ACTIVE, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::Authorization::{
    GetExplicitEntriesFromAclW, GetNamedSecurityInfoW, SetEntriesInAclW, SetNamedSecurityInfoW,
    EXPLICIT_ACCESS_W, GRANT_ACCESS, NO_MULTIPLE_TRUSTEE, REVOKE_ACCESS, SE_FILE_OBJECT,
    TRUSTEE_IS_SID, TRUSTEE_IS_USER, TRUSTEE_W,
};
use windows_sys::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeleteAppContainerProfile, DeriveAppContainerSidFromAppContainerName,
};
use windows_sys::Win32::Security::{
    AllocateAndInitializeSid, CopySid, CreateRestrictedToken, EqualSid, FreeSid, GetLengthSid,
    GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, SetTokenInformation,
    TokenIntegrityLevel, TokenIsAppContainer, ACL, DACL_SECURITY_INFORMATION,
    DISABLE_MAX_PRIVILEGE, LUA_TOKEN, PSECURITY_DESCRIPTOR, PSID, SECURITY_CAPABILITIES,
    SECURITY_MANDATORY_LABEL_AUTHORITY, SUB_CONTAINERS_AND_OBJECTS_INHERIT, TOKEN_ALL_ACCESS,
    TOKEN_MANDATORY_LABEL, TOKEN_QUERY,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectBasicAccountingInformation,
    JobObjectBasicUIRestrictions, JobObjectCpuRateControlInformation,
    JobObjectExtendedLimitInformation, QueryInformationJobObject, SetInformationJobObject,
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, JOBOBJECT_BASIC_UI_RESTRICTIONS,
    JOBOBJECT_CPU_RATE_CONTROL_INFORMATION, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_CPU_RATE_CONTROL_ENABLE, JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP,
    JOB_OBJECT_LIMIT_ACTIVE_PROCESS, JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION,
    JOB_OBJECT_LIMIT_JOB_MEMORY, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK, JOB_OBJECT_UILIMIT_DESKTOP,
    JOB_OBJECT_UILIMIT_DISPLAYSETTINGS, JOB_OBJECT_UILIMIT_EXITWINDOWS,
    JOB_OBJECT_UILIMIT_GLOBALATOMS, JOB_OBJECT_UILIMIT_HANDLES, JOB_OBJECT_UILIMIT_READCLIPBOARD,
    JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS, JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::SystemServices::{SECURITY_MANDATORY_LOW_RID, SE_GROUP_INTEGRITY};
use windows_sys::Win32::System::Threading::{
    CreateProcessAsUserW, CreateProcessW, DeleteProcThreadAttributeList, GetCurrentProcess,
    GetExitCodeProcess, InitializeProcThreadAttributeList, OpenProcess, OpenProcessToken,
    ResumeThread, TerminateProcess, UpdateProcThreadAttribute, WaitForSingleObject,
    CREATE_NO_WINDOW, CREATE_SUSPENDED, EXTENDED_STARTUPINFO_PRESENT, LPPROC_THREAD_ATTRIBUTE_LIST,
    PROCESS_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
    PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, STARTF_USESTDHANDLES, STARTUPINFOEXW,
    STARTUPINFOW,
};

const W0_ROOT: &str = r"E:\tmp\local-agent-runtime\w0-poc";

// ---------------------------------------------------------------------------
// Generic RAII / Win32 helpers
// ---------------------------------------------------------------------------

struct OwnedHandle(HANDLE);

impl OwnedHandle {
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

    fn into_raw(self) -> HANDLE {
        let handle = self.0;
        std::mem::forget(self);
        handle
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        // SAFETY: the handle is owned exclusively by this guard.
        unsafe {
            CloseHandle(self.0);
        }
    }
}

struct LocalAllocGuard(*mut c_void);

impl Drop for LocalAllocGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: memory was allocated by a Win32 API with LocalAlloc.
            unsafe {
                LocalFree(self.0 as HLOCAL);
            }
        }
    }
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

fn unique_nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock after epoch")
        .as_nanos()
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

fn command_line(exe: &Path, args: &[&str]) -> (Vec<u16>, Vec<u16>) {
    let exe_text = exe.to_string_lossy();
    let mut line = quote_arg(&exe_text);
    for arg in args {
        line.push(' ');
        line.push_str(&quote_arg(arg));
    }
    (wide(&exe_text), wide(&line))
}

/// Copies the built helper binary into the unique run directory so the child
/// always executes from inside `w0-poc`, with a DACL we explicitly control.
fn copy_helper_to(run: &RunDir) -> PathBuf {
    let source = PathBuf::from(env!("CARGO_BIN_EXE_process-tree-helper"));
    let target = run.path.join("process-tree-helper.exe");
    fs::copy(&source, &target).expect("copy helper exe into run directory");
    target
}

fn assert_not_reparse(path: &Path) -> Result<(), String> {
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    let metadata = fs::symlink_metadata(path)
        .map_err(|err| format!("symlink_metadata({}): {err}", path.display()))?;
    if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(format!(
            "refusing to grant ACLs on reparse point: {}",
            path.display()
        ));
    }
    Ok(())
}

/// Removes the per-test run directory and, only if empty, the shared `w0-poc`
/// root. It never touches sibling directories such as `gate4-cf-gemini`.
struct RunDir {
    path: PathBuf,
}

impl RunDir {
    fn create(test_name: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let sequence = COUNTER.fetch_add(1, Ordering::Relaxed);
        fs::create_dir_all(W0_ROOT).expect("create E:\\tmp\\local-agent-runtime\\w0-poc");
        let path = Path::new(W0_ROOT).join(format!(
            "{test_name}-{}-{}-{sequence}",
            std::process::id(),
            unique_nanos()
        ));
        fs::create_dir_all(&path).expect("create unique w0-poc run directory");
        Self { path }
    }
}

impl Drop for RunDir {
    fn drop(&mut self) {
        // Retry briefly so a panic while a breakaway child is still exiting
        // cannot leave behind a locked executable or marker file.
        for attempt in 0..20 {
            if fs::remove_dir_all(&self.path).is_ok() {
                break;
            }
            if attempt < 19 {
                std::thread::sleep(Duration::from_millis(100));
            }
        }
        // Only removes w0-poc when it is empty; E:\tmp\local-agent-runtime is
        // never listed or modified beyond this single empty-dir removal.
        for _ in 0..5 {
            if fs::remove_dir(W0_ROOT).is_ok() || !Path::new(W0_ROOT).exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

/// Fresh synthetic canary in the user profile. Never points at real user
/// secrets; the parent confirms it is readable before the sandboxed child
/// tries to read it.
struct UserCanary {
    path: PathBuf,
}

impl UserCanary {
    fn create() -> Result<Self, String> {
        let profile = std::env::var_os("USERPROFILE")
            .ok_or_else(|| "USERPROFILE environment variable is not set".to_string())?;
        let path = PathBuf::from(profile).join(format!(
            ".webcodex-w0-poc-canary-{}-{}.tmp",
            std::process::id(),
            unique_nanos()
        ));
        let content = format!(
            "webcodex-w0-poc-synthetic-userprofile-canary-{}",
            std::process::id()
        );
        fs::write(&path, &content)
            .map_err(|err| format!("write synthetic canary {}: {err}", path.display()))?;
        let reread = fs::read_to_string(&path).map_err(|err| {
            format!(
                "parent pre-read of synthetic canary {}: {err}",
                path.display()
            )
        })?;
        if reread != content {
            return Err("synthetic canary content mismatch after parent pre-read".to_string());
        }
        Ok(Self { path })
    }
}

impl Drop for UserCanary {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

// ---------------------------------------------------------------------------
// AppContainer profile and ACL helpers
// ---------------------------------------------------------------------------

struct AppContainerProfile {
    name: Vec<u16>,
    sid: PSID,
    deleted: bool,
}

impl AppContainerProfile {
    fn create(name: &str) -> Result<Self, String> {
        let name_w = wide(name);
        let display = wide("WebCodex W0 PoC");
        let description = wide("WebCodex Wave 0 ephemeral AppContainer PoC profile");
        let mut sid: PSID = std::ptr::null_mut();
        // SAFETY: all strings are NUL-terminated wide buffers; zero capabilities
        // and null capability pointer requests a profile with NO capabilities.
        let hr: HRESULT = unsafe {
            CreateAppContainerProfile(
                name_w.as_ptr(),
                display.as_ptr(),
                description.as_ptr(),
                std::ptr::null(),
                0,
                &mut sid,
            )
        };
        if hr < 0 || sid.is_null() {
            return Err(format!(
                "CreateAppContainerProfile({name}) failed: HRESULT=0x{:08X}",
                hr as u32
            ));
        }
        Ok(Self {
            name: name_w,
            sid,
            deleted: false,
        })
    }

    fn delete(&mut self) -> Result<HRESULT, String> {
        if self.deleted {
            return Ok(0);
        }
        // SAFETY: profile name is a NUL-terminated wide buffer created by this
        // guard.
        let hr = unsafe { DeleteAppContainerProfile(self.name.as_ptr()) };
        if hr < 0 {
            return Err(format!(
                "DeleteAppContainerProfile failed: HRESULT=0x{:08X}",
                hr as u32
            ));
        }
        self.deleted = true;
        Ok(hr)
    }
}

impl Drop for AppContainerProfile {
    fn drop(&mut self) {
        if !self.deleted {
            // SAFETY: best-effort cleanup of the ephemeral profile.
            let _ = unsafe { DeleteAppContainerProfile(self.name.as_ptr()) };
        }
        if !self.sid.is_null() {
            // SAFETY: SID was allocated by CreateAppContainerProfile and is
            // freed exactly once here.
            unsafe {
                FreeSid(self.sid);
            }
        }
    }
}

struct AclGrant {
    path: PathBuf,
    sid: PSID,
    active: bool,
}

impl AclGrant {
    fn grant(path: &Path, sid: PSID, mask: u32, inheritance: u32) -> Result<Self, String> {
        assert_not_reparse(path)?;
        // SAFETY: path is a live NUL-terminated wide string, SID is valid and
        // outlives this guard.
        let result = unsafe { modify_named_dacl(path, sid, mask, inheritance, GRANT_ACCESS) };
        result.map_err(|err| format!("grant 0x{mask:X} on {}: {err}", path.display()))?;
        Ok(Self {
            path: path.to_path_buf(),
            sid,
            active: true,
        })
    }

    fn revoke(&mut self) -> Result<(), String> {
        if !self.active {
            return Ok(());
        }
        // SAFETY: path and SID are valid; revoking removes all ACEs for the SID.
        let result = unsafe { modify_named_dacl(&self.path, self.sid, 0, 0, REVOKE_ACCESS) };
        result.map_err(|err| format!("revoke on {}: {err}", self.path.display()))?;
        self.active = false;
        Ok(())
    }
}

impl Drop for AclGrant {
    fn drop(&mut self) {
        if self.active {
            // SAFETY: best-effort rollback; SID is still alive because the
            // profile guard is declared before every ACL grant guard.
            let _ = unsafe { modify_named_dacl(&self.path, self.sid, 0, 0, REVOKE_ACCESS) };
            self.active = false;
        }
    }
}

unsafe fn modify_named_dacl(
    path: &Path,
    sid: PSID,
    mask: u32,
    inheritance: u32,
    mode: i32,
) -> Result<(), String> {
    let path_w = wide(&path.to_string_lossy());
    let mut old_dacl: *mut ACL = std::ptr::null_mut();
    let mut security_descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: all output pointers are valid; GetNamedSecurityInfoW allocates
    // the security descriptor which LocalAllocGuard frees.
    let err = unsafe {
        GetNamedSecurityInfoW(
            path_w.as_ptr(),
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
        return Err(format!("GetNamedSecurityInfoW error {err}"));
    }
    let _descriptor_guard = LocalAllocGuard(security_descriptor);

    // SAFETY: EXPLICIT_ACCESS_W is a plain-old-data Win32 struct.
    let mut explicit: EXPLICIT_ACCESS_W = zeroed();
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
    // SAFETY: explicit is initialized; old_dacl is valid for the call.
    let err = unsafe { SetEntriesInAclW(1, &explicit, old_dacl, &mut new_dacl) };
    if err != 0 {
        return Err(format!("SetEntriesInAclW error {err}"));
    }
    let _new_dacl_guard = LocalAllocGuard(new_dacl as *mut c_void);

    // SAFETY: new_dacl is a valid ACL allocated by SetEntriesInAclW. Setting
    // via SetNamedSecurityInfoW propagates inheritable ACE changes to existing
    // children of a directory.
    let err = unsafe {
        SetNamedSecurityInfoW(
            path_w.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            new_dacl,
            std::ptr::null_mut(),
        )
    };
    if err != 0 {
        return Err(format!("SetNamedSecurityInfoW error {err}"));
    }
    Ok(())
}

unsafe fn acl_contains_sid(path: &Path, sid: PSID) -> Result<bool, String> {
    let path_w = wide(&path.to_string_lossy());
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut security_descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: output pointers are valid; descriptor freed by guard.
    let err = unsafe {
        GetNamedSecurityInfoW(
            path_w.as_ptr(),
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
        return Err(format!(
            "GetNamedSecurityInfoW({}) error {err}",
            path.display()
        ));
    }
    let _descriptor_guard = LocalAllocGuard(security_descriptor);

    let mut count = 0u32;
    let mut entries: *mut EXPLICIT_ACCESS_W = std::ptr::null_mut();
    // SAFETY: dacl is valid; entries is allocated with LocalAlloc and freed by
    // guard.
    let err = unsafe { GetExplicitEntriesFromAclW(dacl, &mut count, &mut entries) };
    if err != 0 {
        return Err(format!("GetExplicitEntriesFromAclW error {err}"));
    }
    let _entries_guard = LocalAllocGuard(entries as *mut c_void);
    if count == 0 || entries.is_null() {
        return Ok(false);
    }
    // SAFETY: API reported `count` initialized entries.
    let slice = unsafe { std::slice::from_raw_parts(entries, count as usize) };
    for entry in slice {
        if entry.Trustee.TrusteeForm == TRUSTEE_IS_SID
            && !entry.Trustee.ptstrName.is_null()
            // SAFETY: Trustee form is SID, so ptstrName is a valid PSID.
            && unsafe { EqualSid(entry.Trustee.ptstrName as PSID, sid) } != 0
        {
            return Ok(true);
        }
    }
    Ok(false)
}

// ---------------------------------------------------------------------------
// Pipe / process spawning helpers
// ---------------------------------------------------------------------------

struct ChildIo {
    stdin_read: OwnedHandle,
    stdin_write: OwnedHandle,
    stdout_write: OwnedHandle,
    stderr_write: OwnedHandle,
    stdout_file: fs::File,
    stderr_file: fs::File,
}

impl ChildIo {
    fn new() -> Result<Self, String> {
        let (stdin_read, stdin_write) = create_pipe()?;
        let (stdout_read, stdout_write) = create_pipe()?;
        let (stderr_read, stderr_write) = create_pipe()?;

        for handle in [stdin_read.raw(), stdout_write.raw(), stderr_write.raw()] {
            // SAFETY: handle is owned and valid; only the inherit flag is set.
            if unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) }
                == 0
            {
                return Err(format!("SetHandleInformation failed: {}", unsafe {
                    GetLastError()
                }));
            }
        }

        // SAFETY: read ends are valid handles owned by us; converting to File
        // transfers ownership and closes them on drop.
        let stdout_file = unsafe { fs::File::from_raw_handle(stdout_read.into_raw() as RawHandle) };
        let stderr_file = unsafe { fs::File::from_raw_handle(stderr_read.into_raw() as RawHandle) };

        Ok(Self {
            stdin_read,
            stdin_write,
            stdout_write,
            stderr_write,
            stdout_file,
            stderr_file,
        })
    }
}

fn create_pipe() -> Result<(OwnedHandle, OwnedHandle), String> {
    let mut read: HANDLE = std::ptr::null_mut();
    let mut write: HANDLE = std::ptr::null_mut();
    // SAFETY: both output pointers are valid; default (non-inheritable) pipe.
    let ok = unsafe { CreatePipe(&mut read, &mut write, std::ptr::null(), 0) };
    if ok == 0 {
        return Err(format!("CreatePipe failed: {}", unsafe { GetLastError() }));
    }
    let read =
        OwnedHandle::new(read).ok_or_else(|| "CreatePipe returned null read handle".to_string())?;
    let write = OwnedHandle::new(write)
        .ok_or_else(|| "CreatePipe returned null write handle".to_string())?;
    Ok((read, write))
}

struct AttrList {
    buffer: Vec<u8>,
    initialized: bool,
}

impl AttrList {
    fn new(count: u32) -> Result<Self, String> {
        let mut size = 0usize;
        // SAFETY: size query with null list reports the required byte size in
        // `size` and fails with ERROR_INSUFFICIENT_BUFFER.
        unsafe {
            InitializeProcThreadAttributeList(std::ptr::null_mut(), count, 0, &mut size);
        }
        if size == 0 {
            return Err(format!(
                "InitializeProcThreadAttributeList size query failed: {}",
                unsafe { GetLastError() }
            ));
        }
        let mut buffer = vec![0u8; size];
        // SAFETY: buffer is at least `size` bytes; out param remains valid.
        let ok = unsafe {
            InitializeProcThreadAttributeList(
                buffer.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST,
                count,
                0,
                &mut size,
            )
        };
        if ok == 0 {
            return Err(format!(
                "InitializeProcThreadAttributeList failed: {}",
                unsafe { GetLastError() }
            ));
        }
        Ok(Self {
            buffer,
            initialized: true,
        })
    }

    fn raw(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.buffer.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST
    }

    fn update(
        &mut self,
        attribute: usize,
        value: *const c_void,
        size: usize,
    ) -> Result<(), String> {
        // SAFETY: attribute list is initialized; value points to `size` bytes
        // that stay alive until after CreateProcessW returns.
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
            return Err(format!(
                "UpdateProcThreadAttribute(0x{attribute:x}) failed: {}",
                unsafe { GetLastError() }
            ));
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

struct ChildOutput {
    exit_code: u32,
    stdout: String,
    stderr: String,
}

struct SpawnedChild {
    process: OwnedHandle,
    pid: u32,
    stdout_reader: JoinHandle<Vec<u8>>,
    stderr_reader: JoinHandle<Vec<u8>>,
}

impl SpawnedChild {
    fn wait_exit(&self, timeout_ms: u32) -> Result<u32, String> {
        // SAFETY: process handle is valid for the lifetime of `self`.
        let wait = unsafe { WaitForSingleObject(self.process.raw(), timeout_ms) };
        if wait != WAIT_OBJECT_0 {
            return Err(format!(
                "WaitForSingleObject returned {wait} (timeout={timeout_ms}ms)"
            ));
        }
        let mut code = 0u32;
        // SAFETY: process handle valid, `code` valid out pointer.
        if unsafe { GetExitCodeProcess(self.process.raw(), &mut code) } == 0 {
            return Err(format!("GetExitCodeProcess failed: {}", unsafe {
                GetLastError()
            }));
        }
        Ok(code)
    }

    fn finish(self) -> ChildOutput {
        let exit_code = self
            .wait_exit(30_000)
            .expect("child process did not exit within 30s");
        let SpawnedChild {
            process,
            stdout_reader,
            stderr_reader,
            ..
        } = self;
        drop(process);
        let stdout = stdout_reader.join().expect("stdout reader thread panicked");
        let stderr = stderr_reader.join().expect("stderr reader thread panicked");
        ChildOutput {
            exit_code,
            stdout: String::from_utf8_lossy(&stdout).trim().to_string(),
            stderr: String::from_utf8_lossy(&stderr).trim().to_string(),
        }
    }
}

fn spawn_reader(mut file: fs::File) -> JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut buffer = Vec::new();
        file.read_to_end(&mut buffer).expect("read from child pipe");
        buffer
    })
}

unsafe fn assign_and_resume(job: HANDLE, pi: &PROCESS_INFORMATION) -> Result<(), String> {
    // SAFETY: job and process handles are valid; process is suspended.
    let assigned = unsafe { AssignProcessToJobObject(job, pi.hProcess) };
    if assigned == 0 {
        return Err(format!("AssignProcessToJobObject failed: {}", unsafe {
            GetLastError()
        }));
    }
    // SAFETY: thread handle is valid, process is suspended in the job.
    let previous = unsafe { ResumeThread(pi.hThread) };
    if previous == u32::MAX {
        return Err(format!("ResumeThread failed: {}", unsafe {
            GetLastError()
        }));
    }
    Ok(())
}

fn post_create(pi: PROCESS_INFORMATION, job: HANDLE, io: ChildIo) -> Result<SpawnedChild, String> {
    let process = OwnedHandle::new(pi.hProcess)
        .ok_or_else(|| "CreateProcess returned null process handle".to_string())?;
    let thread = OwnedHandle::new(pi.hThread)
        .ok_or_else(|| "CreateProcess returned null thread handle".to_string())?;
    // SAFETY: both handles are valid and the process is suspended.
    if let Err(err) = unsafe { assign_and_resume(job, &pi) } {
        // SAFETY: best-effort termination so a suspended child cannot leak if
        // job assignment or resume fails.
        let _ = unsafe { TerminateProcess(process.raw(), 1) };
        return Err(err);
    }
    drop(thread);

    let ChildIo {
        stdin_read,
        stdin_write,
        stdout_write,
        stderr_write,
        stdout_file,
        stderr_file,
    } = io;
    // Close the parent's copies of the child-side ends. Dropping stdin_write
    // gives the child EOF on stdin.
    drop(stdin_read);
    drop(stdin_write);
    drop(stdout_write);
    drop(stderr_write);

    let stdout_reader = spawn_reader(stdout_file);
    let stderr_reader = spawn_reader(stderr_file);
    Ok(SpawnedChild {
        process,
        pid: pi.dwProcessId,
        stdout_reader,
        stderr_reader,
    })
}

fn spawn_standard(
    exe: &Path,
    args: &[&str],
    cwd: &Path,
    job: HANDLE,
) -> Result<SpawnedChild, String> {
    let io = ChildIo::new()?;
    let (exe_w, mut cmd_w) = command_line(exe, args);
    let cwd_w = wide(&cwd.to_string_lossy());

    let mut startup = STARTUPINFOW::default();
    startup.cb = size_of::<STARTUPINFOW>() as u32;
    startup.dwFlags = STARTF_USESTDHANDLES;
    startup.hStdInput = io.stdin_read.raw();
    startup.hStdOutput = io.stdout_write.raw();
    startup.hStdError = io.stderr_write.raw();

    let mut pi = PROCESS_INFORMATION::default();
    // SAFETY: all pointers refer to live, initialized buffers for the call;
    // only the three inheritable pipe handles are passed as standard handles.
    let ok = unsafe {
        CreateProcessW(
            exe_w.as_ptr(),
            cmd_w.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            1,
            CREATE_SUSPENDED | CREATE_NO_WINDOW,
            std::ptr::null(),
            cwd_w.as_ptr(),
            &startup,
            &mut pi,
        )
    };
    if ok == 0 {
        return Err(format!("CreateProcessW failed: {}", unsafe {
            GetLastError()
        }));
    }
    post_create(pi, job, io)
}

fn spawn_appcontainer(
    exe: &Path,
    args: &[&str],
    cwd: &Path,
    sid: PSID,
    job: HANDLE,
) -> Result<SpawnedChild, String> {
    let io = ChildIo::new()?;
    let (exe_w, mut cmd_w) = command_line(exe, args);
    let cwd_w = wide(&cwd.to_string_lossy());

    // DenyAll: zero capabilities, null capability array, capability count 0.
    let mut security_capabilities = SECURITY_CAPABILITIES::default();
    security_capabilities.AppContainerSid = sid;
    security_capabilities.Capabilities = std::ptr::null_mut();
    security_capabilities.CapabilityCount = 0;
    security_capabilities.Reserved = 0;

    let inherited_handles: [HANDLE; 3] = [
        io.stdin_read.raw(),
        io.stdout_write.raw(),
        io.stderr_write.raw(),
    ];

    let mut attributes = AttrList::new(2)?;
    attributes.update(
        PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES as usize,
        &security_capabilities as *const SECURITY_CAPABILITIES as *const c_void,
        size_of::<SECURITY_CAPABILITIES>(),
    )?;
    attributes.update(
        PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
        inherited_handles.as_ptr() as *const c_void,
        size_of::<[HANDLE; 3]>(),
    )?;

    let mut startup_ex = STARTUPINFOEXW::default();
    startup_ex.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    startup_ex.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup_ex.StartupInfo.hStdInput = inherited_handles[0];
    startup_ex.StartupInfo.hStdOutput = inherited_handles[1];
    startup_ex.StartupInfo.hStdError = inherited_handles[2];
    startup_ex.lpAttributeList = attributes.raw();

    let mut pi = PROCESS_INFORMATION::default();
    // SAFETY: STARTUPINFOEXW, attribute list, SECURITY_CAPABILITIES and the
    // handle list array all stay alive until this call returns.
    let ok = unsafe {
        CreateProcessW(
            exe_w.as_ptr(),
            cmd_w.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            1,
            EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED | CREATE_NO_WINDOW,
            std::ptr::null(),
            cwd_w.as_ptr(),
            &startup_ex.StartupInfo,
            &mut pi,
        )
    };
    if ok == 0 {
        return Err(format!("CreateProcessW(AppContainer) failed: {}", unsafe {
            GetLastError()
        }));
    }
    drop(attributes);
    post_create(pi, job, io)
}

fn assert_appcontainer_token(process: HANDLE) {
    // SAFETY: process handle is valid while the spawned child is alive.
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        assert_ne!(
            OpenProcessToken(process, TOKEN_QUERY, &mut token),
            0,
            "OpenProcessToken(child) failed: {}",
            GetLastError()
        );
        let mut is_appcontainer: u32 = 0;
        let mut returned = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenIsAppContainer,
            &mut is_appcontainer as *mut u32 as *mut c_void,
            size_of::<u32>() as u32,
            &mut returned,
        );
        let err = GetLastError();
        CloseHandle(token);
        assert_ne!(
            ok, 0,
            "GetTokenInformation(TokenIsAppContainer) failed: {err}"
        );
        assert_eq!(
            is_appcontainer, 1,
            "AppContainer child token must have TokenIsAppContainer == 1"
        );
    }
}

// ---------------------------------------------------------------------------
// Job object helpers
// ---------------------------------------------------------------------------

fn create_job(
    limit_flags: u32,
    active_process_limit: u32,
    job_memory_limit: usize,
) -> Result<OwnedHandle, String> {
    // SAFETY: default security attributes, unnamed job object.
    let raw = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
    let job = OwnedHandle::new(raw)
        .ok_or_else(|| format!("CreateJobObjectW failed: {}", unsafe { GetLastError() }))?;

    let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    info.BasicLimitInformation.LimitFlags = limit_flags;
    info.BasicLimitInformation.ActiveProcessLimit = active_process_limit;
    info.JobMemoryLimit = job_memory_limit;

    // SAFETY: `info` is an initialized struct of the exact expected size.
    let ok = unsafe {
        SetInformationJobObject(
            job.raw(),
            JobObjectExtendedLimitInformation,
            &info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION as *const c_void,
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    };
    if ok == 0 {
        return Err(format!(
            "SetInformationJobObject(extended) failed: {}",
            unsafe { GetLastError() }
        ));
    }
    Ok(job)
}

unsafe fn query_job_info<T: Default>(job: HANDLE, class: i32) -> Result<T, String> {
    let mut info = T::default();
    // SAFETY: `info` is sized exactly for `class`; job handle is valid.
    let ok = unsafe {
        QueryInformationJobObject(
            job,
            class,
            &mut info as *mut T as *mut c_void,
            size_of::<T>() as u32,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(format!(
            "QueryInformationJobObject(class {class}) failed: {}",
            unsafe { GetLastError() }
        ));
    }
    Ok(info)
}

// ---------------------------------------------------------------------------
// U-1: AppContainer + HANDLE_LIST + deny-all capabilities + ACL isolation
// ---------------------------------------------------------------------------

#[test]
fn u1_appcontainer_handle_list_acl_isolation() {
    let run = RunDir::create("u1-appcontainer");
    let bin_dir = run.path.join("bin");
    let project_dir = run.path.join("project");
    let sibling_dir = run.path.join("sibling");
    fs::create_dir_all(&bin_dir).expect("create bin dir");
    fs::create_dir_all(&project_dir).expect("create project dir");
    fs::create_dir_all(&sibling_dir).expect("create sibling dir");
    assert_not_reparse(&bin_dir).expect("bin dir must not be a reparse point");
    assert_not_reparse(&project_dir).expect("project dir must not be a reparse point");

    let helper_source = PathBuf::from(env!("CARGO_BIN_EXE_process-tree-helper"));
    let helper_exe = bin_dir.join("process-tree-helper.exe");
    fs::copy(&helper_source, &helper_exe).expect("copy helper exe into isolated bin dir");
    assert!(helper_exe.is_file());

    // Ephemeral AppContainer profile, no capabilities.
    let profile_name = format!("wc-w0-poc-{}-{}", std::process::id(), unique_nanos());
    let mut profile =
        AppContainerProfile::create(&profile_name).expect("create AppContainer profile");
    let sid = profile.sid;

    // Derive must produce an equal SID for the same profile name.
    let mut derived: PSID = std::ptr::null_mut();
    // SAFETY: name buffer valid, out pointer valid.
    let hr =
        unsafe { DeriveAppContainerSidFromAppContainerName(profile.name.as_ptr(), &mut derived) };
    assert!(
        hr >= 0 && !derived.is_null(),
        "DeriveAppContainerSidFromAppContainerName failed: HRESULT=0x{:08X}",
        hr as u32
    );
    // SAFETY: both SIDs are valid.
    let equal = unsafe { EqualSid(sid, derived) };
    // SAFETY: derived SID allocated by Derive... must be freed with FreeSid.
    unsafe {
        FreeSid(derived);
    }
    assert_ne!(
        equal, 0,
        "derived AppContainer SID must equal created profile SID"
    );
    println!("U-1: created ephemeral AppContainer profile '{profile_name}', derived SID matches");

    // Grant RX (inheritable) on bin dir and RW on the project dir.
    let mut bin_grant = AclGrant::grant(
        &bin_dir,
        sid,
        FILE_GENERIC_READ | FILE_GENERIC_EXECUTE,
        SUB_CONTAINERS_AND_OBJECTS_INHERIT,
    )
    .expect("grant RX on bin dir");
    // Grant RX directly on the copied helper executable as well: the copy may
    // carry a non-propagating DACL from the build output directory.
    let mut exe_grant = AclGrant::grant(
        &helper_exe,
        sid,
        FILE_GENERIC_READ | FILE_GENERIC_EXECUTE,
        0,
    )
    .expect("grant RX on helper exe");
    let mut project_grant = AclGrant::grant(
        &project_dir,
        sid,
        FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE,
        SUB_CONTAINERS_AND_OBJECTS_INHERIT,
    )
    .expect("grant RW on project dir");

    // SAFETY: paths/SIDs valid; diagnostic ACL enumeration.
    assert!(
        unsafe { acl_contains_sid(&bin_dir, sid) }.expect("enumerate bin DACL"),
        "bin dir DACL must contain AppContainer SID"
    );
    assert!(
        unsafe { acl_contains_sid(&helper_exe, sid) }.expect("enumerate exe DACL"),
        "helper exe DACL must contain AppContainer SID"
    );
    assert!(
        unsafe { acl_contains_sid(&project_dir, sid) }.expect("enumerate project DACL"),
        "project dir DACL must contain AppContainer SID"
    );

    // Medium-integrity canaries the AppContainer child must not read.
    let sibling_canary = sibling_dir.join("canary.txt");
    fs::write(&sibling_canary, "sibling-medium-integrity-canary").expect("write sibling canary");
    assert_eq!(
        fs::read_to_string(&sibling_canary).expect("parent reads sibling canary"),
        "sibling-medium-integrity-canary"
    );
    let user_canary = UserCanary::create().expect("create synthetic userprofile canary");
    println!(
        "U-1: canaries sibling={} userprofile={}",
        sibling_canary.display(),
        user_canary.path.display()
    );

    // Real loopback TCP listener and external address for kernel network tests.
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
    let loopback_addr = listener
        .local_addr()
        .expect("listener local addr")
        .to_string();

    let job = create_job(JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, 0, 0).expect("create simple job");

    // 1) Authorized write + token check while child handle is alive.
    let hello_path = project_dir.join("hello.txt");
    let hello_arg = hello_path.to_string_lossy().to_string();
    let child = spawn_appcontainer(
        &helper_exe,
        &["probe-write", &hello_arg, "hello-appcontainer"],
        &project_dir,
        sid,
        job.raw(),
    )
    .expect("spawn AppContainer probe-write");
    assert_appcontainer_token(child.process.raw());
    let out = child.finish();
    println!(
        "U-1 authorized write: exit={} stdout={:?} stderr={:?}",
        out.exit_code, out.stdout, out.stderr
    );
    assert_eq!(out.exit_code, 0, "authorized probe-write must succeed");
    assert_eq!(out.stdout, "OK");
    assert_eq!(
        fs::read_to_string(&hello_path).expect("parent reads written file"),
        "hello-appcontainer"
    );

    // 2) Authorized read reports exact length.
    let out = spawn_appcontainer(
        &helper_exe,
        &["probe-read", &hello_arg],
        &project_dir,
        sid,
        job.raw(),
    )
    .expect("spawn AppContainer probe-read")
    .finish();
    println!(
        "U-1 authorized read: exit={} stdout={:?} stderr={:?}",
        out.exit_code, out.stdout, out.stderr
    );
    assert_eq!(out.exit_code, 0, "authorized probe-read must succeed");
    assert_eq!(out.stdout, format!("OK:{}", "hello-appcontainer".len()));

    // 3) stderr pipe capture works (unknown mode writes stderr and exits 2).
    let out = spawn_appcontainer(
        &helper_exe,
        &["unknown-mode-w0"],
        &project_dir,
        sid,
        job.raw(),
    )
    .expect("spawn AppContainer unknown-mode")
    .finish();
    println!(
        "U-1 stderr capture: exit={} stdout={:?} stderr={:?}",
        out.exit_code, out.stdout, out.stderr
    );
    assert_eq!(out.exit_code, 2);
    assert!(
        out.stderr.contains("unknown mode: unknown-mode-w0"),
        "stderr pipe must deliver child stderr, got {:?}",
        out.stderr
    );

    // 4) Sibling canary under w0-poc is denied with ERROR_ACCESS_DENIED (5).
    let sibling_arg = sibling_canary.to_string_lossy().to_string();
    let out = spawn_appcontainer(
        &helper_exe,
        &["probe-read", &sibling_arg],
        &project_dir,
        sid,
        job.raw(),
    )
    .expect("spawn AppContainer sibling canary probe")
    .finish();
    println!(
        "U-1 sibling canary denied: exit={} stdout={:?}",
        out.exit_code, out.stdout
    );
    assert_eq!(out.exit_code, 1);
    assert!(
        out.stdout.starts_with("ERR:5:"),
        "sibling canary must fail with ERROR_ACCESS_DENIED (5), got {:?}",
        out.stdout
    );

    // 5) Fresh synthetic user-profile canary is denied with error 5.
    let user_arg = user_canary.path.to_string_lossy().to_string();
    let out = spawn_appcontainer(
        &helper_exe,
        &["probe-read", &user_arg],
        &project_dir,
        sid,
        job.raw(),
    )
    .expect("spawn AppContainer userprofile canary probe")
    .finish();
    println!(
        "U-1 userprofile canary denied: exit={} stdout={:?}",
        out.exit_code, out.stdout
    );
    assert_eq!(out.exit_code, 1);
    assert!(
        out.stdout.starts_with("ERR:5:"),
        "userprofile canary must fail with ERROR_ACCESS_DENIED (5), got {:?}",
        out.stdout
    );

    // 6) DenyAll network isolation: loopback listener and external host both
    // fail at the OS kernel level (no CONNECTED, exit 1, stdout starts ERR:).
    let out = spawn_appcontainer(
        &helper_exe,
        &["probe-tcp", &loopback_addr],
        &project_dir,
        sid,
        job.raw(),
    )
    .expect("spawn AppContainer loopback tcp probe")
    .finish();
    println!(
        "U-1 deny-all loopback tcp ({loopback_addr}): exit={} stdout={:?}",
        out.exit_code, out.stdout
    );
    assert_eq!(out.exit_code, 1, "loopback TCP must be blocked");
    assert_ne!(out.stdout, "CONNECTED");
    assert!(
        out.stdout.starts_with("ERR:"),
        "loopback TCP must fail with OS error, got {:?}",
        out.stdout
    );

    let out = spawn_appcontainer(
        &helper_exe,
        &["probe-tcp", "1.1.1.1:80"],
        &project_dir,
        sid,
        job.raw(),
    )
    .expect("spawn AppContainer external tcp probe")
    .finish();
    println!(
        "U-1 deny-all external tcp (1.1.1.1:80): exit={} stdout={:?}",
        out.exit_code, out.stdout
    );
    assert_eq!(out.exit_code, 1, "external TCP must be blocked");
    assert_ne!(out.stdout, "CONNECTED");
    assert!(
        out.stdout.starts_with("ERR:"),
        "external TCP must fail with OS error, got {:?}",
        out.stdout
    );

    drop(listener);
    drop(job);

    // 7) Explicitly revoke granted ACEs and verify they are gone (including
    // propagated inherited ACEs on children).
    bin_grant.revoke().expect("revoke bin ACE");
    exe_grant.revoke().expect("revoke exe ACE");
    project_grant.revoke().expect("revoke project ACE");
    assert!(
        !unsafe { acl_contains_sid(&bin_dir, sid) }.expect("enumerate bin DACL after revoke"),
        "bin dir ACE must be removed after revoke"
    );
    assert!(
        !unsafe { acl_contains_sid(&helper_exe, sid) }.expect("enumerate exe DACL after revoke"),
        "helper exe ACE must be removed after revoke"
    );
    assert!(
        !unsafe { acl_contains_sid(&project_dir, sid) }
            .expect("enumerate project DACL after revoke"),
        "project dir ACE must be removed after revoke"
    );
    assert!(
        !unsafe { acl_contains_sid(&hello_path, sid) }
            .expect("enumerate hello.txt DACL after revoke"),
        "propagated project file ACE must be removed after revoke"
    );

    // 8) Delete the ephemeral AppContainer profile and confirm success.
    let hr = profile
        .delete()
        .expect("DeleteAppContainerProfile must succeed");
    assert!(hr >= 0);
    println!(
        "U-1: ACEs revoked cleanly; DeleteAppContainerProfile HRESULT=0x{:08X}; profile_name={profile_name}",
        hr as u32
    );
    // Second delete is informational: confirms the profile is gone.
    let second_hr = unsafe { DeleteAppContainerProfile(profile.name.as_ptr()) };
    println!(
        "U-1: second DeleteAppContainerProfile returned HRESULT=0x{:08X}",
        second_hr as u32
    );
}

// ---------------------------------------------------------------------------
// U-2: Unprivileged CreateRestrictedToken + Low Integrity CreateProcessAsUserW
// ---------------------------------------------------------------------------

struct SidGuard(PSID);

impl Drop for SidGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: SID allocated by AllocateAndInitializeSid.
            unsafe {
                FreeSid(self.0);
            }
        }
    }
}

fn token_integrity_rid(process: HANDLE) -> Result<u32, String> {
    // SAFETY: process handle is valid while the spawned child is alive; all
    // buffers are sized from GetTokenInformation's required length.
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(process, TOKEN_QUERY, &mut token) == 0 {
            return Err(format!(
                "OpenProcessToken(child) failed: {}",
                GetLastError()
            ));
        }
        let mut needed = 0u32;
        GetTokenInformation(
            token,
            TokenIntegrityLevel,
            std::ptr::null_mut(),
            0,
            &mut needed,
        );
        let mut buffer = vec![0u64; (needed as usize).div_ceil(8)];
        let ok = GetTokenInformation(
            token,
            TokenIntegrityLevel,
            buffer.as_mut_ptr() as *mut c_void,
            needed,
            &mut needed,
        );
        let err = GetLastError();
        CloseHandle(token);
        if ok == 0 {
            return Err(format!(
                "GetTokenInformation(child TokenIntegrityLevel) failed: {err}"
            ));
        }
        let label = buffer.as_ptr() as *const TOKEN_MANDATORY_LABEL;
        let sid = (*label).Label.Sid;
        let count = *GetSidSubAuthorityCount(sid);
        if count < 1 {
            return Err("child integrity SID has no sub-authority".to_string());
        }
        Ok(*GetSidSubAuthority(sid, count as u32 - 1))
    }
}

fn spawn_with_restricted_token(
    token: HANDLE,
    exe: &Path,
    args: &[&str],
    cwd: &Path,
    job: HANDLE,
) -> Result<SpawnedChild, u32> {
    let io = ChildIo::new().expect("create child pipes");
    let (exe_w, mut cmd_w) = command_line(exe, args);
    let cwd_w = wide(&cwd.to_string_lossy());

    let mut startup = STARTUPINFOW::default();
    startup.cb = size_of::<STARTUPINFOW>() as u32;
    startup.dwFlags = STARTF_USESTDHANDLES;
    startup.hStdInput = io.stdin_read.raw();
    startup.hStdOutput = io.stdout_write.raw();
    startup.hStdError = io.stderr_write.raw();

    let mut pi = PROCESS_INFORMATION::default();
    // SAFETY: token, startup info, buffers and pipe handles are valid for the
    // call; bInheritHandles=1 with only the three child ends inheritable.
    let ok = unsafe {
        CreateProcessAsUserW(
            token,
            exe_w.as_ptr(),
            cmd_w.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            1,
            CREATE_SUSPENDED | CREATE_NO_WINDOW,
            std::ptr::null(),
            cwd_w.as_ptr(),
            &startup,
            &mut pi,
        )
    };
    if ok == 0 {
        // SAFETY: just failed; retrieve last error.
        return Err(unsafe { GetLastError() });
    }
    match post_create(pi, job, io) {
        Ok(child) => Ok(child),
        Err(err) => panic!("CreateProcessAsUserW succeeded but post-create failed: {err}"),
    }
}

#[test]
fn u2_unprivileged_restricted_token_low_integrity() {
    let run = RunDir::create("u2-restricted-token");
    let target_dir = run.path.join("medium-target");
    fs::create_dir_all(&target_dir).expect("create medium-integrity target dir");
    let helper_exe = copy_helper_to(&run);
    let job = create_job(JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, 0, 0).expect("create job");

    // 1) Open current primary token and derive a restricted token unprivileged.
    // SAFETY: GetCurrentProcess returns a pseudo handle valid for
    // OpenProcessToken; output handle is wrapped in OwnedHandle.
    unsafe {
        let mut raw_token: HANDLE = std::ptr::null_mut();
        assert_ne!(
            OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &mut raw_token),
            0,
            "OpenProcessToken(GetCurrentProcess) failed: {}",
            GetLastError()
        );
        let token = OwnedHandle::new(raw_token).expect("token handle");
        let mut raw_restricted: HANDLE = std::ptr::null_mut();
        let flags = DISABLE_MAX_PRIVILEGE | LUA_TOKEN;
        let ok = CreateRestrictedToken(
            token.raw(),
            flags,
            0,
            std::ptr::null(),
            0,
            std::ptr::null(),
            0,
            std::ptr::null(),
            &mut raw_restricted,
        );
        assert_ne!(
            ok,
            0,
            "CreateRestrictedToken(DISABLE_MAX_PRIVILEGE|LUA_TOKEN) failed: {}",
            GetLastError()
        );
        let restricted = OwnedHandle::new(raw_restricted).expect("restricted token handle");
        println!(
            "U-2: OpenProcessToken + CreateRestrictedToken(DISABLE_MAX_PRIVILEGE|LUA_TOKEN) succeeded unprivileged"
        );

        // 2) Set Low Integrity (S-1-16-4096) on the restricted token.
        let mut raw_low_sid: PSID = std::ptr::null_mut();
        let ok = AllocateAndInitializeSid(
            &SECURITY_MANDATORY_LABEL_AUTHORITY,
            1,
            SECURITY_MANDATORY_LOW_RID as u32,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            &mut raw_low_sid,
        );
        assert_ne!(
            ok,
            0,
            "AllocateAndInitializeSid(low) failed: {}",
            GetLastError()
        );
        let low_sid = SidGuard(raw_low_sid);

        let sid_length = GetLengthSid(low_sid.0) as usize;
        let total_length = size_of::<TOKEN_MANDATORY_LABEL>() + sid_length;
        // u64 backing storage guarantees pointer alignment for TOKEN_MANDATORY_LABEL.
        let mut storage = vec![0u64; total_length.div_ceil(8)];
        let label_ptr = storage.as_mut_ptr() as *mut TOKEN_MANDATORY_LABEL;
        let copied_sid = (label_ptr as *mut u8).add(size_of::<TOKEN_MANDATORY_LABEL>()) as PSID;
        assert_ne!(
            CopySid(sid_length as u32, copied_sid, low_sid.0),
            0,
            "CopySid failed: {}",
            GetLastError()
        );
        (*label_ptr).Label.Sid = copied_sid;
        (*label_ptr).Label.Attributes = SE_GROUP_INTEGRITY as u32;
        let ok = SetTokenInformation(
            restricted.raw(),
            TokenIntegrityLevel,
            label_ptr as *const c_void,
            total_length as u32,
        );
        assert_ne!(
            ok,
            0,
            "SetTokenInformation(TokenIntegrityLevel=Low) failed: {}",
            GetLastError()
        );

        // 3) Read the integrity level back from the restricted token.
        let mut needed = 0u32;
        GetTokenInformation(
            restricted.raw(),
            TokenIntegrityLevel,
            std::ptr::null_mut(),
            0,
            &mut needed,
        );
        assert!(needed as usize >= size_of::<TOKEN_MANDATORY_LABEL>());
        let mut integrity_buffer = vec![0u64; (needed as usize).div_ceil(8)];
        let ok = GetTokenInformation(
            restricted.raw(),
            TokenIntegrityLevel,
            integrity_buffer.as_mut_ptr() as *mut c_void,
            needed,
            &mut needed,
        );
        assert_ne!(
            ok,
            0,
            "GetTokenInformation(TokenIntegrityLevel) failed: {}",
            GetLastError()
        );
        let readback = integrity_buffer.as_ptr() as *const TOKEN_MANDATORY_LABEL;
        let readback_sid = (*readback).Label.Sid;
        let sub_authority_count = *GetSidSubAuthorityCount(readback_sid);
        let rid = *GetSidSubAuthority(readback_sid, 0);
        assert_eq!(sub_authority_count, 1);
        assert_eq!(rid, SECURITY_MANDATORY_LOW_RID as u32);
        println!(
            "U-2: Low Integrity SID set on restricted token and read back (subAuthorities={sub_authority_count}, RID={rid}, attributes=0x{:X})",
            (*readback).Label.Attributes
        );

        // 4) Empirically attempt CreateProcessAsUserW without admin privileges.
        let target_file = target_dir.join("low-integrity-write.txt");
        let target_arg = target_file.to_string_lossy().to_string();
        match spawn_with_restricted_token(
            restricted.raw(),
            &helper_exe,
            &["probe-write", &target_arg, "low-integrity-write"],
            &target_dir,
            job.raw(),
        ) {
            Err(code) => {
                println!(
                    "U-2 EMPIRICAL RESULT: unprivileged CreateProcessAsUserW FAILED with Win32 error {code} (expected {ERROR_PRIVILEGE_NOT_HELD}=ERROR_PRIVILEGE_NOT_HELD or {ERROR_ACCESS_DENIED}=ERROR_ACCESS_DENIED)"
                );
                assert!(
                    code == ERROR_PRIVILEGE_NOT_HELD || code == ERROR_ACCESS_DENIED,
                    "unexpected CreateProcessAsUserW error {code}; expected ERROR_PRIVILEGE_NOT_HELD (1314) or ERROR_ACCESS_DENIED (5)"
                );
                println!(
                    "U-2: restricted-token primary process creation is unavailable to this unprivileged user; Low-Integrity child enforcement could not be exercised (no assertion weakened, API outcome recorded)"
                );
                assert!(!target_file.exists());
            }
            Ok(child) => {
                // Verify the child really runs with the Low Integrity token,
                // then check the No-Write-Up policy blocks writing to the
                // Medium-integrity directory owned by the parent.
                let child_rid = token_integrity_rid(child.process.raw())
                    .expect("query spawned child's integrity level");
                println!("U-2: created child runs with integrity RID={child_rid} (4096=Low)");
                assert_eq!(child_rid, SECURITY_MANDATORY_LOW_RID as u32);
                let output = child.finish();
                println!(
                    "U-2 EMPIRICAL RESULT: unprivileged CreateProcessAsUserW SUCCEEDED; probe-write to medium target exit={} stdout={:?} stderr={:?}",
                    output.exit_code, output.stdout, output.stderr
                );
                assert_eq!(
                    output.exit_code, 1,
                    "Low Integrity write to Medium integrity target must fail"
                );
                assert!(
                    output.stdout.starts_with("ERR:5:"),
                    "Low Integrity write must be denied with ERROR_ACCESS_DENIED (5), got {:?}",
                    output.stdout
                );
                assert!(
                    !target_file.exists(),
                    "denied write must not create target file"
                );
            }
        }
    }
}

// ---------------------------------------------------------------------------
// U-4: Job Object extended/UI/CPU limits + ActiveProcessLimit + breakaway
// ---------------------------------------------------------------------------

#[test]
fn u4_job_object_limits_and_breakaway() {
    let run = RunDir::create("u4-job-limits");
    let work_dir = run.path.join("work");
    fs::create_dir_all(&work_dir).expect("create work dir");
    let helper_exe = copy_helper_to(&run);

    // ---- Part A: extended limits, UI restrictions, CPU rate, process cap ----
    let limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
        | JOB_OBJECT_LIMIT_JOB_MEMORY
        | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
    let job_memory_limit = 512usize * 1024 * 1024;
    let job = create_job(limit_flags, 2, job_memory_limit).expect("create limited job");

    let ui_flags = JOB_OBJECT_UILIMIT_DESKTOP
        | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
        | JOB_OBJECT_UILIMIT_EXITWINDOWS
        | JOB_OBJECT_UILIMIT_GLOBALATOMS
        | JOB_OBJECT_UILIMIT_HANDLES
        | JOB_OBJECT_UILIMIT_READCLIPBOARD
        | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
        | JOB_OBJECT_UILIMIT_WRITECLIPBOARD;
    assert_eq!(ui_flags, 0xFF);
    let ui_restrictions = JOBOBJECT_BASIC_UI_RESTRICTIONS {
        UIRestrictionsClass: ui_flags,
    };
    // SAFETY: struct is initialized and sized for JobObjectBasicUIRestrictions.
    let ok = unsafe {
        SetInformationJobObject(
            job.raw(),
            JobObjectBasicUIRestrictions,
            &ui_restrictions as *const JOBOBJECT_BASIC_UI_RESTRICTIONS as *const c_void,
            size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as u32,
        )
    };
    assert_ne!(
        ok,
        0,
        "SetInformationJobObject(UI restrictions) failed: {}",
        unsafe { GetLastError() }
    );

    let mut cpu_rate = JOBOBJECT_CPU_RATE_CONTROL_INFORMATION::default();
    cpu_rate.ControlFlags =
        JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP;
    // Writing the active union field CpuRate is allowed without unsafe; reads
    // below require unsafe.
    cpu_rate.Anonymous.CpuRate = 5000;
    // SAFETY: struct is initialized and sized for CPU rate control info.
    let ok = unsafe {
        SetInformationJobObject(
            job.raw(),
            JobObjectCpuRateControlInformation,
            &cpu_rate as *const JOBOBJECT_CPU_RATE_CONTROL_INFORMATION as *const c_void,
            size_of::<JOBOBJECT_CPU_RATE_CONTROL_INFORMATION>() as u32,
        )
    };
    assert_ne!(
        ok,
        0,
        "SetInformationJobObject(CPU rate) failed: {}",
        unsafe { GetLastError() }
    );

    // Read back all three limit classes via QueryInformationJobObject.
    // SAFETY: job handle valid; queries use exact struct sizes.
    let read_ext = unsafe {
        query_job_info::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>(
            job.raw(),
            JobObjectExtendedLimitInformation,
        )
    }
    .expect("query extended limits");
    let read_ui = unsafe {
        query_job_info::<JOBOBJECT_BASIC_UI_RESTRICTIONS>(job.raw(), JobObjectBasicUIRestrictions)
    }
    .expect("query UI restrictions");
    let read_cpu = unsafe {
        query_job_info::<JOBOBJECT_CPU_RATE_CONTROL_INFORMATION>(
            job.raw(),
            JobObjectCpuRateControlInformation,
        )
    }
    .expect("query CPU rate control");
    // SAFETY: union field read matching enabled CpuRate control mode.
    let read_cpu_rate = unsafe { read_cpu.Anonymous.CpuRate };
    println!(
        "U-4 limits readback: LimitFlags=0x{:X} (requested 0x{:X}), ActiveProcessLimit={}, JobMemoryLimit={}, UI=0x{:X} (requested 0x{:X}), CpuFlags=0x{:X}, CpuRate={}",
        read_ext.BasicLimitInformation.LimitFlags,
        limit_flags,
        read_ext.BasicLimitInformation.ActiveProcessLimit,
        read_ext.JobMemoryLimit,
        read_ui.UIRestrictionsClass,
        ui_flags,
        read_cpu.ControlFlags,
        read_cpu_rate
    );
    assert_eq!(
        read_ext.BasicLimitInformation.LimitFlags & limit_flags,
        limit_flags,
        "extended limit flags must read back as set"
    );
    assert_eq!(read_ext.BasicLimitInformation.ActiveProcessLimit, 2);
    assert_eq!(read_ext.JobMemoryLimit, job_memory_limit);
    assert_eq!(read_ui.UIRestrictionsClass, ui_flags);
    assert_eq!(
        read_cpu.ControlFlags
            & (JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP),
        JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP
    );
    assert_eq!(read_cpu_rate, 5000);

    // ActiveProcessLimit=2: helper itself occupies one slot, so of 5 spawn
    // attempts exactly 1 child can start and 4 must fail at the kernel.
    let fork_child = spawn_standard(
        &helper_exe,
        &["probe-fork-children", "5"],
        &work_dir,
        job.raw(),
    )
    .expect("spawn probe-fork-children helper");
    let fork_output = fork_child.finish();
    println!(
        "U-4 active process limit (2) with probe-fork-children 5: exit={} stdout=\n{}",
        fork_output.exit_code, fork_output.stdout
    );
    assert_eq!(fork_output.exit_code, 0);
    let mut spawned = None;
    let mut failed = None;
    let mut errors = None;
    for line in fork_output.stdout.lines() {
        if let Some(value) = line.strip_prefix("SPAWNED:") {
            spawned = value.parse::<u32>().ok();
        } else if let Some(value) = line.strip_prefix("FAILED:") {
            failed = value.parse::<u32>().ok();
        } else if let Some(value) = line.strip_prefix("ERRORS:") {
            errors = Some(value);
        }
    }
    assert_eq!(
        spawned,
        Some(1),
        "exactly 1 child must start under ActiveProcessLimit=2"
    );
    assert_eq!(failed, Some(4), "exactly 4 spawn attempts must fail");
    let error_list: Vec<&str> = errors
        .expect("ERRORS line present")
        .split(',')
        .filter(|entry| !entry.is_empty())
        .collect();
    assert_eq!(
        error_list.len(),
        4,
        "four error entries expected: {error_list:?}"
    );
    assert!(
        error_list.iter().all(|entry| entry.contains(':')),
        "each error entry must be <code>:<kind>, got {error_list:?}"
    );
    drop(job);

    // ---- Part B: SILENT_BREAKAWAY_OK compatibility + survival of grandchild ----
    let breakaway_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK;
    let breakaway_job = create_job(breakaway_flags, 0, 0).expect("create breakaway job");
    // SAFETY: job handle valid; query exact struct size.
    let breakaway_read = unsafe {
        query_job_info::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>(
            breakaway_job.raw(),
            JobObjectExtendedLimitInformation,
        )
    }
    .expect("query breakaway limits");
    assert_eq!(
        breakaway_read.BasicLimitInformation.LimitFlags & breakaway_flags,
        breakaway_flags
    );

    let marker = work_dir.join("grandchild-marker.txt");
    let marker_arg = marker.to_string_lossy().to_string();
    let child = spawn_standard(
        &helper_exe,
        &["spawn-grandchild", &marker_arg, "1", "2"],
        &work_dir,
        breakaway_job.raw(),
    )
    .expect("spawn spawn-grandchild helper in breakaway job");
    let direct_pid = child.pid;
    let direct_code = child
        .wait_exit(10_000)
        .expect("spawn-grandchild helper must exit promptly");
    assert_eq!(direct_code, 0);

    // The grandchild must have silently broken away and therefore not count as
    // an active process in the job even though it is still running.
    // SAFETY: job handle valid; query exact struct size.
    let accounting = unsafe {
        query_job_info::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>(
            breakaway_job.raw(),
            JobObjectBasicAccountingInformation,
        )
    }
    .expect("query breakaway accounting");
    println!(
        "U-4 breakaway: direct helper pid={direct_pid} exited; ActiveProcesses={} TotalProcesses={}",
        accounting.ActiveProcesses, accounting.TotalProcesses
    );
    assert_eq!(
        accounting.ActiveProcesses, 0,
        "grandchild must have broken away from the job under SILENT_BREAKAWAY_OK"
    );

    // Closing the last job handle fires KILL_ON_JOB_CLOSE, but the grandchild
    // is outside the job and must survive to write the marker after ~1s.
    let SpawnedChild {
        process,
        stdout_reader,
        stderr_reader,
        ..
    } = child;
    drop(breakaway_job);
    drop(process);

    let deadline = Instant::now() + Duration::from_secs(5);
    let marker_text = loop {
        if let Ok(text) = fs::read_to_string(&marker) {
            if !text.trim().is_empty() {
                break text;
            }
        }
        assert!(
            Instant::now() < deadline,
            "grandchild did not write marker within 5s after job close"
        );
        std::thread::sleep(Duration::from_millis(25));
    };
    let grandchild_pid: u32 = marker_text
        .trim()
        .parse()
        .expect("marker file must contain grandchild PID");
    println!("U-4 breakaway: marker written by pid={grandchild_pid} after job close");

    // Confirm the grandchild is still running when the marker appears.
    // SAFETY: pid is valid; OpenProcess handle closed explicitly.
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, grandchild_pid);
        assert!(
            !handle.is_null(),
            "grandchild pid {grandchild_pid} must still be alive: OpenProcess error {}",
            GetLastError()
        );
        let mut exit_code = 0u32;
        let ok = GetExitCodeProcess(handle, &mut exit_code);
        let err = GetLastError();
        CloseHandle(handle);
        assert_ne!(ok, 0, "GetExitCodeProcess failed: {err}");
        assert_eq!(
            exit_code, STILL_ACTIVE as u32,
            "grandchild pid {grandchild_pid} must still be running when marker appears"
        );
    }

    // Pipe EOF arrives only after the breakaway grandchild exits (~2s total).
    let stdout = stdout_reader.join().expect("stdout reader thread panicked");
    let stderr = stderr_reader.join().expect("stderr reader thread panicked");
    let stdout = String::from_utf8_lossy(&stdout);
    let stderr = String::from_utf8_lossy(&stderr);
    println!(
        "U-4 breakaway: stdout={:?} stderr={:?}",
        stdout.trim(),
        stderr.trim()
    );
    assert!(
        stdout.contains(&format!("GRANDCHILD_PID={grandchild_pid}")),
        "helper stdout must report the marker grandchild pid: {:?}",
        stdout.trim()
    );
}
