#![cfg(windows)]
//! Gate 1/2/3 production-backend tests for `ManagedChild::spawn_with_policy`.
//!
//! All temp artifacts live under `E:\tmp\local-agent-runtime\w2-target` and
//! are removed by `RunDir::drop`.

use std::ffi::c_void;
use std::fs;
use std::io::Read;
use std::mem::zeroed;
use std::net::TcpListener;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use webcodex_process::{
    host_sandbox_capabilities, sweep_orphaned_sandboxes, ManagedChild, ProcessResourceLimits,
    ProcessSandboxEnforcementLevel, ProcessSandboxMode, ProcessSandboxSpec, SpawnOptions,
};

use windows_sys::core::PWSTR;
use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HLOCAL, STILL_ACTIVE};
use windows_sys::Win32::Security::Authorization::{
    GetExplicitEntriesFromAclW, GetNamedSecurityInfoW, SetEntriesInAclW, SetNamedSecurityInfoW,
    EXPLICIT_ACCESS_W, GRANT_ACCESS, NO_MULTIPLE_TRUSTEE, SE_FILE_OBJECT, TRUSTEE_IS_SID,
    TRUSTEE_IS_USER, TRUSTEE_W,
};
use windows_sys::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeleteAppContainerProfile, DeriveAppContainerSidFromAppContainerName,
};
use windows_sys::Win32::Security::{
    AllocateAndInitializeSid, EqualSid, FreeSid, GetAce, GetSecurityDescriptorControl, ACL,
    DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    SE_DACL_PROTECTED, SID_IDENTIFIER_AUTHORITY, SUB_CONTAINERS_AND_OBJECTS_INHERIT,
    UNPROTECTED_DACL_SECURITY_INFORMATION,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
};
use windows_sys::Win32::System::JobObjects::{
    JOB_OBJECT_CPU_RATE_CONTROL_ENABLE, JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP,
    JOB_OBJECT_LIMIT_ACTIVE_PROCESS, JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION,
    JOB_OBJECT_LIMIT_JOB_MEMORY, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_UILIMIT_DESKTOP,
    JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
};
use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};

const W2_ROOT: &str = r"E:\tmp\local-agent-runtime\w2-target";

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

struct RunDir {
    path: PathBuf,
}

impl RunDir {
    fn create(test_name: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let sequence = COUNTER.fetch_add(1, Ordering::Relaxed);
        fs::create_dir_all(W2_ROOT).expect("create w2-target root");
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = Path::new(W2_ROOT).join(format!(
            "{test_name}-{}-{}-{sequence}",
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&path).expect("create unique w2 run dir");
        Self { path }
    }
}

impl Drop for RunDir {
    fn drop(&mut self) {
        for attempt in 0..20 {
            if fs::remove_dir_all(&self.path).is_ok() {
                break;
            }
            if attempt < 19 {
                std::thread::sleep(Duration::from_millis(100));
            }
        }
        let _ = fs::remove_dir(W2_ROOT);
    }
}

fn helper_source() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_process-tree-helper"))
}

/// Copy the helper into `bin_dir` and return its path.
fn install_helper(run: &RunDir) -> (PathBuf, PathBuf) {
    let bin_dir = run.path.join("bin");
    fs::create_dir_all(&bin_dir).expect("create bin dir");
    let exe = bin_dir.join("process-tree-helper.exe");
    fs::copy(helper_source(), &exe).expect("copy helper exe");
    (bin_dir, exe)
}

fn read_all(managed: &mut ManagedChild) -> (String, String) {
    let mut stdout = managed.take_stdout().expect("piped stdout");
    let mut stderr = managed.take_stderr().expect("piped stderr");
    let mut out = String::new();
    let mut err = String::new();
    stdout.read_to_string(&mut out).expect("read stdout");
    stderr.read_to_string(&mut err).expect("read stderr");
    (out.trim().to_string(), err.trim().to_string())
}

fn appcontainer_options(
    writable_roots: Vec<PathBuf>,
    readonly_roots: Vec<PathBuf>,
    journal_dir: PathBuf,
    require_os_sandbox: bool,
) -> SpawnOptions {
    SpawnOptions {
        windows_creation_flags: 0,
        windows_silent_child_breakaway: false,
        resource_limits: Some(ProcessResourceLimits {
            active_process_limit: Some(8),
            process_memory_bytes: None,
            job_memory_bytes: Some(512 * 1024 * 1024),
            cpu_rate_percent: Some(50),
            wall_time_secs: None,
            restrict_ui: true,
        }),
        sandbox: Some(ProcessSandboxSpec {
            mode: ProcessSandboxMode::OsSandbox,
            require_os_sandbox,
            writable_roots,
            readonly_roots,
            allow_network: false,
            journal_dir: Some(journal_dir),
            protect_git_metadata: false,
            source_git_dir: None,
            git_protection_error: None,
        }),
    }
}

fn create_userprofile_canary() -> PathBuf {
    let profile = std::env::var_os("USERPROFILE").expect("USERPROFILE set");
    let path = PathBuf::from(profile).join(format!(
        ".webcodex-w2-canary-{}-{}.tmp",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    fs::write(&path, "webcodex-w2-synthetic-userprofile-canary").expect("write user canary");
    path
}

fn process_alive(pid: u32) -> bool {
    // SAFETY: query-only handle, closed immediately.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return false;
    }
    // SAFETY: owned handle from OpenProcess.
    unsafe { CloseHandle(handle) };
    // Re-check exit code via a second OpenProcess with SYNCHRONIZE is not
    // available; if the handle opened, query wait via GetExitCodeProcess.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return false;
    }
    let mut code = 0u32;
    let ok =
        unsafe { windows_sys::Win32::System::Threading::GetExitCodeProcess(handle, &mut code) };
    unsafe { CloseHandle(handle) };
    ok != 0 && code == STILL_ACTIVE as u32
}

// ---------------------------------------------------------------------------
// Gate 1: AppContainer filesystem isolation through spawn_with_policy
// ---------------------------------------------------------------------------

#[test]
fn gate1_appcontainer_filesystem_isolation() {
    let capabilities = host_sandbox_capabilities();
    assert!(capabilities.os_sandbox_supported);

    let run = RunDir::create("gate1-fs");
    let (_bin_dir, helper) = install_helper(&run);
    let project = run.path.join("project");
    let sibling = run.path.join("sibling");
    let journal = run.path.join("journal");
    fs::create_dir_all(&project).unwrap();
    fs::create_dir_all(&sibling).unwrap();

    let sibling_canary = sibling.join("canary.txt");
    fs::write(&sibling_canary, "sibling-canary").unwrap();
    let user_canary = create_userprofile_canary();
    let allowed_path = project.join("hello.txt");

    // Authorized write succeeds.
    let mut cmd = Command::new(&helper);
    cmd.args([
        "probe-write",
        allowed_path.to_str().unwrap(),
        "hello-appcontainer-w2",
    ])
    .current_dir(&project)
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    let options = appcontainer_options(
        vec![project.clone()],
        vec![run.path.join("bin")],
        journal.clone(),
        true,
    );
    let mut child = ManagedChild::spawn_with_policy(&mut cmd, options).expect("spawn appcontainer");
    assert_eq!(
        child.enforcement_level(),
        ProcessSandboxEnforcementLevel::WindowsAppContainer
    );
    let (out, err) = read_all(&mut child);
    let status = child.wait().unwrap();
    assert_eq!(status.code(), Some(0), "stdout={out:?} stderr={err:?}");
    assert_eq!(out, "OK");
    assert_eq!(
        fs::read_to_string(&allowed_path).unwrap(),
        "hello-appcontainer-w2"
    );
    drop(child);
    assert!(
        !journal.join("x").exists() || fs::read_dir(&journal).unwrap().next().is_none(),
        "sandbox journal must be cleaned on drop"
    );

    // Authorized read succeeds.
    let mut cmd = Command::new(&helper);
    cmd.args(["probe-read", allowed_path.to_str().unwrap()])
        .current_dir(&project)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let options = appcontainer_options(
        vec![project.clone()],
        vec![run.path.join("bin")],
        journal.clone(),
        true,
    );
    let mut child = ManagedChild::spawn_with_policy(&mut cmd, options).unwrap();
    let (out, _) = read_all(&mut child);
    assert_eq!(child.wait().unwrap().code(), Some(0));
    assert_eq!(out, format!("OK:{}", "hello-appcontainer-w2".len()));

    // Sibling canary denied with ERROR_ACCESS_DENIED (5).
    let mut cmd = Command::new(&helper);
    cmd.args(["probe-read", sibling_canary.to_str().unwrap()])
        .current_dir(&project)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let options = appcontainer_options(
        vec![project.clone()],
        vec![run.path.join("bin")],
        journal.clone(),
        true,
    );
    let mut child = ManagedChild::spawn_with_policy(&mut cmd, options).unwrap();
    let (out, _) = read_all(&mut child);
    assert_eq!(child.wait().unwrap().code(), Some(1));
    assert!(
        out.starts_with("ERR:5:"),
        "sibling canary must fail with error 5, got {out:?}"
    );

    // User-profile canary denied with error 5.
    let mut cmd = Command::new(&helper);
    cmd.args(["probe-read", user_canary.to_str().unwrap()])
        .current_dir(&project)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let options = appcontainer_options(
        vec![project.clone()],
        vec![run.path.join("bin")],
        journal.clone(),
        true,
    );
    let mut child = ManagedChild::spawn_with_policy(&mut cmd, options).unwrap();
    let (out, _) = read_all(&mut child);
    assert_eq!(child.wait().unwrap().code(), Some(1));
    assert!(
        out.starts_with("ERR:5:"),
        "userprofile canary must fail with error 5, got {out:?}"
    );

    fs::remove_file(&user_canary).ok();
}

#[test]
fn gate1_reparse_root_rejected_before_acl_grant() {
    let run = RunDir::create("gate1-junction");
    let (_bin_dir, helper) = install_helper(&run);
    let target = run.path.join("target");
    let junction = run.path.join("junction");
    let journal = run.path.join("journal");
    fs::create_dir_all(&target).unwrap();

    // Create a directory junction without elevated privileges.
    let status = Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            junction.to_str().unwrap(),
            target.to_str().unwrap(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("run mklink");
    assert!(status.success(), "mklink /J must succeed for test setup");

    let mut cmd = Command::new(&helper);
    cmd.args(["probe-read", target.to_str().unwrap()])
        .current_dir(&run.path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let options = appcontainer_options(vec![junction.clone()], vec![], journal.clone(), true);
    let error = match ManagedChild::spawn_with_policy(&mut cmd, options) {
        Ok(_) => panic!("reparse root must fail closed"),
        Err(error) => error,
    };
    let message = error.to_string();
    assert!(
        message.contains("os_sandbox_unavailable"),
        "expected os_sandbox_unavailable, got {message}"
    );
    assert!(
        message.contains("reparse_point_rejected"),
        "expected reparse rejection, got {message}"
    );
    if journal.exists() {
        assert_eq!(
            fs::read_dir(&journal)
                .map(|mut d| d.next().is_none())
                .unwrap_or(true),
            true,
            "no journal or ACE may be created for a rejected root"
        );
    }
}

#[test]
fn gate1_fail_closed_require_os_sandbox() {
    let run = RunDir::create("gate1-failclosed");
    let (_bin_dir, helper) = install_helper(&run);
    let journal = run.path.join("journal");

    // Missing root fails closed.
    let mut cmd = Command::new(&helper);
    cmd.args(["sleep", "1"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let options = appcontainer_options(
        vec![run.path.join("does-not-exist")],
        vec![],
        journal.clone(),
        true,
    );
    let error = ManagedChild::spawn_with_policy(&mut cmd, options).unwrap_err();
    assert!(
        error.to_string().contains("os_sandbox_unavailable"),
        "unexpected error: {error}"
    );

    // require_os_sandbox with a non-OS-sandbox mode fails closed.
    let mut cmd = Command::new(&helper);
    cmd.args(["sleep", "1"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let options = SpawnOptions {
        windows_creation_flags: 0,
        windows_silent_child_breakaway: false,
        resource_limits: Some(ProcessResourceLimits::default()),
        sandbox: Some(ProcessSandboxSpec {
            mode: ProcessSandboxMode::ResourceLimitsOnly,
            require_os_sandbox: true,
            writable_roots: vec![],
            readonly_roots: vec![],
            allow_network: false,
            journal_dir: Some(journal.clone()),
            protect_git_metadata: false,
            source_git_dir: None,
            git_protection_error: None,
        }),
    };
    let error = ManagedChild::spawn_with_policy(&mut cmd, options).unwrap_err();
    assert!(
        error.to_string().contains("os_sandbox_unavailable"),
        "unexpected error: {error}"
    );
}

// ---------------------------------------------------------------------------
// Gate 2: AppContainer DenyAll kernel network block
// ---------------------------------------------------------------------------

#[test]
fn gate2_appcontainer_deny_all_network_kernel_blocked() {
    let run = RunDir::create("gate2-net");
    let (_bin_dir, helper) = install_helper(&run);
    let project = run.path.join("project");
    let journal = run.path.join("journal");
    fs::create_dir_all(&project).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let loopback = listener.local_addr().unwrap().to_string();

    for addr in [loopback.as_str(), "1.1.1.1:80"] {
        let mut cmd = Command::new(&helper);
        cmd.args(["probe-tcp", addr])
            .current_dir(&project)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let options = appcontainer_options(
            vec![project.clone()],
            vec![run.path.join("bin")],
            journal.clone(),
            true,
        );
        let mut child = ManagedChild::spawn_with_policy(&mut cmd, options).unwrap();
        let (out, _) = read_all(&mut child);
        assert_eq!(
            child.wait().unwrap().code(),
            Some(1),
            "addr={addr} out={out:?}"
        );
        assert_ne!(out, "CONNECTED", "kernel must block {addr}");
        assert!(
            out.starts_with("ERR:"),
            "expected OS error for {addr}, got {out:?}"
        );
    }
    drop(listener);
}

// ---------------------------------------------------------------------------
// Gate 1: crash-recovery sweep
// ---------------------------------------------------------------------------

struct SidGuard(PSID);

impl Drop for SidGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: SID allocated by CreateAppContainerProfile.
            unsafe { FreeSid(self.0) };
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
    let path_w: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut old_dacl: *mut ACL = std::ptr::null_mut();
    let mut security_descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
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
    struct LocalGuard(*mut c_void);
    impl Drop for LocalGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { LocalFree(self.0 as HLOCAL) };
            }
        }
    }
    let _descriptor_guard = LocalGuard(security_descriptor);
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
    let err = unsafe { SetEntriesInAclW(1, &explicit, old_dacl, &mut new_dacl) };
    if err != 0 {
        return Err(format!("SetEntriesInAclW error {err}"));
    }
    let _new_dacl_guard = LocalGuard(new_dacl as *mut c_void);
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

unsafe fn acl_contains_sid(path: &Path, sid: PSID) -> bool {
    let path_w: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let err = unsafe {
        GetNamedSecurityInfoW(
            path_w.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut dacl,
            std::ptr::null_mut(),
            &mut descriptor,
        )
    };
    if err != 0 {
        return false;
    }
    let mut count = 0u32;
    let mut entries: *mut EXPLICIT_ACCESS_W = std::ptr::null_mut();
    let err = unsafe { GetExplicitEntriesFromAclW(dacl, &mut count, &mut entries) };
    if err != 0 || entries.is_null() || count == 0 {
        if !descriptor.is_null() {
            unsafe { LocalFree(descriptor as HLOCAL) };
        }
        return false;
    }
    let slice = unsafe { std::slice::from_raw_parts(entries, count as usize) };
    let found = slice.iter().any(|entry| {
        entry.Trustee.TrusteeForm == TRUSTEE_IS_SID
            && !entry.Trustee.ptstrName.is_null()
            && unsafe { EqualSid(entry.Trustee.ptstrName as PSID, sid) } != 0
    });
    unsafe {
        LocalFree(entries as HLOCAL);
        LocalFree(descriptor as HLOCAL);
    }
    found
}

unsafe fn set_dacl_protected_flag(path: &Path, protected: bool) -> Result<(), String> {
    let path_w: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let err = unsafe {
        GetNamedSecurityInfoW(
            path_w.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut dacl,
            std::ptr::null_mut(),
            &mut descriptor,
        )
    };
    if err != 0 {
        return Err(format!("GetNamedSecurityInfoW error {err}"));
    }
    struct LocalGuard(*mut c_void);
    impl Drop for LocalGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { LocalFree(self.0 as HLOCAL) };
            }
        }
    }
    let _descriptor_guard = LocalGuard(descriptor);
    let control = DACL_SECURITY_INFORMATION
        | if protected {
            PROTECTED_DACL_SECURITY_INFORMATION
        } else {
            UNPROTECTED_DACL_SECURITY_INFORMATION
        };
    let err = unsafe {
        SetNamedSecurityInfoW(
            path_w.as_ptr(),
            SE_FILE_OBJECT,
            control,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            dacl,
            std::ptr::null_mut(),
        )
    };
    if err != 0 {
        return Err(format!("SetNamedSecurityInfoW error {err}"));
    }
    Ok(())
}

unsafe fn dacl_is_protected(path: &Path) -> bool {
    let path_w: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let err = unsafe {
        GetNamedSecurityInfoW(
            path_w.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut dacl,
            std::ptr::null_mut(),
            &mut descriptor,
        )
    };
    if err != 0 || descriptor.is_null() {
        return false;
    }
    let mut control = 0u16;
    let mut revision = 0u32;
    let ok = unsafe { GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) };
    unsafe { LocalFree(descriptor as HLOCAL) };
    ok != 0 && (control & SE_DACL_PROTECTED) != 0
}

fn setup_shared_source_fixture(run: &RunDir, broad_sid: PSID) -> (PathBuf, PathBuf) {
    let source = run.path.join("source");
    fs::create_dir_all(&source).unwrap();
    unsafe {
        modify_named_dacl(
            &source,
            broad_sid,
            FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE,
            SUB_CONTAINERS_AND_OBJECTS_INHERIT,
            GRANT_ACCESS,
        )
    }
    .expect("grant broad package ACE on source");
    let source_git_plain = source.join(".git");
    fs::create_dir_all(source_git_plain.join("objects")).unwrap();
    fs::create_dir_all(source_git_plain.join("refs").join("heads")).unwrap();
    unsafe {
        modify_named_dacl(
            &source_git_plain,
            broad_sid,
            FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE,
            SUB_CONTAINERS_AND_OBJECTS_INHERIT,
            GRANT_ACCESS,
        )
    }
    .expect("grant explicit broad package ACE on source .git");
    fs::write(source_git_plain.join("objects").join("obj.txt"), "obj").unwrap();
    let source_git = fs::canonicalize(&source_git_plain).unwrap();
    (source, source_git)
}

fn spawn_live_git_helper(
    helper: &Path,
    worktree: &Path,
    readonly_bin: &Path,
    journal: &Path,
    source_git: &Path,
) -> ManagedChild {
    let mut cmd = Command::new(helper);
    cmd.args(["sleep", "30"])
        .current_dir(worktree)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let options = appcontainer_git_options(worktree, readonly_bin, journal, Some(source_git));
    ManagedChild::spawn_with_policy(&mut cmd, options).expect("spawn live git helper")
}

fn journal_profile(journal_dir: &Path) -> String {
    let (_path, body) = read_live_journal(journal_dir);
    body.lines()
        .find_map(|line| line.strip_prefix("profile="))
        .expect("journal profile")
        .trim()
        .to_string()
}

#[test]
fn gate1_sweep_orphaned_sandboxes_cleans_profile_ace_and_temp_without_dacl_corruption() {
    let run = RunDir::create("gate1-sweep");
    let project = run.path.join("project");
    let journal_dir = run.path.join("journal");
    let orphan_temp = project.join(format!("wc_task_orphan_{}", std::process::id()));
    fs::create_dir_all(&orphan_temp).unwrap();
    fs::create_dir_all(&journal_dir).unwrap();
    let preexisting = project.join("preexisting.txt");
    fs::write(&preexisting, "keep-me").unwrap();

    let profile = format!(
        "wc_sbx_{}_sweep{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    );
    let name_w = wide(&profile);
    let display = wide("WebCodex Sweep Test");
    let description = wide("WebCodex sweep test profile");
    let mut sid: PSID = std::ptr::null_mut();
    // SAFETY: valid NUL-terminated strings.
    let hr = unsafe {
        CreateAppContainerProfile(
            name_w.as_ptr(),
            display.as_ptr(),
            description.as_ptr(),
            std::ptr::null(),
            0,
            &mut sid,
        )
    };
    assert!(
        hr >= 0 && !sid.is_null(),
        "create profile HRESULT 0x{:08X}",
        hr as u32
    );
    let sid_guard = SidGuard(sid);

    // Grant an ACE and confirm it exists before the sweep.
    unsafe {
        modify_named_dacl(
            &project,
            sid_guard.0,
            FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE | 0x0001_0000,
            SUB_CONTAINERS_AND_OBJECTS_INHERIT,
            GRANT_ACCESS,
        )
    }
    .expect("grant orphan ACE");
    unsafe {
        modify_named_dacl(
            &orphan_temp,
            sid_guard.0,
            FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE | 0x0001_0000,
            SUB_CONTAINERS_AND_OBJECTS_INHERIT,
            GRANT_ACCESS,
        )
    }
    .expect("grant orphan temp ACE");
    assert!(unsafe { acl_contains_sid(&project, sid_guard.0) });
    assert!(unsafe { acl_contains_sid(&orphan_temp, sid_guard.0) });

    // Simulate a crashed creator: dead pid + journal written before the crash.
    let mut dead_child = Command::new("cmd")
        .args(["/C", "exit", "0"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn dead pid fixture");
    let dead_pid = dead_child.id();
    let _ = dead_child.wait();
    std::thread::sleep(Duration::from_millis(50));

    let journal_path = journal_dir.join(format!("{profile}.journal"));
    let body = format!(
        "version=1\nprofile={profile}\npid={dead_pid}\nace=w|{}\ntemp={}\n",
        project.display(),
        orphan_temp.display()
    );
    fs::write(&journal_path, body).unwrap();

    let swept = sweep_orphaned_sandboxes(&journal_dir).expect("sweep");
    assert_eq!(swept, 1, "one orphaned sandbox must be swept");
    assert!(!journal_path.exists(), "journal must be removed");
    assert!(
        !orphan_temp.exists(),
        "orphaned task temp dir must be removed"
    );
    assert!(
        !unsafe { acl_contains_sid(&project, sid_guard.0) },
        "orphaned AppContainer SID ACE must be revoked"
    );
    // Pre-existing DACL/ACL for the real user still works.
    assert_eq!(fs::read_to_string(&preexisting).unwrap(), "keep-me");
    fs::write(project.join("after-sweep.txt"), "still-writable").unwrap();
    assert!(fs::read_to_string(project.join("after-sweep.txt")).is_ok());
    // Profile is deleted: recreating the same profile name succeeds.
    let mut recreated_sid: PSID = std::ptr::null_mut();
    let recreated = unsafe {
        CreateAppContainerProfile(
            name_w.as_ptr(),
            display.as_ptr(),
            description.as_ptr(),
            std::ptr::null(),
            0,
            &mut recreated_sid,
        )
    };
    assert!(
        recreated >= 0 && !recreated_sid.is_null(),
        "orphaned profile must already be deleted: HRESULT=0x{:08X}",
        recreated as u32
    );
    unsafe {
        FreeSid(recreated_sid);
        DeleteAppContainerProfile(name_w.as_ptr());
    }
}

// ---------------------------------------------------------------------------
// Gate 3: Job Object limits, fork cap, cancel/timeout tree reap
// ---------------------------------------------------------------------------

#[test]
fn gate3_job_object_limits_and_fork_cap() {
    let run = RunDir::create("gate3-job");
    let (_bin_dir, helper) = install_helper(&run);
    let project = run.path.join("project");
    fs::create_dir_all(&project).unwrap();

    let limits = ProcessResourceLimits {
        active_process_limit: Some(3),
        process_memory_bytes: Some(512 * 1024 * 1024),
        job_memory_bytes: Some(1024 * 1024 * 1024),
        cpu_rate_percent: Some(50),
        wall_time_secs: Some(30),
        restrict_ui: true,
    };
    let options = SpawnOptions {
        windows_creation_flags: 0,
        windows_silent_child_breakaway: false,
        resource_limits: Some(limits),
        sandbox: Some(ProcessSandboxSpec {
            mode: ProcessSandboxMode::ResourceLimitsOnly,
            require_os_sandbox: false,
            writable_roots: vec![project.clone()],
            readonly_roots: vec![],
            allow_network: true,
            journal_dir: None,
            protect_git_metadata: false,
            source_git_dir: None,
            git_protection_error: None,
        }),
    };

    let mut cmd = Command::new(&helper);
    cmd.args(["probe-fork-children", "6"])
        .current_dir(&project)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = ManagedChild::spawn_with_policy(&mut cmd, options).unwrap();
    assert!(child.enforcement_level() >= ProcessSandboxEnforcementLevel::ResourceLimitsOnly);
    let snapshot = child.job_limit_snapshot().expect("query job limits");
    assert_ne!(snapshot.limit_flags & JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, 0);
    assert_ne!(snapshot.limit_flags & JOB_OBJECT_LIMIT_ACTIVE_PROCESS, 0);
    assert_ne!(snapshot.limit_flags & JOB_OBJECT_LIMIT_JOB_MEMORY, 0);
    assert_ne!(
        snapshot.limit_flags & JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION,
        0
    );
    assert_eq!(snapshot.active_process_limit, 3);
    assert_eq!(snapshot.job_memory_limit, 1024 * 1024 * 1024);
    assert_eq!(snapshot.process_memory_limit, 512 * 1024 * 1024);
    assert_ne!(snapshot.ui_restrictions & JOB_OBJECT_UILIMIT_DESKTOP, 0);
    assert_ne!(
        snapshot.ui_restrictions & JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
        0
    );
    assert_eq!(
        snapshot.cpu_rate_control_flags,
        JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP
    );
    assert_eq!(snapshot.cpu_rate, 5000);

    let (out, _) = read_all(&mut child);
    let status = child.wait().unwrap();
    assert!(status.success(), "fork probe exited non-zero: {out:?}");
    let spawned = out
        .lines()
        .find_map(|line| line.strip_prefix("SPAWNED:"))
        .and_then(|v| v.parse::<usize>().ok())
        .expect("SPAWNED line");
    let failed = out
        .lines()
        .find_map(|line| line.strip_prefix("FAILED:"))
        .and_then(|v| v.parse::<usize>().ok())
        .expect("FAILED line");
    assert!(
        spawned < 6 && failed > 0,
        "ActiveProcessLimit must cap forks: {out:?}"
    );
}

#[test]
fn gate3_cancel_reaps_entire_tree_and_cleans_temp() {
    let run = RunDir::create("gate3-reap");
    let (_bin_dir, helper) = install_helper(&run);
    let project = run.path.join("project");
    let temp_dir = project.join(format!("wc_task_reap_{}", std::process::id()));
    let journal = run.path.join("journal");
    fs::create_dir_all(&temp_dir).unwrap();
    let marker = temp_dir.join("grandchild.pid");

    let options = appcontainer_options(
        vec![project.clone(), temp_dir.clone()],
        vec![run.path.join("bin")],
        journal,
        true,
    );
    let mut cmd = Command::new(&helper);
    cmd.args([
        "spawn-grandchild-keepalive",
        marker.to_str().unwrap(),
        "2",
        "60",
        "60",
    ])
    .current_dir(&project)
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    let mut child = ManagedChild::spawn_with_policy(&mut cmd, options).expect("spawn tree");
    let mut stdout = child.take_stdout().expect("stdout");
    drop(child.take_stderr());
    let mut line = String::new();
    // Read first line "GRANDCHILD_PID=..."
    use std::io::BufRead;
    let mut reader = std::io::BufReader::new(&mut stdout);
    reader
        .read_line(&mut line)
        .expect("read grandchild pid line");
    let grandchild_pid: u32 = line
        .trim()
        .strip_prefix("GRANDCHILD_PID=")
        .expect("grandchild pid marker")
        .parse()
        .expect("grandchild pid");
    let direct_pid = child.id();
    assert!(process_alive(grandchild_pid));

    child.terminate_tree().expect("terminate tree");
    assert!(
        child.wait_tree_exit(Duration::from_secs(5)).unwrap(),
        "tree must fully exit after terminate_tree"
    );
    let _ = child.wait();
    assert!(
        !process_alive(direct_pid),
        "direct child must be dead after tree termination"
    );
    assert!(
        !process_alive(grandchild_pid),
        "grandchild must be dead after tree termination"
    );
    drop(child);
    assert!(
        !temp_dir.exists(),
        "sandbox drop must remove recorded task temp dir"
    );
}

#[test]
fn restricted_token_reports_honest_enforcement_level() {
    let run = RunDir::create("restricted-token");
    let (_bin_dir, helper) = install_helper(&run);
    let project = run.path.join("project");
    fs::create_dir_all(&project).unwrap();
    let options = SpawnOptions {
        windows_creation_flags: 0,
        windows_silent_child_breakaway: false,
        resource_limits: Some(ProcessResourceLimits::default()),
        sandbox: Some(ProcessSandboxSpec {
            mode: ProcessSandboxMode::RestrictedToken,
            require_os_sandbox: false,
            writable_roots: vec![project.clone()],
            readonly_roots: vec![],
            allow_network: true,
            journal_dir: None,
            protect_git_metadata: false,
            source_git_dir: None,
            git_protection_error: None,
        }),
    };
    let mut cmd = Command::new(&helper);
    cmd.args(["sleep", "0"])
        .current_dir(&project)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let capabilities = host_sandbox_capabilities();
    match ManagedChild::spawn_with_policy(&mut cmd, options) {
        Ok(mut child) => {
            assert!(
                capabilities.restricted_token_supported,
                "spawn succeeded despite the host probe reporting restricted tokens unsupported"
            );
            assert_eq!(
                child.enforcement_level(),
                ProcessSandboxEnforcementLevel::RestrictedTokenLowIntegrity,
                "RestrictedToken must never downgrade to ResourceLimitsOnly"
            );
            let _ = child.wait();
        }
        Err(error) => {
            // The explicit RestrictedToken request must fail closed with
            // os_sandbox_unavailable; never silently downgrade.
            assert!(
                !capabilities.restricted_token_supported,
                "host probe said restricted token is supported but spawn failed: {error}"
            );
            assert!(
                error.to_string().contains("os_sandbox_unavailable"),
                "RestrictedToken must fail closed with os_sandbox_unavailable, got {error}"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Pass 1 remediation regressions
// ---------------------------------------------------------------------------

#[test]
fn gate1_parent_junction_rejected_before_acl_grant() {
    let run = RunDir::create("gate1-parent-junction");
    let (_bin_dir, helper) = install_helper(&run);
    let target = run.path.join("target");
    let child_dir = target.join("child");
    let junction = run.path.join("junction");
    let journal = run.path.join("journal");
    fs::create_dir_all(&child_dir).unwrap();

    let status = Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            junction.to_str().unwrap(),
            target.to_str().unwrap(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("run mklink");
    assert!(status.success(), "mklink /J must succeed for test setup");

    // Writable root is <parent-junction>\child: the leaf itself is an ordinary
    // directory, but an ancestor is a junction and must be rejected.
    let mut cmd = Command::new(&helper);
    cmd.args(["probe-read", target.to_str().unwrap()])
        .current_dir(&run.path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let options = appcontainer_options(vec![junction.join("child")], vec![], journal.clone(), true);
    let error = match ManagedChild::spawn_with_policy(&mut cmd, options) {
        Ok(_) => panic!("parent junction must fail closed"),
        Err(error) => error,
    };
    let message = error.to_string();
    assert!(
        message.contains("reparse_point_rejected"),
        "expected ancestor reparse rejection, got {message}"
    );
    assert!(
        !journal.exists()
            || fs::read_dir(&journal)
                .map(|mut d| d.next().is_none())
                .unwrap_or(true),
        "no journal may be created for a rejected ancestor junction"
    );
}

#[test]
fn gate1_null_dacl_rejected_fail_closed() {
    let run = RunDir::create("gate1-null-dacl");
    let (_bin_dir, helper) = install_helper(&run);
    let project = run.path.join("project");
    let journal = run.path.join("journal");
    fs::create_dir_all(&project).unwrap();

    let project_w = wide(project.to_str().unwrap());
    let mut saved_dacl: *mut ACL = std::ptr::null_mut();
    let mut saved_sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let err = unsafe {
        GetNamedSecurityInfoW(
            project_w.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut saved_dacl,
            std::ptr::null_mut(),
            &mut saved_sd,
        )
    };
    assert_eq!(err, 0, "read original DACL");

    // Replace the DACL with a NULL DACL (Everyone full control).
    let err = unsafe {
        SetNamedSecurityInfoW(
            project_w.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    assert_eq!(err, 0, "install NULL DACL for test");

    let mut cmd = Command::new(&helper);
    cmd.args(["sleep", "0"])
        .current_dir(&run.path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let options = appcontainer_options(vec![project.clone()], vec![], journal.clone(), true);
    let result = ManagedChild::spawn_with_policy(&mut cmd, options);

    // Restore the original DACL no matter the outcome.
    let restore = unsafe {
        SetNamedSecurityInfoW(
            project_w.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            saved_dacl,
            std::ptr::null_mut(),
        )
    };
    if !saved_sd.is_null() {
        unsafe { LocalFree(saved_sd as HLOCAL) };
    }
    assert_eq!(restore, 0, "restore original DACL");
    assert!(!saved_dacl.is_null(), "original DACL must exist");

    let error = match result {
        Ok(_) => panic!("NULL DACL must fail closed"),
        Err(error) => error,
    };
    let message = error.to_string();
    assert!(
        message.contains("null_dacl_rejected"),
        "expected null_dacl_rejected, got {message}"
    );
    assert!(message.contains("os_sandbox_unavailable"), "{message}");
}

#[test]
fn sweep_retains_journal_on_failure_and_treats_access_denied_pid_alive() {
    let run = RunDir::create("gate1-sweep-failure");
    let project = run.path.join("project");
    let journal_dir = run.path.join("journal");
    fs::create_dir_all(&project).unwrap();
    fs::create_dir_all(&journal_dir).unwrap();

    // (a) PID 4 (System) cannot be opened for PROCESS_QUERY_LIMITED_INFORMATION
    // by an unprivileged test process. Its journal must be treated as ALIVE.
    let pid4_denied = {
        // SAFETY: query only.
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, 4) };
        if handle.is_null() {
            true
        } else {
            unsafe { CloseHandle(handle) };
            false
        }
    };
    let profile = format!(
        "wc_sbx_{}_live{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    );
    let name_w = wide(&profile);
    let display = wide("WebCodex Live Sweep Test");
    let description = wide("WebCodex live sweep test profile");
    let mut sid: PSID = std::ptr::null_mut();
    let hr = unsafe {
        CreateAppContainerProfile(
            name_w.as_ptr(),
            display.as_ptr(),
            description.as_ptr(),
            std::ptr::null(),
            0,
            &mut sid,
        )
    };
    assert!(hr >= 0 && !sid.is_null());
    let sid_guard = SidGuard(sid);
    unsafe {
        modify_named_dacl(
            &project,
            sid_guard.0,
            FILE_GENERIC_READ | FILE_GENERIC_EXECUTE,
            0,
            GRANT_ACCESS,
        )
    }
    .expect("grant live ACE");

    let live_journal = journal_dir.join(format!("{profile}.journal"));
    fs::write(
        &live_journal,
        format!(
            "version=2\nprofile={profile}\npid=4\nace=r|{}\n",
            project.display()
        ),
    )
    .unwrap();
    let swept = sweep_orphaned_sandboxes(&journal_dir).expect("sweep");
    if pid4_denied {
        assert_eq!(swept, 0, "access-denied PID must be treated as alive");
        assert!(live_journal.exists(), "live journal must be retained");
        assert!(
            unsafe { acl_contains_sid(&project, sid_guard.0) },
            "live sandbox ACE must not be revoked"
        );
    }
    // Remove the live fixture manually so it cannot leak into later assertions.
    fs::remove_file(&live_journal).ok();
    unsafe { DeleteAppContainerProfile(name_w.as_ptr()) };

    // (b) Simulated failure during sweep: the recorded ACE is a junction, so
    // the pinned-ancestor check refuses to revoke it. The journal must stay on
    // disk for a later retry instead of being deleted with the ACE outstanding.
    let target = run.path.join("target2");
    let junction = run.path.join("junction2");
    fs::create_dir_all(&target).unwrap();
    let status = Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            junction.to_str().unwrap(),
            target.to_str().unwrap(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("run mklink");
    assert!(status.success());

    let dead_child = Command::new("cmd")
        .args(["/C", "exit", "0"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn dead pid fixture");
    let dead_pid = dead_child.id();
    let mut dead_child = dead_child;
    let _ = dead_child.wait();

    let failing_journal = journal_dir.join("wc_sbx_failing_fixture.journal");
    fs::write(
        &failing_journal,
        format!(
            "version=2\nprofile=nonexistent_profile_for_failure_{}\npid={dead_pid}\nace=r|{}\n",
            std::process::id(),
            junction.display()
        ),
    )
    .unwrap();
    let swept = sweep_orphaned_sandboxes(&journal_dir).expect("sweep");
    assert_eq!(swept, 0, "failed cleanup must not count as swept");
    assert!(
        failing_journal.exists(),
        "journal must be retained when ACE revoke/profile deletion fails"
    );
}

#[test]
fn gate1_appcontainer_accepts_canonicalized_verbatim_drive_root_and_rejects_unc() {
    let capabilities = host_sandbox_capabilities();
    assert!(capabilities.os_sandbox_supported);

    let run = RunDir::create("verbatim-drive");
    let (bin_dir, helper) = install_helper(&run);
    let project = run.path.join("project");
    let sibling = run.path.join("sibling");
    let journal = run.path.join("journal");
    fs::create_dir_all(&project).unwrap();
    fs::create_dir_all(&sibling).unwrap();
    let allowed_path = project.join("hello.txt");
    fs::write(&allowed_path, "CANONICAL_OK").unwrap();
    let sibling_canary = sibling.join("secret.txt");
    fs::write(&sibling_canary, "SIBLING_CANARY").unwrap();

    // Runner canonicalizes every registered project root on Windows, yielding
    // a `\\?\<Drive>:\...` verbatim disk prefix.
    let canonical_project = fs::canonicalize(&project).expect("canonicalize project root");
    assert!(
        canonical_project.to_string_lossy().starts_with(r"\\?\"),
        "expected Windows verbatim disk prefix, got {}",
        canonical_project.display()
    );

    let mut cmd = Command::new(&helper);
    cmd.current_dir(&canonical_project)
        .args(["probe-read", "hello.txt"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let options = appcontainer_options(
        vec![canonical_project.clone()],
        vec![bin_dir.clone()],
        journal.clone(),
        true,
    );
    let mut child =
        ManagedChild::spawn_with_policy(&mut cmd, options).expect("spawn with canonicalized root");
    assert_eq!(
        child.enforcement_level(),
        ProcessSandboxEnforcementLevel::WindowsAppContainer
    );
    let (stdout, stderr) = read_all(&mut child);
    let status = child.wait().expect("wait child");
    assert_eq!(
        status.code(),
        Some(0),
        "stdout={stdout:?} stderr={stderr:?}"
    );
    assert_eq!(stdout, "OK:12", "stdout={stdout:?}");

    // Sibling canary outside canonicalized root stays denied by OS kernel.
    let mut deny_cmd = Command::new(&helper);
    deny_cmd
        .current_dir(&canonical_project)
        .args(["probe-read", sibling_canary.to_str().unwrap()])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let deny_options = appcontainer_options(
        vec![canonical_project],
        vec![bin_dir.clone()],
        journal.clone(),
        true,
    );
    let mut deny_child =
        ManagedChild::spawn_with_policy(&mut deny_cmd, deny_options).expect("spawn deny probe");
    let (deny_out, _deny_err) = read_all(&mut deny_child);
    let deny_status = deny_child.wait().expect("wait deny child");
    assert_ne!(deny_status.code(), Some(0));
    assert!(!deny_out.contains("SIBLING_CANARY"));

    // UNC prefixes must still fail closed before profile/ACL creation.
    let mut unc_cmd = Command::new(&helper);
    unc_cmd
        .args(["probe-read", "hello.txt"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let unc_options = appcontainer_options(
        vec![PathBuf::from(r"\\localhost\c$\Windows")],
        vec![bin_dir],
        journal,
        true,
    );
    let err = ManagedChild::spawn_with_policy(&mut unc_cmd, unc_options)
        .err()
        .expect("UNC root must fail closed");
    assert!(
        err.to_string().contains("unsupported sandbox path prefix"),
        "unexpected UNC error: {err}"
    );
}

#[test]
fn gate1_appcontainer_runs_system_cmd_exe_without_write_dac() {
    let capabilities = host_sandbox_capabilities();
    assert!(capabilities.os_sandbox_supported);

    let run = RunDir::create("system-cmd");
    let project = run.path.join("project");
    let sibling = run.path.join("sibling");
    let journal = run.path.join("journal");
    fs::create_dir_all(&project).unwrap();
    fs::create_dir_all(&sibling).unwrap();
    fs::write(project.join("hello.txt"), "SYSTEM_CMD_OK\n").unwrap();
    let sibling_canary = sibling.join("secret.txt");
    fs::write(&sibling_canary, "SIBLING_SECRET_DENIED\n").unwrap();

    let canonical_project = fs::canonicalize(&project).expect("canonicalize project");
    let cmd_exe = std::env::var_os("COMSPEC")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows\System32\cmd.exe"));

    // Authorized read via TrustedInstaller-owned cmd.exe succeeds without WRITE_DAC,
    // even under isolated environment mode (without leaking host USERPROFILE).
    let mut cmd = Command::new(&cmd_exe);
    cmd.current_dir(&canonical_project)
        .env_clear()
        .env(webcodex_process::ISOLATED_ENV_MARKER, "1")
        .env(
            "SystemRoot",
            std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into()),
        )
        .args(["/D", "/C", "type", "hello.txt"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut options = appcontainer_options(
        vec![canonical_project.clone()],
        Vec::new(),
        journal.clone(),
        true,
    );
    options.windows_creation_flags = 0x0800_0000; // CREATE_NO_WINDOW
    let mut child = ManagedChild::spawn_with_policy(&mut cmd, options)
        .expect("system cmd.exe must spawn in AppContainer without WRITE_DAC");
    drop(child.take_stdin());
    assert_eq!(
        child.enforcement_level(),
        ProcessSandboxEnforcementLevel::WindowsAppContainer
    );
    let (stdout, stderr) = read_all(&mut child);
    let status = child.wait().expect("wait cmd.exe");
    assert_eq!(
        status.code(),
        Some(0),
        "stdout={stdout:?} stderr={stderr:?}"
    );
    assert!(stdout.contains("SYSTEM_CMD_OK"), "stdout={stdout:?}");

    // Outside sibling canary stays OS-denied.
    let mut deny_cmd = Command::new(&cmd_exe);
    deny_cmd
        .current_dir(&canonical_project)
        .env_clear()
        .env(webcodex_process::ISOLATED_ENV_MARKER, "1")
        .env(
            "SystemRoot",
            std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into()),
        )
        .args(["/D", "/C", "type", sibling_canary.to_str().unwrap()])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut deny_options = appcontainer_options(vec![canonical_project], Vec::new(), journal, true);
    deny_options.windows_creation_flags = 0x0800_0000;
    let mut deny_child =
        ManagedChild::spawn_with_policy(&mut deny_cmd, deny_options).expect("spawn deny cmd.exe");
    drop(deny_child.take_stdin());
    // Read raw bytes because localized Windows cmd.exe writes non-UTF-8 stderr (e.g. GBK).
    let mut deny_out_bytes = Vec::new();
    let mut deny_err_bytes = Vec::new();
    deny_child
        .take_stdout()
        .unwrap()
        .read_to_end(&mut deny_out_bytes)
        .unwrap();
    deny_child
        .take_stderr()
        .unwrap()
        .read_to_end(&mut deny_err_bytes)
        .unwrap();
    let deny_out = String::from_utf8_lossy(&deny_out_bytes);
    let deny_status = deny_child.wait().expect("wait deny cmd.exe");
    assert_ne!(deny_status.code(), Some(0));
    assert!(!deny_out.contains("SIBLING_SECRET_DENIED"));
}

#[test]
fn gate1_appcontainer_powershell_streaming_read_and_stdin_pipe_eof() {
    let capabilities = host_sandbox_capabilities();
    assert!(capabilities.os_sandbox_supported);

    let system_root = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    let ps_exe = system_root.join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
    assert!(
        ps_exe.is_file(),
        "expected Windows PowerShell at {}",
        ps_exe.display()
    );

    let run = RunDir::create("ps-overlapped-pipes");
    let project = run.path.join("project");
    let sibling = run.path.join("sibling");
    let journal = run.path.join("journal");
    fs::create_dir_all(&project).unwrap();
    fs::create_dir_all(&sibling).unwrap();
    fs::write(project.join("hello.txt"), "PS_SANDBOX_OK\n").unwrap();
    let outside_canary = sibling.join("outside-canary.txt");
    fs::write(&outside_canary, "OUTSIDE_SECRET\n").unwrap();
    let canonical_project = fs::canonicalize(&project).expect("canonicalize project");

    // Regression for P2-RES-02: Rust's ChildStdout::read / ChildStderr::read
    // use overlapped ReadFileEx (APC), and ChildStdin::write uses WriteFileEx.
    // Multi-chunk PowerShell output (e.g. Write-Output emits payload + CRLF in
    // separate writes) must drain cleanly to EOF via repeated Read::read calls
    // without deadlocking after the first chunk.
    for iter in 0..3 {
        let mut cmd = Command::new(&ps_exe);
        let script = format!(
            "try {{ $OutputEncoding = [Console]::InputEncoding = [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false) }} catch {{ }}\n\
             $in = [Console]::In.ReadToEnd().Trim()\n\
             Write-Output \"OUT_{iter}:$in\"\n\
             [Console]::Error.WriteLine(\"ERR_{iter}_LINE1\")\n\
             [Console]::Error.WriteLine(\"ERR_{iter}_LINE2\")\n\
             exit 0"
        );
        cmd.current_dir(&canonical_project)
            .env_clear()
            .env(webcodex_process::ISOLATED_ENV_MARKER, "1")
            .env(
                "SystemRoot",
                std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into()),
            )
            .env("PATH", r"C:\Windows\System32")
            .env("PATHEXT", ".COM;.EXE;.BAT;.CMD")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                &script,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let options = SpawnOptions {
            windows_creation_flags: 0x0800_0000,
            windows_silent_child_breakaway: false,
            resource_limits: Some(ProcessResourceLimits {
                active_process_limit: Some(64),
                process_memory_bytes: None,
                job_memory_bytes: Some(4096 * 1024 * 1024),
                cpu_rate_percent: None,
                wall_time_secs: None,
                restrict_ui: true,
            }),
            sandbox: Some(ProcessSandboxSpec {
                mode: ProcessSandboxMode::OsSandbox,
                require_os_sandbox: true,
                writable_roots: vec![canonical_project.clone()],
                readonly_roots: Vec::new(),
                allow_network: false,
                journal_dir: Some(journal.clone()),
                protect_git_metadata: false,
                source_git_dir: None,
                git_protection_error: None,
            }),
        };
        let mut child = ManagedChild::spawn_with_policy(&mut cmd, options)
            .expect("spawn powershell in AppContainer");
        assert_eq!(
            child.enforcement_level(),
            ProcessSandboxEnforcementLevel::WindowsAppContainer
        );

        let mut stdin = child.take_stdin().expect("stdin pipe");
        let stdout = child.take_stdout().expect("stdout pipe");
        let stderr = child.take_stderr().expect("stderr pipe");

        let payload = format!("PING_{iter}\n");
        let in_handle = std::thread::spawn(move || {
            use std::io::Write;
            stdin.write_all(payload.as_bytes())?;
            stdin.flush()?;
            drop(stdin);
            std::io::Result::Ok(())
        });

        let read_streaming = |mut reader: Box<dyn Read + Send>| {
            std::thread::spawn(move || {
                let mut all = Vec::new();
                let mut buf = [0u8; 8192];
                loop {
                    match reader.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => all.extend_from_slice(&buf[..n]),
                        Err(err) => panic!("streaming pipe read failed: {err}"),
                    }
                }
                String::from_utf8_lossy(&all).into_owned()
            })
        };
        let out_handle = read_streaming(Box::new(stdout));
        let err_handle = read_streaming(Box::new(stderr));

        let status = child.wait().expect("wait powershell");
        let deadline = Instant::now() + Duration::from_secs(2);
        while (!out_handle.is_finished() || !err_handle.is_finished() || !in_handle.is_finished())
            && Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(
            in_handle.is_finished(),
            "iter {iter}: stdin writer did not finish promptly"
        );
        assert!(
            out_handle.is_finished(),
            "iter {iter}: stdout streaming reader hung after child exit"
        );
        assert!(
            err_handle.is_finished(),
            "iter {iter}: stderr streaming reader hung after child exit"
        );

        in_handle.join().unwrap().expect("stdin write_all");
        let out = out_handle.join().unwrap();
        let err = err_handle.join().unwrap();
        assert_eq!(
            status.code(),
            Some(0),
            "iter {iter}: stdout={out:?} stderr={err:?}"
        );
        assert!(
            out.contains(&format!("OUT_{iter}:PING_{iter}")),
            "iter {iter}: unexpected stdout={out:?}"
        );
        assert!(
            err.contains(&format!("ERR_{iter}_LINE1"))
                && err.contains(&format!("ERR_{iter}_LINE2")),
            "iter {iter}: unexpected stderr={err:?}"
        );
    }

    // Outside-root canary must remain denied to AppContainer PowerShell.
    let mut deny_cmd = Command::new(&ps_exe);
    let deny_script = format!(
        "$ErrorActionPreference = 'Stop'; try {{ [System.IO.File]::ReadAllText('{}'); exit 0 }} catch {{ [Console]::Error.WriteLine($_.Exception.GetType().FullName); exit 1 }}",
        outside_canary.display()
    );
    deny_cmd
        .current_dir(&canonical_project)
        .env_clear()
        .env(webcodex_process::ISOLATED_ENV_MARKER, "1")
        .env(
            "SystemRoot",
            std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into()),
        )
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            &deny_script,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut deny_options = appcontainer_options(vec![canonical_project], Vec::new(), journal, true);
    deny_options.windows_creation_flags = 0x0800_0000;
    let mut deny_child =
        ManagedChild::spawn_with_policy(&mut deny_cmd, deny_options).expect("spawn deny ps");
    drop(deny_child.take_stdin());
    let mut deny_out = deny_child.take_stdout().unwrap();
    let mut deny_err = deny_child.take_stderr().unwrap();
    let out_h = std::thread::spawn(move || {
        let mut all = Vec::new();
        let mut buf = [0u8; 4096];
        while let Ok(n) = deny_out.read(&mut buf) {
            if n == 0 {
                break;
            }
            all.extend_from_slice(&buf[..n]);
        }
        String::from_utf8_lossy(&all).into_owned()
    });
    let err_h = std::thread::spawn(move || {
        let mut all = Vec::new();
        let mut buf = [0u8; 4096];
        while let Ok(n) = deny_err.read(&mut buf) {
            if n == 0 {
                break;
            }
            all.extend_from_slice(&buf[..n]);
        }
        String::from_utf8_lossy(&all).into_owned()
    });
    let deny_status = deny_child.wait().expect("wait deny ps");
    let deadline = Instant::now() + Duration::from_secs(2);
    while (!out_h.is_finished() || !err_h.is_finished()) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(out_h.is_finished(), "deny stdout reader hung");
    assert!(err_h.is_finished(), "deny stderr reader hung");
    let out_text = out_h.join().unwrap();
    let err_text = err_h.join().unwrap();
    assert_eq!(
        deny_status.code(),
        Some(1),
        "outside canary read must fail with exit code 1: status={deny_status:?} stdout={out_text:?} stderr={err_text:?}"
    );
    assert!(!out_text.contains("OUTSIDE_SECRET"), "stdout={out_text:?}");
    assert!(
        err_text.contains("UnauthorizedAccessException")
            || err_text.contains("MethodInvocationException"),
        "expected AppContainer UnauthorizedAccessException on stderr, got {err_text:?}"
    );
}

fn appcontainer_git_options(
    writable_root: &Path,
    readonly_root: &Path,
    journal_dir: &Path,
    source_git_dir: Option<&Path>,
) -> SpawnOptions {
    let mut options = appcontainer_options(
        vec![writable_root.to_path_buf()],
        vec![readonly_root.to_path_buf()],
        journal_dir.to_path_buf(),
        true,
    );
    let spec = options.sandbox.as_mut().expect("sandbox spec");
    spec.protect_git_metadata = true;
    spec.source_git_dir = source_git_dir.map(Path::to_path_buf);
    options
}

fn probe_git(
    helper: &Path,
    cwd: &Path,
    writable_root: &Path,
    readonly_root: &Path,
    journal_dir: &Path,
    source_git_dir: Option<&Path>,
    args: &[&str],
) -> (Option<i32>, String, String) {
    let mut cmd = Command::new(helper);
    cmd.args(args)
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let options =
        appcontainer_git_options(writable_root, readonly_root, journal_dir, source_git_dir);
    let mut child = ManagedChild::spawn_with_policy(&mut cmd, options).expect("spawn git probe");
    assert_eq!(
        child.enforcement_level(),
        ProcessSandboxEnforcementLevel::WindowsAppContainer,
        "git probe must run under AppContainer"
    );
    let (out, err) = read_all(&mut child);
    let status = child.wait().expect("wait git probe");
    (status.code(), out, err)
}

fn derive_appcontainer_sid(profile: &str) -> SidGuard {
    let name_w = wide(profile);
    let mut raw: PSID = std::ptr::null_mut();
    let hr = unsafe { DeriveAppContainerSidFromAppContainerName(name_w.as_ptr(), &mut raw) };
    assert!(
        hr >= 0 && !raw.is_null(),
        "derive profile SID failed: 0x{:08X}",
        hr as u32
    );
    SidGuard(raw)
}

fn allocate_sid(authority: &SID_IDENTIFIER_AUTHORITY, subauthorities: [u32; 8]) -> SidGuard {
    let mut sid: PSID = std::ptr::null_mut();
    let ok = unsafe {
        AllocateAndInitializeSid(
            authority,
            2,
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
    assert!(ok != 0 && !sid.is_null(), "AllocateAndInitializeSid failed");
    SidGuard(sid)
}

fn read_live_journal(journal_dir: &Path) -> (PathBuf, String) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if let Ok(entries) = fs::read_dir(journal_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) == Some("journal") {
                    if let Ok(body) = fs::read_to_string(&path) {
                        if body.lines().any(|line| line.starts_with("profile=")) {
                            return (path, body);
                        }
                    }
                }
            }
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!(
        "live sandbox journal did not appear in {}",
        journal_dir.display()
    );
}

unsafe fn acl_profile_aces(path: &Path, sid: PSID) -> Vec<(u8, u32)> {
    let path_w: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let err = unsafe {
        GetNamedSecurityInfoW(
            path_w.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut dacl,
            std::ptr::null_mut(),
            &mut descriptor,
        )
    };
    assert_eq!(
        err,
        0,
        "GetNamedSecurityInfoW failed for {}",
        path.display()
    );
    struct LocalGuard(*mut c_void);
    impl Drop for LocalGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { LocalFree(self.0 as HLOCAL) };
            }
        }
    }
    let _descriptor_guard = LocalGuard(descriptor);
    assert!(!dacl.is_null(), "NULL DACL for {}", path.display());
    let count = unsafe { (*dacl).AceCount };
    let mut aces = Vec::new();
    for index in 0..u32::from(count) {
        let mut ace: *mut c_void = std::ptr::null_mut();
        let ok = unsafe { GetAce(dacl, index, &mut ace) };
        assert!(
            ok != 0 && !ace.is_null(),
            "GetAce failed for {}",
            path.display()
        );
        let ace_type = unsafe { *(ace as *const u8) };
        if ace_type != 0 && ace_type != 1 {
            continue;
        }
        let mask = unsafe { std::ptr::read_unaligned((ace as *const u8).add(4) as *const u32) };
        let ace_sid = unsafe { (ace as *const u8).add(8) as PSID };
        if unsafe { EqualSid(ace_sid, sid) } != 0 {
            aces.push((ace_type, mask));
        }
    }
    aces
}

unsafe fn acl_first_deny_before_first_allow(path: &Path) -> bool {
    let path_w: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let err = unsafe {
        GetNamedSecurityInfoW(
            path_w.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut dacl,
            std::ptr::null_mut(),
            &mut descriptor,
        )
    };
    if err != 0 || dacl.is_null() {
        if !descriptor.is_null() {
            unsafe { LocalFree(descriptor as HLOCAL) };
        }
        return false;
    }
    let count = unsafe { (*dacl).AceCount };
    let mut first_deny = None;
    let mut first_allow = None;
    for index in 0..u32::from(count) {
        let mut ace: *mut c_void = std::ptr::null_mut();
        if unsafe { GetAce(dacl, index, &mut ace) } == 0 || ace.is_null() {
            continue;
        }
        let ace_type = unsafe { *(ace as *const u8) };
        if ace_type == 1 && first_deny.is_none() {
            first_deny = Some(index);
        } else if ace_type == 0 && first_allow.is_none() {
            first_allow = Some(index);
        }
    }
    unsafe { LocalFree(descriptor as HLOCAL) };
    match (first_deny, first_allow) {
        (Some(deny), Some(allow)) => deny < allow,
        _ => true,
    }
}

#[test]
fn gate5_worktree_git_metadata_isolation_delete_recreate_and_junction_denied() {
    let capabilities = host_sandbox_capabilities();
    assert!(capabilities.os_sandbox_supported);

    let run = RunDir::create("gate5-git");
    let (bin_dir, helper) = install_helper(&run);
    let readonly_bin = bin_dir.clone();
    let worktree = run.path.join("worktree");
    let source = run.path.join("source");
    let journal = run.path.join("journal");
    fs::create_dir_all(&worktree).unwrap();
    fs::create_dir_all(worktree.join("subdir")).unwrap();
    fs::create_dir_all(&source).unwrap();
    fs::create_dir_all(&journal).unwrap();

    // Grant ALL APPLICATION PACKAGES inheritable read/write/execute on the
    // source parent so source/.git inherits a broad-package allow ACE. The
    // sandbox must add an explicit deny ACE for its profile SID on source/.git.
    let app_pkg_authority = SID_IDENTIFIER_AUTHORITY {
        Value: [0, 0, 0, 0, 0, 15],
    };
    let broad_sid = allocate_sid(&app_pkg_authority, [2, 1, 0, 0, 0, 0, 0, 0]);
    let restricted_broad_sid = allocate_sid(&app_pkg_authority, [2, 2, 0, 0, 0, 0, 0, 0]);
    for sid in [broad_sid.0, restricted_broad_sid.0] {
        unsafe {
            modify_named_dacl(
                &source,
                sid,
                FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE,
                SUB_CONTAINERS_AND_OBJECTS_INHERIT,
                GRANT_ACCESS,
            )
        }
        .expect("grant broad package ACE on source");
    }

    let source_git_plain = source.join(".git");
    fs::create_dir_all(source_git_plain.join("objects")).unwrap();
    fs::create_dir_all(source_git_plain.join("refs").join("heads")).unwrap();
    fs::create_dir_all(source_git_plain.join("worktrees").join("w1")).unwrap();
    fs::write(
        source_git_plain.join("objects").join("obj.txt"),
        "source-object",
    )
    .unwrap();
    fs::write(
        source_git_plain.join("refs").join("heads").join("main"),
        "ref-main",
    )
    .unwrap();
    fs::write(source_git_plain.join("HEAD"), "ref: refs/heads/main").unwrap();

    fs::write(
        worktree.join(".git"),
        format!("gitdir: {}\n", source_git_plain.display()),
    )
    .unwrap();
    // Give the worktree `.git` pointer the same broad package allow ACEs so
    // the sandbox must strip BOTH S-1-15-2-1 and S-1-15-2-2 from it.
    for sid in [broad_sid.0, restricted_broad_sid.0] {
        unsafe {
            modify_named_dacl(
                &worktree.join(".git"),
                sid,
                FILE_GENERIC_READ,
                0,
                GRANT_ACCESS,
            )
        }
        .expect("grant broad package ACE on worktree .git");
    }
    assert!(unsafe { !acl_profile_aces(&worktree.join(".git"), broad_sid.0).is_empty() });
    assert!(unsafe {
        !acl_profile_aces(&worktree.join(".git"), restricted_broad_sid.0).is_empty()
    });
    assert!(unsafe { !acl_profile_aces(&source_git_plain, broad_sid.0).is_empty() });
    assert!(unsafe { !acl_profile_aces(&source_git_plain, restricted_broad_sid.0).is_empty() });
    fs::write(worktree.join("normal.txt"), "original").unwrap();
    fs::write(worktree.join("subdir").join("child.txt"), "child").unwrap();
    let sibling_worktree = run.path.join("sibling-worktree");
    fs::create_dir_all(&sibling_worktree).unwrap();
    fs::write(sibling_worktree.join("secret.txt"), "sibling-secret").unwrap();
    let link = worktree.join("link");
    let mklink = Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            link.to_str().unwrap(),
            source_git_plain.to_str().unwrap(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("run mklink /J");
    assert!(mklink.success(), "create junction fixture");

    let source_git = fs::canonicalize(&source_git_plain).unwrap();
    let source_git_opt = Some(source_git.as_path());
    let probe = |args: &[&str]| {
        probe_git(
            &helper,
            &worktree,
            &worktree,
            &readonly_bin,
            &journal,
            source_git_opt,
            args,
        )
    };
    let expect_denied = |label: &str, args: &[&str]| {
        let (code, out, err) = probe(args);
        assert_eq!(
            code,
            Some(1),
            "{label}: expected access denied, out={out:?} err={err:?}"
        );
        assert!(
            out.starts_with("ERR:5:"),
            "{label}: expected OS error 5, out={out:?} err={err:?}"
        );
    };

    // Normal workspace mutation and deletion keep working.
    let (code, out, err) = probe(&[
        "probe-write",
        worktree.join("normal.txt").to_str().unwrap(),
        "edited",
    ]);
    assert_eq!(code, Some(0), "write normal file: out={out:?} err={err:?}");
    assert_eq!(out, "OK");
    let (code, out, err) = probe(&[
        "probe-write",
        worktree.join("subdir").join("new.txt").to_str().unwrap(),
        "new",
    ]);
    assert_eq!(code, Some(0), "write subdir file: out={out:?} err={err:?}");
    let (code, out, _) = probe(&[
        "probe-read",
        worktree.join("subdir").join("new.txt").to_str().unwrap(),
    ]);
    assert_eq!(code, Some(0));
    assert_eq!(out, "OK:3");
    let (code, out, err) = probe(&[
        "probe-remove",
        worktree.join("subdir").join("new.txt").to_str().unwrap(),
    ]);
    assert_eq!(code, Some(0), "delete subdir file: out={out:?} err={err:?}");
    let (code, out, err) = probe(&[
        "probe-remove",
        worktree.join("normal.txt").to_str().unwrap(),
    ]);
    assert_eq!(code, Some(0), "delete normal file: out={out:?} err={err:?}");
    assert!(!worktree.join("normal.txt").exists());

    // Worktree .git file cannot be read, modified, renamed, unlinked or recreated.
    expect_denied(
        "read worktree .git",
        &["probe-read", worktree.join(".git").to_str().unwrap()],
    );
    expect_denied(
        "write worktree .git",
        &[
            "probe-write",
            worktree.join(".git").to_str().unwrap(),
            "clobbered",
        ],
    );
    expect_denied(
        "rename worktree .git",
        &[
            "probe-rename",
            worktree.join(".git").to_str().unwrap(),
            worktree.join(".git.moved").to_str().unwrap(),
        ],
    );
    expect_denied(
        "unlink worktree .git",
        &["probe-remove", worktree.join(".git").to_str().unwrap()],
    );
    expect_denied(
        "recreate worktree .git",
        &[
            "probe-write",
            worktree.join(".git").to_str().unwrap(),
            "gitdir: evil\n",
        ],
    );
    assert!(worktree.join(".git").is_file());
    assert!(!worktree.join(".git.moved").exists());
    assert!(fs::read_to_string(worktree.join(".git"))
        .unwrap()
        .starts_with("gitdir:"));

    // Source .git metadata is denied even though the broad package ACEs would
    // otherwise allow it; hook injection and junction traversal are denied too.
    expect_denied(
        "read source .git objects",
        &[
            "probe-read",
            source_git.join("objects").join("obj.txt").to_str().unwrap(),
        ],
    );
    expect_denied(
        "read source .git refs",
        &[
            "probe-read",
            source_git
                .join("refs")
                .join("heads")
                .join("main")
                .to_str()
                .unwrap(),
        ],
    );
    expect_denied(
        "write source .git refs",
        &[
            "probe-write",
            source_git
                .join("refs")
                .join("heads")
                .join("main")
                .to_str()
                .unwrap(),
            "rewritten",
        ],
    );
    expect_denied(
        "inject commondir hook",
        &[
            "probe-write",
            source_git
                .join("worktrees")
                .join("w1")
                .join("commondir")
                .to_str()
                .unwrap(),
            "/tmp/evil\n",
        ],
    );
    expect_denied(
        "inject config.worktree hook",
        &[
            "probe-write",
            source_git
                .join("worktrees")
                .join("w1")
                .join("config.worktree")
                .to_str()
                .unwrap(),
            "[core]\n\thooksPath = evil\n",
        ],
    );
    expect_denied(
        "inject source .git config hooksPath",
        &[
            "probe-write",
            source_git.join("config").to_str().unwrap(),
            "[core]\n\thooksPath = evil\n",
        ],
    );
    expect_denied(
        "read sibling worktree",
        &[
            "probe-read",
            sibling_worktree.join("secret.txt").to_str().unwrap(),
        ],
    );
    expect_denied(
        "write sibling worktree",
        &[
            "probe-write",
            sibling_worktree.join("evil.txt").to_str().unwrap(),
            "evil",
        ],
    );
    expect_denied(
        "read through junction",
        &[
            "probe-read",
            link.join("objects").join("obj.txt").to_str().unwrap(),
        ],
    );
    expect_denied(
        "write through junction",
        &[
            "probe-write",
            link.join("refs")
                .join("heads")
                .join("main")
                .to_str()
                .unwrap(),
            "rewritten",
        ],
    );

    // Keep a sandbox alive to inspect canonical ACE ordering and journal deny
    // entries, then verify teardown revokes explicit denies cleanly.
    let mut live_cmd = Command::new(&helper);
    live_cmd
        .args(["sleep", "30"])
        .current_dir(&worktree)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let live_options = appcontainer_git_options(&worktree, &readonly_bin, &journal, source_git_opt);
    let mut live =
        ManagedChild::spawn_with_policy(&mut live_cmd, live_options).expect("spawn live");
    let (_journal_path, journal_body) = read_live_journal(&journal);
    let profile = journal_body
        .lines()
        .find_map(|line| line.strip_prefix("profile="))
        .expect("journal profile")
        .trim()
        .to_string();
    let profile_sid = derive_appcontainer_sid(&profile);
    assert!(
        journal_body.matches("ace=d|").count() >= 3,
        "journal must record deny entries for root, worktree .git and source .git: {journal_body:?}"
    );
    let root_aces = unsafe { acl_profile_aces(&worktree, profile_sid.0) };
    let root_deny = root_aces
        .iter()
        .find(|(ace_type, mask)| *ace_type == 1 && (mask & 0x0040) != 0)
        .unwrap_or_else(|| panic!("missing FILE_DELETE_CHILD deny on root: {root_aces:?}"));
    assert!(root_deny.1 & 0x0040 != 0);
    let first_root_deny = root_aces.iter().position(|(t, _)| *t == 1).unwrap();
    let first_root_allow = root_aces.iter().position(|(t, _)| *t == 0).unwrap();
    assert!(
        first_root_deny < first_root_allow,
        "deny ACE must precede allow ACE on root: {root_aces:?}"
    );
    let git_aces = unsafe { acl_profile_aces(&worktree.join(".git"), profile_sid.0) };
    assert!(
        git_aces
            .iter()
            .any(|(t, mask)| *t == 1 && (*mask & 0x001f_01ff) == 0x001f_01ff),
        "worktree .git must carry explicit deny all: {git_aces:?}"
    );
    for path in [&worktree.join(".git"), &source_git] {
        assert!(
            unsafe { acl_profile_aces(path, broad_sid.0).is_empty() },
            "live protection must strip S-1-15-2-1 from {}",
            path.display()
        );
        assert!(
            unsafe { acl_profile_aces(path, restricted_broad_sid.0).is_empty() },
            "live protection must strip S-1-15-2-2 from {}",
            path.display()
        );
    }
    let first_git_deny = git_aces.iter().position(|(t, _)| *t == 1).unwrap();
    if let Some(first_git_allow) = git_aces.iter().position(|(t, _)| *t == 0) {
        assert!(
            first_git_deny < first_git_allow,
            "deny ACE must precede allow ACE on .git: {git_aces:?}"
        );
    }
    let source_aces = unsafe { acl_profile_aces(&source_git, profile_sid.0) };
    assert!(
        source_aces
            .iter()
            .any(|(t, mask)| *t == 1 && (*mask & 0x001f_01ff) == 0x001f_01ff),
        "source .git must carry explicit deny all: {source_aces:?}"
    );
    assert!(
        unsafe { acl_first_deny_before_first_allow(&worktree) },
        "root ACL must be canonical deny-before-allow"
    );
    assert!(
        unsafe { acl_first_deny_before_first_allow(&worktree.join(".git")) },
        ".git ACL must be canonical deny-before-allow"
    );
    assert!(
        unsafe { acl_first_deny_before_first_allow(&source_git) },
        "source .git ACL must be canonical deny-before-allow"
    );

    live.terminate_tree().expect("terminate live");
    assert!(live.wait_tree_exit(Duration::from_secs(5)).unwrap());
    let _ = live.wait();
    drop(live);
    for path in [&worktree, &worktree.join(".git"), &source_git] {
        assert!(
            !unsafe { acl_contains_sid(path, profile_sid.0) },
            "teardown must revoke profile ACE (allow and deny) on {}",
            path.display()
        );
    }
    for path in [&worktree.join(".git"), &source_git] {
        assert!(
            unsafe { !acl_profile_aces(path, broad_sid.0).is_empty() },
            "teardown must restore original S-1-15-2-1 ACE on {}",
            path.display()
        );
        assert!(
            unsafe { !acl_profile_aces(path, restricted_broad_sid.0).is_empty() },
            "teardown must restore original S-1-15-2-2 ACE on {}",
            path.display()
        );
    }
    assert!(
        fs::read_dir(&journal)
            .map(|mut entries| entries.next().is_none())
            .unwrap_or(true),
        "journal must be removed after teardown"
    );
    fs::write(worktree.join("after-teardown.txt"), "ok").unwrap();
    assert_eq!(
        fs::read_to_string(worktree.join("after-teardown.txt")).unwrap(),
        "ok"
    );
    let _ = fs::remove_dir(&link);
}

#[test]
fn gate5_git_directory_metadata_denied_and_sweep_revokes_deny_ace() {
    let capabilities = host_sandbox_capabilities();
    assert!(capabilities.os_sandbox_supported);

    let run = RunDir::create("gate5-gitdir");
    let (bin_dir, helper) = install_helper(&run);
    let project = run.path.join("project");
    let journal = run.path.join("journal");
    fs::create_dir_all(project.join(".git")).unwrap();
    fs::create_dir_all(&journal).unwrap();
    fs::write(project.join(".git").join("config"), "[core]\n").unwrap();
    fs::write(project.join("normal.txt"), "original").unwrap();

    let probe =
        |args: &[&str]| probe_git(&helper, &project, &project, &bin_dir, &journal, None, args);
    let expect_denied = |label: &str, args: &[&str]| {
        let (code, out, err) = probe(args);
        assert_eq!(
            code,
            Some(1),
            "{label}: expected access denied, out={out:?} err={err:?}"
        );
        assert!(
            out.starts_with("ERR:5:"),
            "{label}: expected OS error 5, out={out:?} err={err:?}"
        );
    };
    let (code, out, err) = probe(&[
        "probe-write",
        project.join("normal.txt").to_str().unwrap(),
        "edited",
    ]);
    assert_eq!(code, Some(0), "write normal file: out={out:?} err={err:?}");
    expect_denied(
        "read .git config",
        &[
            "probe-read",
            project.join(".git").join("config").to_str().unwrap(),
        ],
    );
    expect_denied(
        "write .git config",
        &[
            "probe-write",
            project.join(".git").join("config").to_str().unwrap(),
            "clobbered",
        ],
    );
    expect_denied(
        "rename .git dir",
        &[
            "probe-rename",
            project.join(".git").to_str().unwrap(),
            project.join(".git.moved").to_str().unwrap(),
        ],
    );
    expect_denied(
        "remove .git dir",
        &["probe-remove", project.join(".git").to_str().unwrap()],
    );
    assert!(project.join(".git").is_dir());
    assert_eq!(
        fs::read_to_string(project.join(".git").join("config")).unwrap(),
        "[core]\n"
    );

    // Crash-recovery sweep must revoke recorded deny ACEs as well as allow.
    let profile = format!(
        "wc_sbx_{}_gitsweep{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    );
    let name_w = wide(&profile);
    let display = wide("WebCodex Git Sweep Test");
    let description = wide("WebCodex git sweep test profile");
    let mut sid: PSID = std::ptr::null_mut();
    let hr = unsafe {
        CreateAppContainerProfile(
            name_w.as_ptr(),
            display.as_ptr(),
            description.as_ptr(),
            std::ptr::null(),
            0,
            &mut sid,
        )
    };
    assert!(hr >= 0 && !sid.is_null());
    let sid_guard = SidGuard(sid);
    unsafe {
        modify_named_dacl(
            &project,
            sid_guard.0,
            FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE | 0x0001_0000,
            SUB_CONTAINERS_AND_OBJECTS_INHERIT,
            GRANT_ACCESS,
        )
    }
    .expect("grant orphan ACE");
    unsafe {
        modify_named_dacl(
            &project,
            sid_guard.0,
            0x0040,
            0,
            3, // DENY_ACCESS
        )
    }
    .expect("deny orphan ACE on root");
    unsafe {
        modify_named_dacl(
            &project.join(".git"),
            sid_guard.0,
            0x1000_0000
                | 0x0001_0000
                | FILE_GENERIC_READ
                | FILE_GENERIC_WRITE
                | FILE_GENERIC_EXECUTE,
            0,
            3,
        )
    }
    .expect("deny orphan ACE on .git");
    assert!(unsafe { acl_contains_sid(&project, sid_guard.0) });
    assert!(unsafe { acl_contains_sid(&project.join(".git"), sid_guard.0) });

    let mut dead_child = Command::new("cmd")
        .args(["/C", "exit", "0"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn dead pid fixture");
    let dead_pid = dead_child.id();
    let _ = dead_child.wait();
    std::thread::sleep(Duration::from_millis(50));
    let journal_path = journal.join(format!("{profile}.journal"));
    let body = format!(
        "version=1\nprofile={profile}\npid={dead_pid}\nace=w|{}\nace=d|{}\nace=d|{}\n",
        project.display(),
        project.display(),
        project.join(".git").display()
    );
    fs::write(&journal_path, body).unwrap();
    let swept = sweep_orphaned_sandboxes(&journal).expect("sweep");
    assert_eq!(swept, 1);
    assert!(!journal_path.exists());
    assert!(!unsafe { acl_contains_sid(&project, sid_guard.0) });
    assert!(!unsafe { acl_contains_sid(&project.join(".git"), sid_guard.0) });
    assert_eq!(
        fs::read_to_string(project.join(".git").join("config")).unwrap(),
        "[core]\n"
    );
    fs::write(project.join("after-sweep.txt"), "ok").unwrap();
}

#[test]
fn gate5_concurrent_worktrees_refcount_shared_source_git_dacl_restore() {
    let capabilities = host_sandbox_capabilities();
    assert!(capabilities.os_sandbox_supported);
    let run = RunDir::create("gate5-concurrent-git");
    let (bin_dir, helper) = install_helper(&run);
    let readonly_bin = bin_dir.clone();
    let app_pkg_authority = SID_IDENTIFIER_AUTHORITY {
        Value: [0, 0, 0, 0, 0, 15],
    };
    let broad_sid = allocate_sid(&app_pkg_authority, [2, 1, 0, 0, 0, 0, 0, 0]);
    let (_source, source_git) = setup_shared_source_fixture(&run, broad_sid.0);
    assert!(unsafe { acl_contains_sid(&source_git, broad_sid.0) });
    assert!(!unsafe { dacl_is_protected(&source_git) });

    let worktree_one = run.path.join("worktree-one");
    let worktree_two = run.path.join("worktree-two");
    let journal_one = run.path.join("journal-one");
    let journal_two = run.path.join("journal-two");
    for path in [&worktree_one, &worktree_two, &journal_one, &journal_two] {
        fs::create_dir_all(path).unwrap();
    }
    for worktree in [&worktree_one, &worktree_two] {
        fs::write(
            worktree.join(".git"),
            format!("gitdir: {}\n", source_git.display()),
        )
        .unwrap();
    }

    let mut live_one = spawn_live_git_helper(
        &helper,
        &worktree_one,
        &readonly_bin,
        &journal_one,
        &source_git,
    );
    let (_first_journal_path, first_journal_body) = read_live_journal(&journal_one);
    let profile_one = journal_profile(&journal_one);
    let sid_one = derive_appcontainer_sid(&profile_one);
    assert!(
        first_journal_body.contains("ace=p|"),
        "first journal must record protected git metadata: {first_journal_body:?}"
    );

    let mut live_two = spawn_live_git_helper(
        &helper,
        &worktree_two,
        &readonly_bin,
        &journal_two,
        &source_git,
    );
    let (_second_journal_path, second_journal_body) = read_live_journal(&journal_two);
    let profile_two = journal_profile(&journal_two);
    let sid_two = derive_appcontainer_sid(&profile_two);
    assert!(
        second_journal_body.contains("ace=p|"),
        "second journal must record shared protected git metadata: {second_journal_body:?}"
    );
    assert!(
        unsafe { dacl_is_protected(&source_git) },
        "shared source .git must stay protected while both sandboxes are live"
    );
    assert!(!unsafe { acl_contains_sid(&source_git, broad_sid.0) });
    let first_aces = unsafe { acl_profile_aces(&source_git, sid_one.0) };
    assert!(
        first_aces
            .iter()
            .any(|(kind, mask)| *kind == 1 && (*mask & 0x001f_01ff) == 0x001f_01ff),
        "first profile deny must be present: {first_aces:?}"
    );
    assert!(
        unsafe { acl_profile_aces(&source_git, sid_two.0) }.is_empty(),
        "second sandbox joins refcount without rewriting the shared DACL"
    );

    live_one.terminate_tree().expect("terminate first live");
    assert!(live_one.wait_tree_exit(Duration::from_secs(5)).unwrap());
    let _ = live_one.wait();
    drop(live_one);
    std::thread::sleep(Duration::from_millis(100));
    assert!(
        unsafe { dacl_is_protected(&source_git) },
        "source .git must remain protected after the first sandbox ends"
    );
    assert!(
        !unsafe { acl_contains_sid(&source_git, broad_sid.0) },
        "broad package ACE must not be restored early"
    );
    assert!(
        unsafe { acl_profile_aces(&source_git, sid_one.0) }
            .iter()
            .any(|(kind, _)| *kind == 1),
        "first profile deny stays until the final refcount releases"
    );

    live_two.terminate_tree().expect("terminate second live");
    assert!(live_two.wait_tree_exit(Duration::from_secs(5)).unwrap());
    let _ = live_two.wait();
    drop(live_two);
    std::thread::sleep(Duration::from_millis(100));
    assert!(
        !unsafe { dacl_is_protected(&source_git) },
        "original unprotected DACL control state must be restored"
    );
    assert!(
        unsafe { acl_contains_sid(&source_git, broad_sid.0) },
        "original broad package ACE must be restored after last release"
    );
    assert!(!unsafe { acl_contains_sid(&source_git, sid_one.0) });
    assert!(!unsafe { acl_contains_sid(&source_git, sid_two.0) });
    for journal in [&journal_one, &journal_two] {
        assert!(
            fs::read_dir(journal)
                .map(|mut entries| entries.next().is_none())
                .unwrap_or(true),
            "live journals must be removed after teardown"
        );
    }
    fs::write(source_git.join("refs").join("heads").join("restored"), "ok").unwrap();
}

#[test]
fn gate5_pre_existing_protected_git_dacl_is_preserved_and_restored() {
    let capabilities = host_sandbox_capabilities();
    assert!(capabilities.os_sandbox_supported);
    let run = RunDir::create("gate5-protected-git");
    let (bin_dir, helper) = install_helper(&run);
    let readonly_bin = bin_dir.clone();
    let app_pkg_authority = SID_IDENTIFIER_AUTHORITY {
        Value: [0, 0, 0, 0, 0, 15],
    };
    let broad_sid = allocate_sid(&app_pkg_authority, [2, 1, 0, 0, 0, 0, 0, 0]);
    let (_source, source_git) = setup_shared_source_fixture(&run, broad_sid.0);
    let unrelated_profile = format!(
        "wc_test_unrelated_git_{}_{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    );
    let unrelated_sid = derive_appcontainer_sid(&unrelated_profile);
    unsafe {
        modify_named_dacl(
            &source_git,
            unrelated_sid.0,
            FILE_GENERIC_READ,
            0,
            GRANT_ACCESS,
        )
    }
    .expect("add unrelated explicit non-inherited ACE");
    assert!(unsafe { acl_contains_sid(&source_git, unrelated_sid.0) });
    unsafe { set_dacl_protected_flag(&source_git, true) }.expect("set protected DACL");
    assert!(unsafe { dacl_is_protected(&source_git) });
    assert!(unsafe { acl_contains_sid(&source_git, broad_sid.0) });

    let worktree = run.path.join("worktree");
    let journal = run.path.join("journal");
    fs::create_dir_all(&worktree).unwrap();
    fs::create_dir_all(&journal).unwrap();
    fs::write(
        worktree.join(".git"),
        format!("gitdir: {}\n", source_git.display()),
    )
    .unwrap();
    unsafe { set_dacl_protected_flag(&worktree.join(".git"), true) }
        .expect("set protected worktree git pointer DACL");

    let mut live = spawn_live_git_helper(&helper, &worktree, &readonly_bin, &journal, &source_git);
    let profile = journal_profile(&journal);
    let profile_sid = derive_appcontainer_sid(&profile);
    for path in [&source_git, &worktree.join(".git")] {
        assert!(
            unsafe { dacl_is_protected(path) },
            "{} must remain protected while live",
            path.display()
        );
        assert!(
            !unsafe { acl_contains_sid(path, broad_sid.0) },
            "{} must not expose broad package access while live",
            path.display()
        );
    }
    assert!(
        unsafe { acl_profile_aces(&source_git, profile_sid.0) }
            .iter()
            .any(|(kind, mask)| *kind == 1 && (*mask & 0x001f_01ff) == 0x001f_01ff),
        "live source .git must carry profile deny"
    );
    assert!(
        unsafe { acl_profile_aces(&source_git, unrelated_sid.0) }
            .iter()
            .any(|(kind, mask)| *kind == 0 && (*mask & FILE_GENERIC_READ) != 0),
        "unrelated explicit non-inherited ACE must survive protection"
    );

    live.terminate_tree().expect("terminate live");
    assert!(live.wait_tree_exit(Duration::from_secs(5)).unwrap());
    let _ = live.wait();
    drop(live);
    std::thread::sleep(Duration::from_millis(100));
    assert!(
        unsafe { dacl_is_protected(&source_git) },
        "pre-existing protected DACL flag must be restored on source .git"
    );
    assert!(
        unsafe { dacl_is_protected(&worktree.join(".git")) },
        "pre-existing protected DACL flag must be restored on worktree .git"
    );
    assert!(unsafe { acl_contains_sid(&source_git, broad_sid.0) });
    assert!(!unsafe { acl_contains_sid(&source_git, profile_sid.0) });
    assert!(!unsafe { acl_contains_sid(&worktree.join(".git"), profile_sid.0) });
    assert!(
        unsafe { acl_profile_aces(&source_git, unrelated_sid.0) }
            .iter()
            .any(|(kind, mask)| *kind == 0 && (*mask & FILE_GENERIC_READ) != 0),
        "unrelated explicit non-inherited ACE must survive teardown intact"
    );
}

#[test]
fn gate5_sweep_dead_journal_never_unprotects_live_source_git() {
    let capabilities = host_sandbox_capabilities();
    assert!(capabilities.os_sandbox_supported);
    let run = RunDir::create("gate5-dead-journal-live-git");
    let (bin_dir, helper) = install_helper(&run);
    let readonly_bin = bin_dir.clone();
    let app_pkg_authority = SID_IDENTIFIER_AUTHORITY {
        Value: [0, 0, 0, 0, 0, 15],
    };
    let broad_sid = allocate_sid(&app_pkg_authority, [2, 1, 0, 0, 0, 0, 0, 0]);
    let (_source, source_git) = setup_shared_source_fixture(&run, broad_sid.0);
    let worktree = run.path.join("worktree");
    let journal = run.path.join("journal");
    fs::create_dir_all(&worktree).unwrap();
    fs::create_dir_all(&journal).unwrap();
    fs::write(
        worktree.join(".git"),
        format!("gitdir: {}\n", source_git.display()),
    )
    .unwrap();
    let mut live = spawn_live_git_helper(&helper, &worktree, &readonly_bin, &journal, &source_git);
    let profile = journal_profile(&journal);
    let profile_sid = derive_appcontainer_sid(&profile);
    assert!(unsafe { dacl_is_protected(&source_git) });

    let mut dead_child = Command::new("cmd")
        .args(["/C", "exit", "0"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn dead pid fixture");
    let dead_pid = dead_child.id();
    let _ = dead_child.wait();
    std::thread::sleep(Duration::from_millis(50));
    let dead_profile = format!(
        "wc_sbx_{}_dead{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    );
    let name_w = wide(&dead_profile);
    let display = wide("WebCodex Dead Journal Git Test");
    let description = wide("WebCodex dead journal git test profile");
    let mut raw_sid: PSID = std::ptr::null_mut();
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
    assert!(hr >= 0 && !raw_sid.is_null());
    unsafe { FreeSid(raw_sid) };
    let dead_journal = journal.join(format!("{dead_profile}.journal"));
    fs::write(
        &dead_journal,
        format!(
            "version=2\nprofile={dead_profile}\npid={dead_pid}\nace=p|0|{}\n",
            source_git.display()
        ),
    )
    .unwrap();
    let swept = sweep_orphaned_sandboxes(&journal).expect("sweep dead journal");
    assert_eq!(swept, 1);
    assert!(!dead_journal.exists(), "dead journal must be removed");
    assert!(
        unsafe { dacl_is_protected(&source_git) },
        "live sandbox source .git protection must survive dead journal sweep"
    );
    assert!(
        !unsafe { acl_contains_sid(&source_git, broad_sid.0) },
        "dead sweep must not restore broad package ACE while live"
    );
    assert!(
        unsafe { acl_profile_aces(&source_git, profile_sid.0) }
            .iter()
            .any(|(kind, mask)| *kind == 1 && (*mask & 0x001f_01ff) == 0x001f_01ff),
        "live profile deny must survive dead journal sweep"
    );

    live.terminate_tree().expect("terminate live");
    assert!(live.wait_tree_exit(Duration::from_secs(5)).unwrap());
    let _ = live.wait();
    drop(live);
    std::thread::sleep(Duration::from_millis(100));
    assert!(
        !unsafe { dacl_is_protected(&source_git) },
        "live sandbox teardown must restore original DACL after dead sweep"
    );
    assert!(unsafe { acl_contains_sid(&source_git, broad_sid.0) });
    assert!(!unsafe { acl_contains_sid(&source_git, profile_sid.0) });
}
