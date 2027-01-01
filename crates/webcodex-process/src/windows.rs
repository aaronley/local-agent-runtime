//! Windows Job Object backend for [`ManagedChild`].
//!
//! A [`ManagedChild`] owns a private Job Object configured with
//! `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`. The direct child is spawned
//! suspended, assigned to the job, and only then resumed — so it can never run
//! user code (or spawn descendants) outside the job. Terminating the tree is
//! `TerminateJobObject`; dropping the last job handle fires the kill-on-close
//! semantics as a fail-safe.

use std::io;
use std::mem::size_of;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::os::windows::process::CommandExt;
use std::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command, ExitStatus};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    HANDLE, INVALID_HANDLE_VALUE, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Thread32First, Thread32Next, TH32CS_SNAPTHREAD, THREADENTRY32,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectBasicAccountingInformation,
    JobObjectBasicUIRestrictions, JobObjectCpuRateControlInformation,
    JobObjectExtendedLimitInformation, QueryInformationJobObject, SetInformationJobObject,
    TerminateJobObject, JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, JOBOBJECT_BASIC_UI_RESTRICTIONS,
    JOBOBJECT_CPU_RATE_CONTROL_INFORMATION, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_CPU_RATE_CONTROL_ENABLE, JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP,
    JOB_OBJECT_LIMIT_ACTIVE_PROCESS, JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION,
    JOB_OBJECT_LIMIT_JOB_MEMORY, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOB_OBJECT_LIMIT_PROCESS_MEMORY, JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK,
    JOB_OBJECT_UILIMIT_DESKTOP, JOB_OBJECT_UILIMIT_DISPLAYSETTINGS, JOB_OBJECT_UILIMIT_EXITWINDOWS,
    JOB_OBJECT_UILIMIT_GLOBALATOMS, JOB_OBJECT_UILIMIT_HANDLES, JOB_OBJECT_UILIMIT_READCLIPBOARD,
    JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS, JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
};
use windows_sys::Win32::System::Threading::{
    GetProcessId, OpenThread, ResumeThread, WaitForSingleObject, CREATE_SUSPENDED,
    THREAD_SUSPEND_RESUME,
};

use crate::windows_sandbox::{self, RawProcess, SandboxTeardown};
use crate::{
    GracefulTermination, ProcessResourceLimits, ProcessSandboxCapabilities,
    ProcessSandboxEnforcementLevel, ProcessSandboxMode, SpawnOptions,
};

/// `Thread32Next` reports this when enumeration reaches the end of the table.
const ERROR_NO_MORE_FILES: u32 = 18;
/// Poll interval used by `wait_tree_exit`.
const TREE_POLL: Duration = Duration::from_millis(20);

// Cover a full Runner inventory burst (JOB_INVENTORY_MAX_ACTIVE_JOBS)
// even when CreateProcess is slow. Probes and scripts share this process-wide
// budget. Excess requests fail before creation, without a second Job queue.
// Running trees no longer occupy a slot.
const MAX_SUSPENDED_SPAWNS: usize = 64;
type SpawnSlot = Mutex<Option<OwnedHandle>>;
static SPAWN_SLOTS: [SpawnSlot; MAX_SUSPENDED_SPAWNS] =
    [const { Mutex::new(None) }; MAX_SUSPENDED_SPAWNS];

fn reserve_spawn(slots: &[SpawnSlot]) -> io::Result<MutexGuard<'_, Option<OwnedHandle>>> {
    for slot in slots {
        // A panic during startup may have left an untracked child. Keep
        // poisoned slots unavailable just like busy ones.
        let Ok(mut pending) = slot.try_lock() else {
            continue;
        };
        if let Some(process) = pending.as_ref() {
            // An earlier cleanup could not confirm exit. Only the original
            // process handle can release this slot, never a recycled PID.
            if !matches!(process_exited(process, 0), Ok(true)) {
                continue;
            }
            *pending = None;
        }
        return Ok(pending);
    }
    Err(io::Error::new(
        io::ErrorKind::WouldBlock,
        "Windows managed process startup capacity exhausted",
    ))
}

fn process_exited(process: &OwnedHandle, timeout_ms: u32) -> io::Result<bool> {
    // SAFETY: the owned process handle remains open throughout this wait.
    match unsafe { WaitForSingleObject(process.as_raw_handle(), timeout_ms) } {
        WAIT_OBJECT_0 => Ok(true),
        WAIT_TIMEOUT => Ok(false),
        WAIT_FAILED => Err(win_error("WaitForSingleObject")),
        status => Err(io::Error::other(format!(
            "unexpected process wait status {status}"
        ))),
    }
}

/// Read-only snapshot of a job's configured limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct JobLimitSnapshot {
    pub limit_flags: u32,
    pub active_process_limit: u32,
    pub process_memory_limit: usize,
    pub job_memory_limit: usize,
    pub ui_restrictions: u32,
    pub cpu_rate_control_flags: u32,
    pub cpu_rate: u32,
}

/// A private Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` set.
pub(crate) struct JobObject(OwnedHandle);

impl JobObject {
    pub(crate) fn create() -> io::Result<Self> {
        // SAFETY: unnamed job with default security — both parameters are NULL.
        // The returned handle is checked and then owned by `OwnedHandle`.
        let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if job.is_null() {
            return Err(win_error("CreateJobObjectW"));
        }
        // SAFETY: the non-null handle was returned by CreateJobObjectW and is
        // transferred exactly once to the standard library RAII wrapper.
        let job = unsafe { OwnedHandle::from_raw_handle(job as RawHandle) };
        Ok(Self(job))
    }

    pub(crate) fn raw(&self) -> HANDLE {
        self.0.as_raw_handle() as HANDLE
    }

    /// Configure the job so the kernel terminates every contained process when
    /// the last job handle is closed, and apply optional resource limits.
    #[cfg(test)]
    fn set_limits(&self, silent_child_breakaway: bool) -> io::Result<()> {
        self.set_limits_with(silent_child_breakaway, None)
    }

    pub(crate) fn set_limits_with(
        &self,
        silent_child_breakaway: bool,
        limits: Option<&ProcessResourceLimits>,
    ) -> io::Result<()> {
        let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if silent_child_breakaway {
            info.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK;
        }
        if let Some(limits) = limits {
            if let Some(active) = limits.active_process_limit.filter(|value| *value > 0) {
                info.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
                info.BasicLimitInformation.ActiveProcessLimit = active;
            }
            if let Some(bytes) = limits.process_memory_bytes.filter(|value| *value > 0) {
                info.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_PROCESS_MEMORY;
                info.ProcessMemoryLimit = usize::try_from(bytes).unwrap_or(usize::MAX);
            }
            if let Some(bytes) = limits.job_memory_bytes.filter(|value| *value > 0) {
                info.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_JOB_MEMORY;
                info.JobMemoryLimit = usize::try_from(bytes).unwrap_or(usize::MAX);
            }
            // Unhandled-exception termination guarantees a stalled crash does
            // not linger inside the tree.
            info.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
        }
        // SAFETY: `info` is a valid, initialized
        // `JOBOBJECT_EXTENDED_LIMIT_INFORMATION` of exactly the size this info
        // class expects, and the job handle is valid for the call.
        let ok = unsafe {
            SetInformationJobObject(
                self.raw(),
                JobObjectExtendedLimitInformation,
                &info as *const _ as *const core::ffi::c_void,
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        };
        if ok == 0 {
            return Err(win_error("SetInformationJobObject"));
        }

        if limits.is_some_and(|limits| limits.restrict_ui) {
            let mut ui = JOBOBJECT_BASIC_UI_RESTRICTIONS {
                UIRestrictionsClass: JOB_OBJECT_UILIMIT_DESKTOP
                    | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
                    | JOB_OBJECT_UILIMIT_EXITWINDOWS
                    | JOB_OBJECT_UILIMIT_GLOBALATOMS
                    | JOB_OBJECT_UILIMIT_HANDLES
                    | JOB_OBJECT_UILIMIT_READCLIPBOARD
                    | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
                    | JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
            };
            // SAFETY: valid struct and live job handle.
            let ok = unsafe {
                SetInformationJobObject(
                    self.raw(),
                    JobObjectBasicUIRestrictions,
                    &mut ui as *mut _ as *const core::ffi::c_void,
                    size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as u32,
                )
            };
            if ok == 0 {
                return Err(win_error("SetInformationJobObject(UI restrictions)"));
            }
        }

        if let Some(percent) = limits
            .and_then(|limits| limits.cpu_rate_percent)
            .filter(|percent| (1..=100).contains(percent))
        {
            let mut cpu = JOBOBJECT_CPU_RATE_CONTROL_INFORMATION::default();
            cpu.ControlFlags =
                JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP;
            cpu.Anonymous.CpuRate = percent * 100;
            // SAFETY: valid struct and live job handle.
            let ok = unsafe {
                SetInformationJobObject(
                    self.raw(),
                    JobObjectCpuRateControlInformation,
                    &cpu as *const _ as *const core::ffi::c_void,
                    size_of::<JOBOBJECT_CPU_RATE_CONTROL_INFORMATION>() as u32,
                )
            };
            if ok == 0 {
                return Err(win_error("SetInformationJobObject(CPU rate)"));
            }
        }
        Ok(())
    }

    /// Assign an already-created process to this job.
    pub(crate) fn assign(&self, process_handle: HANDLE) -> io::Result<()> {
        // SAFETY: both handles are valid open kernel handles for the duration
        // of the call.
        let ok = unsafe { AssignProcessToJobObject(self.raw(), process_handle) };
        if ok == 0 {
            return Err(win_error("AssignProcessToJobObject"));
        }
        Ok(())
    }

    /// Terminate every process currently in the job.
    pub(crate) fn terminate(&self, exit_code: u32) -> io::Result<()> {
        // SAFETY: the job handle is valid for the duration of the call.
        let ok = unsafe { TerminateJobObject(self.raw(), exit_code) };
        if ok == 0 {
            return Err(win_error("TerminateJobObject"));
        }
        Ok(())
    }

    /// Number of processes currently active in the job.
    fn active_processes(&self) -> io::Result<u32> {
        let mut info = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
        // SAFETY: `info` is a valid, zero-initialized buffer of the size
        // `JobObjectBasicAccountingInformation` expects; the job handle is
        // valid; the return-length pointer may be NULL.
        let ok = unsafe {
            QueryInformationJobObject(
                self.raw(),
                JobObjectBasicAccountingInformation,
                &mut info as *mut _ as *mut core::ffi::c_void,
                size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(win_error("QueryInformationJobObject"));
        }
        Ok(info.ActiveProcesses)
    }

    fn snapshot(&self) -> io::Result<JobLimitSnapshot> {
        let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        // SAFETY: valid output struct of the exact size for this class.
        let ok = unsafe {
            QueryInformationJobObject(
                self.raw(),
                JobObjectExtendedLimitInformation,
                &mut info as *mut _ as *mut core::ffi::c_void,
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(win_error("QueryInformationJobObject(extended)"));
        }
        let mut ui = JOBOBJECT_BASIC_UI_RESTRICTIONS::default();
        let ui_ok = unsafe {
            QueryInformationJobObject(
                self.raw(),
                JobObjectBasicUIRestrictions,
                &mut ui as *mut _ as *mut core::ffi::c_void,
                size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as u32,
                std::ptr::null_mut(),
            )
        };
        if ui_ok == 0 {
            return Err(win_error("QueryInformationJobObject(UI)"));
        }
        let mut cpu = JOBOBJECT_CPU_RATE_CONTROL_INFORMATION::default();
        let cpu_ok = unsafe {
            QueryInformationJobObject(
                self.raw(),
                JobObjectCpuRateControlInformation,
                &mut cpu as *mut _ as *mut core::ffi::c_void,
                size_of::<JOBOBJECT_CPU_RATE_CONTROL_INFORMATION>() as u32,
                std::ptr::null_mut(),
            )
        };
        if cpu_ok == 0 {
            return Err(win_error("QueryInformationJobObject(CPU rate)"));
        }
        Ok(JobLimitSnapshot {
            limit_flags: info.BasicLimitInformation.LimitFlags,
            active_process_limit: info.BasicLimitInformation.ActiveProcessLimit,
            process_memory_limit: info.ProcessMemoryLimit,
            job_memory_limit: info.JobMemoryLimit,
            ui_restrictions: ui.UIRestrictionsClass,
            cpu_rate_control_flags: cpu.ControlFlags,
            cpu_rate: unsafe { cpu.Anonymous.CpuRate },
        })
    }
}

enum ManagedInner {
    Std(Child),
    Raw(RawProcess),
}

/// A managed child process plus its entire descendant tree.
///
/// The explicit `Drop` implementation terminates the owned tree, tears down
/// any ephemeral sandbox (ACLs/profile/journal), and closes `job` before the
/// remaining child handles are released, firing
/// `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` while the direct child handle is still
/// valid.
pub struct ManagedChild {
    job: Option<JobObject>,
    inner: ManagedInner,
    enforcement: ProcessSandboxEnforcementLevel,
    sandbox: Option<SandboxTeardown>,
}

impl std::fmt::Debug for ManagedChild {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // `std::process::Child` has no `Debug`; print identity only.
        f.debug_struct("ManagedChild")
            .field("id", &self.id())
            .field("enforcement", &self.enforcement)
            .finish()
    }
}

impl ManagedChild {
    /// Spawn `command` inside a private Job Object tree.
    ///
    /// # Creation flags
    ///
    /// [`ManagedChild::spawn`] owns the setting of the Windows process
    /// creation flags. `std::os::windows::process::CommandExt::creation_flags`
    /// has no stable read-back API, so any flags the caller may have configured
    /// on `command` are replaced by `CREATE_SUSPENDED` plus the flags in
    /// [`SpawnOptions::windows_creation_flags`]. Pass extra flags through
    /// [`SpawnOptions`] instead of setting them on the [`Command`].
    pub fn spawn(command: &mut Command) -> io::Result<Self> {
        Self::spawn_with_options(command, SpawnOptions::default())
    }

    /// Like [`ManagedChild::spawn`], but with extra [`SpawnOptions`].
    ///
    /// Returns [`io::ErrorKind::WouldBlock`] before creating a process if all
    /// startup slots are busy or awaiting confirmation of failed child exit.
    pub fn spawn_with_options(command: &mut Command, options: SpawnOptions) -> io::Result<Self> {
        Self::spawn_with_policy(command, options)
    }

    /// Spawn `command` with a complete resource-limit and sandbox policy.
    pub fn spawn_with_policy(command: &mut Command, options: SpawnOptions) -> io::Result<Self> {
        let limits = options.resource_limits.clone();
        let sandbox = options.sandbox.clone();
        if let Some(spec) = sandbox.as_ref() {
            if spec.require_os_sandbox && spec.mode != ProcessSandboxMode::OsSandbox {
                return Err(os_sandbox_unavailable(
                    "require_os_sandbox is set but sandbox mode is not os_sandbox",
                ));
            }
        }

        match sandbox.as_ref().map(|spec| spec.mode) {
            Some(ProcessSandboxMode::OsSandbox) => {
                let spec = sandbox.as_ref().expect("sandbox mode implies spec");
                match windows_sandbox::spawn_appcontainer(command, &options, spec) {
                    Ok((raw, teardown)) => {
                        return Ok(Self::from_raw(raw, teardown));
                    }
                    Err(error) => {
                        if spec.require_os_sandbox {
                            return Err(os_sandbox_unavailable(&error.to_string()));
                        }
                        // Best effort fallback: low-integrity restricted token,
                        // then plain job-limited spawn, reported honestly.
                        match windows_sandbox::spawn_restricted_token(command, &options) {
                            Ok(raw) => {
                                return Ok(Self::from_raw(
                                    raw,
                                    SandboxTeardown::restricted_token(),
                                ));
                            }
                            Err(_) => {}
                        }
                    }
                }
            }
            Some(ProcessSandboxMode::RestrictedToken) => {
                match windows_sandbox::spawn_restricted_token(command, &options) {
                    Ok(raw) => {
                        return Ok(Self::from_raw(raw, SandboxTeardown::restricted_token()));
                    }
                    Err(error) => {
                        // Never silently downgrade an explicit RestrictedToken
                        // request to ResourceLimitsOnly; fail closed.
                        return Err(os_sandbox_unavailable(&format!(
                            "restricted token spawn failed: {error}"
                        )));
                    }
                }
            }
            _ => {}
        }

        Self::spawn_standard_with_limits(command, options, limits.as_ref())
    }

    fn spawn_standard_with_limits(
        command: &mut Command,
        options: SpawnOptions,
        limits: Option<&ProcessResourceLimits>,
    ) -> io::Result<Self> {
        crate::strip_isolated_env_marker(command);
        let mut slot = reserve_spawn(&SPAWN_SLOTS)?;
        // AppExecLink activation can return a proxy inside the job while the
        // actual program and descendants run outside it. Reject before spawn.
        crate::program::reject_command_app_execution_alias(command)?;
        let job = JobObject::create()?;
        job.set_limits_with(options.windows_silent_child_breakaway, limits)?;

        command.creation_flags(CREATE_SUSPENDED | options.windows_creation_flags);
        let spawn_result = command.spawn();
        // Do not leave CREATE_SUSPENDED on the reusable Command.
        command.creation_flags(options.windows_creation_flags);

        let child = spawn_result?;
        let process_handle = child.as_raw_handle() as HANDLE;
        if let Err(error) = job
            .assign(process_handle)
            .and_then(|()| resume_process_threads(process_handle))
        {
            return Err(cleanup_failed_spawn(child, job, error, &mut slot));
        }

        let enforcement = if limits.is_some_and(|limits| !limits.is_empty()) {
            ProcessSandboxEnforcementLevel::ResourceLimitsOnly
        } else {
            ProcessSandboxEnforcementLevel::None
        };
        Ok(Self {
            job: Some(job),
            inner: ManagedInner::Std(child),
            enforcement,
            sandbox: None,
        })
    }

    fn from_raw(mut raw: RawProcess, teardown: SandboxTeardown) -> Self {
        let enforcement = teardown.level;
        let job = raw.job.take();
        Self {
            job,
            inner: ManagedInner::Raw(raw),
            enforcement,
            sandbox: Some(teardown),
        }
    }

    /// Enforcement level actually achieved for this child. Never overstates
    /// kernel isolation.
    pub fn enforcement_level(&self) -> ProcessSandboxEnforcementLevel {
        self.enforcement
    }

    /// Read back the configured job limits (Windows only; tests and
    /// diagnostics).
    pub fn job_limit_snapshot(&self) -> io::Result<JobLimitSnapshot> {
        match &self.job {
            Some(job) => job.snapshot(),
            None => Ok(JobLimitSnapshot::default()),
        }
    }

    /// PID of the direct child.
    pub fn id(&self) -> u32 {
        match &self.inner {
            ManagedInner::Std(child) => child.id(),
            ManagedInner::Raw(raw) => raw.pid,
        }
    }

    /// Borrow the underlying [`Child`] for an ordinary (non-OS-sandbox) spawn.
    ///
    /// Panics if this child was spawned with an OS sandbox backend, which has
    /// no `std::process::Child`. Use [`ManagedChild::take_stdin`],
    /// [`ManagedChild::take_stdout`] and [`ManagedChild::take_stderr`] instead.
    pub fn child(&self) -> &Child {
        match &self.inner {
            ManagedInner::Std(child) => child,
            ManagedInner::Raw(_) => {
                panic!("os_sandbox child has no std::process::Child; use pipe accessors")
            }
        }
    }

    /// Mutably borrow the underlying [`Child`] for an ordinary spawn.
    pub fn child_mut(&mut self) -> &mut Child {
        match &mut self.inner {
            ManagedInner::Std(child) => child,
            ManagedInner::Raw(_) => {
                panic!("os_sandbox child has no std::process::Child; use pipe accessors")
            }
        }
    }

    pub fn take_stdin(&mut self) -> Option<ChildStdin> {
        match &mut self.inner {
            ManagedInner::Std(child) => child.stdin.take(),
            ManagedInner::Raw(raw) => raw.stdin.take(),
        }
    }

    pub fn take_stdout(&mut self) -> Option<ChildStdout> {
        match &mut self.inner {
            ManagedInner::Std(child) => child.stdout.take(),
            ManagedInner::Raw(raw) => raw.stdout.take(),
        }
    }

    pub fn take_stderr(&mut self) -> Option<ChildStderr> {
        match &mut self.inner {
            ManagedInner::Std(child) => child.stderr.take(),
            ManagedInner::Raw(raw) => raw.stderr.take(),
        }
    }

    /// Wait only for the direct child.
    ///
    /// This must not be read as "the tree has exited": grandchildren owned by
    /// the job may still be running. To wait for the whole tree, use
    /// [`ManagedChild::wait_tree_exit`].
    pub fn wait(&mut self) -> io::Result<ExitStatus> {
        match &mut self.inner {
            ManagedInner::Std(child) => child.wait(),
            ManagedInner::Raw(raw) => raw.wait(),
        }
    }

    /// Non-blocking check for the direct child.
    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        match &mut self.inner {
            ManagedInner::Std(child) => child.try_wait(),
            ManagedInner::Raw(raw) => raw.try_wait(),
        }
    }

    /// Forcefully terminate the entire owned process tree.
    ///
    /// `TerminateJobObject` kills every process in the job, including the
    /// direct child and all descendants. An already-empty tree is treated as
    /// idempotent success.
    pub fn terminate_tree(&mut self) -> io::Result<()> {
        let Some(job) = &self.job else {
            return Ok(());
        };
        match job.terminate(1) {
            Ok(()) => Ok(()),
            Err(error) => {
                // The job may already be empty (e.g. everything exited on its
                // own); treat that as success.
                match job.active_processes() {
                    Ok(0) => Ok(()),
                    Ok(_) | Err(_) => Err(error),
                }
            }
        }
    }

    /// Graceful tree termination is not available through Job Objects.
    ///
    /// Returns `Unsupported` without killing anything; callers may escalate
    /// explicitly with `terminate_tree`.
    pub fn request_terminate_tree(&mut self) -> io::Result<GracefulTermination> {
        Ok(GracefulTermination::Unsupported)
    }

    /// Wait until the job contains no live processes.
    ///
    /// Returns `Ok(true)` once `ActiveProcesses` reaches zero, `Ok(false)` if
    /// `timeout` elapses first. Accounting is not a synchronous proof that
    /// retained native process handles are signaled or that pipes reached EOF.
    /// Observe the direct child separately via `wait` / `try_wait`. Callers
    /// needing native descendant-exit confirmation must retain their own
    /// process handles. Polls with a short bounded interval.
    pub fn wait_tree_exit(&self, timeout: Duration) -> io::Result<bool> {
        let deadline = Instant::now().checked_add(timeout).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "tree wait timeout is too large",
            )
        })?;
        loop {
            match self.tree_is_empty() {
                Ok(true) => return Ok(true),
                Ok(false) => {}
                Err(error) => return Err(error),
            }
            if Instant::now() >= deadline {
                return Ok(false);
            }
            std::thread::sleep(TREE_POLL);
        }
    }

    /// Non-blocking check whether the owned process tree has fully exited.
    ///
    /// This is the non-blocking counterpart of [`ManagedChild::wait_tree_exit`]:
    /// `Ok(true)` means the job currently contains zero active processes,
    /// `Ok(false)` means at least one member is still running.
    pub fn try_tree_exit(&self) -> io::Result<bool> {
        self.tree_is_empty()
    }

    fn tree_is_empty(&self) -> io::Result<bool> {
        match &self.job {
            Some(job) => Ok(job.active_processes()? == 0),
            None => Ok(true),
        }
    }
}

impl Drop for ManagedChild {
    fn drop(&mut self) {
        // Terminate the owned tree first, then wait briefly so sandbox ACL
        // revocation never races a live child. Never blocks indefinitely.
        if let Some(job) = &self.job {
            let _ = job.terminate(1);
            let deadline = Instant::now() + Duration::from_millis(500);
            while Instant::now() < deadline {
                match job.active_processes() {
                    Ok(0) => break,
                    _ => std::thread::sleep(Duration::from_millis(10)),
                }
            }
        }
        if let Some(mut teardown) = self.sandbox.take() {
            teardown.cleanup();
        }
        // Close the job handle: with KILL_ON_JOB_CLOSE set, the kernel
        // terminates every process in the job. Dropping the inner handles then
        // releases the remaining process and pipe handles; Windows has no
        // Unix-style zombie reaping requirement. This path never waits or runs
        // a command.
        self.job.take();
    }
}

/// Keep unconfirmed failures charged against startup capacity, without
/// retaining any pipe ends or leaving a worker polling indefinitely.
fn cleanup_failed_spawn(
    mut child: Child,
    job: JobObject,
    error: io::Error,
    slot: &mut Option<OwnedHandle>,
) -> io::Error {
    let tree_error = job.terminate(1).err();
    let kill_error = child.kill().err();
    drop(job); // Trigger kill-on-close before waiting, even if termination failed.
    let process = OwnedHandle::from(child);
    let wait_error = match process_exited(&process, 5_000) {
        Ok(true) => return error,
        Ok(false) => io::Error::new(io::ErrorKind::TimedOut, "child exit unconfirmed after 5s"),
        Err(e) => e,
    };
    *slot = Some(process);
    let mut message = format!("{error}; failed spawn cleanup: {wait_error}");
    if let Some(e) = tree_error {
        message.push_str(&format!("; {e}"));
    }
    if let Some(e) = kill_error {
        message.push_str(&format!("; child kill: {e}"));
    }
    io::Error::new(error.kind(), message)
}

fn os_sandbox_unavailable(detail: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        format!("os_sandbox_unavailable: {detail}"),
    )
}

/// Locate the initial thread via Toolhelp because stable Rust does not
/// expose the primary thread handle on Child.
fn resume_process_threads(process_handle: HANDLE) -> io::Result<()> {
    // SAFETY: `process_handle` is a valid open process handle owned by the
    // caller's Child, alive for the duration of the call.
    let pid = unsafe { GetProcessId(process_handle) };
    if pid == 0 {
        return Err(win_error("GetProcessId"));
    }

    // Toolhelp walks the entire system thread table. Keep just one snapshot
    // and enumeration in flight per host process. Waiting callers already
    // own a bounded startup slot and an assigned kill-on-close Job Object.
    // Never hold this lock across CreateProcess, cleanup or child execution.
    static ENUMERATION: Mutex<()> = Mutex::new(());
    let _enumeration = ENUMERATION
        .lock()
        .map_err(|_| io::Error::other("Windows thread enumeration lock poisoned"))?;

    // SAFETY: a thread snapshot is a read-only enumeration of the system
    // thread table; TH32CS_SNAPTHREAD with a zero target PID snapshots all
    // threads, and we filter by `pid` below.
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
    if snapshot == INVALID_HANDLE_VALUE {
        return Err(win_error("CreateToolhelp32Snapshot"));
    }
    // SAFETY: the valid snapshot handle is transferred exactly once to the
    // standard library RAII wrapper and is closed on every return path.
    let snapshot = unsafe { OwnedHandle::from_raw_handle(snapshot as RawHandle) };

    let mut entry = THREADENTRY32 {
        dwSize: size_of::<THREADENTRY32>() as u32,
        ..Default::default()
    };
    // SAFETY: `entry` is a valid, initialized THREADENTRY32 with dwSize set,
    // and the snapshot handle is valid for the call.
    if unsafe { Thread32First(snapshot.as_raw_handle() as HANDLE, &mut entry) } == 0 {
        let error = io::Error::last_os_error();
        return Err(with_context("Thread32First", error));
    }

    loop {
        if entry.th32OwnerProcessID == pid {
            // SAFETY: OpenThread returns a valid thread handle or NULL; the
            // result is checked before use. THREAD_SUSPEND_RESUME grants the
            // right to resume the thread.
            let thread = unsafe { OpenThread(THREAD_SUSPEND_RESUME, 0, entry.th32ThreadID) };
            if thread.is_null() {
                return Err(with_context("OpenThread", io::Error::last_os_error()));
            }
            // SAFETY: the non-null thread handle is transferred exactly once
            // to the standard library RAII wrapper.
            let thread = unsafe { OwnedHandle::from_raw_handle(thread as RawHandle) };
            // SAFETY: `thread` is a valid open thread handle. ResumeThread
            // returns the previous suspend count, or u32::MAX on failure.
            let previous = unsafe { ResumeThread(thread.as_raw_handle() as HANDLE) };
            if previous == u32::MAX {
                return Err(with_context("ResumeThread", io::Error::last_os_error()));
            }
            if previous != 1 {
                return Err(io::Error::other(format!(
                    "ResumeThread: expected suspend count 1, got {previous}",
                )));
            }
            // CREATE_SUSPENDED creates exactly one initial thread. User code
            // has not run yet, so after resuming that matching thread there is
            // no reason to enumerate the rest of the system-wide snapshot.
            return Ok(());
        }
        // SAFETY: continues the enumeration, updating `entry` in place.
        if unsafe { Thread32Next(snapshot.as_raw_handle() as HANDLE, &mut entry) } == 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(ERROR_NO_MORE_FILES as i32) {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("resume_process_threads: no thread found for pid {pid}"),
                ));
            }
            return Err(with_context("Thread32Next", error));
        }
    }
}

/// Wrap the current OS error with call-site context while preserving its
/// broad [`io::ErrorKind`]. A contextual `io::Error` cannot also expose the
/// original `raw_os_error()` through its top-level API.
fn win_error(context: &'static str) -> io::Error {
    with_context(context, io::Error::last_os_error())
}

fn with_context(context: &'static str, error: io::Error) -> io::Error {
    io::Error::new(error.kind(), format!("{context}: {error}"))
}

/// Report the Windows host's probed sandbox capabilities. The probe runs once
/// and is cached; it is not a compile-time constant.
pub fn host_sandbox_capabilities() -> ProcessSandboxCapabilities {
    windows_sandbox::probe_host_sandbox_capabilities()
}

/// Explicitly probe host sandbox readiness (called once at Runner startup).
pub fn probe_host_sandbox_capabilities() -> ProcessSandboxCapabilities {
    windows_sandbox::probe_host_sandbox_capabilities()
}

/// Sweep sandbox artifacts orphaned by crashed processes.
pub fn sweep_orphaned_sandboxes(journal_dir: &std::path::Path) -> io::Result<usize> {
    windows_sandbox::sweep_orphaned_sandboxes(journal_dir)
}

#[cfg(test)]
mod tests;
