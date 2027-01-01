//! Unix process-group backend for [`ManagedChild`].
//!
//! The direct child is made the leader of a new process group (`process_group
//! (0)`), so `pgid == child pid`. Descendants inherit the group. Tree-wide
//! termination is `kill(-pgid, SIGKILL)`; an `ESRCH` result means the group no
//! longer exists and is treated as idempotent success.

use std::io;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, ExitStatus};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::{
    GracefulTermination, ProcessResourceLimits, ProcessSandboxCapabilities,
    ProcessSandboxEnforcementLevel, ProcessSandboxMode, SpawnOptions,
};

/// Poll interval used by `wait_tree_exit` and bounded drop reaping.
const TREE_POLL: Duration = Duration::from_millis(20);
/// Maximum time `Drop` spends trying to reap the direct child after SIGKILL.
const DROP_REAP_TIMEOUT: Duration = Duration::from_millis(200);

/// A managed child process plus its entire descendant tree.
pub struct ManagedChild {
    child: Child,
    pgid: u32,
    // Sticky once whole-tree exit is confirmed. After the group disappears
    // and its leader is reaped, this numeric pgid can be reused by an
    // unrelated process group, so later operations must never probe or signal
    // it again.
    tree_exited: AtomicBool,
    enforcement: ProcessSandboxEnforcementLevel,
}

impl std::fmt::Debug for ManagedChild {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // `std::process::Child` has no `Debug`; print identity only.
        f.debug_struct("ManagedChild")
            .field("id", &self.child.id())
            .finish()
    }
}

impl ManagedChild {
    /// Spawn `command` as the leader of a new private process group.
    pub fn spawn(command: &mut Command) -> io::Result<Self> {
        Self::spawn_with_options(command, SpawnOptions::default())
    }

    /// Like [`ManagedChild::spawn`], applying optional Unix rlimits and
    /// parent-death signaling.
    pub fn spawn_with_options(command: &mut Command, options: SpawnOptions) -> io::Result<Self> {
        Self::spawn_with_policy(command, options)
    }

    /// Spawn with a resource-limit and sandbox policy.
    ///
    /// Unix has no implemented native OS sandbox: `require_os_sandbox = true`
    /// fails closed with `os_sandbox_unavailable`.
    pub fn spawn_with_policy(command: &mut Command, options: SpawnOptions) -> io::Result<Self> {
        crate::strip_isolated_env_marker(command);
        if let Some(spec) = options.sandbox.as_ref() {
            if spec.require_os_sandbox && spec.mode != ProcessSandboxMode::OsSandbox {
                return Err(os_sandbox_unavailable(
                    "require_os_sandbox is set but sandbox mode is not os_sandbox",
                ));
            }
            if spec.mode == ProcessSandboxMode::OsSandbox && spec.require_os_sandbox {
                return Err(os_sandbox_unavailable(
                    "native Unix OS sandbox is not implemented on this host",
                ));
            }
        }

        // The child becomes the leader of a new private process group whose id equals
        // the child's pid; every descendant it spawns inherits the group.
        command.process_group(0);

        let limits = options.resource_limits.clone();
        let apply_limits = limits.as_ref().is_some_and(|limits| !limits.is_empty());
        configure_unix_resource_limits(command, limits.as_ref())?;

        let child = command.spawn()?;
        let pgid = child.id();
        let enforcement = if apply_limits {
            ProcessSandboxEnforcementLevel::ResourceLimitsOnly
        } else {
            ProcessSandboxEnforcementLevel::None
        };
        Ok(Self {
            child,
            pgid,
            tree_exited: AtomicBool::new(false),
            enforcement,
        })
    }

    /// Enforcement level actually achieved for this child.
    pub fn enforcement_level(&self) -> ProcessSandboxEnforcementLevel {
        self.enforcement
    }

    pub fn take_stdin(&mut self) -> Option<std::process::ChildStdin> {
        self.child.stdin.take()
    }

    pub fn take_stdout(&mut self) -> Option<std::process::ChildStdout> {
        self.child.stdout.take()
    }

    pub fn take_stderr(&mut self) -> Option<std::process::ChildStderr> {
        self.child.stderr.take()
    }

    /// PID of the direct child (which is also the process group id).
    pub fn id(&self) -> u32 {
        self.child.id()
    }

    /// Borrow the underlying [`Child`].
    pub fn child(&self) -> &Child {
        &self.child
    }

    /// Mutably borrow the underlying [`Child`].
    pub fn child_mut(&mut self) -> &mut Child {
        &mut self.child
    }

    /// Wait only for the direct child.
    ///
    /// This must not be read as "the tree has exited": grandchildren in the
    /// process group may still be running. To wait for the whole tree, use
    /// [`ManagedChild::wait_tree_exit`].
    pub fn wait(&mut self) -> io::Result<ExitStatus> {
        self.child.wait()
    }

    /// Non-blocking check for the direct child.
    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        self.child.try_wait()
    }

    /// Forcefully terminate the entire owned process tree via `kill(-pgid,
    /// SIGKILL)`.
    ///
    /// `ESRCH` (group already gone) is treated as idempotent success.
    pub fn terminate_tree(&mut self) -> io::Result<()> {
        if self.tree_exited.load(Ordering::Acquire) {
            return Ok(());
        }
        match signal_group(self.pgid, libc::SIGKILL)? {
            true => Ok(()),
            false => {
                self.tree_exited.store(true, Ordering::Release);
                Ok(())
            }
        }
    }

    /// Non-blocking check whether the owned process tree has fully exited.
    ///
    /// This is the non-blocking counterpart of [`ManagedChild::wait_tree_exit`]:
    /// `Ok(true)` means the group contains no live process right now, `Ok(false)`
    /// means at least one member is still running. Zombies are not considered
    /// live (see [`group_has_live_members`]); callers that hold the only handle
    /// to the direct child should still call `try_wait` to reap it.
    pub fn try_tree_exit(&self) -> io::Result<bool> {
        if self.tree_exited.load(Ordering::Acquire) {
            return Ok(true);
        }
        let exited = !group_has_live_members(self.pgid);
        if exited {
            self.tree_exited.store(true, Ordering::Release);
        }
        Ok(exited)
    }

    /// Request graceful termination of the entire owned process tree.
    ///
    /// Sends `SIGTERM` to the private process group. Returns
    /// [`GracefulTermination::Requested`] when the signal was delivered,
    /// [`GracefulTermination::AlreadyExited`] when the group no longer exists
    /// (`ESRCH`), and an [`io::Error`] for any other failure. The process
    /// group id is deliberately never exposed to callers.
    pub fn request_terminate_tree(&mut self) -> io::Result<GracefulTermination> {
        if self.tree_exited.load(Ordering::Acquire) {
            return Ok(GracefulTermination::AlreadyExited);
        }
        match signal_group(self.pgid, libc::SIGTERM)? {
            true => Ok(GracefulTermination::Requested),
            false => {
                self.tree_exited.store(true, Ordering::Release);
                Ok(GracefulTermination::AlreadyExited)
            }
        }
    }

    /// Wait until the process group contains no live processes.
    ///
    /// Polls with a short bounded interval until the group is gone or `timeout`
    /// elapses. Zombie members are not considered live (see
    /// [`group_has_live_members`]).
    pub fn wait_tree_exit(&self, timeout: Duration) -> io::Result<bool> {
        if self.tree_exited.load(Ordering::Acquire) {
            return Ok(true);
        }
        let deadline = Instant::now().checked_add(timeout).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "tree wait timeout is too large",
            )
        })?;
        loop {
            if !group_has_live_members(self.pgid) {
                self.tree_exited.store(true, Ordering::Release);
                return Ok(true);
            }
            if Instant::now() >= deadline {
                return Ok(false);
            }
            std::thread::sleep(TREE_POLL);
        }
    }
}

impl Drop for ManagedChild {
    fn drop(&mut self) {
        // Best-effort group kill as a fail-safe backstop only while this tree
        // has not already been confirmed gone. Never retarget a known-dead
        // numeric pgid, which may already belong to an unrelated group. `Child`
        // does not reap on drop, so make a short bounded effort to reap our
        // direct child and avoid accumulating zombies in a long-lived Runner.
        if !self.tree_exited.load(Ordering::Acquire)
            && matches!(signal_group(self.pgid, libc::SIGKILL), Ok(false))
        {
            self.tree_exited.store(true, Ordering::Release);
        }
        #[cfg(target_os = "macos")]
        if self.tree_exited.load(Ordering::Acquire) {
            match self.child.try_wait() {
                Ok(Some(_)) | Err(_) => return,
                Ok(None) if defer_darwin_direct_child_reap(self.child.id()) => return,
                Ok(None) => {}
            }
        }
        let Some(deadline) = Instant::now().checked_add(DROP_REAP_TIMEOUT) else {
            return;
        };
        loop {
            match self.child.try_wait() {
                Ok(Some(_)) | Err(_) => return,
                Ok(None) if Instant::now() < deadline => std::thread::sleep(TREE_POLL),
                Ok(None) => return,
            }
        }
    }
}

/// Install Unix child limits (`RLIMIT_CPU`, `RLIMIT_NOFILE`, `RLIMIT_FSIZE`,
/// `RLIMIT_AS`) and Linux `PR_SET_PDEATHSIG(SIGKILL)` via `pre_exec`.
///
/// Used by [`ManagedChild`] and by PTY-backed spawn surfaces that own their
/// own process-group setup.
pub fn configure_unix_resource_limits(
    command: &mut Command,
    limits: Option<&ProcessResourceLimits>,
) -> io::Result<()> {
    let apply_limits = limits.is_some_and(|limits| !limits.is_empty());
    #[cfg(target_os = "linux")]
    let need_pre_exec = true;
    #[cfg(not(target_os = "linux"))]
    let need_pre_exec = apply_limits;
    if !need_pre_exec {
        return Ok(());
    }
    let limit_values = limits.map(UnixLimitValues::from_limits);
    #[cfg(target_os = "linux")]
    let parent_pid = std::process::id() as libc::pid_t;
    // SAFETY: the closure only invokes async-signal-safe libc calls.
    unsafe {
        command.pre_exec(move || {
            #[cfg(target_os = "linux")]
            {
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                    return Err(io::Error::last_os_error());
                }
                // Close the fork/prctl race: if the parent died before
                // PR_SET_PDEATHSIG took effect, getppid() no longer matches
                // and the child must exit immediately instead of running
                // orphaned.
                if libc::getppid() != parent_pid {
                    libc::_exit(1);
                }
            }
            if let Some(values) = limit_values {
                values.apply()?;
            }
            Ok(())
        });
    }
    Ok(())
}

fn os_sandbox_unavailable(detail: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        format!("os_sandbox_unavailable: {detail}"),
    )
}

#[derive(Clone, Copy)]
struct UnixLimitValues {
    cpu_secs: Option<u64>,
    address_space_bytes: Option<u64>,
    nofile: Option<u64>,
    fsize_bytes: Option<u64>,
}

impl UnixLimitValues {
    fn from_limits(limits: &ProcessResourceLimits) -> Self {
        Self {
            cpu_secs: limits.wall_time_secs.filter(|value| *value > 0),
            address_space_bytes: limits
                .process_memory_bytes
                .or(limits.job_memory_bytes)
                .filter(|value| *value > 0),
            nofile: Some(4096),
            fsize_bytes: Some(2 * 1024 * 1024 * 1024),
        }
    }

    fn apply(&self) -> io::Result<()> {
        unsafe fn set_limit(resource: libc::c_int, value: Option<u64>) -> io::Result<()> {
            let Some(value) = value else {
                return Ok(());
            };
            let rlim = libc::rlimit {
                rlim_cur: value as libc::rlim_t,
                rlim_max: value as libc::rlim_t,
            };
            // SAFETY: valid resource id and rlimit pointer.
            if libc::setrlimit(resource, &rlim as *const libc::rlimit) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }
        set_limit(libc::RLIMIT_CPU, self.cpu_secs)?;
        set_limit(libc::RLIMIT_AS, self.address_space_bytes)?;
        set_limit(libc::RLIMIT_NOFILE, self.nofile)?;
        set_limit(libc::RLIMIT_FSIZE, self.fsize_bytes)?;
        Ok(())
    }
}

/// Report the Unix host's sandbox capabilities honestly.
pub fn host_sandbox_capabilities() -> ProcessSandboxCapabilities {
    ProcessSandboxCapabilities {
        os_sandbox_supported: false,
        restricted_token_supported: false,
        resource_limits_supported: true,
        kernel_deny_all_egress_supported: false,
        kernel_allowlist_egress_supported: false,
    }
}

/// Unix has no persistent sandbox artifacts to sweep.
pub fn sweep_orphaned_sandboxes(_journal_dir: &std::path::Path) -> io::Result<usize> {
    Ok(0)
}

#[cfg(target_os = "macos")]
fn defer_darwin_direct_child_reap(pid: u32) -> bool {
    let Ok(pid) = libc::pid_t::try_from(pid) else {
        return false;
    };
    std::thread::Builder::new()
        .name("webcodex-child-reaper".to_string())
        .spawn(move || {
            // Once the exact process-group probe has proven the tree has no
            // executable member, only direct-child zombie hygiene remains.
            // Darwin may still report that child as temporarily unreapable, so
            // finish the bounded reap off the caller's already-consumed
            // shutdown deadline instead of re-arming Drop for another 200ms.
            let Some(deadline) = Instant::now().checked_add(DROP_REAP_TIMEOUT) else {
                return;
            };
            loop {
                let mut status = 0;
                let waited = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
                if waited == pid {
                    return;
                }
                if waited < 0 {
                    if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return;
                }
                if Instant::now() >= deadline {
                    return;
                }
                std::thread::sleep(TREE_POLL);
            }
        })
        .is_ok()
}

/// Signal a whole process group, reporting whether it still existed.
///
/// Returns `Ok(true)` when the signal was delivered and `Ok(false)` when the
/// owned group has no member that can still execute. Normally that is `ESRCH`;
/// Darwin can instead return `EPERM` for a zombie-only group, which is resolved
/// through the native exact-group liveness probe before being treated as gone.
fn signal_group(pgid: u32, signal: i32) -> io::Result<bool> {
    #[cfg(target_os = "macos")]
    let native_pgid = pgid;
    let pgid = i32::try_from(pgid).map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidInput, "process group id out of range")
    })?;
    // SAFETY: negative pid targets the whole process group. The pgid was
    // recorded from the private group created for this child at spawn time.
    if unsafe { libc::kill(-pgid, signal) } == 0 {
        return Ok(true);
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(libc::ESRCH) {
        return Ok(false);
    }
    #[cfg(target_os = "macos")]
    if error.raw_os_error() == Some(libc::EPERM) && !darwin_group_has_live_members(native_pgid) {
        return Ok(false);
    }
    Err(error)
}

/// Whether the group still exists as a POSIX entity (any member, including a
/// zombie). The fast probe for [`group_has_live_members`].
fn group_exists(pgid: u32) -> bool {
    let Some(pgid) = i32::try_from(pgid).ok() else {
        return false;
    };
    // SAFETY: signal 0 performs an existence check without delivering a
    // signal to any process in the group.
    if unsafe { libc::kill(-pgid, 0) } == 0 {
        return true;
    }
    // EPERM means the group exists but belongs to another user — which cannot
    // happen for our own group, but conservatively report it as present. Any
    // other error (notably ESRCH) means the group is gone.
    matches!(
        io::Error::last_os_error().raw_os_error(),
        Some(code) if code == libc::EPERM
    )
}

/// Whether the group contains any member that can still execute code.
///
/// `kill(-pgid, 0)` reports a zombie as a live member because it still occupies
/// a process table entry. Linux therefore walks `/proc`, while macOS enumerates
/// the exact process group through libproc; both backends ignore zombies when
/// deciding whether any member can still execute code. Other Unix platforms
/// retain the conservative group-exists probe until they have an equivalent
/// native process-state implementation.
fn group_has_live_members(pgid: u32) -> bool {
    if !group_exists(pgid) {
        return false;
    }
    #[cfg(target_os = "linux")]
    {
        let Ok(entries) = std::fs::read_dir("/proc") else {
            // /proc unavailable (unusual for Linux); fall back to the probe.
            return true;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            if !name.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            let Ok(stat) = std::fs::read_to_string(entry.path().join("stat")) else {
                continue;
            };
            // `/proc/<pid>/stat` is `pid (comm) state ppid pgrp ...`; `comm`
            // may contain spaces and parentheses, so take the tokens after the
            // last `)`: index 0 = state, 1 = ppid, 2 = pgrp.
            let Some((_, rest)) = stat.rsplit_once(')') else {
                continue;
            };
            let mut fields = rest.split_whitespace();
            let state = fields.next().unwrap_or("");
            fields.next(); // ppid, unused
            let Some(entry_pgid) = fields.next().and_then(|s| s.parse::<u32>().ok()) else {
                continue;
            };
            if entry_pgid == pgid && state != "Z" && state != "X" {
                return true;
            }
        }
        false
    }
    #[cfg(target_os = "macos")]
    {
        darwin_group_has_live_members(pgid)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        true
    }
}

#[cfg(target_os = "macos")]
fn darwin_group_has_live_members(pgid: u32) -> bool {
    const MAX_GROUP_PIDS: usize = 16 * 1024;

    let Ok(pgid) = libc::pid_t::try_from(pgid) else {
        return true;
    };
    // `proc_listpgrppids(..., NULL, 0)` returns a sizing count. It may be much
    // larger than this private group's current membership, so cap allocation;
    // a full buffer is treated as possibly truncated and therefore live.
    let required = unsafe { libc::proc_listpgrppids(pgid, std::ptr::null_mut(), 0) };
    if required <= 0 {
        return true;
    }
    let capacity = usize::try_from(required)
        .unwrap_or(MAX_GROUP_PIDS)
        .clamp(1, MAX_GROUP_PIDS);
    let mut pids = vec![0 as libc::pid_t; capacity];
    let Some(buffer_bytes) = capacity
        .checked_mul(std::mem::size_of::<libc::pid_t>())
        .and_then(|bytes| libc::c_int::try_from(bytes).ok())
    else {
        return true;
    };
    let count = unsafe { libc::proc_listpgrppids(pgid, pids.as_mut_ptr().cast(), buffer_bytes) };
    let Ok(count) = usize::try_from(count) else {
        return true;
    };
    if count >= capacity {
        return true;
    }

    for pid in pids.into_iter().take(count).filter(|pid| *pid > 0) {
        let mut info = std::mem::MaybeUninit::<libc::proc_bsdinfo>::zeroed();
        let size = std::mem::size_of::<libc::proc_bsdinfo>();
        let bytes = unsafe {
            libc::proc_pidinfo(
                pid,
                libc::PROC_PIDTBSDINFO,
                0,
                info.as_mut_ptr().cast(),
                size as libc::c_int,
            )
        };
        if bytes != size as libc::c_int {
            let error = io::Error::last_os_error();
            if bytes == 0 && error.raw_os_error() == Some(libc::ESRCH) {
                // Darwin keeps an unreaped zombie in proc_listpgrppids but
                // proc_pidinfo reports that zombie as ESRCH. The PID is still
                // holding the group identity, yet it can no longer execute
                // code, so it must not keep the owned tree live.
                continue;
            }
            // Any other incomplete query is not proof that this member is
            // dead/zombie. Retry on the next bounded poll instead of
            // prematurely releasing the PGID identity.
            return true;
        }
        let info = unsafe { info.assume_init() };
        if info.pbi_pgid == pgid as u32 && info.pbi_status != libc::SZOMB {
            return true;
        }
    }
    false
}
