//! Managed process trees for WebCodex.
//!
//! This crate provides a cross-platform handle to a child process together
//! with the entire descendant tree that it spawns. The owned entity is the
//! *tree*, not just the direct child:
//!
//! * On Unix the child is placed in a private process group; tree-wide
//!   termination signals the whole group.
//! * On Windows the child is assigned to a private Job Object configured with
//!   `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` so that dropping the last job handle
//!   forcibly terminates every process in the tree.
//!
//! The key lifecycle distinctions, which every platform backend honours:
//!
//! 1. [`ManagedChild::wait`] / [`ManagedChild::try_wait`] wait **only** for the
//!    direct child. A tree that owns a running grandchild is *not* considered
//!    exited just because the direct child finished.
//! 2. [`ManagedChild::terminate_tree`] forcibly terminates the entire owned
//!    process tree.
//! 3. [`ManagedChild::wait_tree_exit`] waits until the tree contains no live
//!    processes.
//! 4. [`Drop`] is a fail-safe backstop: it forcibly terminates the tree, but
//!    explicit cleanup must be preferred. It never panics, never blocks for a
//!    long time, and never spawns external commands.
//!
//! This crate deliberately does **not** expose a way to detach the child or
//! hand back the tree: a [`ManagedChild`] owns the tree for its whole life.

#[cfg(not(any(unix, windows)))]
compile_error!("webcodex-process supports only unix and windows targets");

mod program;

pub use program::{
    find_executable_in_path, is_executable_file, resolve_program_in_path, ResolvedProgram,
};

#[cfg(windows)]
pub use program::{
    reject_windows_app_execution_alias, resolve_windows_managed_program, windows_system_directory,
};

#[cfg(unix)]
mod unix;

#[cfg(windows)]
mod windows;

#[cfg(windows)]
mod windows_sandbox;

#[cfg(unix)]
pub use unix::{configure_unix_resource_limits, ManagedChild};

#[cfg(windows)]
pub use windows::ManagedChild;

impl ManagedChild {
    /// Spawn a noninteractive background process with the usual tree ownership.
    ///
    /// Windows console executables receive `CREATE_NO_WINDOW`, so a GUI-owned
    /// Runner cannot open console windows for inventory probes, tools or stdio
    /// providers. This does not change the caller's stdin/stdout/stderr handles,
    /// Job Object assignment, cancellation or cleanup. Unix spawning is unchanged.
    /// Use `spawn` for a child that should inherit an interactive terminal.
    pub fn spawn_background(command: &mut std::process::Command) -> std::io::Result<Self> {
        #[cfg(windows)]
        let options = SpawnOptions {
            windows_creation_flags: windows_sys::Win32::System::Threading::CREATE_NO_WINDOW,
            ..SpawnOptions::default()
        };
        #[cfg(not(windows))]
        let options = SpawnOptions::default();
        Self::spawn_with_options(command, options)
    }
}

/// Outcome of a graceful tree-termination request
/// ([`ManagedChild::request_terminate_tree`]).
///
/// The three states are deliberately explicit rather than a boolean: callers
/// must be able to distinguish "the graceful signal was delivered" from "the
/// tree had already exited" from "this platform cannot do graceful tree
/// termination at all", because each requires a different follow-up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GracefulTermination {
    /// The graceful termination signal was delivered to the owned process tree.
    Requested,
    /// The owned tree had already fully exited before the request.
    AlreadyExited,
    /// Graceful tree termination is not supported on this platform.
    Unsupported,
}

/// Resource limits applied to the child's Job Object (Windows) or rlimits
/// (Unix). A `None` field leaves that dimension unbounded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessResourceLimits {
    /// Maximum number of simultaneously active processes in the tree
    /// (`JOB_OBJECT_LIMIT_ACTIVE_PROCESS`).
    pub active_process_limit: Option<u32>,
    /// Per-process memory ceiling (`JOB_OBJECT_LIMIT_PROCESS_MEMORY`).
    pub process_memory_bytes: Option<u64>,
    /// Whole-job memory ceiling (`JOB_OBJECT_LIMIT_JOB_MEMORY`).
    pub job_memory_bytes: Option<u64>,
    /// Hard CPU rate cap in percent (1..=100).
    pub cpu_rate_percent: Option<u32>,
    /// Wall-clock/CPU time ceiling in seconds (Unix `RLIMIT_CPU`).
    pub wall_time_secs: Option<u64>,
    /// Restrict desktop/display/clipboard/atom access via
    /// `JobObjectBasicUIRestrictions`.
    pub restrict_ui: bool,
}

impl Default for ProcessResourceLimits {
    fn default() -> Self {
        Self {
            active_process_limit: Some(64),
            process_memory_bytes: None,
            job_memory_bytes: Some(4 * 1024 * 1024 * 1024),
            cpu_rate_percent: None,
            wall_time_secs: None,
            restrict_ui: true,
        }
    }
}

impl ProcessResourceLimits {
    /// True when no limit dimension is configured.
    pub fn is_empty(&self) -> bool {
        self.active_process_limit.is_none()
            && self.process_memory_bytes.is_none()
            && self.job_memory_bytes.is_none()
            && self.cpu_rate_percent.is_none()
            && self.wall_time_secs.is_none()
            && !self.restrict_ui
    }
}

/// Requested process isolation mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ProcessSandboxMode {
    /// No sandboxing beyond the existing managed-tree ownership.
    #[default]
    Disabled,
    /// Job Object / rlimit resource limits only.
    ResourceLimitsOnly,
    /// Low-integrity restricted token (Windows) or rlimits (Unix).
    RestrictedToken,
    /// OS kernel sandbox (Windows AppContainer; fail-closed on Unix).
    OsSandbox,
}

/// Enforcement actually applied to a spawned [`ManagedChild`].
///
/// Ordered from weakest to strongest so callers can compare honestly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum ProcessSandboxEnforcementLevel {
    #[default]
    None,
    ResourceLimitsOnly,
    RestrictedTokenLowIntegrity,
    WindowsAppContainer,
}

/// Complete sandbox request for one child process.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProcessSandboxSpec {
    pub mode: ProcessSandboxMode,
    pub require_os_sandbox: bool,
    pub writable_roots: Vec<std::path::PathBuf>,
    pub readonly_roots: Vec<std::path::PathBuf>,
    pub allow_network: bool,
    pub journal_dir: Option<std::path::PathBuf>,
    /// Protect `.git` metadata (and prevent delete/rename recreation of the
    /// protected root's direct `.git` entry) for writable project/worktree
    /// roots when using the Windows AppContainer backend.
    pub protect_git_metadata: bool,
    /// Canonical `<source>/.git` directory for a managed worktree checkout.
    /// Never granted to the AppContainer; denied when broad package SIDs hold
    /// inherited access to it.
    pub source_git_dir: Option<std::path::PathBuf>,
    /// Fail-closed configuration error from source `.git` discovery. When set,
    /// Windows AppContainer spawn must fail with
    /// `os_sandbox_worktree_isolation_unverified` before granting any ACE.
    pub git_protection_error: Option<String>,
}

/// Host capabilities for process isolation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ProcessSandboxCapabilities {
    pub os_sandbox_supported: bool,
    pub restricted_token_supported: bool,
    pub resource_limits_supported: bool,
    pub kernel_deny_all_egress_supported: bool,
    pub kernel_allowlist_egress_supported: bool,
}

/// Internal marker set on a `Command` whose environment was cleared and
/// explicitly rebuilt, so the raw Windows sandbox spawner knows not to inherit
/// the parent environment. Stripped before the child starts.
pub const ISOLATED_ENV_MARKER: &str = "__WEBCODEX_PROCESS_ENV_ISOLATED";

/// Record that `command`'s environment is a complete explicit snapshot
/// (`env_clear` was called) so the Windows sandbox spawner builds the child's
/// environment block from only the configured entries.
pub fn mark_command_environment_isolated(command: &mut std::process::Command) {
    command.env(ISOLATED_ENV_MARKER, "1");
}

/// Remove the internal isolated-environment marker before an ordinary spawn.
pub(crate) fn strip_isolated_env_marker(command: &mut std::process::Command) {
    let marker_keys: Vec<std::ffi::OsString> = command
        .get_envs()
        .filter(|(key, value)| {
            value.is_some()
                && key
                    .to_str()
                    .is_some_and(|key| key.eq_ignore_ascii_case(ISOLATED_ENV_MARKER))
        })
        .map(|(key, _)| key.to_os_string())
        .collect();
    for key in marker_keys {
        command.env_remove(key);
    }
}

/// Options that influence how a [`ManagedChild`] is spawned.
///
/// All fields have platform-neutral defaults; set only what you need.
#[derive(Debug, Clone, Default)]
pub struct SpawnOptions {
    /// Extra Windows process creation flags.
    ///
    /// [`ManagedChild::spawn`] owns the Windows creation flags because the
    /// standard library has no stable API for reading flags already stored in
    /// a [`std::process::Command`]. Flags previously set directly on the
    /// command are therefore replaced. Supply all required extra flags here;
    /// `CREATE_SUSPENDED` is added internally only for the managed spawn and is
    /// removed from the reusable command before the method returns.
    ///
    /// Ignored on Unix. Defaults to `0`.
    pub windows_creation_flags: u32,

    /// Let children created by this managed process leave its Windows Job
    /// Object without requiring `CREATE_BREAKAWAY_FROM_JOB`.
    ///
    /// This is intentionally narrow: use it only when the direct child is a
    /// trusted process supervisor that immediately establishes its own process
    /// ownership for descendants. It prevents incompatible nested Job Object
    /// membership while keeping the direct child itself owned by this
    /// [`ManagedChild`]. Ignored on Unix. Defaults to `false`.
    pub windows_silent_child_breakaway: bool,

    /// Optional resource limits (Job Object on Windows, rlimits on Unix).
    pub resource_limits: Option<ProcessResourceLimits>,

    /// Optional sandbox specification. `None` preserves the historical
    /// unsandboxed managed-tree spawn.
    pub sandbox: Option<ProcessSandboxSpec>,
}

impl SpawnOptions {
    /// Default options: no extra creation flags.
    pub fn new() -> Self {
        Self::default()
    }
}

/// Report the host's process sandbox capabilities.
#[cfg(windows)]
pub fn host_sandbox_capabilities() -> ProcessSandboxCapabilities {
    windows::host_sandbox_capabilities()
}

/// Report the host's process sandbox capabilities.
#[cfg(unix)]
pub fn host_sandbox_capabilities() -> ProcessSandboxCapabilities {
    unix::host_sandbox_capabilities()
}

/// Probe the host's real process sandbox readiness (cached; called at Runner
/// startup).
#[cfg(windows)]
pub fn probe_host_sandbox_capabilities() -> ProcessSandboxCapabilities {
    windows::probe_host_sandbox_capabilities()
}

/// Probe the host's real process sandbox readiness.
#[cfg(unix)]
pub fn probe_host_sandbox_capabilities() -> ProcessSandboxCapabilities {
    unix::host_sandbox_capabilities()
}

/// Clean up sandbox artifacts (profiles, ACL entries, temp dirs, journal
/// files) left behind by crashed processes.
#[cfg(windows)]
pub fn sweep_orphaned_sandboxes(journal_dir: &std::path::Path) -> std::io::Result<usize> {
    windows::sweep_orphaned_sandboxes(journal_dir)
}

/// Unix has no persistent OS sandbox artifacts to sweep.
#[cfg(unix)]
pub fn sweep_orphaned_sandboxes(_journal_dir: &std::path::Path) -> std::io::Result<usize> {
    Ok(0)
}
