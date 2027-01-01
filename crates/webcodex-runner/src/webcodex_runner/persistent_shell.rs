#[cfg(windows)]
use super::config::{dialect_for_program, platform_default_dialect, ShellDialect};
use super::config::{
    validate_shell_config, RunnerPolicy, ShellConfig, ShellProfileConfig, SshConfig,
};
use super::egress_proxy::EgressProxy;
use super::projects::{find_project_shell_context_by_id, RunnerProjectShellContext};
#[cfg(any(unix, windows))]
use super::remote_shell::{remote_shell_bootstrap, RemoteShellTransport};
#[cfg(unix)]
use super::shell::shell_quote;
#[cfg(windows)]
use super::shell::shell_quote_powershell;
use super::shell::{base_shell_env, cwd_allowed};
use super::shutdown::lock_unpoison;
use super::ssh::SshConnectionPool;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use webcodex_core::runner_operation::RunnerPersistentShellOperation;
#[cfg(test)]
use webcodex_core::runner_protocol::RunnerRequest;
use webcodex_core::runner_protocol::{
    PersistentShellRequest, PersistentShellResult, RAW_SHELL_COMMAND_MAX_BYTES,
};
#[cfg(any(unix, windows))]
use webcodex_persistent_shell::canonical_dialect;
use webcodex_persistent_shell::{
    PersistentShellManager as ProcessManager, ShellError, ShellExecResult, ShellIdentity,
    ShellLaunch, ShellLimits, ShellState, ShellSummary,
};

const EXECUTOR_AGENT: &str = "agent";
/// Remote named-SSH persistent shells use this executor on supported hosts.
#[cfg(any(unix, windows))]
const EXECUTOR_SSH: &str = "ssh";
const TERMINAL_RECORDS: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ShellKey {
    shell_id: String,
    workflow_session_id: String,
    runtime_project_id: String,
}

impl ShellKey {
    fn from_request(request: &PersistentShellRequest) -> Self {
        Self {
            shell_id: request.shell_id.clone(),
            workflow_session_id: request.workflow_session_id.clone(),
            runtime_project_id: request.runtime_project_id.clone(),
        }
    }

    fn from_parts(shell_id: &str, workflow_session_id: &str, runtime_project_id: &str) -> Self {
        Self {
            shell_id: shell_id.to_string(),
            workflow_session_id: workflow_session_id.to_string(),
            runtime_project_id: runtime_project_id.to_string(),
        }
    }
}

#[derive(Clone)]
pub(crate) struct PersistentShellManager {
    processes: ProcessManager,
    /// Runner-local SSH authority/preparation state. Windows persistent SSH uses
    /// the named-resource resolver without Unix ControlMaster multiplexing.
    ssh_pool: SshConnectionPool,
    /// Advisory egress proxies for local persistent shells, kept alive for the
    /// shell lifetime and dropped when the shell closes.
    egress_proxies: Arc<Mutex<HashMap<ShellKey, EgressProxy>>>,
}

impl std::fmt::Debug for PersistentShellManager {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PersistentShellManager")
            .field("processes", &self.processes)
            .field("ssh_pool", &self.ssh_pool)
            .field("egress_proxies", &lock_unpoison(&self.egress_proxies).len())
            .finish()
    }
}

mod boundary;
mod launch;
mod local;
mod results;
mod ssh;

use boundary::{resolve_cwd, validate_boundary, validate_open_shell_boundary};
#[cfg(all(test, windows))]
use launch::build_launch_at_cwd;
use launch::{build_launch, selected_profile};
use results::{
    error_result, exec_result, shell_error_result, summary_error_result,
    summary_error_result_from_status, summary_result,
};

impl PersistentShellManager {
    pub(crate) fn new(shell: &ShellConfig, ssh_pool: super::ssh::SshConnectionPool) -> Self {
        Self {
            processes: ProcessManager::new(limits(shell)),
            ssh_pool,
            egress_proxies: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    fn store_egress_proxy(&self, key: ShellKey, proxy: EgressProxy) {
        let replaced = lock_unpoison(&self.egress_proxies).insert(key, proxy);
        drop(replaced);
    }

    fn remove_egress_proxy(&self, key: &ShellKey) {
        let removed = lock_unpoison(&self.egress_proxies).remove(key);
        drop(removed);
    }

    fn remove_project_egress_proxies(&self, runtime_project_id: &str) {
        let removed = {
            let mut proxies = lock_unpoison(&self.egress_proxies);
            let keys = proxies
                .keys()
                .filter(|key| key.runtime_project_id == runtime_project_id)
                .cloned()
                .collect::<Vec<_>>();
            keys.into_iter()
                .filter_map(|key| proxies.remove(&key))
                .collect::<Vec<_>>()
        };
        drop(removed);
    }

    fn remove_all_egress_proxies(&self) {
        let removed = {
            let mut proxies = lock_unpoison(&self.egress_proxies);
            proxies.drain().map(|(_, proxy)| proxy).collect::<Vec<_>>()
        };
        drop(removed);
    }

    #[cfg(test)]
    pub(crate) fn egress_proxy_count(&self) -> usize {
        lock_unpoison(&self.egress_proxies).len()
    }

    pub(crate) fn handle_operation(
        &self,
        policy: &RunnerPolicy,
        shell: &ShellConfig,
        ssh: &SshConfig,
        ssh_generation: u64,
        project_registry_dir: &Path,
        client_id: &str,
        request: &RunnerPersistentShellOperation,
    ) -> PersistentShellResult {
        self.processes.update_limits(limits(shell));
        let ssh_resource = request
            .job_context
            .as_ref()
            .and_then(|context| context.ssh_resource.as_deref());
        let operation = &request.request;
        if operation.action == "close" {
            return self.close(operation);
        }

        let project =
            match validate_boundary(policy, shell, project_registry_dir, client_id, operation) {
                Ok(project) => project,
                Err((code, message)) => {
                    if operation.action != "open" {
                        let _ = self.processes.close(
                            &operation.shell_id,
                            &operation.workflow_session_id,
                            &operation.runtime_project_id,
                            code,
                        );
                        self.remove_egress_proxy(&ShellKey::from_request(operation));
                    }
                    return error_result(
                        &operation.shell_id,
                        &operation.workflow_session_id,
                        &operation.runtime_project_id,
                        code,
                        message,
                    );
                }
            };

        match operation.action.as_str() {
            "open" => {
                if let Some(resource) = ssh_resource {
                    self.open_ssh(
                        policy,
                        ssh,
                        ssh_generation,
                        client_id,
                        operation,
                        resource,
                        &project,
                    )
                } else {
                    self.open(policy, shell, client_id, operation, &project)
                }
            }
            "exec" => {
                if let Some(resource) = ssh_resource {
                    self.exec_ssh(policy, ssh, ssh_generation, operation, resource, &project)
                } else {
                    self.exec(policy, shell, operation, &project)
                }
            }
            "status" => {
                if let Some(resource) = ssh_resource {
                    self.status_ssh(ssh, ssh_generation, operation, resource)
                } else {
                    self.status(operation)
                }
            }
            _ => error_result(
                &operation.shell_id,
                &operation.workflow_session_id,
                &operation.runtime_project_id,
                "persistent_shell_invalid_action",
                format!("unsupported persistent shell action '{}'", operation.action),
            ),
        }
    }

    fn status(&self, operation: &PersistentShellRequest) -> PersistentShellResult {
        match self.processes.status(
            &operation.shell_id,
            &operation.workflow_session_id,
            &operation.runtime_project_id,
        ) {
            Ok(summary) => {
                if !matches!(summary.state, ShellState::Opening | ShellState::Running) {
                    self.remove_egress_proxy(&ShellKey::from_request(operation));
                }
                let state = if summary.busy { "executing" } else { "idle" };
                summary_result(summary, state, false)
            }
            Err(error) => {
                self.remove_egress_proxy(&ShellKey::from_request(operation));
                shell_error_result(operation, error)
            }
        }
    }

    fn close(&self, operation: &PersistentShellRequest) -> PersistentShellResult {
        let reason = operation.purpose.as_deref().unwrap_or("explicit_close");
        let result = self.processes.close(
            &operation.shell_id,
            &operation.workflow_session_id,
            &operation.runtime_project_id,
            reason,
        );
        self.remove_egress_proxy(&ShellKey::from_request(operation));
        match result {
            Ok(result) => summary_result(result.summary, "closed", result.already_closed),
            Err(error) => shell_error_result(operation, error),
        }
    }

    pub(crate) fn close_project(&self, runtime_project_id: &str, reason: &str) -> usize {
        let closed = self.processes.close_project(runtime_project_id, reason);
        self.remove_project_egress_proxies(runtime_project_id);
        closed
    }

    #[cfg(test)]
    pub(crate) fn handle(
        &self,
        policy: &RunnerPolicy,
        shell: &ShellConfig,
        ssh: &SshConfig,
        ssh_generation: u64,
        project_registry_dir: &Path,
        request: &RunnerRequest,
    ) -> PersistentShellResult {
        let Some(operation) = request.persistent_shell.clone() else {
            return error_result(
                "",
                "",
                "",
                "persistent_shell_invalid_request",
                "persistent shell payload is required",
            );
        };
        self.handle_operation(
            policy,
            shell,
            ssh,
            ssh_generation,
            project_registry_dir,
            &request.client_id,
            &RunnerPersistentShellOperation {
                request: operation,
                job_context: request.job_context.clone(),
            },
        )
    }

    pub(crate) fn close_exact(
        &self,
        shell_id: &str,
        workflow_session_id: &str,
        runtime_project_id: &str,
        reason: &str,
    ) -> Result<(), ShellError> {
        let result = self
            .processes
            .close(shell_id, workflow_session_id, runtime_project_id, reason)
            .map(|_| ());
        self.remove_egress_proxy(&ShellKey::from_parts(
            shell_id,
            workflow_session_id,
            runtime_project_id,
        ));
        result
    }

    pub(crate) fn close_all(&self, reason: &str) -> usize {
        let closed = self.processes.close_all(reason);
        self.remove_all_egress_proxies();
        closed
    }

    #[cfg(test)]
    pub(crate) fn active_count(&self) -> usize {
        self.processes.active_count()
    }
}

fn limits(shell: &ShellConfig) -> ShellLimits {
    ShellLimits {
        max_shells: shell.max_persistent_shells,
        idle_timeout: Duration::from_secs(shell.persistent_shell_idle_timeout_secs),
        max_terminal_records: TERMINAL_RECORDS,
    }
}

#[cfg(all(test, unix))]
#[path = "persistent_shell/tests/unix.rs"]
mod tests;
#[cfg(all(test, windows))]
#[path = "persistent_shell/tests/windows.rs"]
mod windows_tests;
