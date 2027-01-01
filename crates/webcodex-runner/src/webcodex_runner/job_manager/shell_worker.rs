//! Local Shell spawn fences, process I/O and validation-step execution.

use super::lifecycle::{
    cargo_activity_from_stderr, post_spawn_interruption_delta, post_spawn_interruption_reason,
    process_running_activity, raw_shell_job_terminal_lifecycle, validation_step_activity,
};
use super::*;
use crate::webcodex_runner::egress_proxy::{proxy_env_pairs, EgressProxy};

#[cfg(windows)]
use crate::webcodex_runner::execution_io::{
    drain_windows_worker_output_batch, drain_windows_worker_readers_until,
    spawn_windows_worker_reader as local_worker_reader, WorkerOutputBatchEnd,
    WINDOWS_WORKER_OUTPUT_BATCH,
};

#[cfg(not(windows))]
use crate::webcodex_runner::execution_io::spawn_reader as local_worker_reader;

// Ordinary short shell/validation steps previously checked child exit only
// every 250 ms, adding a full poll interval to many 10–100 ms commands.
// Prefer a brief faster window per spawned step, then return to the existing
// low-cost Runner cadence for long builds and interactive processes. Job timeout
// and cancellation continue to use the original absolute lifecycle deadline.
const LOCAL_SHELL_FAST_POLL_WINDOW: Duration = Duration::from_millis(750);
const LOCAL_SHELL_FAST_POLL_INTERVAL: Duration = Duration::from_millis(25);

fn local_shell_poll_interval(step_elapsed: Duration) -> Duration {
    if step_elapsed < LOCAL_SHELL_FAST_POLL_WINDOW {
        LOCAL_SHELL_FAST_POLL_INTERVAL
    } else {
        Duration::from_millis(JOB_UPDATE_INTERVAL_MS)
    }
}

#[cfg(test)]
mod fast_poll_tests {
    use super::*;

    #[test]
    fn short_shell_steps_poll_quickly_and_long_steps_keep_the_existing_cadence() {
        assert_eq!(JOB_UPDATE_INTERVAL_MS, 250);
        assert_eq!(
            local_shell_poll_interval(Duration::ZERO),
            Duration::from_millis(25)
        );
        assert_eq!(
            local_shell_poll_interval(Duration::from_millis(749)),
            Duration::from_millis(25)
        );
        assert_eq!(
            local_shell_poll_interval(Duration::from_millis(750)),
            Duration::from_millis(JOB_UPDATE_INTERVAL_MS)
        );
        assert_eq!(
            local_shell_poll_interval(Duration::from_secs(60)),
            Duration::from_millis(JOB_UPDATE_INTERVAL_MS)
        );
        // No additional deadline is introduced. The per-Job timeout and stop
        // checks continue before sleeping; long-running cadence is unchanged.
    }
}

#[cfg(windows)]
fn windows_worker_terminal_status(
    status: (String, Option<i32>, Option<String>),
    validation: bool,
    tree: Result<(), String>,
    readers: crate::webcodex_runner::execution_io::ReaderDrainOutcome,
) -> (String, Option<i32>, Option<String>) {
    if tree.is_ok() && readers.detached == 0 && readers.failed == 0 && !readers.output_unconfirmed {
        return status;
    }
    let detail = format!(
        "worker cleanup unconfirmed: tree={:?}, detached_readers={}, failed_readers={}, output_unconfirmed={}",
        tree.err(),
        readers.detached,
        readers.failed,
        readers.output_unconfirmed
    );
    // Keep the executor diagnostic even when validation uses a canonical
    // machine-readable infrastructure code.
    if validation {
        eprintln!("webcodex-runner: {detail}");
    }
    // The process started. Do not attribute an executor failure to a
    // project check or carry a synthetic success/stop/timeout exit code.
    (
        "failed".into(),
        None,
        Some(wait_failure_error(
            validation,
            &std::io::Error::other(detail),
        )),
    )
}

#[cfg(windows)]
fn windows_worker_count_evidence(
    evidence: Option<ShellJobTestCountEvidence>,
    output_incomplete: bool,
) -> Option<ShellJobTestCountEvidence> {
    evidence.map(|mut value| {
        if output_incomplete {
            value.tests_run_count = None;
            value.tests_passed = None;
            value.tests_failed = None;
            value.status =
                webcodex_core::validation_evidence::CargoTestCountEvidenceStatus::IncompleteStream;
        }
        value
    })
}

#[cfg(all(test, windows))]
mod terminal_closeout_tests {
    use super::*;
    use crate::webcodex_runner::execution_io::ReaderDrainOutcome;

    #[test]
    fn r4_incomplete_output_cannot_prove_test_count() {
        use webcodex_core::validation_evidence::CargoTestCountEvidenceStatus;
        let complete = ShellJobTestCountEvidence {
            tests_detected: true,
            tests_run_count: Some(3),
            tests_passed: Some(3),
            tests_failed: Some(0),
            status: CargoTestCountEvidenceStatus::CompleteSummary,
        };
        let preserved = windows_worker_count_evidence(Some(complete.clone()), false).unwrap();
        assert_eq!(preserved.tests_run_count, Some(3));
        let incomplete = windows_worker_count_evidence(Some(complete), true).unwrap();
        assert!(incomplete.is_valid());
        assert!(incomplete.tests_detected);
        assert_eq!(
            incomplete.status,
            CargoTestCountEvidenceStatus::IncompleteStream
        );
        assert_eq!(incomplete.tests_run_count, None);
        assert_eq!(incomplete.tests_passed, None);
        assert_eq!(incomplete.tests_failed, None);
        assert!(windows_worker_count_evidence(None, true).is_none());
    }

    #[test]
    fn closeout_worker_terminal_and_next_step_fail_closed() {
        for status in ["completed", "stopped", "timeout", "failed"] {
            for validation in [false, true] {
                for (tree_ok, detached, failed, output_unconfirmed) in [
                    (true, 0, 0, false),
                    (false, 0, 0, false),
                    (true, 1, 0, false),
                    (true, 0, 1, false),
                    (false, 1, 1, true),
                    (true, 0, 0, true),
                ] {
                    let original = (status.to_string(), Some(0), None);
                    let next = windows_worker_terminal_status(
                        original.clone(),
                        validation,
                        if tree_ok {
                            Ok(())
                        } else {
                            Err("fixture".into())
                        },
                        ReaderDrainOutcome {
                            detached,
                            failed,
                            output_unconfirmed,
                        },
                    );
                    if tree_ok && detached == 0 && failed == 0 && !output_unconfirmed {
                        assert_eq!(next, original);
                    } else {
                        assert_eq!(next.0, "failed");
                        assert_eq!(next.1, None);
                        assert!(!(next.0 == "completed"));
                        if validation {
                            assert!(
                                validation_failed_step(&next.0, next.2.as_deref(), "fixture")
                                    .is_none()
                            );
                        } else {
                            assert_eq!(
                                raw_shell_job_terminal_lifecycle(&next.0, next.1),
                                ShellCommandExecutionState::OutcomeUnknown,
                            );
                        }
                    }
                }
            }
        }
    }
}

/// A fully prepared local Shell/validation plan, before any child is spawned.
pub(super) struct PreparedShellJob {
    pub(super) job_id: String,
    pub(super) operation: RunnerJobOperation,
    pub(super) policy: RunnerPolicy,
    pub(super) steps: Vec<ShellJobValidationStep>,
    pub(super) timeout_secs: u64,
    pub(super) validation: bool,
    pub(super) capture_cargo_test_count: bool,
    pub(super) node_report: Option<super::node_report::NodeReport>,
    pub(super) step_count: usize,
    pub(super) commands: VecDeque<std::process::Command>,
    pub(super) prepared_profile: Option<Arc<crate::webcodex_runner::shell::PreparedShellProfile>>,
}

impl JobManager {
    pub(super) fn start_prepared_shell_job(&self, prepared: PreparedShellJob) {
        let PreparedShellJob {
            job_id,
            operation,
            policy,
            steps,
            timeout_secs,
            validation,
            capture_cargo_test_count,
            node_report,
            step_count,
            mut commands,
            prepared_profile,
        } = prepared;
        let stop_requested = {
            let _lifecycle = lock_unpoison(&self.lifecycle);
            if self.shutting_down.load(Ordering::SeqCst) {
                None
            } else {
                let mut jobs = lock_unpoison(&self.jobs);
                let Some(job) = jobs.get_mut(&job_id) else {
                    return;
                };
                job.slot_reserved = true;
                Some(Arc::clone(&job.stop_requested))
            }
        };
        let Some(stop_requested) = stop_requested else {
            self.shutdown_rejection(&operation);
            return;
        };
        // Preserve the pre-start proof boundary explicitly. A stop/shutdown
        // observed here is still known to precede ManagedChild::spawn; the
        // fence below is intentionally repeated after spawn because that later
        // race can no longer claim NotStarted.
        if stop_requested.load(Ordering::SeqCst) {
            self.fail_job(&operation, "job stopped before start".to_string(), None);
            return;
        }
        if self.shutting_down.load(Ordering::SeqCst) {
            self.shutdown_rejection(&operation);
            return;
        }
        #[cfg(all(test, windows))]
        super::p1_observer::start_before(&job_id);
        let start = Instant::now();
        #[cfg(all(test, windows))]
        super::p1_observer::start_after(&job_id, timeout_secs.min(policy.max_timeout_secs).max(1));
        struct TaskTempDirGuard(PathBuf);
        impl Drop for TaskTempDirGuard {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let mut command = commands.pop_front().expect("validated non-empty plan");
        let egress_proxy = if matches!(
            policy.egress.mode,
            webcodex_core::egress_policy::EgressMode::Allowlist
                | webcodex_core::egress_policy::EgressMode::PublicOnly
        ) && policy.sandbox.mode
            != webcodex_core::security_plane::SandboxMode::OsSandbox
        {
            match EgressProxy::start(policy.egress_policy()) {
                Ok(proxy) => {
                    let proxy_url = proxy.proxy_url();
                    for (key, value) in proxy_env_pairs(&proxy_url) {
                        command.env(key, value);
                    }
                    Some((proxy, proxy_url))
                }
                Err(error) => {
                    if validation {
                        eprintln!("webcodex-runner: egress_proxy_unavailable: {error}");
                        self.fail_job(
                            &operation,
                            VALIDATION_STEP_SPAWN_FAILED_CODE.to_string(),
                            Some(ShellJobValidationProgress {
                                completed: 0,
                                current_step: None,
                                failed_step: None,
                            }),
                        );
                    } else {
                        let prefix = prepared_profile
                            .as_ref()
                            .map(|profile| {
                                format!("failed to spawn shell profile '{}'", profile.profile_name)
                            })
                            .unwrap_or_else(|| "failed to spawn command".to_string());
                        self.fail_job(
                            &operation,
                            format!("{prefix}: egress_proxy_unavailable: {error}"),
                            None,
                        );
                    }
                    return;
                }
            }
        } else {
            None
        };
        let (job_egress_proxy, job_egress_proxy_url) = match egress_proxy {
            Some((proxy, proxy_url)) => (Some(proxy), Some(proxy_url)),
            None => (None, None),
        };
        let command_root = command.get_current_dir().map(Path::to_path_buf);
        let task_temp = policy
            .create_task_temp_dir(command_root.as_deref(), "job")
            .ok()
            .map(|path| {
                command
                    .env("TMPDIR", &path)
                    .env("TEMP", &path)
                    .env("TMP", &path);
                let guard_path = path.clone();
                (path, TaskTempDirGuard(guard_path))
            });
        let extra_writable = task_temp
            .as_ref()
            .map(|(path, _)| vec![path.clone()])
            .unwrap_or_default();
        let spawn_options = policy.spawn_options(command_root.as_deref(), extra_writable.clone());
        let spawn = ManagedChild::spawn_with_policy(&mut command, spawn_options);
        let mut child = match spawn {
            Ok(child) => child,
            Err(e) => {
                if validation {
                    self.fail_job(
                        &operation,
                        VALIDATION_STEP_SPAWN_FAILED_CODE.to_string(),
                        Some(ShellJobValidationProgress {
                            completed: 0,
                            current_step: None,
                            failed_step: None,
                        }),
                    );
                } else {
                    let error = prepared_profile
                        .as_ref()
                        .map(|profile_name| {
                            format!(
                                "failed to spawn shell profile '{}': {}",
                                profile_name.profile_name, e
                            )
                        })
                        .unwrap_or_else(|| format!("failed to spawn command: {}", e));
                    self.fail_job(&operation, error, None);
                }
                return;
            }
        };
        let input = if matches!(&operation, RunnerJobOperation::StartInteractiveProcess(_)) {
            let attached = child
                .take_stdin()
                .ok_or_else(|| std::io::Error::other("stdin pipe missing"))
                .and_then(input::InputChannel::attach);
            match attached {
                Ok(input) => Some(input),
                Err(_) => {
                    drop(child);
                    self.update_and_send(
                        &job_id,
                        post_spawn_interruption_delta(
                            &operation,
                            start.elapsed().as_millis() as u64,
                            "interactive input initialization failed",
                        ),
                    );
                    self.start_available_queued();
                    return;
                }
            }
        } else {
            None
        };
        if !matches!(&operation, RunnerJobOperation::StartInteractiveProcess(_)) {
            drop(child.take_stdin());
        }
        let mut stdout = child.take_stdout();
        let mut stderr = child.take_stderr();
        let mut child = Arc::new(Mutex::new(child));
        let post_spawn_rejection = {
            let _lifecycle = lock_unpoison(&self.lifecycle);
            let mut jobs = lock_unpoison(&self.jobs);
            let mut job = jobs.get_mut(&job_id);
            let rejection = post_spawn_interruption_reason(
                self.shutting_down.load(Ordering::SeqCst),
                stop_requested.load(Ordering::SeqCst),
                job.is_some(),
            );
            if rejection.is_none() {
                if let Some(job) = job.as_mut() {
                    job.child = Some(child.clone());
                    job.input = input.clone();
                }
            }
            rejection
        };
        if let Some(error) = post_spawn_rejection {
            let _ = terminate_managed_tree(&child);
            // ManagedChild::spawn succeeded before this fence. Even if the
            // termination request succeeds, the user command may already have
            // executed and we do not wait here for a trustworthy exit status.
            // Raw shell must therefore remain conservatively started/unknown;
            // never recycle the pre-start NotStarted evidence across this
            // spawn boundary.
            let delta = post_spawn_interruption_delta(
                &operation,
                start.elapsed().as_millis() as u64,
                error,
            );
            #[cfg(windows)]
            let delta = if validation {
                RunnerJobDelta {
                    error: Some(wait_failure_error(true, &std::io::Error::other(error))),
                    validation_progress: Some(ShellJobValidationProgress {
                        completed: 0,
                        current_step: None,
                        failed_step: None,
                    }),
                    ..delta
                }
            } else {
                delta
            };
            self.update_and_send(&job_id, delta);
            self.start_available_queued();
            return;
        }
        self.update_and_send(
            &job_id,
            RunnerJobDelta {
                status: "running".to_string(),
                validation_progress: validation.then(|| ShellJobValidationProgress {
                    completed: 0,
                    current_step: Some(steps[0].name.clone()),
                    failed_step: None,
                }),
                activity: Some(if validation {
                    validation_step_activity(&steps[0])
                } else {
                    process_running_activity()
                }),
                ..Default::default()
            },
        );
        let jobs = self.jobs.clone();
        let lifecycle = Arc::clone(&self.lifecycle);
        let shutting_down = Arc::clone(&self.shutting_down);
        let manager = self.clone_for_worker();
        let worker_guard = self.workers.enter();
        std::thread::spawn(move || {
            let _job_egress_proxy = job_egress_proxy;
            let _worker_guard = worker_guard;
            let timeout_secs = timeout_secs.min(policy.max_timeout_secs).max(1);
            let mut step_index = 0;
            #[cfg(windows)]
            let mut output_incomplete = false;
            let mut test_count_accumulator = capture_cargo_test_count
                .then(webcodex_core::cargo_test_count::CargoTestRunMetadataAccumulator::default);
            let (final_status, out, err, final_progress) = loop {
                // Each validation step gets its own bounded fast-poll window.
                // The Job-wide start instant remains the timeout authority.
                let step_poll_started = Instant::now();
                #[cfg(windows)]
                const OUTPUT_CHANNEL_CAPACITY: usize = WINDOWS_WORKER_OUTPUT_BATCH;
                #[cfg(not(windows))]
                const OUTPUT_CHANNEL_CAPACITY: usize = 64;
                let (tx, rx) = mpsc::sync_channel::<OutputChunk>(OUTPUT_CHANNEL_CAPACITY);
                let mut readers = Vec::new();
                #[cfg(windows)]
                let missing_output_pipe = stdout.is_none() || stderr.is_none();
                if let Some(stdout) = stdout {
                    #[cfg(all(test, windows))]
                    let stdout = super::p1_observer::gate_reader(&job_id, stdout);
                    readers.push(local_worker_reader(
                        stdout,
                        tx.clone(),
                        true,
                        OutputTextSource::LocalProcess,
                    ));
                }
                if let Some(stderr) = stderr {
                    #[cfg(all(test, windows))]
                    let stderr = super::p1_observer::gate_reader(&job_id, stderr);
                    readers.push(local_worker_reader(
                        stderr,
                        tx.clone(),
                        false,
                        OutputTextSource::LocalProcess,
                    ));
                }
                drop(tx);
                let step_status = loop {
                    #[cfg(windows)]
                    let (out, err, batch_end) = drain_windows_worker_output_batch(&rx, || {
                        stop_requested.load(Ordering::SeqCst)
                            || start.elapsed() >= Duration::from_secs(timeout_secs)
                    });
                    #[cfg(not(windows))]
                    let (out, err) = {
                        let mut out = String::new();
                        let mut err = String::new();
                        while let Ok(chunk) = rx.try_recv() {
                            match chunk {
                                OutputChunk::Stdout(text) => out.push_str(&text),
                                OutputChunk::Stderr(text) => err.push_str(&text),
                            }
                        }
                        (out, err)
                    };
                    if !out.is_empty() || !err.is_empty() {
                        observe_cargo_test_count_chunks(&mut test_count_accumulator, &out, &err);
                        let activity = validation
                            .then(|| cargo_activity_from_stderr(&steps[step_index], &err))
                            .flatten();
                        manager.update_and_send(
                            &job_id,
                            RunnerJobDelta {
                                status: "running".to_string(),
                                stdout_chunk: (!out.is_empty()).then_some(out),
                                stderr_chunk: (!err.is_empty()).then_some(err),
                                validation_progress: validation.then(|| {
                                    ShellJobValidationProgress {
                                        completed: step_index,
                                        current_step: Some(steps[step_index].name.clone()),
                                        failed_step: None,
                                    }
                                }),
                                activity,
                                ..Default::default()
                            },
                        );
                    }
                    let wait_result = {
                        let mut child = lock_unpoison(&child);
                        child.try_wait()
                    };
                    match wait_result {
                        Ok(Some(status)) => {
                            let stopped = stop_requested.load(Ordering::SeqCst);
                            break (
                                if stopped {
                                    "stopped"
                                } else if status.success() {
                                    "completed"
                                } else {
                                    "failed"
                                }
                                .to_string(),
                                Some(status.code().unwrap_or(-1)),
                                if stopped {
                                    Some("job stopped by request".to_string())
                                } else {
                                    None
                                },
                            );
                        }
                        Ok(None) => {
                            if stop_requested.load(Ordering::SeqCst) {
                                #[cfg(not(windows))]
                                let _ = terminate_managed_tree(&child);
                                break (
                                    "stopped".to_string(),
                                    Some(-1),
                                    Some("job stopped by request".to_string()),
                                );
                            }
                            if start.elapsed() >= Duration::from_secs(timeout_secs) {
                                #[cfg(all(test, windows))]
                                super::p1_observer::timeout_boundary(&job_id);
                                stop_requested.store(true, Ordering::SeqCst);
                                #[cfg(not(windows))]
                                let _ = terminate_managed_tree(&child);
                                break (
                                    "timeout".to_string(),
                                    Some(-1),
                                    Some(format!("job timed out after {} seconds", timeout_secs)),
                                );
                            }
                        }
                        Err(e) => {
                            // The host lost track of a process it started.
                            // For a validation job that must arrive as a
                            // machine-readable infrastructure code: the step
                            // did not fail, its outcome is simply unknown,
                            // and saying "check failed" would blame the
                            // project for the executor's problem.
                            eprintln!("webcodex-runner failed to wait job {job_id}: {e}");
                            break (
                                "failed".to_string(),
                                None,
                                Some(wait_failure_error(validation, &e)),
                            );
                        }
                    }
                    #[cfg(windows)]
                    if batch_end == WorkerOutputBatchEnd::Limit {
                        // Check child/stop/deadline between every bounded batch;
                        // don't throttle a continuously active but owned pipe.
                        continue;
                    }
                    #[cfg(windows)]
                    let sleep = local_shell_poll_interval(step_poll_started.elapsed())
                        .min(Duration::from_secs(timeout_secs).saturating_sub(start.elapsed()));
                    #[cfg(not(windows))]
                    let sleep = local_shell_poll_interval(step_poll_started.elapsed());
                    std::thread::sleep(sleep);
                };
                // A direct child can exit while a background descendant keeps
                // stdout/stderr open. Give the tree a short window to exit on
                // its own, then force-terminate whatever remains before the
                // bounded reader join, so cleanup cannot wait forever on EOF.
                #[cfg(all(test, windows))]
                super::p1_observer::event(&job_id, "tree_begin");
                #[cfg(windows)]
                let tree = crate::webcodex_runner::execution_io::close_windows_worker_tree(
                    &child,
                    matches!(step_status.0.as_str(), "stopped" | "timeout"),
                );
                #[cfg(all(test, windows))]
                super::p1_observer::event(&job_id, "tree_decision_reader_begin");
                #[cfg(not(windows))]
                cleanup_managed_tree(&child);
                #[cfg(windows)]
                let (out, err) = (String::new(), String::new());
                #[cfg(windows)]
                let mut readers = drain_windows_worker_readers_until(
                    readers,
                    &rx,
                    Instant::now() + Duration::from_secs(1),
                    |out, err| {
                        observe_cargo_test_count_chunks(&mut test_count_accumulator, &out, &err);
                        manager.update_and_send(
                            &job_id,
                            RunnerJobDelta {
                                status: "running".to_string(),
                                stdout_chunk: (!out.is_empty()).then_some(out),
                                stderr_chunk: (!err.is_empty()).then_some(err),
                                ..Default::default()
                            },
                        );
                    },
                );
                #[cfg(not(windows))]
                let (mut out, mut err) = (String::new(), String::new());
                #[cfg(not(windows))]
                let readers = crate::webcodex_runner::execution_io::drain_reader_outcome_until(
                    readers,
                    &rx,
                    &mut out,
                    &mut err,
                    Instant::now() + Duration::from_secs(1),
                );
                #[cfg(windows)]
                {
                    // Both output pipes are required by the prepared command.
                    // Absence is not EOF and cannot confirm complete output.
                    readers.output_unconfirmed |= missing_output_pipe;
                    #[cfg(test)]
                    {
                        super::p1_observer::event(&job_id, "reader_decision");
                        super::p1_observer::cleanup(
                            &job_id,
                            tree.is_ok(),
                            readers.detached,
                            readers.failed,
                            readers.output_unconfirmed,
                            &child,
                        );
                        if super::p1_observer::inject_reader_unknown(&job_id) {
                            readers.output_unconfirmed = true;
                        }
                    }
                    output_incomplete |=
                        readers.output_unconfirmed || readers.detached != 0 || readers.failed != 0;
                }
                #[cfg(windows)]
                let step_status =
                    windows_worker_terminal_status(step_status, validation, tree, readers);
                #[cfg(not(windows))]
                let _ = readers;
                observe_cargo_test_count_chunks(&mut test_count_accumulator, &out, &err);
                if step_status.0 == "completed" && step_index + 1 < step_count {
                    step_index += 1;
                    if stop_requested.load(Ordering::SeqCst) {
                        break (
                            (
                                "stopped".to_string(),
                                Some(-1),
                                Some("job stopped by request".to_string()),
                            ),
                            out,
                            err,
                            validation.then_some(ShellJobValidationProgress {
                                completed: step_index,
                                current_step: None,
                                failed_step: None,
                            }),
                        );
                    }
                    {
                        let _lifecycle_guard = lock_unpoison(&lifecycle);
                        if shutting_down.load(Ordering::SeqCst)
                            || stop_requested.load(Ordering::SeqCst)
                        {
                            break (
                                (
                                    "stopped".to_string(),
                                    Some(-1),
                                    Some("job stopped by request".to_string()),
                                ),
                                out,
                                err,
                                validation.then_some(ShellJobValidationProgress {
                                    completed: step_index,
                                    current_step: None,
                                    failed_step: None,
                                }),
                            );
                        }
                    }
                    // Cleanup consumed part of the original Job budget. Do
                    // not dispatch a new validation step after that deadline.
                    #[cfg(windows)]
                    if start.elapsed() >= Duration::from_secs(timeout_secs) {
                        stop_requested.store(true, Ordering::SeqCst);
                        break (
                            (
                                "timeout".to_string(),
                                Some(-1),
                                Some(format!("job timed out after {} seconds", timeout_secs)),
                            ),
                            out,
                            err,
                            validation.then_some(ShellJobValidationProgress {
                                completed: step_index,
                                current_step: None,
                                failed_step: None,
                            }),
                        );
                    }
                    let mut next_command = commands
                        .pop_front()
                        .expect("one command per validation step");
                    if let Some((task_path, _)) = &task_temp {
                        next_command
                            .env("TMPDIR", task_path)
                            .env("TEMP", task_path)
                            .env("TMP", task_path);
                    }
                    if let Some(proxy_url) = job_egress_proxy_url.as_deref() {
                        for (key, value) in proxy_env_pairs(proxy_url) {
                            next_command.env(key, value);
                        }
                    }
                    let next_root = next_command.get_current_dir().map(Path::to_path_buf);
                    let spawn = ManagedChild::spawn_with_policy(
                        &mut next_command,
                        policy.spawn_options(next_root.as_deref(), extra_writable.clone()),
                    );
                    let mut next = match spawn {
                        Ok(child) => child,
                        Err(_error) => {
                            break (
                                (
                                    "failed".to_string(),
                                    None,
                                    Some(VALIDATION_STEP_SPAWN_FAILED_CODE.to_string()),
                                ),
                                out,
                                err,
                                validation.then_some(ShellJobValidationProgress {
                                    completed: step_index,
                                    current_step: None,
                                    failed_step: None,
                                }),
                            )
                        }
                    };
                    drop(next.take_stdin());
                    let next_stdout = next.take_stdout();
                    let next_stderr = next.take_stderr();
                    let next = Arc::new(Mutex::new(next));
                    let reject_for_shutdown = {
                        let _lifecycle_guard = lock_unpoison(&lifecycle);
                        if shutting_down.load(Ordering::SeqCst)
                            || stop_requested.load(Ordering::SeqCst)
                        {
                            true
                        } else if let Some(job) = lock_unpoison(&jobs).get_mut(&job_id) {
                            job.child = Some(Arc::clone(&next));
                            false
                        } else {
                            true
                        }
                    };
                    if reject_for_shutdown {
                        let _ = terminate_managed_tree(&next);
                        // This later step was already spawned; never claim
                        // a confirmed stop across an unobserved exit/EOF.
                        #[cfg(windows)]
                        let status = windows_worker_terminal_status(
                            (
                                "stopped".to_string(),
                                Some(-1),
                                Some("job stopped by request".to_string()),
                            ),
                            validation,
                            Err("next step spawned before shutdown fence".into()),
                            Default::default(),
                        );
                        #[cfg(not(windows))]
                        let status = (
                            "stopped".to_string(),
                            Some(-1),
                            Some("job stopped by request".to_string()),
                        );
                        break (
                            status,
                            out,
                            err,
                            validation.then_some(ShellJobValidationProgress {
                                completed: step_index,
                                current_step: None,
                                failed_step: None,
                            }),
                        );
                    }
                    child = next;
                    manager.update_and_send(
                        &job_id,
                        RunnerJobDelta {
                            status: "running".to_string(),
                            stdout_chunk: (!out.is_empty()).then_some(out),
                            stderr_chunk: (!err.is_empty()).then_some(err),
                            validation_progress: validation.then(|| ShellJobValidationProgress {
                                completed: step_index,
                                current_step: Some(steps[step_index].name.clone()),
                                failed_step: None,
                            }),
                            activity: validation
                                .then(|| validation_step_activity(&steps[step_index])),
                            ..Default::default()
                        },
                    );
                    stdout = next_stdout;
                    stderr = next_stderr;
                    continue;
                }
                let progress = validation.then(|| ShellJobValidationProgress {
                    completed: if step_status.0 == "completed" {
                        steps.len()
                    } else {
                        step_index
                    },
                    current_step: None,
                    // An infrastructure code names no failed step: the
                    // connector reads `failed_step` as "this check rejected
                    // the work", which is exactly what did not happen.
                    failed_step: validation_failed_step(
                        &step_status.0,
                        step_status.2.as_deref(),
                        &steps[step_index].name,
                    ),
                });
                break (step_status, out, err, progress);
            };
            let command_execution_state = (!validation)
                .then(|| raw_shell_job_terminal_lifecycle(&final_status.0, final_status.1));
            let test_count_evidence = node_report
                .as_ref()
                .map(|report| report.evidence(&final_status.0, final_status.1))
                .or_else(|| finish_cargo_test_count_evidence(test_count_accumulator));
            #[cfg(windows)]
            let test_count_evidence =
                windows_worker_count_evidence(test_count_evidence, output_incomplete);
            // Aggregate evidence is durable; raw report and private directory are
            // cleaned before terminal delivery, including failure/timeout/stop.
            drop(node_report);
            manager.update_and_send(
                &job_id,
                RunnerJobDelta {
                    status: final_status.0,
                    stdout_chunk: (!out.is_empty()).then_some(out),
                    stderr_chunk: (!err.is_empty()).then_some(err),
                    exit_code: final_status.1,
                    duration_ms: Some(start.elapsed().as_millis() as u64),
                    error: final_status.2,
                    command_execution_state,
                    stream_limit_bytes: None,
                    validation_progress: final_progress,
                    test_count_evidence,
                    format_mutation: None,
                    build_artifacts: None,
                    activity: None,
                    finished: true,
                },
            );
            manager.start_available_queued();
        });
    }
}
