//! One ACP turn, prompt-dispatch fencing, and owned process I/O cleanup.

use super::protocol::{
    error_frame, normalize_update_raw, notification_frame, permission_event, remaining_run_budget,
    request_frame, result_frame, wait_outbound_write, AcpFailure, AcpOutboundWriter,
    OutboundWriteOutcome, ReaderEvent,
};
use super::store::DurableDispatchPhase;
use super::*;

impl CodingAgentManager {
    pub(super) fn terminate_run_io(
        &self,
        child: &mut ManagedChild,
        outbound: &mut AcpOutboundWriter,
    ) {
        let _ = child.terminate_tree();
        outbound.close();
        let deadline = Instant::now() + ACP_IO_CLEANUP_TIMEOUT;
        let _ = outbound.wait_finished_until(deadline);
        let remaining = deadline.saturating_duration_since(Instant::now());
        if !remaining.is_zero() {
            let _ = child.wait_tree_exit(remaining);
        }
        let _ = child.try_wait();
        let _ = self.worker_threads.reap_finished();
    }

    fn cleanup_run_io(&self, child: &mut ManagedChild, outbound: &mut AcpOutboundWriter) {
        outbound.close();
        let graceful_deadline = Instant::now() + ACP_IO_CLEANUP_TIMEOUT;
        loop {
            if child.try_wait().ok().flatten().is_some() {
                break;
            }
            if Instant::now() >= graceful_deadline {
                let _ = child.terminate_tree();
                break;
            }
            thread::sleep(ACP_POLL);
        }
        let forced_deadline = Instant::now() + ACP_IO_CLEANUP_TIMEOUT;
        let _ = outbound.wait_finished_until(forced_deadline);
        let remaining = forced_deadline.saturating_duration_since(Instant::now());
        if !remaining.is_zero() {
            let _ = child.wait_tree_exit(remaining);
        }
        let _ = child.try_wait();
        let _ = self.worker_threads.reap_finished();
    }

    fn write_post_prompt_frame(
        &self,
        run_id: &str,
        entry: &Arc<RunEntry>,
        child: &mut ManagedChild,
        outbound: &mut AcpOutboundWriter,
        frame: std::io::Result<Vec<u8>>,
        deadline: Instant,
        observe_cancel: bool,
        uncertainty_code: &str,
    ) -> bool {
        let frame = match frame {
            Ok(frame) => frame,
            Err(_) => {
                AcpFailure::InvalidFrame.diagnose(
                    run_id,
                    uncertainty_code,
                    child.try_wait().ok().flatten(),
                );
                self.terminate_run_io(child, outbound);
                self.mark_lost(run_id, entry, uncertainty_code);
                return false;
            }
        };
        let pending = match outbound.start_frame(frame) {
            Ok(pending) => pending,
            Err(error) => {
                error.diagnose(run_id, uncertainty_code, child.try_wait().ok().flatten());
                self.terminate_run_io(child, outbound);
                self.mark_lost(run_id, entry, uncertainty_code);
                return false;
            }
        };
        let cancelled = observe_cancel.then_some(&entry.cancel_requested);
        match wait_outbound_write(pending, deadline, cancelled, Some(&self.accepting)) {
            OutboundWriteOutcome::Written => true,
            outcome => {
                let failure = outcome.failure().expect("non-written outcome");
                failure.diagnose(run_id, uncertainty_code, child.try_wait().ok().flatten());
                self.terminate_run_io(child, outbound);
                self.mark_lost(run_id, entry, uncertainty_code);
                false
            }
        }
    }

    pub(super) fn run_turn(
        self: Arc<Self>,
        request: webcodex_core::coding_agent::CodingAgentStartRequest,
        provider: Arc<ProviderEntry>,
        environment: Vec<(String, std::ffi::OsString)>,
        entry: Arc<RunEntry>,
        effective_policy: RunnerPolicy,
    ) {
        let _policy_guard = ActivePolicyGuard::new(effective_policy);
        let run_deadline = Instant::now() + Duration::from_secs(request.timeout_secs);
        if self.pre_prompt_should_stop(&request.run_id, &entry, run_deadline, "initialize") {
            return;
        }
        let mut command = Command::new(&provider.config.executable);
        command.args(&provider.config.args).env_clear();
        webcodex_process::mark_command_environment_isolated(&mut command);
        for (key, value) in environment {
            command.env(key, value);
        }
        command.current_dir(&request.project_root);
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = match crate::webcodex_runner::config::spawn_background_with_default_policy(
            &mut command,
        ) {
            Ok(child) => child,
            Err(error) => {
                let failure = AcpFailure::SpawnIo(error.kind()).diagnose(
                    &request.run_id,
                    "coding_agent_spawn_failed",
                    None,
                );
                self.setup_failure(
                    &request.run_id,
                    &entry,
                    "coding_agent_spawn_failed",
                    failure.safe_message(),
                );
                return;
            }
        };
        if self.pre_prompt_should_stop(&request.run_id, &entry, run_deadline, "initialize") {
            let _ = child.terminate_tree();
            let _ = child.wait();
            return;
        }
        let stdin = match child.child_mut().stdin.take() {
            Some(stdin) => stdin,
            None => {
                self.setup_failure(
                    &request.run_id,
                    &entry,
                    "coding_agent_stdio_unavailable",
                    "ACP stdin unavailable",
                );
                let _ = child.terminate_tree();
                return;
            }
        };
        let stdout = match child.child_mut().stdout.take() {
            Some(stdout) => stdout,
            None => {
                self.setup_failure(
                    &request.run_id,
                    &entry,
                    "coding_agent_stdio_unavailable",
                    "ACP stdout unavailable",
                );
                let _ = child.terminate_tree();
                return;
            }
        };
        let stderr = child.child_mut().stderr.take();
        if let Some(stderr) = stderr {
            let _ = thread::Builder::new()
                .name("wc-acp-stderr".to_string())
                .spawn(move || {
                    let _ = std::io::copy(&mut BufReader::new(stderr), &mut std::io::sink());
                });
        }
        let mut outbound = match AcpOutboundWriter::spawn(stdin, &self.worker_threads) {
            Ok(outbound) => outbound,
            Err(error) => {
                self.setup_transport_failure(
                    &request.run_id,
                    &entry,
                    &mut child,
                    "coding_agent_writer_unavailable",
                    AcpFailure::WorkerIo(error.kind()),
                );
                let _ = child.terminate_tree();
                let _ = child.wait_tree_exit(ACP_IO_CLEANUP_TIMEOUT);
                let _ = child.try_wait();
                return;
            }
        };
        let (tx, rx) = mpsc::sync_channel(32);
        let _reader =
            match thread::Builder::new()
                .name("wc-acp-stdout".to_string())
                .spawn(move || {
                    let mut reader = BufReader::new(stdout);
                    loop {
                        let mut line = String::new();
                        match reader.read_line(&mut line) {
                            Ok(0) => {
                                let _ = tx.send(ReaderEvent::Eof);
                                break;
                            }
                            Ok(_) if line.len() <= ACP_MESSAGE_MAX_BYTES => {
                                let event = match serde_json::from_str::<
                                    Box<serde_json::value::RawValue>,
                                >(&line)
                                {
                                    Ok(raw) => match serde_json::from_str::<Value>(raw.get()) {
                                        Ok(value) => ReaderEvent::RawMessage { value, raw },
                                        Err(_) => ReaderEvent::Malformed,
                                    },
                                    Err(_) => ReaderEvent::Malformed,
                                };
                                if tx.send(event).is_err() {
                                    break;
                                }
                            }
                            Ok(_) => {
                                let _ = tx.send(ReaderEvent::TooLarge);
                                break;
                            }
                            Err(error) => {
                                let _ = tx.send(ReaderEvent::Io(error.kind()));
                                break;
                            }
                        }
                    }
                }) {
                Ok(handle) => handle,
                Err(error) => {
                    self.setup_transport_failure(
                        &request.run_id,
                        &entry,
                        &mut child,
                        "coding_agent_reader_unavailable",
                        AcpFailure::WorkerIo(error.kind()),
                    );
                    self.terminate_run_io(&mut child, &mut outbound);
                    return;
                }
            };

        let Some((session_id, next_id)) = self.initialize_session(
            &request,
            &provider,
            &entry,
            &mut child,
            &mut outbound,
            &rx,
            run_deadline,
        ) else {
            return;
        };

        #[cfg(test)]
        {
            let barrier = self.prompt_dispatch_test_barrier.lock().unwrap().clone();
            if let Some(barrier) = barrier {
                barrier.wait();
            }
        }
        let prompt_id = next_id;
        let prompt_frame = match request_frame(
            prompt_id,
            "session/prompt",
            json!({
                "sessionId": session_id,
                "prompt": [{"type":"text","text":request.instruction}]
            }),
        ) {
            Ok(frame) => frame,
            Err(_) => {
                self.setup_transport_failure(
                    &request.run_id,
                    &entry,
                    &mut child,
                    "coding_agent_prompt_write_failed",
                    AcpFailure::InvalidFrame,
                );
                self.terminate_run_io(&mut child, &mut outbound);
                return;
            }
        };
        let mut prompt_gate = entry.prompt_dispatch.lock().unwrap();
        if entry.snapshot().state.terminal()
            || entry.cancel_requested.load(Ordering::Acquire)
            || !self.accepting.load(Ordering::Acquire)
        {
            if !entry.snapshot().state.terminal() {
                entry.cancel_requested.store(true, Ordering::Release);
                self.finish_pre_prompt_cancelled(&request.run_id, &entry);
            }
            drop(prompt_gate);
            self.terminate_run_io(&mut child, &mut outbound);
            return;
        }

        if remaining_run_budget(run_deadline).is_none() {
            self.setup_timeout(&request.run_id, &entry, "session/prompt");
            drop(prompt_gate);
            self.terminate_run_io(&mut child, &mut outbound);
            return;
        }

        // Irreversible uncertainty barrier: durable state is committed before the
        // first byte of session/prompt can be handed to the sole stdin writer.
        if self
            .persist_phase(
                &request.run_id,
                &entry,
                DurableDispatchPhase::PromptDispatchMayHaveOccurred,
                CodingAgentRunState::Running,
                CodingAgentExecutionState::OutcomeUnknown,
                None,
            )
            .is_err()
        {
            self.setup_failure(
                &request.run_id,
                &entry,
                "coding_agent_dispatch_barrier_failed",
                "ACP prompt dispatch barrier could not be persisted",
            );
            drop(prompt_gate);
            self.terminate_run_io(&mut child, &mut outbound);
            return;
        }
        #[cfg(test)]
        {
            let delay = *self.prompt_after_barrier_test_delay.lock().unwrap();
            if let Some(delay) = delay {
                thread::sleep(delay);
            }
        }
        if remaining_run_budget(run_deadline).is_none() {
            self.setup_timeout(&request.run_id, &entry, "session/prompt");
            drop(prompt_gate);
            self.terminate_run_io(&mut child, &mut outbound);
            return;
        }
        // Shutdown intent may become visible while the durable uncertainty barrier
        // is being written. The gate is still pre-prompt, so overwrite the durable
        // barrier with truthful cancelled/not_started state before writer handoff.
        if !self.accepting.load(Ordering::Acquire) {
            entry.cancel_requested.store(true, Ordering::Release);
            self.finish_pre_prompt_cancelled(&request.run_id, &entry);
            drop(prompt_gate);
            self.terminate_run_io(&mut child, &mut outbound);
            return;
        }

        // Mark possible dispatch before the writer can consume any prompt byte.
        // If the bounded queue handoff itself fails, no prompt byte was writable,
        // so restore the in-memory gate while it is still exclusively held.
        *prompt_gate = PromptDispatchGateState::PromptDispatchMayHaveOccurred;
        let prompt_pending = match outbound.start_frame(prompt_frame) {
            Ok(pending) => pending,
            Err(error) => {
                *prompt_gate = PromptDispatchGateState::PrePrompt;
                self.setup_transport_failure(
                    &request.run_id,
                    &entry,
                    &mut child,
                    "coding_agent_prompt_write_failed",
                    error,
                );
                drop(prompt_gate);
                self.terminate_run_io(&mut child, &mut outbound);
                return;
            }
        };
        // The authoritative possible-dispatch boundary is the successful writer
        // handoff. Never retain this gate while waiting on ChildStdin backpressure.
        drop(prompt_gate);
        match wait_outbound_write(
            prompt_pending,
            run_deadline,
            Some(&entry.cancel_requested),
            Some(&self.accepting),
        ) {
            OutboundWriteOutcome::Written => {
                entry.update_snapshot(|snapshot| {
                    snapshot.execution_state = CodingAgentExecutionState::Started
                });
                let _ = self.persist_from_entry(
                    &request.run_id,
                    &entry,
                    DurableDispatchPhase::PromptDispatchMayHaveOccurred,
                );
            }
            outcome => {
                let failure = outcome.failure().expect("non-written outcome");
                failure.diagnose(
                    &request.run_id,
                    "session/prompt",
                    child.try_wait().ok().flatten(),
                );
                self.terminate_run_io(&mut child, &mut outbound);
                self.mark_lost(
                    &request.run_id,
                    &entry,
                    "coding_agent_prompt_write_uncertain",
                );
                return;
            }
        }

        let mut cancel_sent = false;
        let mut cancel_deadline = None;
        loop {
            if entry.cancel_requested.load(Ordering::Acquire)
                || Instant::now() >= run_deadline
                || !self.accepting.load(Ordering::Acquire)
            {
                if !cancel_sent {
                    let deadline =
                        *cancel_deadline.get_or_insert_with(|| Instant::now() + ACP_CANCEL_GRACE);
                    if !self.write_post_prompt_frame(
                        &request.run_id,
                        &entry,
                        &mut child,
                        &mut outbound,
                        notification_frame("session/cancel", json!({"sessionId":session_id})),
                        deadline,
                        false,
                        "coding_agent_cancel_write_uncertain",
                    ) {
                        return;
                    }
                    cancel_sent = true;
                }
            }
            if cancel_deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                self.terminate_run_io(&mut child, &mut outbound);
                self.mark_lost(
                    &request.run_id,
                    &entry,
                    "coding_agent_cancel_terminal_missing",
                );
                return;
            }
            let event = match rx.recv_timeout(ACP_POLL) {
                Ok(event) => event,
                Err(RecvTimeoutError::Timeout) => {
                    if let Some(status) = child.try_wait().ok().flatten() {
                        AcpFailure::ProcessExited.diagnose(
                            &request.run_id,
                            "session/prompt",
                            Some(status),
                        );
                        outbound.close();
                        let _ =
                            outbound.wait_finished_until(Instant::now() + ACP_IO_CLEANUP_TIMEOUT);
                        let _ = self.worker_threads.reap_finished();
                        self.mark_lost(&request.run_id, &entry, "coding_agent_process_exited");
                        return;
                    }
                    continue;
                }
                Err(RecvTimeoutError::Disconnected) => {
                    AcpFailure::Disconnected.diagnose(
                        &request.run_id,
                        "session/prompt",
                        child.try_wait().ok().flatten(),
                    );
                    self.terminate_run_io(&mut child, &mut outbound);
                    self.mark_lost(&request.run_id, &entry, "coding_agent_transport_lost");
                    return;
                }
            };
            let (message, raw_message) = match event {
                ReaderEvent::Message(message) => (message, None),
                ReaderEvent::RawMessage { value, raw } => (value, Some(raw)),
                other => {
                    AcpFailure::from_reader(other).diagnose(
                        &request.run_id,
                        "session/prompt",
                        child.try_wait().ok().flatten(),
                    );
                    self.terminate_run_io(&mut child, &mut outbound);
                    self.mark_lost(&request.run_id, &entry, "coding_agent_transport_lost");
                    return;
                }
            };
            {
                {
                    if message.get("method").and_then(Value::as_str) == Some("session/update") {
                        if let Some(event) = normalize_update_raw(
                            &message,
                            raw_message.as_deref().map_or("", |raw| raw.get()),
                        ) {
                            entry.push_event(event);
                        }
                        continue;
                    }
                    if message.get("method").and_then(Value::as_str)
                        == Some("session/request_permission")
                    {
                        let Some(id) = message.get("id").and_then(Value::as_u64) else {
                            self.terminate_run_io(&mut child, &mut outbound);
                            self.mark_lost(
                                &request.run_id,
                                &entry,
                                "coding_agent_permission_id_invalid",
                            );
                            return;
                        };
                        let params = message.get("params").cloned().unwrap_or(Value::Null);
                        let parsed_permission =
                            serde_json::from_value::<RequestPermissionRequest>(params.clone());
                        if parsed_permission.is_err() {
                            self.terminate_run_io(&mut child, &mut outbound);
                            self.mark_lost(
                                &request.run_id,
                                &entry,
                                "coding_agent_permission_invalid",
                            );
                            return;
                        }
                        entry.push_event(permission_event(&params));
                        entry.update_snapshot(|snapshot| {
                            snapshot.state = CodingAgentRunState::WaitingPermission
                        });
                        let raw_options = params
                            .get("options")
                            .and_then(Value::as_array)
                            .cloned()
                            .unwrap_or_default();
                        let filtered_options: Vec<Value> = raw_options
                            .into_iter()
                            .filter(|option| {
                                let kind = option
                                    .get("kind")
                                    .or_else(|| option.get("type"))
                                    .and_then(Value::as_str)
                                    .unwrap_or("")
                                    .to_ascii_lowercase();
                                !(kind.contains("always") || kind.contains("persistent"))
                            })
                            .collect();
                        let mut allow_once_option: Option<String> = None;
                        for option in &filtered_options {
                            let id = option
                                .get("optionId")
                                .or_else(|| option.get("option_id"))
                                .or_else(|| option.get("id"))
                                .and_then(Value::as_str)
                                .map(str::trim)
                                .filter(|value| !value.is_empty());
                            let kind = option
                                .get("kind")
                                .or_else(|| option.get("type"))
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_ascii_lowercase();
                            if kind == "allow_once" && allow_once_option.is_none() {
                                allow_once_option = id.map(str::to_string);
                            }
                        }
                        let permission_deadline =
                            (Instant::now() + self.permission_timeout).min(run_deadline);
                        let rpc_request_id = id.to_string();
                        let tool_call_hash = webcodex_core::control_plane::sha256_hex(
                            webcodex_core::control_plane::canonical_json(&params).as_bytes(),
                        );
                        let mut selected_option: Option<String> = None;
                        let mut permission_emitted = false;
                        if let Some(allow_once_id) = allow_once_option {
                            let permission_rx = self.open_permission_waiter(
                                &request.run_id,
                                &session_id,
                                &rpc_request_id,
                            );
                            let remaining_secs = permission_deadline
                                .saturating_duration_since(Instant::now())
                                .as_secs()
                                .max(1);
                            let expires_at_unix_secs =
                                Utc::now().timestamp().saturating_add(remaining_secs as i64);
                            let emitted = self.send_permission_request(
                                RunnerEnvelope::AcpPermissionRequest {
                                    run_id: request.run_id.clone(),
                                    provider_instance_id: provider.instance_id.clone(),
                                    session_id: session_id.clone(),
                                    rpc_request_id: rpc_request_id.clone(),
                                    tool_call_hash: tool_call_hash.clone(),
                                    options: filtered_options,
                                    option_id: Some(allow_once_id.clone()),
                                    attempt_fence: None,
                                    expires_at_unix_secs: Some(expires_at_unix_secs),
                                },
                            );
                            if emitted {
                                permission_emitted = true;
                                loop {
                                    if entry.cancel_requested.load(Ordering::Acquire)
                                        || !self.accepting.load(Ordering::Acquire)
                                    {
                                        break;
                                    }
                                    let remaining = permission_deadline
                                        .saturating_duration_since(Instant::now());
                                    if remaining.is_zero() {
                                        break;
                                    }
                                    match permission_rx
                                        .recv_timeout(remaining.min(Duration::from_millis(50)))
                                    {
                                        Ok(message) => {
                                            if message.decision == "allow_once"
                                                && message.tool_call_hash == tool_call_hash
                                                && message.option_id.as_deref()
                                                    == Some(allow_once_id.as_str())
                                            {
                                                selected_option = Some(allow_once_id.clone());
                                            }
                                            break;
                                        }
                                        Err(RecvTimeoutError::Timeout) => continue,
                                        Err(RecvTimeoutError::Disconnected) => break,
                                    }
                                }
                            }
                            if permission_emitted && selected_option.is_none() {
                                self.notify_acp_permission_expired(
                                    &request.run_id,
                                    &session_id,
                                    &rpc_request_id,
                                    &tool_call_hash,
                                );
                            }
                            self.close_permission_waiter(
                                &request.run_id,
                                &session_id,
                                &rpc_request_id,
                            );
                        }
                        let lifecycle_interrupted = entry.cancel_requested.load(Ordering::Acquire)
                            || Instant::now() >= run_deadline
                            || !self.accepting.load(Ordering::Acquire);
                        let response_deadline = if lifecycle_interrupted {
                            *cancel_deadline
                                .get_or_insert_with(|| Instant::now() + ACP_CANCEL_GRACE)
                        } else {
                            (Instant::now() + ACP_CANCEL_GRACE).min(run_deadline)
                        };
                        let outcome = match selected_option {
                            Some(option_id) => json!({
                                "outcome":{"outcome":"selected","optionId": option_id}
                            }),
                            None => json!({"outcome":{"outcome":"cancelled"}}),
                        };
                        if !self.write_post_prompt_frame(
                            &request.run_id,
                            &entry,
                            &mut child,
                            &mut outbound,
                            result_frame(id, outcome),
                            response_deadline,
                            !lifecycle_interrupted,
                            "coding_agent_permission_response_uncertain",
                        ) {
                            return;
                        }
                        entry.update_snapshot(|snapshot| {
                            snapshot.state = CodingAgentRunState::Running
                        });
                        if (entry.cancel_requested.load(Ordering::Acquire)
                            || Instant::now() >= run_deadline
                            || !self.accepting.load(Ordering::Acquire))
                            && !cancel_sent
                        {
                            let deadline = *cancel_deadline
                                .get_or_insert_with(|| Instant::now() + ACP_CANCEL_GRACE);
                            if !self.write_post_prompt_frame(
                                &request.run_id,
                                &entry,
                                &mut child,
                                &mut outbound,
                                notification_frame(
                                    "session/cancel",
                                    json!({"sessionId":session_id}),
                                ),
                                deadline,
                                false,
                                "coding_agent_cancel_write_uncertain",
                            ) {
                                return;
                            }
                            cancel_sent = true;
                        }
                        continue;
                    }
                    if message.get("method").is_some() {
                        let deadline = *cancel_deadline
                            .get_or_insert_with(|| Instant::now() + ACP_CANCEL_GRACE);
                        if let Some(id) = message.get("id").and_then(Value::as_u64) {
                            if !self.write_post_prompt_frame(
                                &request.run_id,
                                &entry,
                                &mut child,
                                &mut outbound,
                                error_frame(id, -32601, "unsupported ACP client request"),
                                deadline,
                                true,
                                "coding_agent_transport_lost",
                            ) {
                                return;
                            }
                        }
                        if !cancel_sent {
                            if !self.write_post_prompt_frame(
                                &request.run_id,
                                &entry,
                                &mut child,
                                &mut outbound,
                                notification_frame(
                                    "session/cancel",
                                    json!({"sessionId":session_id}),
                                ),
                                deadline,
                                false,
                                "coding_agent_cancel_write_uncertain",
                            ) {
                                return;
                            }
                            cancel_sent = true;
                        }
                        continue;
                    }
                    if message.get("id").and_then(Value::as_u64) == Some(prompt_id) {
                        if let Some(error) = message.get("error") {
                            let failure = AcpFailure::rpc_rejected(error).diagnose(
                                &request.run_id,
                                "session/prompt",
                                child.try_wait().ok().flatten(),
                            );
                            self.finish_failed(
                                &request.run_id,
                                &entry,
                                "prompt_error",
                                failure.safe_message().to_string(),
                            );
                            self.cleanup_run_io(&mut child, &mut outbound);
                            return;
                        }
                        let Some(result) = message.get("result").cloned() else {
                            self.finish_failed(
                                &request.run_id,
                                &entry,
                                "invalid_prompt_response",
                                "missing prompt result".to_string(),
                            );
                            self.cleanup_run_io(&mut child, &mut outbound);
                            return;
                        };
                        let response: PromptResponse = match serde_json::from_value(result) {
                            Ok(response) => response,
                            Err(_) => {
                                self.finish_failed(
                                    &request.run_id,
                                    &entry,
                                    "unknown_stop_reason",
                                    "invalid or unknown ACP stopReason".to_string(),
                                );
                                self.cleanup_run_io(&mut child, &mut outbound);
                                return;
                            }
                        };
                        match response.stop_reason {
                            StopReason::EndTurn => self.finish_terminal(
                                &request.run_id,
                                &entry,
                                CodingAgentRunState::Completed,
                                CODING_AGENT_STOP_REASON_END_TURN,
                                None,
                            ),
                            StopReason::Cancelled => self.finish_terminal(
                                &request.run_id,
                                &entry,
                                CodingAgentRunState::Cancelled,
                                CODING_AGENT_STOP_REASON_CANCELLED,
                                None,
                            ),
                            StopReason::MaxTokens => self.finish_terminal(
                                &request.run_id,
                                &entry,
                                CodingAgentRunState::Failed,
                                CODING_AGENT_STOP_REASON_MAX_TOKENS,
                                Some("ACP turn reached max tokens"),
                            ),
                            StopReason::MaxTurnRequests => self.finish_terminal(
                                &request.run_id,
                                &entry,
                                CodingAgentRunState::Failed,
                                CODING_AGENT_STOP_REASON_MAX_TURN_REQUESTS,
                                Some("ACP turn reached max requests"),
                            ),
                            StopReason::Refusal => self.finish_terminal(
                                &request.run_id,
                                &entry,
                                CodingAgentRunState::Failed,
                                CODING_AGENT_STOP_REASON_REFUSAL,
                                Some("ACP agent refused the turn"),
                            ),
                            _ => self.finish_failed(
                                &request.run_id,
                                &entry,
                                "unknown_stop_reason",
                                "unknown ACP stop reason".to_string(),
                            ),
                        }
                        self.cleanup_run_io(&mut child, &mut outbound);
                        return;
                    }
                }
            }
        }
    }
}
