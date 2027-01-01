//! Phase 2 Gate 4 red-team coverage: approval binding/replay, local operator
//! credential, secret lease ledger, universal data egress, and Runner
//! rolling-upgrade capability fail-closed.

use super::super::data_egress::{DataEgressGate, DataEgressOutcome};
use super::super::kernel::{HostFileImportTrust, ToolCallContext, ToolCallRequest, ToolTransport};
use super::super::permissions::approval_gate::ApprovalGateOutcome;
use super::super::permissions::{AuthorityMode, EffectiveSecurityGateConfig, PermissionEvaluator};
use super::super::{ToolCall, ToolResult, ToolRuntime};
use super::support::*;
use crate::auth::{
    require_local_operator_request, AuthContext, AuthKind, LocalOperatorAuth, LocalOperatorError,
    SCOPE_ADMIN,
};
use crate::runner_protocol::RunnerCapabilities;
use serde_json::json;
use std::sync::Arc;
use webcodex_core::security_plane::{
    ApprovalStatus, HighRiskClass, HumanApprovalGateMode, ProjectSecurityPolicy, SandboxMode,
    SecretLeaseTargetKind,
};
use webcodex_environment::secret_vault::ProtectedSecretVault;

fn secure_db() -> (tempfile::TempDir, Arc<crate::Database>) {
    let dir = tempfile::tempdir().unwrap();
    let db = Arc::new(crate::Database::open(&dir.path().join("state.db")).unwrap());
    (dir, db)
}

fn guarded_evaluator() -> PermissionEvaluator {
    PermissionEvaluator::with_mode(AuthorityMode::TrustedAgent).with_security_gate(
        EffectiveSecurityGateConfig::from_values(Some("guarded"), Some("high_risk")),
    )
}

fn write_call(project: &str, path: &str, content: &str) -> ToolCall {
    ToolCall::WriteProjectFile {
        project: project.to_string(),
        path: path.to_string(),
        content: content.to_string(),
        session_id: None,
        overwrite: None,
        expected_read_revision: None,
    }
}

async fn runtime_with_security(
    client_id: &str,
    db: Arc<crate::Database>,
    caps: RunnerCapabilities,
) -> ToolRuntime {
    let runtime = ToolRuntime::new_for_tests()
        .with_security_db(db)
        .with_permission_evaluator(guarded_evaluator());
    register_agent(&runtime, client_id, None, caps).await;
    runtime
}

#[tokio::test]
async fn approval_gate_binds_arguments_and_consumes_once() {
    let (_dir, db) = secure_db();
    let client = "redteam-approval";
    let runtime = runtime_with_security(
        client,
        db.clone(),
        RunnerCapabilities {
            file_write: true,
            shell: true,
            git: true,
            sandbox_policy_v1: true,
            egress_policy_v1: true,
            secret_leases_v1: true,
            ..Default::default()
        },
    )
    .await;
    let project = agent_test_project_id(client);
    let mut policy = ProjectSecurityPolicy::default();
    policy.protected_dirs = vec![".github".to_string()];
    db.upsert_project_security_policy(&project, &policy, "local_operator:test", 100)
        .unwrap();
    let bootstrap = auth_context(None, true);
    let pending = runtime
        .dispatch_with_auth(
            write_call(&project, ".github/workflows/ci.yml", "name: ci\n"),
            Some(&bootstrap),
        )
        .await;
    assert!(!pending.success);
    assert_eq!(pending.output["failure_kind"], "human_approval_required");
    assert_eq!(pending.output["execution_state"], "not_started");
    assert_eq!(pending.output["risk_class"], "protected_path_write");
    let approval_id = pending.output["approval_id"].as_str().unwrap().to_string();
    assert!(approval_id.starts_with("wc_appr_"));
    assert_eq!(pending.output["permission"]["status"], "requested");
    assert_ne!(pending.output["permission"]["status"], "auto_approved");
    assert!(probe_patch_agent_request(&runtime, client).await.is_none());

    let pending_row = db.get_approval(&approval_id).unwrap().unwrap();
    assert_eq!(pending_row.status, ApprovalStatus::Pending);
    assert_eq!(pending_row.policy_epoch, 1);

    // Local operator approves and the identical retry executes once.
    db.decide_approval(
        &approval_id,
        true,
        "local_operator:local",
        "local_operator_session",
        "desktop_local",
        Some("127.0.0.1"),
        None,
        101,
    )
    .unwrap()
    .unwrap();
    let retry_args = json!({
        "project": project,
        "path": ".github/workflows/ci.yml",
        "content": "name: ci\n",
        "__webcodex_approval_id": approval_id,
    });
    let task = tokio::spawn({
        let runtime = runtime.clone();
        let bootstrap = bootstrap.clone();
        let args = retry_args.clone();
        async move {
            runtime
                .call_tool_with_context(
                    ToolCallRequest {
                        tool_name: "write_project_file".to_string(),
                        arguments: args,
                    },
                    ToolCallContext {
                        transport: ToolTransport::Api,
                        session_id: None,
                        auth: Some(&bootstrap),
                        window: None,
                        record_oauth_scope_denials: true,
                        host_file_import_trust: HostFileImportTrust::Untrusted,
                    },
                )
                .await
        }
    });
    let req = wait_for_patch_agent_request(&runtime, client).await;
    complete_patch_agent_request(
        &runtime,
        client,
        &req.request_id,
        0,
        r#"{"path":".github/workflows/ci.yml","bytes_written":10,"sha256":"abc","changed":true,"state_changed":true,"execution_state":"completed"}"#,
        "",
    )
    .await;
    let outcome = task.await.unwrap();
    let result = outcome.result.expect("retry result");
    assert!(result.success, "{:?}", result.error);
    let consumed = db.get_approval(&approval_id).unwrap().unwrap();
    assert_eq!(consumed.status, ApprovalStatus::Consumed);
    assert_eq!(consumed.execution_outcome.as_deref(), Some("completed"));

    // Replay fails closed.
    let replay = runtime
        .call_tool_with_context(
            ToolCallRequest {
                tool_name: "write_project_file".to_string(),
                arguments: retry_args,
            },
            ToolCallContext {
                transport: ToolTransport::Api,
                session_id: None,
                auth: Some(&bootstrap),
                window: None,
                record_oauth_scope_denials: true,
                host_file_import_trust: HostFileImportTrust::Untrusted,
            },
        )
        .await
        .result
        .unwrap();
    assert!(!replay.success);
    assert_eq!(replay.output["failure_kind"], "approval_already_consumed");
    assert!(probe_patch_agent_request(&runtime, client).await.is_none());
}

#[tokio::test]
async fn old_runner_without_sandbox_policy_capability_fails_closed() {
    let (_dir, db) = secure_db();
    let client = "redteam-old-runner";
    let runtime = runtime_with_security(
        client,
        db.clone(),
        RunnerCapabilities {
            file_write: true,
            sandbox_policy_v1: false,
            ..Default::default()
        },
    )
    .await;
    let project = agent_test_project_id(client);
    let mut policy = ProjectSecurityPolicy::default();
    policy.sandbox_override = Some(SandboxMode::OsSandbox);
    db.upsert_project_security_policy(&project, &policy, "local_operator:test", 100)
        .unwrap();
    let bootstrap = auth_context(None, true);
    let result = runtime
        .dispatch_with_auth(
            write_call(&project, "src/old-runner.txt", "hi\n"),
            Some(&bootstrap),
        )
        .await;
    assert!(!result.success);
    assert_eq!(
        result.output["failure_kind"],
        "runner_security_capability_missing"
    );
    assert_eq!(result.output["execution_state"], "not_started");
}

#[test]
fn approval_consume_redteam_binding_expiry_concurrency_and_outcome_unknown() {
    let (_dir, db) = secure_db();
    let make_pending = |tag: &str| {
        db.create_or_reuse_pending_approval(
            &webcodex_store::NewPendingApproval {
                requester_principal: "agent_token:worker".into(),
                project: Some("demo".into()),
                tool_name: "run_shell".into(),
                risk_class: HighRiskClass::DestructiveMutation,
                action_summary: format!("run_shell demo {tag}"),
                execution_binding_hash: format!("hash-{tag}"),
                policy_epoch: 1,
                workflow_session_id: None,
                ttl_secs: Some(60),
            },
            1000,
        )
        .unwrap()
    };
    let decide = |id: &str| {
        db.decide_approval(
            id,
            true,
            "local_operator:local",
            "local_operator_session",
            "cli_local",
            Some("127.0.0.1"),
            None,
            1001,
        )
        .unwrap()
        .unwrap()
    };

    let tamper = make_pending("tamper");
    decide(&tamper.approval_id);
    assert!(db
        .consume_approved_execution(
            &tamper.approval_id,
            "different-hash",
            "agent_token:worker",
            1002
        )
        .is_err());
    assert_eq!(
        db.get_approval(&tamper.approval_id)
            .unwrap()
            .unwrap()
            .status,
        ApprovalStatus::Approved
    );

    let principal = make_pending("principal");
    decide(&principal.approval_id);
    assert!(db
        .consume_approved_execution(
            &principal.approval_id,
            "hash-principal",
            "agent_token:other",
            1002
        )
        .is_err());

    let expired = make_pending("expired");
    decide(&expired.approval_id);
    assert!(db
        .consume_approved_execution(
            &expired.approval_id,
            "hash-expired",
            "agent_token:worker",
            2000
        )
        .is_err());

    let racing = make_pending("race");
    decide(&racing.approval_id);
    let barrier = Arc::new(std::sync::Barrier::new(2));
    let mut handles = Vec::new();
    for _ in 0..2 {
        let db = db.clone();
        let barrier = barrier.clone();
        let id = racing.approval_id.clone();
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            db.consume_approved_execution(&id, "hash-race", "agent_token:worker", 1002)
                .is_ok()
        }));
    }
    let mut successes = 0usize;
    for handle in handles {
        if handle.join().unwrap() {
            successes += 1;
        }
    }
    assert_eq!(successes, 1, "strictly one concurrent retry may consume");
    assert_eq!(
        db.get_approval(&racing.approval_id)
            .unwrap()
            .unwrap()
            .status,
        ApprovalStatus::Consumed
    );

    let unknown = make_pending("unknown");
    decide(&unknown.approval_id);
    db.consume_approved_execution(
        &unknown.approval_id,
        "hash-unknown",
        "agent_token:worker",
        1002,
    )
    .unwrap();
    db.record_approval_execution_outcome(&unknown.approval_id, "outcome_unknown")
        .unwrap()
        .unwrap();
    let row = db.get_approval(&unknown.approval_id).unwrap().unwrap();
    assert_eq!(row.status, ApprovalStatus::Consumed);
    assert_eq!(row.execution_outcome.as_deref(), Some("outcome_unknown"));
    assert!(db
        .consume_approved_execution(
            &unknown.approval_id,
            "hash-unknown",
            "agent_token:worker",
            1003
        )
        .is_err());
}

#[test]
fn only_local_operator_session_passes_approver_gate() {
    let (_dir, db) = secure_db();
    let _ = db;
    let dir = tempfile::tempdir().unwrap();
    let operator = LocalOperatorAuth::initialize(dir.path()).unwrap();
    let token = std::fs::read_to_string(operator.token_path()).unwrap();
    let operator_ctx = operator.authenticate(&token).unwrap();
    let request = {
        let mut request = salvo::Request::new();
        request.headers_mut().insert(
            salvo::http::HeaderName::from_static("x-webcodex-operator-confirm"),
            salvo::http::HeaderValue::from_static("1"),
        );
        request.headers_mut().insert(
            salvo::http::HeaderName::from_static("origin"),
            salvo::http::HeaderValue::from_static("https://tauri.localhost"),
        );
        request
    };
    let loopback = Some(std::net::IpAddr::from([127, 0, 0, 1]));
    assert!(require_local_operator_request(&request, loopback, Some(&operator_ctx)).is_ok());

    let mut bootstrap = auth_context(None, true);
    bootstrap.kind = AuthKind::Bootstrap;
    let mut admin_pat = AuthContext::new(AuthKind::ApiToken);
    admin_pat.scopes = vec![SCOPE_ADMIN.to_string()];
    let mut admin_oauth = AuthContext::new(AuthKind::OAuth2Token);
    admin_oauth.scopes = vec![SCOPE_ADMIN.to_string()];
    admin_oauth.allowed_client_id = Some("client".into());
    admin_oauth.user_id = Some("admin".into());
    let mut agent = AuthContext::new(AuthKind::AgentToken);
    agent.scopes = vec![SCOPE_ADMIN.to_string()];
    let mut shared = AuthContext::new(AuthKind::SharedKey);
    shared.scopes = vec![SCOPE_ADMIN.to_string()];
    let mut project = AuthContext::new(AuthKind::ProjectCredential);
    project.scopes = vec![SCOPE_ADMIN.to_string()];
    let anonymous = AuthContext::new(AuthKind::OpenAnonymous);
    for auth in [
        &bootstrap,
        &admin_pat,
        &admin_oauth,
        &agent,
        &shared,
        &project,
        &anonymous,
    ] {
        let error = require_local_operator_request(&request, loopback, Some(auth)).unwrap_err();
        assert_eq!(error, LocalOperatorError::NotLocalOperator);
        assert_eq!(error.code(), "approval_requires_local_operator");
    }

    let forwarded = {
        let mut request = salvo::Request::new();
        request.headers_mut().insert(
            salvo::http::HeaderName::from_static("x-webcodex-operator-confirm"),
            salvo::http::HeaderValue::from_static("1"),
        );
        request.headers_mut().insert(
            salvo::http::HeaderName::from_static("x-forwarded-for"),
            salvo::http::HeaderValue::from_static("127.0.0.1"),
        );
        request
    };
    assert_eq!(
        require_local_operator_request(&forwarded, loopback, Some(&operator_ctx)).unwrap_err(),
        LocalOperatorError::ForwardingHeaderPresent
    );
}

#[test]
fn approval_retry_wire_admission_matrix_and_cli_prohibition() {
    let mut read_only = json!({
        "_wc": {"approval_id": "wc_appr_abcdefgh"}
    });
    let error = crate::mcp::parse_mcp_invocation_envelope_for_test(
        "read_changed_file_diff",
        &mut read_only,
        true,
    )
    .unwrap_err();
    assert!(error.contains("invalid_approval_id_surface"), "{error}");

    let mut malformed = json!({
        "_wc": {"approval_id": "not-an-approval"}
    });
    let error =
        crate::mcp::parse_mcp_invocation_envelope_for_test("run_shell", &mut malformed, true)
            .unwrap_err();
    assert!(error.contains("invalid_approval_id"), "{error}");

    let mut admitted = json!({
        "_wc": {"approval_id": "wc_appr_abcdefgh"}
    });
    let approval =
        crate::mcp::parse_mcp_invocation_envelope_for_test("run_shell", &mut admitted, true)
            .unwrap();
    assert_eq!(approval.as_deref(), Some("wc_appr_abcdefgh"));
}

#[tokio::test]
async fn cli_top_level_approval_id_is_stripped_while_wc_stays_rejected() {
    let runtime = ToolRuntime::new_for_tests();
    let auth = auth_context(None, true);
    let rejected = crate::mcp::cli_call_outcome_for_test(
        &runtime,
        "run_shell",
        json!({
            "project": "missing",
            "command": "echo hi",
            "_wc": {"approval_id": "wc_appr_abcdefgh"}
        }),
        &auth,
    )
    .await;
    let rejected_text = rejected;
    assert!(
        rejected_text
            .contains("Invocation sidecars are unavailable on the execution-only CLI surface"),
        "{rejected_text}"
    );

    let accepted = crate::mcp::cli_call_outcome_for_test(
        &runtime,
        "run_shell",
        json!({
            "project": "missing",
            "command": "echo hi",
            "approval_id": "wc_appr_abcdefgh"
        }),
        &auth,
    )
    .await;
    let accepted_text = accepted;
    assert!(
        !accepted_text.contains("invalid_approval_id_surface"),
        "{accepted_text}"
    );
    assert!(
        !accepted_text.contains("Invocation sidecars are unavailable"),
        "{accepted_text}"
    );
}

#[test]
fn restricted_mode_remains_deny_only_without_approval_queue() {
    let evaluator = PermissionEvaluator::with_mode(AuthorityMode::Restricted);
    let decision = evaluator.evaluate("run_shell", Some("demo")).unwrap();
    assert_eq!(decision.status, "denied");
    assert_eq!(decision.reason, "restricted_requires_human_authorization");
    assert!(!decision.allows_execution());
    assert_ne!(decision.status, "requested");
    assert_ne!(decision.status, "auto_approved");
}

#[tokio::test]
async fn auto_authorization_event_is_content_free() {
    let (_dir, db) = secure_db();
    let client = "redteam-authority-event";
    let runtime = ToolRuntime::new_for_tests()
        .with_security_db(db.clone())
        .with_permission_evaluator(PermissionEvaluator::with_mode(AuthorityMode::TrustedAgent));
    register_agent(
        &runtime,
        client,
        None,
        RunnerCapabilities {
            file_write: true,
            ..Default::default()
        },
    )
    .await;
    let project = agent_test_project_id(client);
    let bootstrap = auth_context(None, true);
    let task = tokio::spawn({
        let runtime = runtime.clone();
        let project = project.clone();
        let bootstrap = bootstrap.clone();
        async move {
            runtime
                .dispatch_with_auth(
                    write_call(&project, "src/audit.txt", "TOP_SECRET_CONTENT_CANARY\n"),
                    Some(&bootstrap),
                )
                .await
        }
    });
    let req = wait_for_patch_agent_request(&runtime, client).await;
    complete_patch_agent_request(
        &runtime,
        client,
        &req.request_id,
        0,
        r#"{"path":"src/audit.txt","bytes_written":28,"sha256":"abc","changed":true,"state_changed":true,"execution_state":"completed"}"#,
        "",
    )
    .await;
    let _ = task.await.unwrap();
    let kernel = tokio::spawn({
        let runtime = runtime.clone();
        let bootstrap = bootstrap.clone();
        let project = project.clone();
        async move {
            runtime
                .call_tool_with_context(
                    ToolCallRequest {
                        tool_name: "write_project_file".to_string(),
                        arguments: json!({
                            "project": project,
                            "path": "src/audit2.txt",
                            "content": "ANOTHER_SECRET_CANARY"
                        }),
                    },
                    ToolCallContext {
                        transport: ToolTransport::Api,
                        session_id: None,
                        auth: Some(&bootstrap),
                        window: None,
                        record_oauth_scope_denials: true,
                        host_file_import_trust: HostFileImportTrust::Untrusted,
                    },
                )
                .await
        }
    });
    let req2 = wait_for_patch_agent_request(&runtime, client).await;
    complete_patch_agent_request(
        &runtime,
        client,
        &req2.request_id,
        0,
        r#"{"path":"src/audit2.txt","bytes_written":20,"sha256":"abc","changed":true,"state_changed":true,"execution_state":"completed"}"#,
        "",
    )
    .await;
    let outcome = kernel.await.unwrap();
    let event = outcome
        .correlation
        .authority_event_summary()
        .expect("authority event");
    assert_eq!(event["event_type"], "authority_auto_authorized");
    assert_eq!(event["mode"], "trusted_agent");
    assert_eq!(event["resolved_rule"], "trusted_agent_authority");
    assert_eq!(event["risk"], "write");
    assert_eq!(event["project"], project);
    assert!(event["principal"]
        .as_str()
        .unwrap()
        .starts_with("bootstrap:"));
    let text = event.to_string();
    for forbidden in [
        "TOP_SECRET_CONTENT_CANARY",
        "ANOTHER_SECRET_CANARY",
        "content",
        "src/audit",
    ] {
        assert!(
            !text.contains(forbidden),
            "authority event leaked {forbidden}: {text}"
        );
    }
    assert!(event["action_summary"].as_str().unwrap().len() <= 256);
    assert_eq!(
        event["action_summary"],
        "write_project_file agent:redteam-authority-event:agent-proj"
    );
}

#[test]
fn secret_lease_redteam_vault_metadata_binding_revocation_and_no_plaintext() {
    let (dir, db) = secure_db();
    let vault_path = dir.path().join("secrets.vault");
    let vault = ProtectedSecretVault::open(&vault_path).unwrap();
    let canary = "sk-super-secret-lease-plaintext-canary-1234567890";
    vault
        .put_secret("provider-main.key", canary.as_bytes())
        .unwrap();
    let restored = vault.get_secret("provider-main.key").unwrap().unwrap();
    assert_eq!(
        String::from_utf8(restored.as_slice().to_vec()).unwrap(),
        canary
    );
    let refs = vault.list_secret_refs().unwrap();
    assert_eq!(refs.len(), 1);
    assert_eq!(refs[0].secret_ref, "provider-main.key");
    assert!(!serde_json::to_string(&refs).unwrap().contains(canary));
    let vault_bytes = std::fs::read(&vault_path).unwrap();
    assert!(!String::from_utf8_lossy(&vault_bytes).contains(canary));
    // Tampered ciphertext fails closed.
    let mut tampered = vault_bytes.clone();
    let marker = b"ciphertext_b64";
    if String::from_utf8_lossy(&tampered)
        .find("ciphertext_b64")
        .is_some()
    {
        let _ = marker;
        let bytes_index = String::from_utf8_lossy(&tampered)
            .find("ciphertext_b64")
            .unwrap();
        let target = bytes_index + 20;
        if target < tampered.len() {
            tampered[target] = if tampered[target] == b'A' { b'B' } else { b'A' };
        }
        // Write the tampered bytes through the ordinary file API (keeps ACL).
        std::fs::write(&vault_path, &tampered).unwrap();
        assert!(vault.get_secret("provider-main.key").is_err());
    }

    let lease = db
        .create_secret_lease(
            &webcodex_store::NewSecretLease {
                secret_ref: "provider-main.key".into(),
                target_kind: SecretLeaseTargetKind::McpProvider,
                target_id: "provider-a".into(),
                project: Some("demo".into()),
                issued_by: "local_operator:local".into(),
                ttl_secs: None,
            },
            1000,
        )
        .unwrap()
        .unwrap();
    assert_eq!(lease.expires_at, 1900);
    let mismatch = db
        .verify_active_secret_lease(
            &lease.lease_id,
            SecretLeaseTargetKind::McpProvider,
            "provider-b",
            Some("demo"),
            1001,
        )
        .unwrap()
        .unwrap_err();
    assert_eq!(mismatch.code(), "lease_binding_mismatch");
    let mismatch_provider = db
        .verify_active_secret_lease(
            &lease.lease_id,
            SecretLeaseTargetKind::NativePlugin,
            "provider-a",
            Some("demo"),
            1001,
        )
        .unwrap()
        .unwrap_err();
    assert_eq!(mismatch_provider.code(), "lease_binding_mismatch");
    assert!(db
        .verify_active_secret_lease(
            &lease.lease_id,
            SecretLeaseTargetKind::McpProvider,
            "provider-a",
            Some("demo"),
            1001,
        )
        .unwrap()
        .is_ok());

    let revoked = db
        .revoke_secret_lease(&lease.lease_id, "operator_revoked", 1002)
        .unwrap()
        .unwrap();
    assert!(revoked.revoked_at.is_some());
    assert_eq!(
        db.verify_active_secret_lease(
            &lease.lease_id,
            SecretLeaseTargetKind::McpProvider,
            "provider-a",
            Some("demo"),
            1003,
        )
        .unwrap()
        .unwrap_err()
        .code(),
        "secret_lease_revoked"
    );
    let pending = db.list_pending_secret_lease_revocations(10).unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].lease_id, lease.lease_id);
    assert!(db
        .mark_secret_lease_revocation_acked(&lease.lease_id, 1004)
        .unwrap());
    assert!(db
        .list_pending_secret_lease_revocations(10)
        .unwrap()
        .is_empty());

    let serialized = serde_json::to_string(&revoked).unwrap();
    assert!(!serialized.contains(canary));
    {
        let conn = db.conn_for_tests();
        let mut stmt = conn
            .prepare(
                "SELECT lease_id, secret_ref, target_kind, target_id, project, issued_by, binding_digest, revocation_reason
                 FROM secret_leases",
            )
            .unwrap();
        let rows = stmt
            .query_map([], |row| {
                Ok((0..8)
                    .map(|index| row.get::<_, Option<String>>(index))
                    .collect::<Result<Vec<_>, _>>()?)
            })
            .unwrap();
        let mut row_count = 0;
        for row in rows {
            row_count += 1;
            let fields = row
                .unwrap()
                .into_iter()
                .flatten()
                .collect::<Vec<_>>()
                .join("|");
            assert!(
                !fields.contains(canary),
                "SQLite lease row leaked plaintext"
            );
        }
        assert_eq!(row_count, 1);
        let column_names: Vec<String> = conn
            .prepare("PRAGMA table_info(secret_leases)")
            .unwrap()
            .query_map([], |row| row.get::<_, String>(1))
            .unwrap()
            .map(|row| row.unwrap())
            .collect();
        assert!(!column_names
            .iter()
            .any(|name| name.contains("secret") && name != "secret_ref"));
    }
}

#[test]
fn universal_data_egress_redacts_blocks_and_never_persists_raw_secret() {
    let (_dir, db) = secure_db();
    let gate = DataEgressGate::default();
    let canaries = [
        "AKIAIOSFODNN7EXAMPLE",
        "ghp_1234567890abcdefghijklmnopqrstuvwxyz",
        "wc_pat_1234567890abcdef",
        "-----BEGIN PRIVATE KEY-----MIIEvQIBADANBgkqhkiG9w0BAQEFAASC-----END PRIVATE KEY-----",
    ];
    for (index, tool) in [
        "read_files",
        "run_shell",
        "plugin_tool",
        "observe_browser",
        "resources/read",
    ]
    .into_iter()
    .enumerate()
    {
        let mut result = ToolResult::ok(json!({
            "stdout": format!("leak {}", canaries[index % canaries.len()]),
            "nested": {"diff": format!("+ {}", canaries[(index + 1) % canaries.len()])},
            "error": format!("bad {}", canaries[(index + 2) % canaries.len()]),
        }));
        let outcome: DataEgressOutcome =
            gate.enforce_tool_result(Some(&db), Some("demo"), tool, "mcp", "local", &mut result);
        assert!(outcome.redacted, "{tool}");
        assert_eq!(outcome.blocked, None);
        let serialized = serde_json::to_string(&result).unwrap();
        for canary in canaries {
            assert!(!serialized.contains(canary), "tool {tool} leaked {canary}");
        }
        assert_eq!(result.output["egress_redacted"], true);
    }
    let audits = db.list_data_egress_audit(Some("demo"), 50).unwrap();
    assert!(!audits.is_empty());
    let audit_text = serde_json::to_string(&audits).unwrap();
    for canary in canaries {
        assert!(!audit_text.contains(canary), "audit leaked {canary}");
    }

    // Benign corpus produces zero false positives.
    let mut benign = ToolResult::ok(json!({
        "text": "The word token appears in prose, but there is no credential here. Use AKIA as a prefix example only."
    }));
    let outcome = gate.enforce_tool_result(
        Some(&db),
        Some("demo"),
        "read_files",
        "mcp",
        "local",
        &mut benign,
    );
    assert!(!outcome.redacted);

    // Block policy replaces the payload.
    let mut policy = ProjectSecurityPolicy::default();
    policy.data_egress_policy.on_secret_detected =
        webcodex_core::security_plane::SecretDetectionAction::Block;
    policy.data_egress_policy.allowed_model_providers = vec!["approved-provider".into()];
    db.upsert_project_security_policy("strict", &policy, "local_operator:test", 100)
        .unwrap();
    let mut blocked = ToolResult::ok(json!({"text": "wc_pat_1234567890"}));
    let outcome = gate.enforce_tool_result(
        Some(&db),
        Some("strict"),
        "run_shell",
        "mcp",
        "approved-provider",
        &mut blocked,
    );
    assert_eq!(outcome.blocked, Some("data_egress_blocked"));
    assert!(!serde_json::to_string(&blocked)
        .unwrap()
        .contains("wc_pat_1234567890"));

    let mut denied = ToolResult::ok(json!({"text": "hello"}));
    let outcome = gate.enforce_tool_result(
        Some(&db),
        Some("strict"),
        "run_shell",
        "mcp",
        "unknown-provider",
        &mut denied,
    );
    assert_eq!(outcome.blocked, Some("data_egress_provider_denied"));

    // Bulk export cap fails closed.
    let files = (0..51)
        .map(|i| json!({"path": format!("f{i}.txt")}))
        .collect::<Vec<_>>();
    let mut bulk = ToolResult::ok(json!({"files": files}));
    let outcome = gate.enforce_tool_result(
        Some(&db),
        Some("demo"),
        "transfer_project_artifact",
        "mcp",
        "local",
        &mut bulk,
    );
    assert_eq!(outcome.blocked, Some("data_egress_bulk_cap"));

    let mut text = "hello wc_pat_1234567890".to_string();
    let redacted = gate
        .enforce_outbound_text(
            Some(&db),
            Some("demo"),
            "start_coding_agent",
            "api",
            "local",
            &mut text,
        )
        .unwrap();
    assert_eq!(redacted, 1);
    assert!(!text.contains("wc_pat_1234567890"));
}

#[test]
fn approval_gate_decision_variants_are_stable() {
    // Guardrail: guarded profile with explicit off gate fails closed.
    let invalid = EffectiveSecurityGateConfig::from_values(Some("guarded"), Some("off"));
    assert!(invalid.invalid_reason().is_some());
    let unknown_profile = EffectiveSecurityGateConfig::from_values(Some("weird"), None);
    assert!(unknown_profile
        .invalid_reason()
        .unwrap()
        .starts_with("invalid_security_profile:"));
    let unknown_gate = EffectiveSecurityGateConfig::from_values(Some("standard"), Some("weird"));
    assert!(unknown_gate
        .invalid_reason()
        .unwrap()
        .starts_with("invalid_approval_gate:"));
    let guarded = EffectiveSecurityGateConfig::from_values(Some("guarded"), None);
    assert_eq!(guarded.gate_name(), "high_risk");
    let standard = EffectiveSecurityGateConfig::from_values(None, None);
    assert_eq!(standard.gate_name(), "off");
    let _ = (
        HumanApprovalGateMode::HighRisk,
        ApprovalGateOutcome::Continue {
            permission: None,
            consumed_approval_id: None,
        },
    );
}

fn tool_context<'a>(auth: &'a AuthContext) -> ToolCallContext<'a> {
    ToolCallContext {
        transport: ToolTransport::Api,
        session_id: None,
        auth: Some(auth),
        window: None,
        record_oauth_scope_denials: true,
        host_file_import_trust: HostFileImportTrust::Untrusted,
    }
}

async fn kernel_call(
    runtime: &ToolRuntime,
    auth: &AuthContext,
    tool_name: &str,
    arguments: serde_json::Value,
) -> super::super::kernel::ToolCallOutcome {
    runtime
        .call_tool_with_context(
            ToolCallRequest {
                tool_name: tool_name.to_string(),
                arguments,
            },
            tool_context(auth),
        )
        .await
}

#[tokio::test]
async fn specialized_gateway_requires_and_consumes_approval_under_guarded() {
    let (_dir, db) = secure_db();
    let client = "redteam-specialized-approval";
    let runtime = runtime_with_security(client, db.clone(), RunnerCapabilities::default()).await;
    let bootstrap = auth_context(None, true);
    let args = json!({"action": "remove"});
    let pending = kernel_call(&runtime, &bootstrap, "manage_ssh_resource", args.clone()).await;
    let pending_result = pending.result.expect("pending specialized result");
    assert!(!pending.success);
    assert_eq!(
        pending_result.output["failure_kind"],
        "human_approval_required"
    );
    let approval_id = pending_result.output["approval_id"]
        .as_str()
        .unwrap()
        .to_string();
    let now = chrono::Utc::now().timestamp();
    db.decide_approval(
        &approval_id,
        true,
        "local_operator:local",
        "local_operator_session",
        "desktop_local",
        Some("127.0.0.1"),
        None,
        now,
    )
    .unwrap()
    .unwrap();
    let mut retry_args = args.clone();
    retry_args["__webcodex_approval_id"] = json!(approval_id);
    let retry = kernel_call(
        &runtime,
        &bootstrap,
        "manage_ssh_resource",
        retry_args.clone(),
    )
    .await;
    let retry_result = retry.result.expect("retry result");
    assert_ne!(
        retry_result.output["failure_kind"], "human_approval_required",
        "specialized gateway must not recreate a pending approval after consumption"
    );
    assert_eq!(
        db.get_approval(&approval_id).unwrap().unwrap().status,
        ApprovalStatus::Consumed
    );
    let replay = kernel_call(&runtime, &bootstrap, "manage_ssh_resource", retry_args).await;
    assert_eq!(
        replay.result.unwrap().output["failure_kind"],
        "approval_already_consumed"
    );
}

#[tokio::test]
async fn supplied_approval_id_is_never_silently_dropped() {
    let runtime = ToolRuntime::new_for_tests();
    let bootstrap = auth_context(None, true);
    let result = kernel_call(
        &runtime,
        &bootstrap,
        "manage_ssh_resource",
        json!({"action": "remove", "__webcodex_approval_id": "malformed"}),
    )
    .await;
    assert_eq!(
        result.result.unwrap().output["failure_kind"],
        "invalid_approval_id_surface"
    );
}

#[tokio::test]
async fn apply_patch_protected_directory_header_is_classified_and_gated() {
    let (_dir, db) = secure_db();
    let client = "redteam-patch-header";
    let runtime = runtime_with_security(
        client,
        db.clone(),
        RunnerCapabilities {
            file_write: true,
            shell: true,
            git: true,
            apply_patch: true,
            apply_patch_match_metadata: true,
            apply_patch_matching_mode: true,
            sandbox_policy_v1: true,
            egress_policy_v1: true,
            secret_leases_v1: true,
            ..Default::default()
        },
    )
    .await;
    let project = agent_test_project_id(client);
    let mut policy = ProjectSecurityPolicy::default();
    policy.protected_dirs = vec![".github".to_string()];
    db.upsert_project_security_policy(&project, &policy, "local_operator:test", 100)
        .unwrap();
    let bootstrap = auth_context(None, true);
    let result = kernel_call(
        &runtime,
        &bootstrap,
        "apply_patch",
        json!({
            "project": project,
            "patch": "*** Begin Patch\n*** Update File: .github/workflows/ci.yml\n@@\n-name: old\n+name: new\n*** End Patch"
        }),
    )
    .await;
    let outcome = result.result.expect("patch result");
    assert!(!outcome.success);
    assert_eq!(
        outcome.output["failure_kind"],
        "human_approval_required",
        "unexpected patch outcome: {}",
        serde_json::to_string(&outcome.output).unwrap_or_default()
    );
    assert_eq!(outcome.output["risk_class"], "protected_path_write");
}

#[tokio::test]
async fn old_runner_without_capability_fails_closed_even_when_gate_is_off() {
    let (_dir, db) = secure_db();
    let client = "redteam-gate-off-runner";
    let runtime = ToolRuntime::new_for_tests()
        .with_security_db(db.clone())
        .with_permission_evaluator(
            PermissionEvaluator::with_mode(AuthorityMode::TrustedAgent).with_security_gate(
                EffectiveSecurityGateConfig::from_values(Some("standard"), Some("off")),
            ),
        );
    register_agent(
        &runtime,
        client,
        None,
        RunnerCapabilities {
            file_write: true,
            sandbox_policy_v1: false,
            ..Default::default()
        },
    )
    .await;
    let project = agent_test_project_id(client);
    let mut policy = ProjectSecurityPolicy::default();
    policy.sandbox_override = Some(SandboxMode::OsSandbox);
    db.upsert_project_security_policy(&project, &policy, "local_operator:test", 100)
        .unwrap();
    let bootstrap = auth_context(None, true);
    let result = runtime
        .dispatch_with_auth(
            write_call(&project, "src/gate-off.txt", "hi\n"),
            Some(&bootstrap),
        )
        .await;
    assert!(!result.success);
    assert_eq!(
        result.output["failure_kind"],
        "runner_security_capability_missing"
    );
    assert_eq!(result.output["execution_state"], "not_started");
}

#[tokio::test]
async fn cli_approval_header_participates_in_full_approval_consumption() {
    let (_dir, db) = secure_db();
    let client = "redteam-cli-header";
    let runtime = runtime_with_security(
        client,
        db.clone(),
        RunnerCapabilities {
            file_write: true,
            shell: true,
            git: true,
            sandbox_policy_v1: true,
            egress_policy_v1: true,
            secret_leases_v1: true,
            ..Default::default()
        },
    )
    .await;
    let project = agent_test_project_id(client);
    let mut policy = ProjectSecurityPolicy::default();
    policy.protected_dirs = vec![".github".to_string()];
    db.upsert_project_security_policy(&project, &policy, "local_operator:test", 100)
        .unwrap();
    let bootstrap = auth_context(None, true);
    let args = json!({
        "project": project,
        "command": "git push origin main"
    });
    let pending = crate::mcp::cli_call_with_approval_header_for_test(
        &runtime,
        "run_shell",
        args.clone(),
        &bootstrap,
        None,
    )
    .await;
    assert!(pending.contains("human_approval_required"), "{pending}");
    let approval_id = db
        .list_approvals(Some(ApprovalStatus::Pending), Some(&project), 10)
        .unwrap()
        .first()
        .expect("pending approval row")
        .approval_id
        .clone();
    let now = chrono::Utc::now().timestamp();
    db.decide_approval(
        &approval_id,
        true,
        "local_operator:local",
        "local_operator_session",
        "desktop_local",
        Some("127.0.0.1"),
        None,
        now,
    )
    .unwrap()
    .unwrap();
    let task = tokio::spawn({
        let runtime = runtime.clone();
        let bootstrap = bootstrap.clone();
        let args = args.clone();
        let approval_id = approval_id.clone();
        async move {
            crate::mcp::cli_call_with_approval_header_for_test(
                &runtime,
                "run_shell",
                args,
                &bootstrap,
                Some(&approval_id),
            )
            .await
        }
    });
    let request = wait_for_patch_agent_request(&runtime, client).await;
    assert!(matches!(request.kind.as_str(), "run_shell" | "start_job"));
    complete_patch_agent_request(&runtime, client, &request.request_id, 0, "", "").await;
    let outcome = task.await.unwrap();
    assert!(!outcome.contains("human_approval_required"), "{outcome}");
    assert_eq!(
        db.get_approval(&approval_id).unwrap().unwrap().status,
        ApprovalStatus::Consumed
    );
}

#[tokio::test]
async fn search_mentions_rejects_cli_wc_sidecar_before_adapter() {
    let runtime = ToolRuntime::new_for_tests();
    let auth = auth_context(None, true);
    let rejected = crate::mcp::cli_call_outcome_for_test(
        &runtime,
        "search_mentions",
        json!({"_wc": {"approval_id": "wc_appr_abcdefgh"}}),
        &auth,
    )
    .await;
    assert!(
        rejected.contains("Invocation sidecars are unavailable on the execution-only CLI surface"),
        "{rejected}"
    );
}

#[test]
fn server_push_and_reconnect_pending_revocation_delivery_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let db = Arc::new(crate::Database::open(&dir.path().join("state.db")).unwrap());
    let lease = db
        .create_secret_lease(
            &webcodex_store::NewSecretLease {
                secret_ref: "provider-main.key".into(),
                target_kind: SecretLeaseTargetKind::McpProvider,
                target_id: "provider-a".into(),
                project: Some("demo".into()),
                issued_by: "local_operator:local".into(),
                ttl_secs: None,
            },
            1000,
        )
        .unwrap()
        .unwrap();
    db.revoke_secret_lease(&lease.lease_id, "operator_revoked", 1001)
        .unwrap()
        .unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::channel(8);
    let connection_id = "redteam-push-connection";
    crate::runner_session::register_control_channel(connection_id, tx.clone());
    let pushed = crate::runner_session::broadcast_control_envelope(
        &crate::runner_protocol::RunnerEnvelope::RevokeSecretLease {
            request: crate::runner_protocol::RevokeSecretLeaseRequest {
                lease_id: lease.lease_id.clone(),
                target_kind: lease.target_kind,
                target_id: lease.target_id.clone(),
            },
        },
    );
    assert_eq!(pushed, 1);
    let received = rx.try_recv().unwrap();
    assert!(matches!(
        received,
        crate::runner_protocol::RunnerEnvelope::RevokeSecretLease { request }
            if request.lease_id == lease.lease_id
    ));
    // Reconnect delivery reads the durable pending ledger and re-pushes the
    // un-acked revocation.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let delivered = runtime.block_on(crate::runner_session::push_pending_revocations(&db, &tx));
    assert_eq!(delivered, 1);
    let replayed = rx.try_recv().unwrap();
    assert!(matches!(
        replayed,
        crate::runner_protocol::RunnerEnvelope::RevokeSecretLease { request }
            if request.lease_id == lease.lease_id
    ));
    crate::runner_session::unregister_control_channel(connection_id);
    assert!(db
        .mark_secret_lease_revocation_acked(&lease.lease_id, 1002)
        .unwrap());
    assert!(db
        .list_pending_secret_lease_revocations(10)
        .unwrap()
        .is_empty());
}

fn mcp_local_auth() -> AuthContext {
    let mut auth = AuthContext::new(AuthKind::ApiToken);
    auth.user_id = Some("mcp-local-user".to_string());
    auth.scopes = vec![crate::auth::SCOPE_MCP_LOCAL.to_string()];
    auth
}

fn mcp_call_arguments() -> serde_json::Value {
    json!({
        "action": "call",
        "server": "github",
        "tool": "create_issue",
        "arguments": {"title": "test"}
    })
}

#[tokio::test]
async fn mcp_tool_restricted_gate_off_denies_calls_fail_closed() {
    let (_dir, db) = secure_db();
    let runtime = ToolRuntime::new_for_tests()
        .with_security_db(db.clone())
        .with_permission_evaluator(
            PermissionEvaluator::with_mode(AuthorityMode::Restricted).with_security_gate(
                EffectiveSecurityGateConfig::from_values(Some("standard"), Some("off")),
            ),
        );
    let auth = mcp_local_auth();
    let value = crate::mcp_gateway::call(
        &runtime,
        mcp_call_arguments(),
        Some(&auth),
        None,
        Some("demo"),
        None,
        None,
    )
    .await;
    assert_eq!(value["isError"], true, "{value}");
    let output = &value["structuredContent"];
    assert_eq!(output["error_kind"], "permission_denied", "{value}");
    assert_eq!(output["failure_kind"], "permission_denied", "{value}");
    assert_eq!(output["permission"]["status"], "denied", "{value}");
    assert_eq!(output["permission"]["policy"], "restricted", "{value}");
    assert_eq!(output["dispatch_certainty"], "not_started", "{value}");
}

#[tokio::test]
async fn mcp_tool_trusted_agent_emits_authority_auto_authorized_event() {
    let (_dir, db) = secure_db();
    let runtime = ToolRuntime::new_for_tests()
        .with_security_db(db.clone())
        .with_permission_evaluator(PermissionEvaluator::with_mode(AuthorityMode::TrustedAgent));
    let auth = mcp_local_auth();
    let mut authority_event = None;
    let value = crate::mcp_gateway::call(
        &runtime,
        mcp_call_arguments(),
        Some(&auth),
        None,
        Some("demo"),
        None,
        Some(&mut authority_event),
    )
    .await;
    assert_eq!(value["isError"], true, "{value}");
    let event = authority_event.expect("trusted auto authorization event");
    assert_eq!(event["event_type"], "authority_auto_authorized");
    assert_eq!(event["mode"], "trusted_agent");
    assert_eq!(event["resolved_rule"], "trusted_agent_authority");
    assert_eq!(event["project"], "demo");
    assert_eq!(event["risk"], "external_write");
    assert!(event["action_hash"]
        .as_str()
        .is_some_and(|hash| hash.len() == 64));
    let text = event.to_string();
    assert!(!text.contains("create_issue"), "{text}");
    assert!(!text.contains("title"), "{text}");
}

#[tokio::test]
async fn mcp_tool_guarded_approval_records_execution_outcome() {
    let (_dir, db) = secure_db();
    let runtime = ToolRuntime::new_for_tests()
        .with_security_db(db.clone())
        .with_permission_evaluator(guarded_evaluator());
    let auth = mcp_local_auth();
    let pending = crate::mcp_gateway::call(
        &runtime,
        mcp_call_arguments(),
        Some(&auth),
        None,
        Some("demo"),
        None,
        None,
    )
    .await;
    assert_eq!(pending["isError"], true, "{pending}");
    let pending_output = &pending["structuredContent"];
    assert_eq!(
        pending_output["failure_kind"], "human_approval_required",
        "{pending}"
    );
    let approval_id = pending_output["approval_id"]
        .as_str()
        .expect("pending approval id")
        .to_string();
    db.decide_approval(
        &approval_id,
        true,
        "local_operator:local",
        "local_operator_session",
        "desktop_local",
        Some("127.0.0.1"),
        None,
        chrono::Utc::now().timestamp(),
    )
    .unwrap()
    .unwrap();
    let retry = crate::mcp_gateway::call(
        &runtime,
        mcp_call_arguments(),
        Some(&auth),
        Some(&approval_id),
        Some("demo"),
        None,
        None,
    )
    .await;
    assert_eq!(retry["isError"], true, "{retry}");
    let consumed = db.get_approval(&approval_id).unwrap().unwrap();
    assert_eq!(consumed.status, ApprovalStatus::Consumed);
    assert!(
        matches!(
            consumed.execution_outcome.as_deref(),
            Some("completed" | "failed" | "outcome_unknown")
        ),
        "missing execution outcome: {:?}",
        consumed.execution_outcome
    );
}

#[tokio::test]
async fn approval_gate_secret_lease_db_error_fails_closed() {
    let (_dir, db) = secure_db();
    db.conn_for_tests()
        .execute_batch("DROP TABLE secret_leases")
        .unwrap();
    let runtime = ToolRuntime::new_for_tests()
        .with_security_db(db.clone())
        .with_permission_evaluator(PermissionEvaluator::with_mode(AuthorityMode::TrustedAgent));
    let auth = mcp_local_auth();
    let value = crate::mcp_gateway::call(
        &runtime,
        mcp_call_arguments(),
        Some(&auth),
        None,
        Some("demo"),
        Some("runner-1"),
        None,
    )
    .await;
    assert_eq!(value["isError"], true, "{value}");
    assert_eq!(
        value["structuredContent"]["failure_kind"], "runner_security_capability_check_failed",
        "{value}"
    );
    assert_eq!(
        value["structuredContent"]["permission"]["status"], "denied",
        "{value}"
    );
}

fn job_context_for_project(project: &str) -> webcodex_core::runner_protocol::ShellJobContext {
    serde_json::from_value(json!({
        "runtime_project_id": project,
        "command_preview": "test"
    }))
    .unwrap()
}

fn invocation_metadata(
    request_id: &str,
) -> webcodex_core::runner_operation::RunnerInvocationMetadata {
    webcodex_core::runner_operation::RunnerInvocationMetadata {
        request_id: request_id.to_string(),
        client_id: "runner-1".to_string(),
        requested_by: "tester".to_string(),
        created_at: 0,
    }
}

#[test]
fn server_attaches_only_operation_matching_secret_lease() {
    use webcodex_core::mcp_gateway::McpGatewayRequest;
    use webcodex_core::runner_operation::{
        RunnerInvocation, RunnerOperation, RunnerShellOperation,
    };
    let (_dir, db) = secure_db();
    let lease = db
        .create_secret_lease(
            &webcodex_store::NewSecretLease {
                secret_ref: "provider-main.key".into(),
                target_kind: SecretLeaseTargetKind::McpProvider,
                target_id: "github".into(),
                project: Some("demo".into()),
                issued_by: "local_operator:local".into(),
                ttl_secs: None,
            },
            chrono::Utc::now().timestamp(),
        )
        .unwrap()
        .unwrap();

    let mut shell_request = RunnerInvocation {
        metadata: invocation_metadata("shell"),
        operation: RunnerOperation::RunShell(RunnerShellOperation {
            cwd: None,
            command: "echo hi".into(),
            shell: None,
            login: false,
            stdin: None,
            max_bytes: None,
            timeout_secs: 10,
            job_context: Some(job_context_for_project("demo")),
        }),
    }
    .into_v2_request()
    .unwrap();
    crate::runner_session::attach_execution_security_context(&db, &mut shell_request);
    assert!(
        shell_request.security_context.is_none(),
        "ordinary shell job must never receive an McpProvider lease"
    );

    let mut github_request = RunnerInvocation {
        metadata: invocation_metadata("github"),
        operation: RunnerOperation::McpGateway(McpGatewayRequest::ProviderStatus {
            provider_id: "github".into(),
            provider_instance_id: "inst".into(),
            include_diagnostics: false,
            allow_remote_diagnostics: false,
        }),
    }
    .into_v2_request()
    .unwrap();
    assert!(github_request.job_context.is_none());
    crate::runner_session::attach_execution_security_context(&db, &mut github_request);
    let attached = github_request
        .security_context
        .as_ref()
        .and_then(|context| context.secret_lease.as_ref())
        .expect("matching McpProvider lease attached");
    assert_eq!(attached.lease_id, lease.lease_id);
    assert_eq!(attached.target_kind, SecretLeaseTargetKind::McpProvider);
    assert_eq!(attached.target_id, "github");

    let mut other_request = RunnerInvocation {
        metadata: invocation_metadata("context7"),
        operation: RunnerOperation::McpGateway(McpGatewayRequest::ProviderStatus {
            provider_id: "context7".into(),
            provider_instance_id: "inst".into(),
            include_diagnostics: false,
            allow_remote_diagnostics: false,
        }),
    }
    .into_v2_request()
    .unwrap();
    crate::runner_session::attach_execution_security_context(&db, &mut other_request);
    assert!(
        other_request.security_context.is_none(),
        "lease for provider A must not attach to provider B"
    );
}

#[test]
fn per_runner_revocation_tracking_survives_other_runner_ack() {
    let (_dir, db) = secure_db();
    let lease = db
        .create_secret_lease(
            &webcodex_store::NewSecretLease {
                secret_ref: "provider-main.key".into(),
                target_kind: SecretLeaseTargetKind::McpProvider,
                target_id: "provider-a".into(),
                project: Some("demo".into()),
                issued_by: "local_operator:local".into(),
                ttl_secs: None,
            },
            1000,
        )
        .unwrap()
        .unwrap();
    db.revoke_secret_lease(&lease.lease_id, "operator_revoked", 1001)
        .unwrap()
        .unwrap();
    let first_a = crate::runner_session::pending_revocations_for_poll(&db, "runner-a");
    assert_eq!(first_a.len(), 1);
    assert_eq!(first_a[0].lease_id, lease.lease_id);
    assert!(
        crate::runner_session::pending_revocations_for_poll(&db, "runner-a").is_empty(),
        "already delivered revocation is not re-delivered to the same poller"
    );
    crate::runner_session::record_revocation_in_hub(
        &db,
        crate::runner_protocol::RevokeSecretLeaseRequest {
            lease_id: lease.lease_id.clone(),
            target_kind: lease.target_kind,
            target_id: lease.target_id.clone(),
        },
    );
    crate::runner_session::mark_revocation_acked_in_hub(&db, "runner-a", &lease.lease_id);
    assert!(db
        .mark_secret_lease_revocation_acked(&lease.lease_id, 1002)
        .unwrap());
    assert!(db
        .list_pending_secret_lease_revocations(10)
        .unwrap()
        .is_empty());
    let for_b = crate::runner_session::pending_revocations_for_poll(&db, "runner-b");
    assert_eq!(for_b.len(), 1);
    assert_eq!(for_b[0].lease_id, lease.lease_id);
    assert_eq!(
        crate::runner_session::pending_revocations_for_stream(&db, "runner-b").len(),
        1,
        "streaming reconnect still delivers an un-acked revocation"
    );
    crate::runner_session::mark_revocation_acked_in_hub(&db, "runner-b", &lease.lease_id);
    assert!(
        crate::runner_session::pending_revocations_for_stream(&db, "runner-b").is_empty(),
        "runner B ack retires its own pending revocation"
    );
}

fn acp_approval_call(project: &str, task_scoped: bool) -> ToolCall {
    if task_scoped {
        ToolCall::StartAgentTaskCodingRun {
            project: project.to_string(),
            attempt_ref: None,
            task_id: None,
            attempt_id: None,
            assignee_agent_id: None,
            attempt_fence: None,
            attempt_controller_generation: None,
            provider_id: "codex".to_string(),
            config: None,
            timeout_secs: Some(120),
        }
    } else {
        ToolCall::CodingAgentStart {
            project: project.to_string(),
            provider_id: "codex".to_string(),
            idempotency_key: "acp-approval-key".to_string(),
            instruction: "inspect the repository".to_string(),
            context_session_id: None,
            config: None,
            timeout_secs: Some(120),
            recording_session_id: None,
        }
    }
}

#[tokio::test]
async fn acp_tools_require_guarded_approval_and_accept_only_bound_local_operator_approval() {
    for task_scoped in [false, true] {
        let (_dir, db) = secure_db();
        let client = if task_scoped {
            "redteam-acp-task-approval"
        } else {
            "redteam-acp-start-approval"
        };
        let runtime = runtime_with_security(
            client,
            db.clone(),
            RunnerCapabilities {
                sandbox_policy_v1: true,
                egress_policy_v1: true,
                secret_leases_v1: true,
                coding_agent_security_context_v1: true,
                ..Default::default()
            },
        )
        .await;
        let project = agent_test_project_id(client);
        let bootstrap = auth_context(None, true);
        let call = acp_approval_call(&project, task_scoped);
        let tool_name = call.tool_name();
        let altered = if task_scoped {
            let mut altered = acp_approval_call(&project, true);
            if let ToolCall::StartAgentTaskCodingRun { provider_id, .. } = &mut altered {
                *provider_id = "other-provider".to_string();
            }
            altered
        } else {
            let mut altered = acp_approval_call(&project, false);
            if let ToolCall::CodingAgentStart { instruction, .. } = &mut altered {
                *instruction = "different instruction".to_string();
            }
            altered
        };

        let pending = runtime
            .enforce_human_approval_gate(
                &call,
                Some(&bootstrap),
                None,
                Some(&project),
                Some(client),
                "api",
                None,
            )
            .await;
        let ApprovalGateOutcome::Stop { result, .. } = pending else {
            panic!("{tool_name} must require approval under guarded profile");
        };
        assert!(!result.success);
        assert_eq!(result.output["failure_kind"], "human_approval_required");
        assert_eq!(result.output["risk_class"], "destructive_mutation");
        assert_eq!(result.output["execution_state"], "not_started");
        let approval_id = result.output["approval_id"]
            .as_str()
            .expect("pending approval id")
            .to_string();

        let now = chrono::Utc::now().timestamp();
        db.decide_approval(
            &approval_id,
            true,
            "local_operator:local",
            "local_operator_session",
            "desktop_local",
            Some("127.0.0.1"),
            None,
            now,
        )
        .unwrap()
        .unwrap();
        let mismatch = runtime
            .enforce_human_approval_gate(
                &altered,
                Some(&bootstrap),
                Some(&approval_id),
                Some(&project),
                Some(client),
                "api",
                None,
            )
            .await;
        let ApprovalGateOutcome::Stop { result, .. } = mismatch else {
            panic!("{tool_name} must reject an approval bound to different arguments");
        };
        assert_eq!(result.output["failure_kind"], "approval_binding_mismatch");
        let approved = runtime
            .enforce_human_approval_gate(
                &call,
                Some(&bootstrap),
                Some(&approval_id),
                Some(&project),
                Some(client),
                "api",
                None,
            )
            .await;
        let ApprovalGateOutcome::Continue {
            permission,
            consumed_approval_id,
        } = approved
        else {
            panic!("{tool_name} must accept a bound local operator approval");
        };
        assert_eq!(consumed_approval_id.as_deref(), Some(approval_id.as_str()));
        assert_eq!(
            permission.expect("approved permission").outcome(),
            Some(super::super::permissions::PermissionOutcome::Approved)
        );
        assert_eq!(
            db.get_approval(&approval_id).unwrap().unwrap().status,
            ApprovalStatus::Consumed
        );

        let replay = runtime
            .enforce_human_approval_gate(
                &call,
                Some(&bootstrap),
                Some(&approval_id),
                Some(&project),
                Some(client),
                "api",
                None,
            )
            .await;
        let ApprovalGateOutcome::Stop { result, .. } = replay else {
            panic!("{tool_name} must not replay a consumed approval");
        };
        assert_eq!(result.output["failure_kind"], "approval_already_consumed");
    }
}

#[tokio::test]
async fn acp_tools_fail_closed_without_runner_security_context_capability() {
    let (_dir, db) = secure_db();
    let client = "redteam-acp-capability";
    let guarded = runtime_with_security(client, db.clone(), RunnerCapabilities::default()).await;
    let project = agent_test_project_id(client);
    let bootstrap = auth_context(None, true);
    for task_scoped in [false, true] {
        let call = acp_approval_call(&project, task_scoped);
        let outcome = guarded
            .enforce_human_approval_gate(
                &call,
                Some(&bootstrap),
                None,
                Some(&project),
                Some(client),
                "api",
                None,
            )
            .await;
        let ApprovalGateOutcome::Stop { result, .. } = outcome else {
            panic!("guarded ACP dispatch must fail closed without capability");
        };
        assert_eq!(
            result.output["failure_kind"],
            "runner_security_capability_missing"
        );
        assert_eq!(
            result.output["missing_capability"],
            "coding_agent_security_context_v1"
        );
        assert_eq!(result.output["execution_state"], "not_started");
        assert_eq!(result.output["state_changed"], false);
    }

    // Standard profile without a project security policy is not governed by
    // the ACP security-context contract and remains compatible with old Runners.
    let standard = ToolRuntime::new_for_tests()
        .with_security_db(db.clone())
        .with_permission_evaluator(
            PermissionEvaluator::with_mode(AuthorityMode::TrustedAgent).with_security_gate(
                EffectiveSecurityGateConfig::from_values(Some("standard"), Some("off")),
            ),
        );
    register_agent(&standard, client, None, RunnerCapabilities::default()).await;
    let standard_call = acp_approval_call(&project, false);
    let outcome = standard
        .enforce_human_approval_gate(
            &standard_call,
            Some(&bootstrap),
            None,
            Some(&project),
            Some(client),
            "api",
            None,
        )
        .await;
    assert!(matches!(outcome, ApprovalGateOutcome::Continue { .. }));

    // A project security policy makes ACP dispatch policy-governed even with
    // the standard profile, so the capability remains mandatory.
    let mut policy = ProjectSecurityPolicy::default();
    policy.protected_dirs = vec![".github".to_string()];
    db.upsert_project_security_policy(&project, &policy, "local_operator:test", 100)
        .unwrap();
    let outcome = standard
        .enforce_human_approval_gate(
            &standard_call,
            Some(&bootstrap),
            None,
            Some(&project),
            Some(client),
            "api",
            None,
        )
        .await;
    let ApprovalGateOutcome::Stop { result, .. } = outcome else {
        panic!("policy-governed ACP dispatch must fail closed without capability");
    };
    assert_eq!(
        result.output["failure_kind"],
        "runner_security_capability_missing"
    );
    assert_eq!(
        result.output["missing_capability"],
        "coding_agent_security_context_v1"
    );
}

#[tokio::test]
async fn standard_profile_high_risk_gate_requires_approval_when_not_guarded() {
    let (_dir, db) = secure_db();
    let client = "redteam-standard-high-risk";
    let runtime = ToolRuntime::new_for_tests()
        .with_security_db(db.clone())
        .with_permission_evaluator(
            PermissionEvaluator::with_mode(AuthorityMode::TrustedAgent).with_security_gate(
                EffectiveSecurityGateConfig::from_values(Some("standard"), Some("high_risk")),
            ),
        );
    register_agent(&runtime, client, None, RunnerCapabilities::default()).await;
    let bootstrap = auth_context(None, true);
    let pending = kernel_call(
        &runtime,
        &bootstrap,
        "manage_ssh_resource",
        json!({"action": "remove"}),
    )
    .await;
    let result = pending.result.expect("pending specialized result");
    assert!(!pending.success);
    assert_eq!(result.output["failure_kind"], "human_approval_required");
    assert_eq!(result.output["execution_state"], "not_started");
    let approval_id = result.output["approval_id"].as_str().unwrap();
    assert_eq!(
        db.get_approval(approval_id).unwrap().unwrap().status,
        ApprovalStatus::Pending
    );
}
