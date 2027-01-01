//! Universal pre-persistence and pre-emission outbound data egress gate.
//!
//! One chokepoint scans and optionally redacts/blocks every outbound payload
//! before SQLite session recording, Action Audit, telemetry, projections, and
//! MCP/HTTP emission.

use std::collections::{BTreeSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::Value;
use webcodex_core::security_plane::{
    DataClassification, EgressAuditAction, EgressAuditRecord, ProjectEgressPolicy,
    SecretDetectionAction,
};
use webcodex_core::sensitive_text::redact_sensitive_content;

use super::ToolResult;
use crate::Database;

const BULK_WINDOW: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Default)]
pub(crate) struct DataEgressGate {
    window_bytes: Arc<Mutex<VecDeque<(Instant, usize)>>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DataEgressOutcome {
    pub(crate) redacted: bool,
    pub(crate) redacted_count: usize,
    pub(crate) blocked: Option<&'static str>,
}

fn load_policy(db: Option<&Arc<Database>>, project: Option<&str>) -> ProjectEgressPolicy {
    let Some(db) = db else {
        return ProjectEgressPolicy::default();
    };
    let Some(project) = project.map(str::trim).filter(|value| !value.is_empty()) else {
        return ProjectEgressPolicy::default();
    };
    db.get_project_security_policy(project)
        .ok()
        .flatten()
        .map(|policy| policy.data_egress_policy)
        .unwrap_or_default()
}

fn safe_inline(value: &str, fallback: &str) -> String {
    let redacted = redact_sensitive_content(value).text;
    let trimmed = redacted.trim();
    if trimmed.is_empty() || trimmed.len() > 128 || trimmed.chars().any(char::is_control) {
        fallback.to_string()
    } else {
        trimmed.to_string()
    }
}

fn provider_allowed(policy: &ProjectEgressPolicy, provider: &str) -> bool {
    if policy.allowed_model_providers.is_empty() {
        return true;
    }
    let provider = provider.trim();
    !provider.is_empty()
        && policy
            .allowed_model_providers
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(provider))
}

fn redact_value(
    value: &mut Value,
    count: &mut usize,
    rules: &mut BTreeSet<String>,
    bytes_scanned: &mut usize,
) {
    match value {
        Value::String(text) => {
            *bytes_scanned = bytes_scanned.saturating_add(text.len());
            let result = redact_sensitive_content(text);
            if result.match_count > 0 {
                *count += result.match_count;
                for rule in result.rule_ids {
                    rules.insert(rule.to_string());
                }
                *text = result.text;
            }
        }
        Value::Array(items) => {
            for item in items {
                redact_value(item, count, rules, bytes_scanned);
            }
        }
        Value::Object(map) => {
            let original = std::mem::take(map);
            let mut reserved: BTreeSet<String> = original.keys().cloned().collect();
            let mut rebuilt = serde_json::Map::with_capacity(original.len());
            for (key, mut item) in original {
                reserved.remove(&key);
                *bytes_scanned = bytes_scanned.saturating_add(key.len());
                let key_redaction = redact_sensitive_content(&key);
                let mut redacted_key = key.clone();
                if key_redaction.match_count > 0 {
                    *count += key_redaction.match_count;
                    for rule in key_redaction.rule_ids {
                        rules.insert(rule.to_string());
                    }
                    redacted_key = key_redaction.text;
                }
                redact_value(&mut item, count, rules, bytes_scanned);
                // Redaction can map distinct secret-bearing keys onto the same
                // placeholder. Disambiguate deterministically so no entry is lost.
                let mut candidate = redacted_key.clone();
                if candidate != key {
                    let base = candidate.clone();
                    let mut suffix = 2usize;
                    while rebuilt.contains_key(&candidate) || reserved.contains(&candidate) {
                        candidate = format!("{base}__redacted_{suffix}");
                        suffix += 1;
                    }
                }
                rebuilt.insert(candidate, item);
            }
            *map = rebuilt;
        }
        _ => {}
    }
}

fn file_batch_count(output: &Value) -> usize {
    let Some(map) = output.as_object() else {
        return 0;
    };
    ["files", "items", "entries"]
        .iter()
        .filter_map(|key| map.get(*key).and_then(Value::as_array))
        .map(Vec::len)
        .max()
        .unwrap_or(0)
}

fn serialized_len(result: &ToolResult) -> usize {
    serde_json::to_vec(&result.output)
        .map(|bytes| bytes.len())
        .unwrap_or(0)
        .saturating_add(result.error.as_deref().map(str::len).unwrap_or(0))
}

fn blocked_result(failure_kind: &'static str, detail: &'static str) -> ToolResult {
    ToolResult::err_with_output(
        format!("{failure_kind}: {detail}"),
        serde_json::json!({
            "error": format!("{failure_kind}: {detail}"),
            "error_kind": failure_kind,
            "failure_kind": failure_kind,
            "execution_state": "completed",
            "state_changed": false,
        }),
    )
}

impl DataEgressGate {
    fn persist_audit(
        &self,
        db: Option<&Arc<Database>>,
        project: Option<&str>,
        tool_name: &str,
        transport: &str,
        target_provider: &str,
        bytes_scanned: usize,
        bytes_emitted: usize,
        secrets_detected_count: usize,
        rule_ids: Vec<String>,
        action_taken: EgressAuditAction,
    ) {
        let Some(db) = db else {
            return;
        };
        let record = EgressAuditRecord {
            event_id: format!("wc_egress_{}", uuid::Uuid::new_v4().simple()),
            project: project
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(|value| safe_inline(value, "project")),
            tool_name: safe_inline(tool_name, "unknown_tool"),
            transport: safe_inline(transport, "unknown"),
            target_provider: safe_inline(target_provider, "unknown"),
            classification: if secrets_detected_count > 0 {
                DataClassification::RestrictedSecret
            } else {
                DataClassification::Confidential
            },
            bytes_scanned,
            bytes_emitted,
            secrets_detected_count,
            rule_ids,
            action_taken,
            created_at: chrono::Utc::now().timestamp(),
        };
        let _ = db.record_data_egress_audit(&record);
    }

    fn record_window_bytes(&self, bytes: usize) -> usize {
        let now = Instant::now();
        let mut queue = match self.window_bytes.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        while let Some((at, _)) = queue.front() {
            if now.duration_since(*at) > BULK_WINDOW {
                queue.pop_front();
            } else {
                break;
            }
        }
        let current: usize = queue.iter().map(|(_, bytes)| *bytes).sum();
        queue.push_back((now, bytes));
        current.saturating_add(bytes)
    }

    /// Enforce the data egress policy on a completed tool result in place.
    /// Never returns raw secret material and records a secret-free audit row.
    pub(crate) fn enforce_tool_result(
        &self,
        db: Option<&Arc<Database>>,
        project: Option<&str>,
        tool_name: &str,
        transport: &str,
        target_provider: &str,
        result: &mut ToolResult,
    ) -> DataEgressOutcome {
        let policy = load_policy(db, project);
        if !provider_allowed(&policy, target_provider) {
            let bytes_scanned = serialized_len(result);
            *result = blocked_result(
                "data_egress_provider_denied",
                "target provider is not allowed by project egress policy",
            );
            self.persist_audit(
                db,
                project,
                tool_name,
                transport,
                target_provider,
                bytes_scanned,
                0,
                0,
                vec!["provider_denied".to_string()],
                EgressAuditAction::Blocked,
            );
            return DataEgressOutcome {
                redacted: false,
                redacted_count: 0,
                blocked: Some("data_egress_provider_denied"),
            };
        }

        let mut match_count = 0usize;
        let mut rules = BTreeSet::new();
        let mut bytes_scanned = 0usize;
        redact_value(
            &mut result.output,
            &mut match_count,
            &mut rules,
            &mut bytes_scanned,
        );
        if let Some(error) = result.error.as_mut() {
            bytes_scanned = bytes_scanned.saturating_add(error.len());
            let redacted = redact_sensitive_content(error);
            if redacted.match_count > 0 {
                match_count += redacted.match_count;
                for rule in redacted.rule_ids {
                    rules.insert(rule.to_string());
                }
                *error = redacted.text;
            }
        }

        if match_count > 0 && policy.on_secret_detected == SecretDetectionAction::Block {
            *result = blocked_result(
                "data_egress_blocked",
                "outbound payload contained secret material",
            );
            self.persist_audit(
                db,
                project,
                tool_name,
                transport,
                target_provider,
                bytes_scanned,
                0,
                match_count,
                rules.into_iter().collect(),
                EgressAuditAction::Blocked,
            );
            return DataEgressOutcome {
                redacted: false,
                redacted_count: match_count,
                blocked: Some("data_egress_blocked"),
            };
        }

        if match_count > 0 {
            if let Some(map) = result.output.as_object_mut() {
                map.insert("egress_redacted".to_string(), Value::Bool(true));
                map.insert(
                    "egress_redacted_count".to_string(),
                    Value::Number(serde_json::Number::from(match_count as u64)),
                );
            } else {
                // Preserve the redaction notice even when the payload is a
                // non-object JSON value (array, string, number, bool, null).
                let payload = std::mem::replace(&mut result.output, Value::Null);
                result.output = serde_json::json!({
                    "egress_redacted": true,
                    "egress_redacted_count": match_count,
                    "egress_payload": payload,
                });
            }
        }

        let bytes_emitted = serialized_len(result);
        if bytes_emitted > policy.max_outbound_bytes_per_response {
            *result = blocked_result(
                "data_egress_blocked",
                "outbound payload exceeds the per-response byte limit",
            );
            if let Some(map) = result.output.as_object_mut() {
                map.insert(
                    "egress_reason".to_string(),
                    Value::String("response_size_limit".to_string()),
                );
            }
            self.persist_audit(
                db,
                project,
                tool_name,
                transport,
                target_provider,
                bytes_scanned,
                0,
                match_count,
                rules.into_iter().collect(),
                EgressAuditAction::Blocked,
            );
            return DataEgressOutcome {
                redacted: match_count > 0,
                redacted_count: match_count,
                blocked: Some("data_egress_blocked"),
            };
        }
        let file_count = file_batch_count(&result.output);
        if file_count > policy.max_bulk_export_files_per_call {
            *result = blocked_result(
                "data_egress_bulk_cap",
                "bulk export file count exceeds the policy limit",
            );
            self.persist_audit(
                db,
                project,
                tool_name,
                transport,
                target_provider,
                bytes_scanned,
                0,
                match_count,
                rules.into_iter().collect(),
                EgressAuditAction::Blocked,
            );
            return DataEgressOutcome {
                redacted: match_count > 0,
                redacted_count: match_count,
                blocked: Some("data_egress_bulk_cap"),
            };
        }
        let window_total = self.record_window_bytes(bytes_emitted);
        if window_total > policy.max_bulk_export_bytes_per_window {
            *result = blocked_result(
                "data_egress_bulk_cap",
                "bulk export bytes exceed the sliding-window policy limit",
            );
            self.persist_audit(
                db,
                project,
                tool_name,
                transport,
                target_provider,
                bytes_scanned,
                0,
                match_count,
                rules.into_iter().collect(),
                EgressAuditAction::Blocked,
            );
            return DataEgressOutcome {
                redacted: match_count > 0,
                redacted_count: match_count,
                blocked: Some("data_egress_bulk_cap"),
            };
        }

        let action = if match_count > 0 {
            EgressAuditAction::Redacted
        } else {
            EgressAuditAction::Allowed
        };
        self.persist_audit(
            db,
            project,
            tool_name,
            transport,
            target_provider,
            bytes_scanned,
            bytes_emitted,
            match_count,
            rules.iter().cloned().collect(),
            action,
        );
        DataEgressOutcome {
            redacted: match_count > 0,
            redacted_count: match_count,
            blocked: None,
        }
    }

    /// Enforce outbound policy on plain text (for example ACP prompt
    /// instructions) before it leaves the Server.
    pub(crate) fn enforce_outbound_text(
        &self,
        db: Option<&Arc<Database>>,
        project: Option<&str>,
        tool_name: &str,
        transport: &str,
        target_provider: &str,
        text: &mut String,
    ) -> Result<usize, &'static str> {
        let policy = load_policy(db, project);
        if !provider_allowed(&policy, target_provider) {
            self.persist_audit(
                db,
                project,
                tool_name,
                transport,
                target_provider,
                text.len(),
                0,
                0,
                vec!["provider_denied".to_string()],
                EgressAuditAction::Blocked,
            );
            return Err("data_egress_provider_denied");
        }
        // Capture the pre-redaction size for the audit trail and boundary caps.
        let bytes_scanned = text.len();
        let redacted = redact_sensitive_content(text);
        let count = redacted.match_count;
        let rule_ids: Vec<String> = redacted
            .rule_ids
            .iter()
            .map(|rule| rule.to_string())
            .collect();
        if count > 0 && policy.on_secret_detected == SecretDetectionAction::Block {
            self.persist_audit(
                db,
                project,
                tool_name,
                transport,
                target_provider,
                bytes_scanned,
                0,
                count,
                rule_ids,
                EgressAuditAction::Blocked,
            );
            text.clear();
            return Err("data_egress_blocked");
        }
        if count > 0 {
            *text = redacted.text;
        }
        let bytes_emitted = text.len();
        if bytes_emitted > policy.max_outbound_bytes_per_response {
            self.persist_audit(
                db,
                project,
                tool_name,
                transport,
                target_provider,
                bytes_scanned,
                0,
                count,
                rule_ids,
                EgressAuditAction::Blocked,
            );
            text.clear();
            return Err("data_egress_blocked");
        }
        let window_total = self.record_window_bytes(bytes_emitted);
        if window_total > policy.max_bulk_export_bytes_per_window {
            self.persist_audit(
                db,
                project,
                tool_name,
                transport,
                target_provider,
                bytes_scanned,
                0,
                count,
                rule_ids,
                EgressAuditAction::Blocked,
            );
            text.clear();
            return Err("data_egress_bulk_cap");
        }
        let action = if count > 0 {
            EgressAuditAction::Redacted
        } else {
            EgressAuditAction::Allowed
        };
        self.persist_audit(
            db,
            project,
            tool_name,
            transport,
            target_provider,
            bytes_scanned,
            bytes_emitted,
            count,
            rule_ids,
            action,
        );
        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn redacts_secrets_before_emission_and_persists_secret_free_audit() {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(Database::open(&dir.path().join("state.db")).unwrap());
        let gate = DataEgressGate::default();
        let mut result = ToolResult::ok(json!({
            "stdout": "aws=AKIAIOSFODNN7EXAMPLE pat=wc_pat_1234567890",
            "nested": ["ghp_1234567890abcdefghijklmnopqrstuvwxyz"]
        }));
        let outcome = gate.enforce_tool_result(
            Some(&db),
            Some("demo"),
            "run_shell",
            "mcp",
            "local",
            &mut result,
        );
        assert!(outcome.redacted);
        assert!(outcome.blocked.is_none());
        let text = serde_json::to_string(&result).unwrap();
        assert!(!text.contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(!text.contains("wc_pat_1234567890"));
        assert_eq!(result.output["egress_redacted"], true);
        let audits = db.list_data_egress_audit(Some("demo"), 10).unwrap();
        assert_eq!(audits.len(), 1);
        assert_eq!(audits[0].action_taken, EgressAuditAction::Redacted);
        let audit_text = serde_json::to_string(&audits).unwrap();
        assert!(!audit_text.contains("AKIAIOSFODNN7EXAMPLE"));
    }

    #[test]
    fn redacts_object_keys_collision_safely_and_notices_non_object_payloads() {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(Database::open(&dir.path().join("state.db")).unwrap());
        let gate = DataEgressGate::default();
        let mut keyed = ToolResult::ok(json!({
            "AKIAIOSFODNN7EXAMPLE": "value-a",
            "wc_pat_1234567890": "value-b",
            "[redacted:egress:webcodex_token]": "value-c"
        }));
        let outcome = gate.enforce_tool_result(
            Some(&db),
            Some("demo"),
            "read_files",
            "mcp",
            "local",
            &mut keyed,
        );
        assert!(outcome.redacted);
        let text = serde_json::to_string(&keyed).unwrap();
        assert!(!text.contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(!text.contains("wc_pat_1234567890"));
        let object = keyed.output.as_object().unwrap();
        // Three original entries survive plus the two egress notice fields.
        assert_eq!(
            object.len(),
            5,
            "redacted key collision must not drop entries"
        );
        assert!(text.contains("value-a") && text.contains("value-b") && text.contains("value-c"));
        assert_eq!(keyed.output["egress_redacted"], true);
        assert_eq!(keyed.output["egress_redacted_count"], 2);

        let mut non_object = ToolResult::ok(json!(["wc_pat_1234567890"]));
        let outcome = gate.enforce_tool_result(
            Some(&db),
            Some("demo"),
            "read_files",
            "mcp",
            "local",
            &mut non_object,
        );
        assert!(outcome.redacted);
        assert_eq!(non_object.output["egress_redacted"], true);
        assert_eq!(non_object.output["egress_redacted_count"], 1);
        assert!(!serde_json::to_string(&non_object)
            .unwrap()
            .contains("wc_pat_1234567890"));
    }

    #[test]
    fn outbound_text_enforces_caps_and_records_pre_redaction_bytes_scanned() {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(Database::open(&dir.path().join("state.db")).unwrap());
        let gate = DataEgressGate::default();
        let input = "wc_pat_1234567890";
        let mut allowed_text = input.to_string();
        let count = gate
            .enforce_outbound_text(
                Some(&db),
                Some("demo"),
                "search_mentions",
                "mcp",
                "local",
                &mut allowed_text,
            )
            .unwrap();
        assert_eq!(count, 1);
        let audits = db.list_data_egress_audit(Some("demo"), 10).unwrap();
        assert_eq!(audits.len(), 1);
        assert_eq!(audits[0].bytes_scanned, input.len());
        assert_eq!(audits[0].bytes_emitted, allowed_text.len());
        assert_eq!(audits[0].action_taken, EgressAuditAction::Redacted);

        let mut policy = webcodex_core::security_plane::ProjectSecurityPolicy::default();
        policy.data_egress_policy.max_outbound_bytes_per_response = 8;
        db.upsert_project_security_policy("demo", &policy, "op", 200)
            .unwrap();
        let mut capped = "0123456789abcdef".to_string();
        let error = gate
            .enforce_outbound_text(
                Some(&db),
                Some("demo"),
                "search_mentions",
                "mcp",
                "local",
                &mut capped,
            )
            .unwrap_err();
        assert_eq!(error, "data_egress_blocked");
        assert!(capped.is_empty());
        let audits = db.list_data_egress_audit(Some("demo"), 10).unwrap();
        assert_eq!(audits.len(), 2);
        let blocked = audits
            .iter()
            .find(|audit| audit.action_taken == EgressAuditAction::Blocked)
            .expect("blocked egress audit");
        assert_eq!(blocked.bytes_scanned, 16);
        assert_eq!(blocked.bytes_emitted, 0);
    }

    #[test]
    fn block_policy_and_provider_allowlist_fail_closed() {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(Database::open(&dir.path().join("state.db")).unwrap());
        let mut policy = webcodex_core::security_plane::ProjectSecurityPolicy::default();
        policy.data_egress_policy.on_secret_detected = SecretDetectionAction::Block;
        policy.data_egress_policy.allowed_model_providers = vec!["approved".to_string()];
        db.upsert_project_security_policy("demo", &policy, "op", 100)
            .unwrap();
        let gate = DataEgressGate::default();
        let mut denied = ToolResult::ok(json!({"text": "hello"}));
        let outcome = gate.enforce_tool_result(
            Some(&db),
            Some("demo"),
            "read_files",
            "mcp",
            "unknown-provider",
            &mut denied,
        );
        assert_eq!(outcome.blocked, Some("data_egress_provider_denied"));
        assert_eq!(denied.output["failure_kind"], "data_egress_provider_denied");
        let mut blocked = ToolResult::ok(json!({"text": "wc_pat_1234567890"}));
        let outcome = gate.enforce_tool_result(
            Some(&db),
            Some("demo"),
            "read_files",
            "mcp",
            "approved",
            &mut blocked,
        );
        assert_eq!(outcome.blocked, Some("data_egress_blocked"));
        assert!(!serde_json::to_string(&blocked)
            .unwrap()
            .contains("wc_pat_1234567890"));
    }
}
