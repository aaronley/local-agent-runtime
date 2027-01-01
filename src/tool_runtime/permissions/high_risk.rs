//! Argument-bound 7-class high-risk classifier for the human approval gate.
//!
//! Provider annotations are never trusted to downgrade external account writes.

use serde_json::Value;
use webcodex_core::security_plane::HighRiskClass;

use super::super::ToolCall;

const WRITE_TOOLS: &[&str] = &[
    "write_project_file",
    "edit_project_files",
    "apply_patch",
    "apply_unified_diff",
    "save_project_artifact",
    "import_host_files",
    "import_artifact_handoff",
    "transfer_project_artifact",
    "create_workspace_checkpoint",
    "restore_workspace_checkpoint",
    "delete_workspace_checkpoint",
];

const SHELL_LIKE_TOOLS: &[&str] = &[
    "run_shell",
    "run_process",
    "run_detached_process",
    "run_script",
    "run_job",
    "execute_session_shell",
    "open_session_shell",
    "execute_code_mode",
    "execute_effectful_code_mode",
    "execute_mutating_code_mode",
];

const DESTRUCTIVE_TOOLS: &[&str] = &[
    "delete_project_files",
    "restore_git_paths",
    "discard_untracked",
    "start_coding_agent",
    "start_agent_task_coding_run",
];

const SECURITY_MUTATION_TOOLS: &[&str] = &[
    "create_project",
    "register_project",
    "unregister_project",
    "unregister_projects",
    "reload_runner_config",
    "set_security_profile",
    "set_approval_gate",
    "update_security_policy",
    "create_secret_lease",
    "revoke_secret_lease",
    "update_egress_policy",
    "create_oauth_client",
    "update_oauth_client_scopes",
    "add_oauth_client_redirect_uri",
    "remove_oauth_client_redirect_uri",
    "revoke_oauth_client",
    "create_api_token",
    "revoke_api_token",
];

const NETWORK_CREDENTIAL_TOOLS: &[&str] = &[
    "set_secret",
    "put_secret",
    "delete_secret",
    "configure_provider_credential",
    "update_egress_allowlist",
    "register_mcp_provider",
    "save_provider_credentials",
];

fn params_of(call: &ToolCall) -> Value {
    serde_json::to_value(call)
        .ok()
        .and_then(|mut value| value.get_mut("params").map(Value::take))
        .unwrap_or(Value::Null)
}

fn collect_strings(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::String(text) => out.push(text.clone()),
        Value::Array(items) => {
            for item in items {
                collect_strings(item, out);
            }
        }
        Value::Object(map) => {
            for value in map.values() {
                collect_strings(value, out);
            }
        }
        _ => {}
    }
}

fn collect_field_strings(value: &Value, keys: &[&str], out: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            for (key, val) in map {
                if keys.contains(&key.as_str()) {
                    collect_strings(val, out);
                } else {
                    collect_field_strings(val, keys, out);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_field_strings(item, keys, out);
            }
        }
        _ => {}
    }
}

fn normalize_path(path: &str) -> String {
    let path = path.trim().replace('\\', "/");
    let mut normalized = path.as_str();
    while let Some(rest) = normalized.strip_prefix("./") {
        normalized = rest;
    }
    normalized.trim_start_matches('/').to_ascii_lowercase()
}

fn path_in_protected_dir(path: &str, protected_dirs: &[String]) -> bool {
    let normalized = normalize_path(path);
    protected_dirs.iter().any(|dir| {
        let dir = normalize_path(dir);
        if dir.is_empty() {
            return false;
        }
        let dir = dir.trim_end_matches('/');
        normalized == dir
            || normalized.starts_with(&format!("{dir}/"))
            || normalized.contains(&format!("/{dir}/"))
    })
}

fn command_matches(command: &str, patterns: &[&str]) -> bool {
    let lower = command.to_ascii_lowercase();
    let collapsed = lower.split_whitespace().collect::<Vec<_>>().join(" ");
    patterns.iter().any(|pattern| collapsed.contains(pattern))
}

fn is_destructive_command(command: &str) -> bool {
    command_matches(
        command,
        &[
            "rm -rf",
            "rm -fr",
            "rm -r -f",
            "rm -f -r",
            "remove-item -recurse -force",
            "remove-item -force -recurse",
            "remove-item -r -force",
            "git reset --hard",
            "git clean -f",
            "git clean -fd",
            "git clean -fx",
            "del /f /s",
            "del /s /f",
            "rd /s /q",
            "rmdir /s /q",
        ],
    )
}

fn is_release_or_push_command(command: &str) -> bool {
    let lower = command.to_ascii_lowercase();
    let collapsed = lower.split_whitespace().collect::<Vec<_>>().join(" ");
    [
        "git push",
        "git tag",
        "cargo publish",
        "npm publish",
        "pnpm publish",
        "yarn publish",
        "gh release",
        "twine upload",
        "docker push",
        "kubectl apply",
        "terraform apply",
        "wrangler deploy",
        "vercel deploy",
        "netlify deploy",
        "firebase deploy",
        "fly deploy",
        "serverless deploy",
    ]
    .iter()
    .any(|pattern| collapsed.contains(pattern))
        || collapsed
            .split_whitespace()
            .any(|word| word == "deploy" || word == "deployment")
}

fn command_texts(params: &Value) -> Vec<String> {
    let mut strings = Vec::new();
    collect_field_strings(
        params,
        &[
            "command",
            "script",
            "code",
            "args",
            "argv",
            "command_text",
            "script_text",
        ],
        &mut strings,
    );
    if strings.is_empty() {
        // Unknown future command-like shape: inspect all string parameters.
        collect_strings(params, &mut strings);
    }
    strings
}

fn push_patch_header_path(rest: &str, out: &mut Vec<String>) {
    let candidate = rest.trim().trim_matches('"');
    let candidate = candidate
        .strip_prefix("a/")
        .or_else(|| candidate.strip_prefix("b/"))
        .unwrap_or(candidate);
    if !candidate.is_empty() && candidate != "/dev/null" {
        out.push(candidate.to_string());
    }
}

fn patch_header_paths(patch: &str, out: &mut Vec<String>) {
    for line in patch.lines() {
        let line = line.trim();
        for prefix in [
            "*** Update File:",
            "*** Add File:",
            "*** Delete File:",
            "*** Move to:",
        ] {
            if let Some(rest) = line.strip_prefix(prefix) {
                let path = rest.trim().trim_matches('"');
                if !path.is_empty() {
                    out.push(path.to_string());
                }
            }
        }
        if let Some(rest) = line.strip_prefix("+++ ") {
            push_patch_header_path(rest, out);
        }
        if let Some(rest) = line.strip_prefix("--- ") {
            push_patch_header_path(rest, out);
        }
        if let Some(rest) = line.strip_prefix("diff --git ") {
            let mut parts = rest.split_whitespace();
            if let Some(left) = parts.next() {
                push_patch_header_path(left, out);
            }
            if let Some(right) = parts.next() {
                push_patch_header_path(right, out);
            }
        }
    }
}

fn path_texts(params: &Value) -> Vec<String> {
    let mut paths = Vec::new();
    collect_field_strings(
        params,
        &[
            "path",
            "paths",
            "file",
            "files",
            "target",
            "target_path",
            "destination",
        ],
        &mut paths,
    );
    let mut patches = Vec::new();
    collect_field_strings(
        params,
        &["patch", "diff", "unified_diff", "input"],
        &mut patches,
    );
    for patch in patches {
        patch_header_paths(&patch, &mut paths);
    }
    paths
}

fn command_touches_sensitive_path(command: &str) -> bool {
    if webcodex_workspace::path_policy::sensitive_path(command) {
        return true;
    }
    command.split_whitespace().any(|token| {
        let token = token.trim_matches(|ch| matches!(ch, '"' | '\'' | '`' | ',' | ';'));
        !token.is_empty() && webcodex_workspace::path_policy::sensitive_path(token)
    })
}

/// Classify one concrete tool call against the seven high-risk classes.
/// Returns `None` when the call is not in any high-risk class.
pub(crate) fn classify(
    call: &ToolCall,
    _canonical_project: Option<&str>,
    protected_dirs: &[String],
) -> Option<HighRiskClass> {
    let tool = call.tool_name();
    let params = params_of(call);

    if SECURITY_MUTATION_TOOLS.contains(&tool)
        || tool.contains("security_policy")
        || tool.contains("approval_gate")
        || tool.contains("oauth_client")
        || tool.contains("runner_config")
    {
        return Some(HighRiskClass::SecurityPolicyMutation);
    }
    if NETWORK_CREDENTIAL_TOOLS.contains(&tool)
        || tool.contains("secret_lease")
        || tool.contains("egress_policy")
        || tool.contains("provider_credential")
    {
        return Some(HighRiskClass::NetworkOrCredentialExpansion);
    }

    if SHELL_LIKE_TOOLS.contains(&tool) {
        let commands = command_texts(&params);
        if commands
            .iter()
            .any(|command| is_destructive_command(command))
        {
            return Some(HighRiskClass::DestructiveMutation);
        }
        if commands
            .iter()
            .any(|command| is_release_or_push_command(command))
        {
            return Some(HighRiskClass::ReleaseOrExternalPush);
        }
        if commands
            .iter()
            .any(|command| command_touches_sensitive_path(command) || command.contains("wc_pat_"))
        {
            return Some(HighRiskClass::SensitiveDataAccess);
        }
    }
    if DESTRUCTIVE_TOOLS.contains(&tool) {
        return Some(HighRiskClass::DestructiveMutation);
    }
    if WRITE_TOOLS.contains(&tool) {
        let paths = path_texts(&params);
        if paths
            .iter()
            .any(|path| path_in_protected_dir(path, protected_dirs))
        {
            return Some(HighRiskClass::ProtectedPathWrite);
        }
        if paths
            .iter()
            .any(|path| webcodex_workspace::path_policy::sensitive_path(path))
        {
            return Some(HighRiskClass::SensitiveDataAccess);
        }
    }
    if matches!(
        tool,
        "read_files" | "read_project_artifact_chunk" | "read_project_overview"
    ) && path_texts(&params).iter().any(|path| {
        webcodex_workspace::path_policy::sensitive_path(path)
            || path_in_protected_dir(path, protected_dirs)
    }) {
        return Some(HighRiskClass::SensitiveDataAccess);
    }

    if tool == "plugin_tool" {
        let action = params.get("action").and_then(Value::as_str).unwrap_or("");
        if !matches!(action, "list" | "check" | "describe" | "reload") {
            return Some(HighRiskClass::ExternalAccountWrite);
        }
    }
    if tool == "mcp_tool" {
        return Some(HighRiskClass::ExternalAccountWrite);
    }
    if tool == "manage_ssh_resource" {
        let action = params.get("action").and_then(Value::as_str).unwrap_or("");
        if !matches!(action, "list") {
            return Some(HighRiskClass::SecurityPolicyMutation);
        }
    }

    None
}

/// Whether a tool is consequential for auto-authorization audit recording.
pub(crate) fn is_consequential_tool(tool_name: &str) -> bool {
    super::risk::tool_requires_permission(tool_name)
        || matches!(
            tool_name,
            "plugin_tool"
                | "mcp_tool"
                | "manage_ssh_resource"
                | "control_browser"
                | "control_computer"
        )
}

/// Fallback risk class for `all_consequential` approval mode.
pub(crate) fn consequential_risk_class(call: &ToolCall) -> HighRiskClass {
    let tool = call.tool_name();
    if WRITE_TOOLS.contains(&tool)
        || SHELL_LIKE_TOOLS.contains(&tool)
        || DESTRUCTIVE_TOOLS.contains(&tool)
    {
        HighRiskClass::DestructiveMutation
    } else if tool == "plugin_tool" || tool == "mcp_tool" {
        HighRiskClass::ExternalAccountWrite
    } else {
        HighRiskClass::SensitiveDataAccess
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn classifies_all_seven_classes_from_concrete_arguments() {
        let protected = vec![".github".to_string()];
        let write = ToolCall::from_tool_name(
            "write_project_file",
            json!({"project": "demo", "path": ".github/workflows/ci.yml", "content": "x"}),
        )
        .unwrap();
        assert_eq!(
            classify(&write, Some("demo"), &protected),
            Some(HighRiskClass::ProtectedPathWrite)
        );

        let delete = ToolCall::from_tool_name(
            "run_shell",
            json!({"project": "demo", "command": "git reset --hard HEAD~1"}),
        )
        .unwrap();
        assert_eq!(
            classify(&delete, Some("demo"), &protected),
            Some(HighRiskClass::DestructiveMutation)
        );

        let push = ToolCall::from_tool_name(
            "run_shell",
            json!({"project": "demo", "command": "git push origin main"}),
        )
        .unwrap();
        assert_eq!(
            classify(&push, Some("demo"), &protected),
            Some(HighRiskClass::ReleaseOrExternalPush)
        );

        let plugin = ToolCall::from_tool_name(
            "plugin_tool",
            json!({"action": "call", "runner": "r", "binding": "wc_pbind_xxxxxxxxxxxxxxxxxxxxx", "arguments": {}}),
        );
        if let Ok(plugin) = plugin {
            assert_eq!(
                classify(&plugin, Some("demo"), &protected),
                Some(HighRiskClass::ExternalAccountWrite)
            );
        }

        let sensitive = ToolCall::from_tool_name(
            "read_files",
            json!({"project": "demo", "items": [{"path": ".env"}]}),
        )
        .unwrap();
        assert_eq!(
            classify(&sensitive, Some("demo"), &protected),
            Some(HighRiskClass::SensitiveDataAccess)
        );

        let credential =
            ToolCall::from_tool_name("delete_secret", json!({"secret_ref": "provider-main.key"}));
        if let Ok(credential) = credential {
            assert_eq!(
                classify(&credential, Some("demo"), &protected),
                Some(HighRiskClass::NetworkOrCredentialExpansion)
            );
        }

        let policy = ToolCall::from_tool_name(
            "reload_runner_config",
            json!({"client_id": "runner-1", "expected_generation": 1}),
        )
        .unwrap();
        assert_eq!(
            classify(&policy, Some("demo"), &protected),
            Some(HighRiskClass::SecurityPolicyMutation)
        );
    }

    #[test]
    fn patch_headers_and_unified_sensitive_paths_are_classified() {
        let protected = vec![".github".to_string()];
        let patch = ToolCall::from_tool_name(
            "apply_patch",
            json!({
                "project": "demo",
                "patch": "*** Begin Patch\n*** Update File: .github/workflows/ci.yml\n@@\n-old\n+new\n*** End Patch"
            }),
        )
        .unwrap();
        assert_eq!(
            classify(&patch, Some("demo"), &protected),
            Some(HighRiskClass::ProtectedPathWrite)
        );
        let unified = ToolCall::from_tool_name(
            "apply_unified_diff",
            json!({
                "project": "demo",
                "diff": "diff --git a/.env b/.env\n--- a/.env\n+++ b/.env\n@@\n-OLD=1\n+NEW=2"
            }),
        )
        .unwrap();
        assert_eq!(
            classify(&unified, Some("demo"), &protected),
            Some(HighRiskClass::SensitiveDataAccess)
        );
        let pfx = ToolCall::from_tool_name(
            "write_project_file",
            json!({"project": "demo", "path": "certs/client.pfx", "content": "x"}),
        )
        .unwrap();
        assert_eq!(
            classify(&pfx, Some("demo"), &protected),
            Some(HighRiskClass::SensitiveDataAccess)
        );
    }
}
