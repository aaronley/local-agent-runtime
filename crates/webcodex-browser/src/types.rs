use serde::{Deserialize, Serialize};
use std::time::Duration;
use url::Url;

pub const MAX_BROWSERS: usize = 4;
pub const MAX_PAGES_PER_BROWSER: usize = 16;
pub const MAX_PAGE_SUMMARIES: usize = 32;
pub const MAX_SNAPSHOT_NODES: usize = 256;
pub const MAX_SNAPSHOT_OFFSET: usize = 4096;
pub const MAX_SNAPSHOT_BYTES: usize = 64 * 1024;
pub const MAX_NODE_TEXT_BYTES: usize = 512;
pub const MAX_IMAGE_BYTES: usize = 1024 * 1024;
pub const MAX_IMAGE_DIMENSION: u32 = 4096;
pub const MAX_INPUT_TEXT_BYTES: usize = 4096;
pub const MAX_URL_BYTES: usize = 8192;
pub const MAX_CONSOLE_ENTRIES: usize = 200;
pub const MAX_NETWORK_ENTRIES: usize = 300;
pub const MAX_DIAGNOSTIC_TEXT_BYTES: usize = 2048;
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
pub const LAUNCH_TIMEOUT: Duration = Duration::from_secs(10);
pub const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(3);
pub const BROWSER_IDLE_TIMEOUT: Duration = Duration::from_secs(30 * 60);
pub const MAX_BROWSER_LIFETIME: Duration = Duration::from_secs(4 * 60 * 60);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionState {
    NotStarted,
    Completed,
    OutcomeUnknown,
}

impl ExecutionState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotStarted => "not_started",
            Self::Completed => "completed",
            Self::OutcomeUnknown => "outcome_unknown",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct BrowserError {
    pub kind: &'static str,
    pub message: String,
    pub execution_state: ExecutionState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recovery_action: Option<&'static str>,
}

impl BrowserError {
    pub fn not_started(kind: &'static str, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            execution_state: ExecutionState::NotStarted,
            recovery_action: None,
        }
    }

    pub fn uncertain(
        kind: &'static str,
        message: impl Into<String>,
        recovery_action: &'static str,
    ) -> Self {
        Self {
            kind,
            message: message.into(),
            execution_state: ExecutionState::OutcomeUnknown,
            recovery_action: Some(recovery_action),
        }
    }

    pub fn observed(
        kind: &'static str,
        message: impl Into<String>,
        recovery_action: Option<&'static str>,
    ) -> Self {
        Self {
            kind,
            message: message.into(),
            execution_state: ExecutionState::Completed,
            recovery_action,
        }
    }
}

pub type BrowserResult<T> = Result<T, BrowserError>;

pub const MAX_BATCH_OPERATIONS: usize = 32;

/// Already resolved local upload paths are supplied only by the Runner adapter.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum BatchOperation {
    Click {
        element_id: String,
    },
    InputText {
        element_id: String,
        text: String,
    },
    SelectOption {
        element_id: String,
        option: String,
    },
    SetValue {
        element_id: String,
        value: String,
    },
    SelectChoice {
        element_id: String,
        choice_path: Vec<String>,
    },
    SetDate {
        element_id: String,
        value: String,
    },
    UploadFile {
        element_id: String,
        path: std::path::PathBuf,
    },
}

impl BatchOperation {
    pub(crate) fn authority(&self) -> (&str, AdmittedBrowserAction) {
        match self {
            Self::Click { element_id } => (element_id, AdmittedBrowserAction::Click),
            Self::InputText { element_id, .. } => (element_id, AdmittedBrowserAction::InputText),
            Self::SelectOption { element_id, .. } => {
                (element_id, AdmittedBrowserAction::SelectOption)
            }
            Self::SetValue { element_id, .. } => (element_id, AdmittedBrowserAction::SetValue),
            Self::SelectChoice { element_id, .. } => {
                (element_id, AdmittedBrowserAction::SelectChoice)
            }
            Self::SetDate { element_id, .. } => (element_id, AdmittedBrowserAction::SetDate),
            Self::UploadFile { element_id, .. } => (element_id, AdmittedBrowserAction::UploadFile),
        }
    }

    pub(crate) fn validate(&self) -> BrowserResult<()> {
        match self {
            Self::SelectChoice { choice_path, .. } => return validate_choice_path(choice_path),
            Self::SetDate { value, .. } => return validate_date_value(value),
            _ => {}
        }
        let value = match self {
            Self::InputText { text, .. } => Some(text),
            Self::SelectOption { option, .. } => Some(option),
            Self::SetValue { value, .. } => Some(value),
            _ => None,
        };
        if value.is_some_and(|v| v.is_empty() || v.contains('\0') || v.len() > MAX_INPUT_TEXT_BYTES)
        {
            return Err(BrowserError::not_started(
                "invalid_batch_value",
                "field value must be non-empty, NUL-free, and within the Browser UTF-8 byte bound",
            ));
        }
        Ok(())
    }
}

pub(crate) fn validate_choice_path(path: &[String]) -> BrowserResult<()> {
    if path.is_empty()
        || path.len() > 4
        || path.iter().any(|value| {
            value.trim().is_empty() || value.contains('\0') || value.len() > MAX_INPUT_TEXT_BYTES
        })
    {
        return Err(BrowserError::not_started(
            "invalid_choice_path",
            "choice path requires 1..4 non-empty, NUL-free segments within the Browser UTF-8 byte bound",
        ));
    }
    Ok(())
}

pub(crate) fn validate_date_value(value: &str) -> BrowserResult<()> {
    fn valid(value: &str) -> bool {
        let bytes = value.as_bytes();
        if !matches!(bytes.len(), 7 | 10)
            || bytes[4] != b'-'
            || (bytes.len() == 10 && bytes[7] != b'-')
            || bytes
                .iter()
                .enumerate()
                .any(|(index, byte)| index != 4 && index != 7 && !byte.is_ascii_digit())
        {
            return false;
        }
        let year = value[..4].parse::<u32>().unwrap_or(0);
        let month = value[5..7].parse::<usize>().unwrap_or(0);
        if year == 0 || !(1..=12).contains(&month) {
            return false;
        }
        if bytes.len() == 7 {
            return true;
        }
        let leap =
            year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
        let days = [
            31,
            if leap { 29 } else { 28 },
            31,
            30,
            31,
            30,
            31,
            31,
            30,
            31,
            30,
            31,
        ];
        value[8..10]
            .parse::<u32>()
            .is_ok_and(|day| (1..=days[month - 1]).contains(&day))
    }
    if !valid(value) {
        return Err(BrowserError::not_started(
            "invalid_date",
            "date requires a valid canonical YYYY-MM-DD or YYYY-MM value",
        ));
    }
    Ok(())
}

/// Sparse receipt. Aggregate certainty never erases an earlier completed effect.
/// stopped_at_index is zero-based; remaining_count counts definitely unstarted
/// operations (including a rejected operation, excluding an uncertain operation).
#[derive(Debug, Serialize)]
pub struct BatchResult {
    pub execution_state: ExecutionState,
    pub requested_count: usize,
    pub completed_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stopped_at_index: Option<usize>,
    pub remaining_count: usize,
    pub needs_snapshot: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stability: Option<BrowserStability>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<BrowserError>,
}

/// Ownership controls cleanup. External attachments never own a Chrome process.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BrowserOwnership {
    OwnedEphemeral,
    OwnedManagedPersistent,
    AttachedExternal,
}

/// Runner-internal native window correlation. This is never model-visible.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BrowserWindowBounds {
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BrowserWindowHint {
    pub process_id: u32,
    pub bounds: Option<BrowserWindowBounds>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UserHandoffSummary {
    pub session_id: String,
    pub message_id: String,
    pub handoff_fence: String,
    pub surface_id: String,
    pub expires_in_ms: u64,
}

fn is_false(value: &bool) -> bool {
    !value
}

#[derive(Debug, Clone, Serialize)]
pub struct BrowserSummary {
    pub browser_id: String,
    pub ownership: BrowserOwnership,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    pub page_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_handoff: Option<UserHandoffSummary>,
    #[serde(skip_serializing_if = "is_false")]
    pub needs_snapshot: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct PageSummary {
    pub browser_id: String,
    pub page_id: String,
    pub title: String,
    pub url: String,
}

/// Admitted Browser effects for one resolved control.
///
/// `actions` on a snapshot node is this set in canonical order. AX role alone
/// does not populate it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct ControlCapability {
    pub(crate) pointer_click: bool,
    pub(crate) text_input: bool,
    pub(crate) select_option: bool,
    pub(crate) exact_value: bool,
    pub(crate) file_upload: bool,
    pub(crate) custom_choice: bool,
    pub(crate) custom_date: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AdmittedBrowserAction {
    Click,
    InputText,
    SelectOption,
    SetValue,
    SelectChoice,
    SetDate,
    UploadFile,
}

impl ControlCapability {
    pub(crate) const fn click() -> Self {
        Self {
            pointer_click: true,
            text_input: false,
            select_option: false,
            exact_value: false,
            file_upload: false,
            custom_choice: false,
            custom_date: false,
        }
    }

    pub(crate) const fn text_input() -> Self {
        Self {
            pointer_click: true,
            text_input: true,
            select_option: false,
            exact_value: false,
            file_upload: false,
            custom_choice: false,
            custom_date: false,
        }
    }

    pub(crate) const fn native_text_input() -> Self {
        Self {
            exact_value: true,
            ..Self::text_input()
        }
    }

    pub(crate) const fn select_option() -> Self {
        Self {
            pointer_click: false,
            text_input: false,
            select_option: true,
            exact_value: false,
            file_upload: false,
            custom_choice: false,
            custom_date: false,
        }
    }

    pub(crate) const fn exact_value() -> Self {
        Self {
            pointer_click: false,
            text_input: false,
            select_option: false,
            exact_value: true,
            file_upload: false,
            custom_choice: false,
            custom_date: false,
        }
    }

    pub(crate) const fn file_upload() -> Self {
        Self {
            pointer_click: false,
            text_input: false,
            select_option: false,
            exact_value: false,
            file_upload: true,
            custom_choice: false,
            custom_date: false,
        }
    }

    pub(crate) const fn admits_any(self) -> bool {
        self.pointer_click
            || self.text_input
            || self.select_option
            || self.exact_value
            || self.file_upload
            || self.custom_choice
            || self.custom_date
    }

    pub(crate) const fn admits(self, action: AdmittedBrowserAction) -> bool {
        match action {
            AdmittedBrowserAction::Click => self.pointer_click,
            AdmittedBrowserAction::InputText => self.text_input,
            AdmittedBrowserAction::SelectOption => self.select_option,
            AdmittedBrowserAction::SetValue => self.exact_value,
            AdmittedBrowserAction::SelectChoice => self.custom_choice,
            AdmittedBrowserAction::SetDate => self.custom_date,
            AdmittedBrowserAction::UploadFile => self.file_upload,
        }
    }

    pub(crate) fn action_names(self) -> Vec<String> {
        let mut names = Vec::new();
        if self.pointer_click {
            names.push("click".to_string());
        }
        if self.text_input {
            names.push("input_text".to_string());
        }
        if self.select_option {
            names.push("select_option".to_string());
        }
        if self.exact_value {
            names.push("set_value".to_string());
        }
        if self.custom_choice {
            names.push("select_choice".to_string());
        }
        if self.custom_date {
            names.push("set_date".to_string());
        }
        if self.file_upload {
            names.push("upload_file".to_string());
        }
        names
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct FormContext {
    /// Stable DOM semantic fingerprint for a rendered field. It excludes current
    /// values and opaque Browser element ids; structurally identical repeated fields
    /// may intentionally share the same fingerprint.
    pub field_signature: String,
    pub dom_tag: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub input_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub html_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub placeholder: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub autocomplete: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nearby_label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group_label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group_index: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group_size: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub section_label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub component_hint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aria_invalid: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub validation_hint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub option_count: Option<usize>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SemanticNode {
    pub role: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group_role: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group_label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checked: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selected: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub required: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub read_only: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub form_context: Option<FormContext>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub element_id: Option<String>,
    /// Canonical `browser_act` effects this node admits. Empty for semantic-only nodes.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<String>,
    pub actionable: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotMode {
    #[default]
    Auto,
    Full,
    Interactive,
}

impl SnapshotMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Full => "full",
            Self::Interactive => "interactive",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct BrowserStability {
    pub stable: bool,
    pub waited_ms: u64,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SemanticSnapshot {
    pub browser_id: String,
    pub page_id: String,
    pub snapshot_generation: u64,
    pub snapshot_mode: String,
    pub auto_compacted: bool,
    pub max_nodes: usize,
    pub max_depth: u32,
    pub node_count: usize,
    /// Effective post-filter semantic-node offset for this bounded window.
    pub node_offset: usize,
    /// Next recoverable post-filter offset, if more projected source nodes remain.
    /// This is independent of `truncated`, which may also report unrecoverable
    /// source/field truncation.
    pub next_node_offset: Option<usize>,
    pub truncated: bool,
    pub nodes: Vec<SemanticNode>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Screenshot {
    pub browser_id: String,
    pub page_id: String,
    pub content_base64: String,
    pub mime_type: String,
    pub width: u32,
    pub height: u32,
    pub file_bytes: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BrowserKey {
    Enter,
    Tab,
    Escape,
    Backspace,
    Delete,
    ArrowUp,
    ArrowDown,
    ArrowLeft,
    ArrowRight,
    Home,
    End,
    PageUp,
    PageDown,
    Space,
}

impl BrowserKey {
    pub(crate) const fn cdp(self) -> (&'static str, &'static str, &'static str) {
        match self {
            Self::Enter => ("Enter", "Enter", "\r"),
            Self::Tab => ("Tab", "Tab", "\t"),
            Self::Escape => ("Escape", "Escape", ""),
            Self::Backspace => ("Backspace", "Backspace", ""),
            Self::Delete => ("Delete", "Delete", ""),
            Self::ArrowUp => ("ArrowUp", "ArrowUp", ""),
            Self::ArrowDown => ("ArrowDown", "ArrowDown", ""),
            Self::ArrowLeft => ("ArrowLeft", "ArrowLeft", ""),
            Self::ArrowRight => ("ArrowRight", "ArrowRight", ""),
            Self::Home => ("Home", "Home", ""),
            Self::End => ("End", "End", ""),
            Self::PageUp => ("PageUp", "PageUp", ""),
            Self::PageDown => ("PageDown", "PageDown", ""),
            Self::Space => (" ", "Space", " "),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct BrowserShutdownReport {
    pub browsers: usize,
    pub timed_out: usize,
    pub failures: usize,
}

/// Validate a navigation/observed page URL against an egress policy.
///
/// Internal `about:blank` pages are always permitted. All other URLs must be
/// `http`/`https` (preserving `validate_navigation_url`'s scheme check) and
/// pass host/port, metadata/private-IP, and hostname allowlist evaluation.
pub fn validate_egress_url(
    policy: &webcodex_core::egress_policy::EgressPolicy,
    value: &str,
) -> BrowserResult<Url> {
    if value.is_empty() || value == "about:blank" {
        return Url::parse("about:blank").map_err(|_| {
            BrowserError::not_started("invalid_url", "internal about:blank URL is invalid")
        });
    }
    let url = validate_navigation_url(value)?;
    let Some(host) = url.host_str() else {
        return Err(BrowserError::not_started(
            "egress_denied",
            "Browser egress blocked: URL has no host",
        ));
    };
    let port = url.port_or_known_default().ok_or_else(|| {
        BrowserError::not_started("egress_denied", "Browser egress blocked: invalid port")
    })?;
    webcodex_core::egress_policy::evaluate_egress_host_port(policy, Some(url.scheme()), host, port)
        .map_err(|reason| {
            BrowserError::not_started(
                "egress_denied",
                format!("Browser egress blocked: {reason:?}"),
            )
        })?;
    if let Ok(ip) = host
        .trim_matches(|c| c == '[' || c == ']')
        .parse::<std::net::IpAddr>()
    {
        webcodex_core::egress_policy::evaluate_resolved_ips(policy, &[ip]).map_err(|reason| {
            BrowserError::not_started(
                "egress_denied",
                format!("Browser egress blocked: {reason:?}"),
            )
        })?;
    }
    Ok(url)
}

/// Resolver hook used by [`resolve_and_validate_egress_url_with`].
pub type EgressResolver<'a> =
    &'a (dyn Fn(&str, u16) -> std::io::Result<Vec<std::net::IpAddr>> + Sync);

/// Resolve a navigation URL's hostname (bounded by a short timeout) and
/// validate EVERY returned IP against the egress policy, then validate the URL
/// itself. Literal IP hosts are validated without resolution. `about:blank` is
/// permitted.
pub fn resolve_and_validate_egress_url(
    policy: &webcodex_core::egress_policy::EgressPolicy,
    value: &str,
) -> BrowserResult<Url> {
    let resolver = |host: &str, port: u16| -> std::io::Result<Vec<std::net::IpAddr>> {
        resolve_dns_bounded(host, port)
    };
    resolve_and_validate_egress_url_with(policy, value, &resolver)
}

/// Bounded DNS lookup: at most 64 deduplicated addresses, hard 3s timeout.
fn resolve_dns_bounded(host: &str, port: u16) -> std::io::Result<Vec<std::net::IpAddr>> {
    use std::net::ToSocketAddrs;
    let (tx, rx) = std::sync::mpsc::sync_channel::<std::io::Result<Vec<std::net::IpAddr>>>(1);
    let host = host.to_string();
    std::thread::Builder::new()
        .name("webcodex-browser-egress-dns".to_string())
        .spawn(move || {
            let result = (host.as_str(), port).to_socket_addrs().map(|addresses| {
                let mut ips = Vec::new();
                for address in addresses {
                    let ip = address.ip();
                    if !ips.contains(&ip) {
                        ips.push(ip);
                    }
                    if ips.len() >= 64 {
                        break;
                    }
                }
                ips
            });
            let _ = tx.send(result);
        })?;
    match rx.recv_timeout(std::time::Duration::from_secs(3)) {
        Ok(result) => result,
        Err(_) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "DNS resolution timed out",
        )),
    }
}

/// Testable variant of [`resolve_and_validate_egress_url`] with an injected
/// resolver. DNS resolution runs on a helper thread with a bounded wait so a
/// hostile resolver cannot hang Browser navigation indefinitely.
pub fn resolve_and_validate_egress_url_with(
    policy: &webcodex_core::egress_policy::EgressPolicy,
    value: &str,
    resolver: EgressResolver<'_>,
) -> BrowserResult<Url> {
    let url = validate_egress_url(policy, value)?;
    if url.as_str() == "about:blank" {
        return Ok(url);
    }
    let Some(host) = url.host_str() else {
        return Err(BrowserError::not_started(
            "egress_denied",
            "Browser egress blocked: URL has no host",
        ));
    };
    if host
        .trim_matches(|c| c == '[' || c == ']')
        .parse::<std::net::IpAddr>()
        .is_ok()
    {
        return Ok(url);
    }
    let port = url.port_or_known_default().ok_or_else(|| {
        BrowserError::not_started("egress_denied", "Browser egress blocked: invalid port")
    })?;
    let ips = resolver(&host, port).map_err(|error| {
        BrowserError::not_started(
            "egress_denied",
            format!("Browser egress blocked: DNS resolution failed: {error}"),
        )
    })?;
    webcodex_core::egress_policy::evaluate_resolved_ips(policy, &ips).map_err(|reason| {
        BrowserError::not_started(
            "egress_denied",
            format!("Browser egress blocked: {reason:?}"),
        )
    })?;
    Ok(url)
}

pub fn validate_navigation_url(value: &str) -> BrowserResult<Url> {
    if value.len() > MAX_URL_BYTES {
        return Err(BrowserError::not_started(
            "invalid_url",
            "URL exceeds the Browser navigation bound",
        ));
    }
    let url = Url::parse(value).map_err(|_| {
        BrowserError::not_started(
            "invalid_url",
            "navigation requires an absolute http/https URL",
        )
    })?;
    match url.scheme() {
        "http" | "https" => Ok(url),
        _ => Err(BrowserError::not_started(
            "unsupported_url_scheme",
            "Browser navigation permits only http and https",
        )),
    }
}

pub(crate) fn clip_chars(value: &str, max: usize) -> String {
    value.chars().take(max).collect()
}

pub(crate) fn clip_bytes(value: &str, max: usize) -> String {
    if value.len() <= max {
        return value.to_string();
    }
    let mut end = max;
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    value[..end].to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_observation_json_publishes_model_facing_fields_only() {
        let snapshot = SemanticSnapshot {
            browser_id: "browser_abcdefghijklmnop".to_string(),
            page_id: "page_abcdefghijklmnop".to_string(),
            snapshot_generation: 4,
            snapshot_mode: SnapshotMode::Interactive.as_str().to_string(),
            auto_compacted: true,
            max_nodes: 256,
            max_depth: 32,
            node_count: 2,
            node_offset: 16,
            next_node_offset: Some(18),
            truncated: false,
            nodes: vec![
                SemanticNode {
                    role: "combobox".to_string(),
                    name: Some("Fruit".to_string()),
                    description: None,
                    value: None,
                    group_id: None,
                    group_role: None,
                    group_label: None,
                    checked: None,
                    selected: None,
                    required: Some(true),
                    disabled: Some(false),
                    read_only: None,
                    form_context: Some(FormContext {
                        field_signature: "0123456789abcdef01234567".to_string(),
                        dom_tag: "select".to_string(),
                        input_type: None,
                        html_name: Some("fruit".to_string()),
                        placeholder: None,
                        autocomplete: None,
                        nearby_label: None,
                        group_label: None,
                        group_index: None,
                        group_size: None,
                        section_label: Some("Preferences".to_string()),
                        component_hint: Some("native-select".to_string()),
                        aria_invalid: Some(false),
                        validation_hint: None,
                        option_count: Some(2),
                    }),
                    element_id: Some("element_abcdefghijklmnop".to_string()),
                    actions: vec!["select_option".to_string()],
                    actionable: true,
                },
                SemanticNode {
                    role: "option".to_string(),
                    name: Some("Apple".to_string()),
                    description: None,
                    value: Some("a".to_string()),
                    group_id: Some("group_1".to_string()),
                    group_role: Some("combobox".to_string()),
                    group_label: Some("Fruit".to_string()),
                    checked: None,
                    selected: Some(true),
                    required: None,
                    disabled: Some(false),
                    read_only: None,
                    form_context: None,
                    element_id: None,
                    actions: Vec::new(),
                    actionable: false,
                },
            ],
        };
        let value = serde_json::to_value(&snapshot).unwrap();
        let object = value.as_object().unwrap();
        for field in [
            "snapshot_mode",
            "auto_compacted",
            "max_nodes",
            "max_depth",
            "node_offset",
            "next_node_offset",
            "nodes",
        ] {
            assert!(object.contains_key(field), "missing {field}");
        }
        for forbidden in ["target_id", "backend_node_id", "document_id"] {
            assert!(!object.contains_key(forbidden), "leaked {forbidden}");
        }
        assert_eq!(value["snapshot_mode"], "interactive");
        assert_eq!(value["auto_compacted"], true);
        assert_eq!(value["node_offset"], 16);
        assert_eq!(value["next_node_offset"], 18);
        let option = &value["nodes"][1];
        assert_eq!(option["name"], "Apple");
        assert_eq!(option["value"], "a");
        assert_eq!(option["group_label"], "Fruit");
        assert_eq!(option["selected"], true);
        assert_eq!(option["disabled"], false);
        let control = &value["nodes"][0];
        assert_eq!(
            control["form_context"]["field_signature"],
            "0123456789abcdef01234567"
        );
        assert_eq!(control["form_context"]["section_label"], "Preferences");
        assert_eq!(control["form_context"]["option_count"], 2);
        assert_eq!(option["actionable"], false);
        assert!(option.get("actions").is_none());
        assert!(option.get("element_id").is_none());
        assert!(option.get("backend_node_id").is_none());

        let stability = serde_json::to_value(BrowserStability {
            stable: false,
            waited_ms: 250,
            reason: "dom_quiet_with_long_lived_network".to_string(),
        })
        .unwrap();
        let mut stability_fields = stability
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>();
        stability_fields.sort_unstable();
        assert_eq!(stability_fields, ["reason", "stable", "waited_ms"]);
    }

    #[test]
    fn navigation_policy_is_http_https_only() {
        for denied in [
            "file:///tmp/a",
            "javascript:alert(1)",
            "data:text/plain,x",
            "chrome://settings",
            "edge://settings",
            "devtools://devtools/bundled/inspector.html",
        ] {
            let error = validate_navigation_url(denied).unwrap_err();
            assert_eq!(error.execution_state, ExecutionState::NotStarted);
        }
        assert!(validate_navigation_url("https://example.test/a?q=1").is_ok());
        assert!(validate_navigation_url("http://127.0.0.1:8000/").is_ok());
    }
}

#[cfg(test)]
mod egress_policy_tests {
    use super::*;
    use webcodex_core::egress_policy::{EgressHostRule, EgressMode, EgressPolicy};

    fn allowlist(hosts: Vec<EgressHostRule>) -> EgressPolicy {
        EgressPolicy {
            mode: EgressMode::Allowlist,
            allowed_hosts: hosts,
            allow_loopback: false,
            allow_private_ips: false,
            enforce_https_only: true,
            require_kernel_egress_enforcement: false,
        }
    }

    #[test]
    fn browser_egress_blocks_cloud_metadata_even_when_unrestricted() {
        let policy = EgressPolicy {
            mode: EgressMode::Unrestricted,
            ..EgressPolicy::default()
        };
        let error = validate_egress_url(&policy, "https://169.254.169.254/latest/meta-data/")
            .expect_err("metadata IP must be blocked");
        assert_eq!(error.kind, "egress_denied");
        assert!(error.message.contains("CloudMetadata"), "{}", error.message);
    }

    #[test]
    fn browser_egress_blocks_unlisted_host_in_allowlist_mode() {
        let policy = allowlist(vec![EgressHostRule::new("example.test", Vec::new())]);
        let error = validate_egress_url(&policy, "https://evil.test/path")
            .expect_err("unlisted host must be blocked");
        assert_eq!(error.kind, "egress_denied");
        assert!(
            error.message.contains("HostNotAllowed"),
            "{}",
            error.message
        );
        assert!(validate_egress_url(&policy, "https://example.test/path").is_ok());
    }

    #[test]
    fn browser_egress_allows_internal_about_blank() {
        let policy = EgressPolicy::default();
        assert!(validate_egress_url(&policy, "about:blank").is_ok());
    }

    #[test]
    fn browser_egress_loopback_dev_preview_requires_allow_loopback() {
        let mut policy = allowlist(vec![EgressHostRule::new("127.0.0.1", vec![8000])]);
        policy.allow_loopback = true;
        policy.enforce_https_only = false;
        assert!(validate_egress_url(&policy, "http://127.0.0.1:8000/preview").is_ok());
        policy.allow_loopback = false;
        let error = validate_egress_url(&policy, "http://127.0.0.1:8000/preview")
            .expect_err("loopback without allow_loopback must be blocked");
        assert_eq!(error.kind, "egress_denied");
        assert!(
            error.message.contains("LoopbackNotAllowed"),
            "{}",
            error.message
        );
    }

    #[test]
    fn browser_domain_resolving_to_metadata_or_loopback_is_rejected() {
        use std::net::IpAddr;
        let policy = allowlist(vec![EgressHostRule::new("rebind.example", Vec::new())]);

        let metadata: Vec<IpAddr> = vec!["169.254.169.254".parse().unwrap()];
        let metadata_resolver = |_host: &str, _port: u16| Ok(metadata.clone());
        let error = resolve_and_validate_egress_url_with(
            &policy,
            "https://rebind.example/data",
            &metadata_resolver,
        )
        .expect_err("metadata-resolving domain must be rejected");
        assert_eq!(error.kind, "egress_denied");
        assert!(error.message.contains("CloudMetadata"), "{}", error.message);

        let loopback: Vec<IpAddr> = vec!["127.0.0.1".parse().unwrap()];
        let loopback_resolver = |_host: &str, _port: u16| Ok(loopback.clone());
        let error = resolve_and_validate_egress_url_with(
            &policy,
            "https://rebind.example/data",
            &loopback_resolver,
        )
        .expect_err("loopback-resolving domain must be rejected");
        assert_eq!(error.kind, "egress_denied");
        assert!(
            error.message.contains("LoopbackNotAllowed"),
            "{}",
            error.message
        );

        // Mixed public+loopback answer must fail closed (ALL IPs checked).
        let mixed: Vec<IpAddr> = vec!["1.1.1.1".parse().unwrap(), "127.0.0.1".parse().unwrap()];
        let mixed_resolver = |_host: &str, _port: u16| Ok(mixed.clone());
        assert!(resolve_and_validate_egress_url_with(
            &policy,
            "https://rebind.example/data",
            &mixed_resolver
        )
        .is_err());

        let public: Vec<IpAddr> = vec!["1.1.1.1".parse().unwrap()];
        let public_resolver = |_host: &str, _port: u16| Ok(public.clone());
        assert!(resolve_and_validate_egress_url_with(
            &policy,
            "https://rebind.example/data",
            &public_resolver
        )
        .is_ok());
    }
}
