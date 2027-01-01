//! Shared immutable vocabulary and deterministic scanner for secret-like text.

/// Stable non-secret token prefixes shared by redaction consumers.
pub const WEBCODEX_SECRET_PREFIXES: &[&str] = &[
    "wc_pat_",
    "wc_agent_",
    "wc_acct_",
    "wc_oat_",
    "wc_ort_",
    "wc_csec_",
    "wc_pair_",
    "wc_boot_",
];

/// Conservative detector used before emitting command/process previews.
pub fn secret_like_value(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    lower.contains("-----begin")
        || lower.contains("bearer ")
        || lower.contains("api_key")
        || lower.contains("token=")
        || lower.contains("id_rsa")
        || lower.contains("id_ed25519")
        || WEBCODEX_SECRET_PREFIXES
            .iter()
            .any(|prefix| lower.contains(prefix))
}

/// One byte span matched by the secret scanner. Never carries secret bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SensitiveMatch {
    pub rule_id: &'static str,
    pub start: usize,
    pub end: usize,
}

/// Result of redacting all sensitive spans in a string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedactionResult {
    pub text: String,
    pub match_count: usize,
    pub rule_ids: Vec<&'static str>,
}

fn token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-')
}

fn word_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

fn starts_with_ignore_ascii_case(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.len() >= needle.len() && haystack[..needle.len()].eq_ignore_ascii_case(needle)
}

fn extend_while(bytes: &[u8], mut pos: usize, predicate: impl Fn(u8) -> bool) -> usize {
    while pos < bytes.len() && predicate(bytes[pos]) {
        pos += 1;
    }
    pos
}

fn match_pem_private_key(bytes: &[u8], start: usize) -> Option<usize> {
    const BEGIN: &[u8] = b"-----BEGIN ";
    const MARKER: &[u8] = b"PRIVATE KEY-----";
    if !bytes[start..].starts_with(BEGIN) {
        return None;
    }
    let label_start = start + BEGIN.len();
    let mut pos = label_start;
    while pos < bytes.len() && pos - label_start <= 64 {
        if bytes[pos..].starts_with(MARKER) {
            let label = &bytes[label_start..pos];
            let begin_end = pos + MARKER.len();
            let mut end_marker = Vec::with_capacity(label.len() + 24);
            end_marker.extend_from_slice(b"-----END ");
            end_marker.extend_from_slice(label);
            end_marker.extend_from_slice(MARKER);
            if let Some(relative) = find_subslice(bytes, &end_marker, begin_end) {
                return Some(relative + end_marker.len());
            }
            // Missing END marker: never leave the key body exposed. Extend the
            // redaction span through consecutive PEM key/header lines until a
            // blank or non-key line (or EOF).
            let mut cursor = begin_end;
            if cursor < bytes.len() && bytes[cursor] == b'\r' {
                cursor += 1;
            }
            if cursor < bytes.len() && bytes[cursor] == b'\n' {
                cursor += 1;
            }
            let mut span_end = begin_end;
            while cursor < bytes.len() {
                let line_end = bytes[cursor..]
                    .iter()
                    .position(|&byte| byte == b'\n')
                    .map(|offset| cursor + offset)
                    .unwrap_or(bytes.len());
                let content_end = if line_end > cursor && bytes[line_end - 1] == b'\r' {
                    line_end - 1
                } else {
                    line_end
                };
                let line = &bytes[cursor..content_end];
                if line.is_empty() || !pem_body_line(line) {
                    break;
                }
                span_end = content_end;
                cursor = if line_end < bytes.len() {
                    line_end + 1
                } else {
                    bytes.len()
                };
            }
            return Some(span_end);
        }
        let byte = bytes[pos];
        if byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b' ' {
            pos += 1;
        } else {
            return None;
        }
    }
    None
}

fn find_subslice(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if needle.is_empty() || from >= haystack.len() || haystack.len() - from < needle.len() {
        return None;
    }
    (from..=haystack.len() - needle.len())
        .find(|&index| &haystack[index..index + needle.len()] == needle)
}

fn pem_body_line(line: &[u8]) -> bool {
    if line.is_empty() {
        return false;
    }
    // Base64 key body line.
    if line.iter().all(|byte| {
        byte.is_ascii_alphanumeric() || matches!(*byte, b'+' | b'/' | b'=' | b' ' | b'\t')
    }) {
        return true;
    }
    // RFC 1421 PEM header line (for example `Proc-Type: 4,ENCRYPTED` or
    // `DEK-Info: AES-128-CBC,...`).
    if bytes_start_pem_header(line) {
        return true;
    }
    // Additional PEM boundary lines inside an encrypted key block.
    line.starts_with(b"-----BEGIN ") || line.starts_with(b"-----END ")
}

fn bytes_start_pem_header(line: &[u8]) -> bool {
    let mut pos = 0usize;
    if pos >= line.len() || !line[pos].is_ascii_alphabetic() {
        return false;
    }
    pos += 1;
    while pos < line.len() {
        let byte = line[pos];
        if byte == b':' {
            return true;
        }
        if byte.is_ascii_alphanumeric() || byte == b'-' {
            pos += 1;
        } else {
            return false;
        }
    }
    false
}

fn match_webcodex_token(bytes: &[u8], start: usize) -> Option<usize> {
    const SERVER_AGENT_ID_PREFIXES: &[&[u8]] =
        &[b"wc_agent_run_", b"wc_agent_task_", b"wc_agent_wait_"];
    let tail = bytes.get(start..)?;
    if SERVER_AGENT_ID_PREFIXES
        .iter()
        .any(|reserved| tail.starts_with(reserved))
        && !tail.starts_with(b"wc_agent_task_fence_")
    {
        return None;
    }
    for prefix in WEBCODEX_SECRET_PREFIXES {
        let prefix = prefix.as_bytes();
        if bytes[start..].starts_with(prefix) {
            let suffix_start = start + prefix.len();
            let end = extend_while(bytes, suffix_start, token_byte);
            if end - suffix_start >= 8 {
                return Some(end);
            }
        }
    }
    None
}

fn match_aws_access_key(bytes: &[u8], start: usize) -> Option<usize> {
    if start > 0 && word_byte(bytes[start - 1]) {
        return None;
    }
    let prefix = &bytes[start..];
    if !(prefix.starts_with(b"AKIA") || prefix.starts_with(b"ASIA")) {
        return None;
    }
    let end = start + 20;
    if end > bytes.len() {
        return None;
    }
    if !bytes[start + 4..end]
        .iter()
        .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit())
    {
        return None;
    }
    if end < bytes.len() && word_byte(bytes[end]) {
        return None;
    }
    Some(end)
}

fn match_github_token(bytes: &[u8], start: usize) -> Option<usize> {
    if bytes[start..].starts_with(b"github_pat_") {
        let value_start = start + "github_pat_".len();
        let end = extend_while(bytes, value_start, |byte| {
            byte.is_ascii_alphanumeric() || byte == b'_'
        });
        return (end - value_start >= 20).then_some(end);
    }
    if bytes[start..].starts_with(b"gh") && start + 4 <= bytes.len() && bytes[start + 3] == b'_' {
        if matches!(bytes[start + 2], b'p' | b'o' | b'u' | b's' | b'r') {
            let value_start = start + 4;
            let end = extend_while(bytes, value_start, |byte| byte.is_ascii_alphanumeric());
            return (end - value_start >= 30).then_some(end);
        }
    }
    None
}

fn match_prefixed_token(
    bytes: &[u8],
    start: usize,
    prefix: &[u8],
    predicate: impl Fn(u8) -> bool,
    min_suffix: usize,
) -> Option<usize> {
    if !bytes[start..].starts_with(prefix) {
        return None;
    }
    let value_start = start + prefix.len();
    let end = extend_while(bytes, value_start, predicate);
    (end - value_start >= min_suffix).then_some(end)
}

fn match_jwt_token(bytes: &[u8], start: usize) -> Option<usize> {
    if !bytes[start..].starts_with(b"eyJ") {
        return None;
    }
    let first_end = extend_while(bytes, start, token_byte);
    if first_end - start < 13 || first_end >= bytes.len() || bytes[first_end] != b'.' {
        return None;
    }
    let second_start = first_end + 1;
    if !bytes[second_start..].starts_with(b"eyJ") {
        return None;
    }
    let second_end = extend_while(bytes, second_start, token_byte);
    if second_end - second_start < 13 || second_end >= bytes.len() || bytes[second_end] != b'.' {
        return None;
    }
    let third_start = second_end + 1;
    let third_end = extend_while(bytes, third_start, token_byte);
    if third_end - third_start < 10 {
        return None;
    }
    Some(third_end)
}

fn uri_placeholder(password_lower: &str, username_lower: &str) -> bool {
    let placeholders = ["password", "changeme", "example", "your_pass"];
    placeholders
        .iter()
        .any(|placeholder| password_lower.contains(placeholder))
        || username_lower == "example"
}

fn match_uri_credentials(bytes: &[u8], start: usize) -> Option<usize> {
    // Match any URI scheme (`http`, `https`, `postgres`, `mysql`, `redis`,
    // `amqp`, `ssh`, `mongodb`, ...) followed by `://user:password@`.
    if start >= bytes.len() || !bytes[start].is_ascii_alphabetic() {
        return None;
    }
    let mut scheme_end = start + 1;
    while scheme_end < bytes.len() && scheme_end - start < 32 {
        let byte = bytes[scheme_end];
        if byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'.' | b'-') {
            scheme_end += 1;
        } else {
            break;
        }
    }
    if !bytes[scheme_end..].starts_with(b"://") {
        return None;
    }
    let scheme_len = scheme_end - start + 3;
    let username_start = start + scheme_len;
    let mut pos = username_start;
    while pos < bytes.len() && pos - username_start < 65 {
        let byte = bytes[pos];
        if byte == b':' {
            break;
        }
        if byte <= 0x20 || byte == 0x7f || byte == b'/' || byte == b'@' {
            return None;
        }
        pos += 1;
    }
    if pos == username_start
        || pos - username_start > 64
        || pos >= bytes.len()
        || bytes[pos] != b':'
    {
        return None;
    }
    let username = &bytes[username_start..pos];
    let password_start = pos + 1;
    pos = password_start;
    while pos < bytes.len() && pos - password_start < 129 {
        let byte = bytes[pos];
        if byte == b'@' {
            break;
        }
        if byte <= 0x20 || byte == 0x7f || byte == b'/' {
            return None;
        }
        pos += 1;
    }
    if pos == password_start || pos - password_start < 8 || pos - password_start > 128 {
        return None;
    }
    if pos >= bytes.len() || bytes[pos] != b'@' {
        return None;
    }
    let password = &bytes[password_start..pos];
    let username_lower = String::from_utf8_lossy(username).to_ascii_lowercase();
    let password_lower = String::from_utf8_lossy(password).to_ascii_lowercase();
    if uri_placeholder(&password_lower, &username_lower) {
        return None;
    }
    Some(pos + 1)
}

fn kv_placeholder(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.starts_with('<') && trimmed.ends_with('>') {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "example" | "changeme" | "placeholder" | "redacted" | "your_token_here"
    )
}

fn match_kv_secret_assignment(text: &str, bytes: &[u8], start: usize) -> Option<usize> {
    if start > 0 && word_byte(bytes[start - 1]) {
        return None;
    }
    const KEYWORDS: &[&[u8]] = &[
        b"access_token",
        b"private_key",
        b"api_key",
        b"password",
        b"secret",
        b"token",
    ];
    let keyword_len = KEYWORDS
        .iter()
        .find(|keyword| starts_with_ignore_ascii_case(&bytes[start..], keyword))?
        .len();
    if start + keyword_len < bytes.len() && word_byte(bytes[start + keyword_len]) {
        return None;
    }
    let mut pos = start + keyword_len;
    if pos < bytes.len() && matches!(bytes[pos], b'"' | b'\'') {
        pos += 1;
    }
    while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
        pos += 1;
    }
    if pos >= bytes.len() || !matches!(bytes[pos], b'=' | b':') {
        return None;
    }
    let separator = bytes[pos];
    if pos + 1 < bytes.len()
        && ((separator == b'=' && matches!(bytes[pos + 1], b'=' | b'>'))
            || (separator == b':' && bytes[pos + 1] == b':'))
    {
        return None;
    }
    pos += 1;
    while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
        pos += 1;
    }
    if pos >= bytes.len() {
        return None;
    }
    let value_start;
    let value_end;
    let match_end;
    if matches!(bytes[pos], b'"' | b'\'') {
        let quote = bytes[pos];
        value_start = pos + 1;
        let mut cursor = value_start;
        while cursor < bytes.len() && bytes[cursor] != b'\n' && bytes[cursor] != b'\r' {
            if bytes[cursor] == quote {
                break;
            }
            cursor += 1;
        }
        if cursor >= bytes.len() || bytes[cursor] != quote {
            return None;
        }
        value_end = cursor;
        match_end = cursor + 1;
    } else {
        value_start = pos;
        let mut cursor = pos;
        while cursor < bytes.len() {
            let byte = bytes[cursor];
            if byte.is_ascii_whitespace()
                || matches!(byte, b',' | b';' | b'}' | b')' | b']' | b'"' | b'\'')
            {
                break;
            }
            cursor += 1;
        }
        value_end = cursor;
        match_end = cursor;
    }
    if value_end <= value_start
        || !text.is_char_boundary(value_start)
        || !text.is_char_boundary(value_end)
    {
        return None;
    }
    let value = &text[value_start..value_end];
    if value.chars().count() < 12 || kv_placeholder(value) {
        return None;
    }
    Some(match_end)
}

fn match_at(text: &str, bytes: &[u8], start: usize) -> Option<(&'static str, usize, usize)> {
    if let Some(end) = match_pem_private_key(bytes, start) {
        return Some(("pem_private_key", start, end));
    }
    if let Some(end) = match_webcodex_token(bytes, start) {
        return Some(("webcodex_token", start, end));
    }
    let sk_left_boundary =
        start == 0 || (!bytes[start - 1].is_ascii_alphanumeric() && bytes[start - 1] != b'_');
    if sk_left_boundary {
        if let Some(end) = match_prefixed_token(bytes, start, b"sk-ant-", token_byte, 20) {
            return Some(("anthropic_key", start, end));
        }
        if let Some(end) = match_prefixed_token(bytes, start, b"sk-", token_byte, 20) {
            return Some(("openai_key", start, end));
        }
    }
    if let Some(end) = match_aws_access_key(bytes, start) {
        return Some(("aws_access_key", start, end));
    }
    if let Some(end) = match_github_token(bytes, start) {
        return Some(("github_token", start, end));
    }
    if bytes[start..].starts_with(b"AIza") {
        let value_start = start + 4;
        let end = value_start + 35;
        if end <= bytes.len()
            && bytes[value_start..end]
                .iter()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        {
            return Some(("google_api_key", start, end));
        }
    }
    if let Some(end) = match_prefixed_token(
        bytes,
        start,
        b"sk_live_",
        |byte| byte.is_ascii_alphanumeric(),
        16,
    ) {
        return Some(("stripe_live_key", start, end));
    }
    if bytes[start..].starts_with(b"xox")
        && start + 5 <= bytes.len()
        && matches!(bytes[start + 3], b'b' | b'p' | b'o' | b'a')
        && bytes[start + 4] == b'-'
    {
        let value_start = start + 5;
        let end = extend_while(bytes, value_start, |byte| {
            byte.is_ascii_alphanumeric() || byte == b'-'
        });
        if end - value_start >= 20 {
            return Some(("slack_token", start, end));
        }
    }
    if let Some(end) = match_jwt_token(bytes, start) {
        return Some(("jwt_token", start, end));
    }
    if let Some(end) = match_uri_credentials(bytes, start) {
        return Some(("uri_embedded_credentials", start, end));
    }
    if let Some(end) = match_kv_secret_assignment(text, bytes, start) {
        let span_start = if start > 0 && matches!(bytes[start - 1], b'"' | b'\'') {
            start - 1
        } else {
            start
        };
        return Some(("kv_secret_assignment", span_start, end));
    }
    None
}

fn merge_overlaps(matches: Vec<SensitiveMatch>) -> Vec<SensitiveMatch> {
    let mut sorted = matches;
    sorted.sort_by(|left, right| left.start.cmp(&right.start).then(right.end.cmp(&left.end)));
    let mut merged: Vec<SensitiveMatch> = Vec::new();
    for item in sorted {
        if let Some(last) = merged.last_mut() {
            if item.start < last.end {
                if item.end > last.end {
                    last.end = item.end;
                }
                continue;
            }
        }
        merged.push(item);
    }
    merged
}

/// Scan a string for sensitive spans using deterministic, regex-free rules.
pub fn scan_sensitive_content(text: &str) -> Vec<SensitiveMatch> {
    let bytes = text.as_bytes();
    let mut matches = Vec::new();
    let mut index = 0usize;
    while index < bytes.len() {
        if let Some((rule_id, start, end)) = match_at(text, bytes, index) {
            if end > start && end <= bytes.len() {
                matches.push(SensitiveMatch {
                    rule_id,
                    start,
                    end,
                });
                index = end.max(index + 1);
                continue;
            }
        }
        index += 1;
    }
    merge_overlaps(matches)
}

/// Redact all sensitive spans in a string.
pub fn redact_sensitive_content(text: &str) -> RedactionResult {
    let matches = scan_sensitive_content(text);
    let mut redacted = String::with_capacity(text.len());
    let mut cursor = 0usize;
    let mut rule_ids = Vec::with_capacity(matches.len());
    for matched in &matches {
        if matched.start > cursor {
            redacted.push_str(&text[cursor..matched.start]);
        }
        redacted.push_str("[redacted:egress:");
        redacted.push_str(matched.rule_id);
        redacted.push(']');
        rule_ids.push(matched.rule_id);
        cursor = matched.end;
    }
    if cursor < text.len() {
        redacted.push_str(&text[cursor..]);
    }
    RedactionResult {
        text: redacted,
        match_count: matches.len(),
        rule_ids,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn preserves_shared_secret_detection_vocabulary() {
        for value in [
            "Bearer abc",
            "api_key=value",
            "token=value",
            "-----BEGIN PRIVATE KEY-----",
            "id_rsa",
            "id_ed25519",
            "wc_pat_demo",
            "wc_agent_demo",
            "wc_acct_demo",
            "wc_oat_demo",
            "wc_ort_demo",
            "wc_csec_demo",
            "wc_pair_demo",
            "wc_boot_demo",
        ] {
            assert!(secret_like_value(value), "{value}");
        }
        assert!(!secret_like_value("cargo check -p webcodex"));
    }

    #[test]
    fn detects_each_sensitive_rule_with_offsets() {
        let aws_key = format!("credential {}{} here", "AK", "IAABCDEFGHIJKLMNOP");
        let gh_classic = format!(
            "token {}{} end",
            "ghp_", "ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890"
        );
        let gh_fine = format!(
            "token {}{} end",
            "github_pat_", "ABCDEFGHIJKLMNOPQRSTUV0123456789"
        );
        let anthropic_key = format!("key {}{} end", "sk-ant-", "ABCDEFGHIJKLMNOPQRSTUVWX");
        let openai_key = format!("key {}{} end", "sk-proj-", "ABCDEFGHIJKLMNOPQRSTUVWX");
        let google_key = format!(
            "key {}{} end",
            "AIza", "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        );
        let slack_key = format!("slack {}{} end", "xoxb-", "1234567890-abcdefghij");
        let stripe_key = format!("stripe {}{} end", "sk_live_", "ABCDEFGHIJKLMNOP");
        let cases: Vec<(String, &str)> = vec![
            ("key wc_pat_abcdefgh1234 end".to_string(), "webcodex_token"),
            (
                "-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----\n"
                    .to_string(),
                "pem_private_key",
            ),
            (aws_key, "aws_access_key"),
            (gh_classic, "github_token"),
            (gh_fine, "github_token"),
            (anthropic_key, "anthropic_key"),
            (openai_key, "openai_key"),
            (google_key, "google_api_key"),
            (slack_key, "slack_token"),
            (stripe_key, "stripe_live_key"),
            (
                "jwt eyJhbGciOiJIUzI1.eyJzdWIiOiIxMjM0NTY3ODkw.c2lnbmF0dXJlMTIzNDU2 end"
                    .to_string(),
                "jwt_token",
            ),
            (
                "uri https://admin:s3cr3tPass@example.org/path".to_string(),
                "uri_embedded_credentials",
            ),
            (
                "uri postgres://admin:s3cr3tPass@db.internal:5432/app".to_string(),
                "uri_embedded_credentials",
            ),
            (
                "uri mysql://admin:s3cr3tPass@db.internal:3306/app".to_string(),
                "uri_embedded_credentials",
            ),
            (
                "uri redis://admin:s3cr3tPass@cache.internal:6379".to_string(),
                "uri_embedded_credentials",
            ),
            (
                "uri amqp://admin:s3cr3tPass@broker.internal:5672/vhost".to_string(),
                "uri_embedded_credentials",
            ),
            (
                "uri ssh://admin:s3cr3tPass@host.internal:22".to_string(),
                "uri_embedded_credentials",
            ),
            (
                "uri mongodb://admin:s3cr3tPass@mongo.internal:27017/app".to_string(),
                "uri_embedded_credentials",
            ),
            (
                "password = \"SuperSecretValue123\" end".to_string(),
                "kv_secret_assignment",
            ),
            (
                "token = \"StandaloneTokenValue123\" end".to_string(),
                "kv_secret_assignment",
            ),
            (
                "token = \"stringSecretValue123\" end".to_string(),
                "kv_secret_assignment",
            ),
        ];
        for (input, expected_rule) in &cases {
            let matches = scan_sensitive_content(input);
            assert_eq!(matches.len(), 1, "{input}: {matches:?}");
            let matched = &matches[0];
            assert_eq!(matched.rule_id, *expected_rule, "{input}");
            assert!(matched.end > matched.start);
            let redacted = redact_sensitive_content(input);
            assert_eq!(redacted.match_count, 1, "{input}");
            assert_eq!(redacted.rule_ids, vec![*expected_rule], "{input}");
            assert!(redacted.text.contains("[redacted:egress:"), "{input}");
        }
    }

    #[test]
    fn mismatched_or_placeholder_values_are_not_redacted() {
        for value in [
            "sk-short",
            "_sk-proj-ABCDEFGHIJKLMNOPQRSTUVWX",
            "foo_sk-ant-ABCDEFGHIJKLMNOPQRSTUVWX",
            "foo_sk-ABCDEFGHIJKLMNOPQRSTUVWX",
            "mask-ABCDEFGHIJKLMNOPQRSTUVWX",
            "password = \"password\"",
            "https://user:password@example.com/path",
            "https://user:example12345@example.com/path",
            "postgres://user:changeme@db.internal/app",
            "api_key = \"<your-placeholder-value>\"",
            "api_key = \"your_token_here\"",
            "secret = \"redacted\"",
            "token: \"example\"",
            "token=value",
            "AKIA123",
            "eyJ1234567.eyJ1234567.1234567890",
        ] {
            let matches = scan_sensitive_content(value);
            assert!(
                matches.is_empty(),
                "unexpected match for {value}: {matches:?}"
            );
        }
        assert!(!kv_placeholder("string"));
        assert!(!kv_placeholder("Option<String>"));
        assert!(!kv_placeholder("serde"));
        assert!(kv_placeholder("<your-token>"));
        assert!(kv_placeholder("Your_Token_Here"));
        assert!(kv_placeholder("redacted"));
        let pem = scan_sensitive_content("-----BEGIN PRIVATE KEY-----\nshort");
        assert_eq!(pem.len(), 1);
        assert_eq!(pem[0].rule_id, "pem_private_key");
        assert_eq!(pem[0].start, 0);
        assert_eq!(pem[0].end, "-----BEGIN PRIVATE KEY-----\nshort".len());
        let redacted = redact_sensitive_content("-----BEGIN PRIVATE KEY-----\nshort");
        assert!(!redacted.text.contains("short"));
    }

    #[test]
    fn missing_pem_end_redacts_full_body_until_blank_line() {
        let input = "before\n-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAAB\nAAAAdwAAAAdzc2gtcnNh\n\nvisible tail";
        let matches = scan_sensitive_content(input);
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].rule_id, "pem_private_key");
        let redacted = redact_sensitive_content(input);
        assert!(!redacted.text.contains("b3BlbnNzaC1rZXktdjE"));
        assert!(!redacted.text.contains("AAAAdwAAAAdzc2gtcnNh"));
        assert!(redacted.text.contains("visible tail"));
    }

    #[test]
    fn redacts_multiple_secrets_and_merges_overlaps() {
        let synthetic_aws = format!("{}{}", "AK", "IAABCDEFGHIJKLMNOP");
        let input = format!("wc_pat_abcdefgh1234 and password=\"{synthetic_aws}\" tail");
        let result = redact_sensitive_content(&input);
        assert_eq!(result.match_count, 2);
        assert_eq!(
            result.rule_ids,
            vec!["webcodex_token", "kv_secret_assignment"]
        );
        assert!(!result.text.contains(&synthetic_aws[..6]));
        assert!(result.text.ends_with(" tail"));

        let nested = format!("password = \"{synthetic_aws}\"");
        let nested_result = redact_sensitive_content(&nested);
        assert_eq!(nested_result.match_count, 1);
        assert_eq!(nested_result.rule_ids, vec!["kv_secret_assignment"]);

        let json = "{\"api_key\": \"CanaryValue123456\"}";
        let json_result = redact_sensitive_content(json);
        assert_eq!(json_result.match_count, 1);
        assert_eq!(json_result.rule_ids, vec!["kv_secret_assignment"]);
        assert!(!json_result.text.contains("CanaryValue"));
    }

    #[test]
    fn server_agent_ids_are_exempt_but_instruction_fences_are_redacted() {
        for id in [
            "wc_agent_run_abcdef123456",
            "wc_agent_task_abcdef123456",
            "wc_agent_wait_abcdef123456",
            "wc_agent_task_attempt_abcdef123456",
        ] {
            assert!(
                scan_sensitive_content(id).is_empty(),
                "server identifier {id} must remain exempt"
            );
        }
        let fence = "wc_agent_task_fence_0123456789abcdef";
        let matches = scan_sensitive_content(fence);
        assert_eq!(matches.len(), 1, "fence token must be treated as sensitive");
        assert_eq!(matches[0].rule_id, "webcodex_token");
        let redacted = redact_sensitive_content(&format!("before {fence} after"));
        assert_eq!(redacted.match_count, 1);
        assert!(!redacted.text.contains(fence));
        assert!(redacted.text.contains("[redacted:egress:webcodex_token]"));
    }

    #[test]
    fn repository_corpus_has_no_false_positives() {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        for relative in [
            "src/sensitive_paths.rs",
            "src/security_plane.rs",
            "src/egress_policy.rs",
            "Cargo.toml",
            "../webcodex-workspace/src/path_policy.rs",
        ] {
            let path = manifest_dir.join(relative);
            let content = std::fs::read_to_string(&path)
                .unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
            let matches = scan_sensitive_content(&content);
            assert!(
                matches.is_empty(),
                "unexpected sensitive matches in {}: {matches:?}",
                path.display()
            );
        }
    }
}
