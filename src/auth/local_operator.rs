//! Distinct per-boot local human approver credential.
//!
//! The token is random, written to a protected per-user file, and only its
//! SHA-256 digest is kept in memory. Ordinary admin PAT/OAuth/bootstrap
//! credentials can never satisfy the local operator gate.

use std::path::Path;
#[cfg(test)]
use std::path::PathBuf;

use salvo::prelude::*;
use subtle::ConstantTimeEq;

use crate::auth::context::{AuthContext, AuthKind};

pub(crate) const LOCAL_OPERATOR_TOKEN_PREFIX: &str = "wc_op_";
pub(crate) const LOCAL_OPERATOR_TOKEN_FILE: &str = "local-operator.token";
pub(crate) const LOCAL_OPERATOR_CONFIRM_HEADER: &str = "x-webcodex-operator-confirm";
pub(crate) const LOCAL_OPERATOR_APPROVAL_CODE: &str = "approval_requires_local_operator";

const FORWARDING_HEADERS: &[&str] = &[
    "x-forwarded-for",
    "forwarded",
    "cf-connecting-ip",
    "x-real-ip",
    "tailscale-user-login",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LocalOperatorError {
    NoAuth,
    NotLocalOperator,
    NonLoopbackPeer,
    ForwardingHeaderPresent,
    ConfirmationRequired,
    InvalidOrigin,
}

impl LocalOperatorError {
    pub(crate) fn detail(self) -> &'static str {
        match self {
            Self::NoAuth => "local operator authentication is required",
            Self::NotLocalOperator => "this endpoint requires a local operator session",
            Self::NonLoopbackPeer => "this endpoint is only available from loopback",
            Self::ForwardingHeaderPresent => "proxy or tunnel forwarding headers are not allowed",
            Self::ConfirmationRequired => "X-WebCodex-Operator-Confirm: 1 is required",
            Self::InvalidOrigin => "origin is not a local WebCodex desktop origin",
        }
    }

    pub(crate) fn code(self) -> &'static str {
        LOCAL_OPERATOR_APPROVAL_CODE
    }
}

#[derive(Debug, Clone)]
pub(crate) struct LocalOperatorAuth {
    token_hash: [u8; 32],
    #[cfg(test)]
    token_path: PathBuf,
}

fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(bytes).into()
}

fn generate_operator_token() -> String {
    let first = uuid::Uuid::new_v4().simple().to_string();
    let second = uuid::Uuid::new_v4().simple().to_string();
    format!("{LOCAL_OPERATOR_TOKEN_PREFIX}{first}{second}")
}

fn write_private_token_file(path: &Path, content: &[u8]) -> Result<(), String> {
    if let Ok(metadata) = std::fs::symlink_metadata(path) {
        if metadata.is_dir() {
            return Err("local operator token path is a directory".into());
        }
        std::fs::remove_file(path)
            .map_err(|_| "could not replace local operator token file".to_string())?;
    }
    #[cfg(windows)]
    {
        crate::project_entry::write_new_private_auth_file(path, content)
    }
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(|_| "could not create local operator token file".to_string())?;
        file.write_all(content)
            .map_err(|_| "could not write local operator token file".to_string())?;
        file.sync_all()
            .map_err(|_| "could not sync local operator token file".to_string())
    }
    #[cfg(not(any(windows, unix)))]
    {
        std::fs::write(path, content)
            .map_err(|_| "could not write local operator token file".to_string())
    }
}

impl LocalOperatorAuth {
    /// Create a fresh per-boot credential in `state_dir`.
    pub(crate) fn initialize(state_dir: &Path) -> Result<Self, String> {
        std::fs::create_dir_all(state_dir)
            .map_err(|_| "could not create local operator state directory".to_string())?;
        #[cfg(windows)]
        crate::project_entry::protect_private_auth_directory(state_dir)?;
        let token_path = state_dir.join(LOCAL_OPERATOR_TOKEN_FILE);
        let token = generate_operator_token();
        write_private_token_file(&token_path, token.as_bytes())?;
        let token_hash = sha256_bytes(token.as_bytes());
        Ok(Self {
            token_hash,
            #[cfg(test)]
            token_path,
        })
    }

    #[cfg(test)]
    pub(crate) fn token_path(&self) -> &Path {
        &self.token_path
    }

    pub(crate) fn verify_token(&self, candidate: &str) -> bool {
        if !candidate.starts_with(LOCAL_OPERATOR_TOKEN_PREFIX) {
            return false;
        }
        let digest = sha256_bytes(candidate.as_bytes());
        bool::from(self.token_hash.ct_eq(&digest))
    }

    pub(crate) fn authenticate(&self, token: &str) -> Option<AuthContext> {
        let token = token.trim();
        if !self.verify_token(token) {
            return None;
        }
        let mut auth = AuthContext::new(AuthKind::LocalOperatorSession);
        auth.api_key_id = Some("local".to_string());
        auth.username = Some("local-operator".to_string());
        auth.token_kind = Some("local_operator_session".to_string());
        Some(auth)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LocalOperatorIdentity {
    pub principal: String,
    pub kind: &'static str,
    pub channel: &'static str,
    pub peer_ip: String,
}

fn header_value<'a>(req: &'a Request, name: &str) -> Option<&'a str> {
    req.headers()
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

pub(crate) fn extract_operator_token(req: &Request) -> Option<String> {
    if let Some(value) = req
        .headers()
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
    {
        let trimmed = value.trim();
        if trimmed.starts_with(LOCAL_OPERATOR_TOKEN_PREFIX) {
            return Some(trimmed.to_string());
        }
    }
    header_value(req, "x-webcodex-operator-token").map(str::to_string)
}

fn is_allowed_local_origin(origin: &str) -> bool {
    if origin.is_empty() || origin.trim() != origin {
        return false;
    }
    let Ok(parsed) = url::Url::parse(origin) else {
        return false;
    };
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || !(parsed.path() == "/" || (parsed.scheme() == "tauri" && parsed.path().is_empty()))
    {
        return false;
    }
    let Some(host) = parsed.host() else {
        return false;
    };
    let exact_local_host = match host {
        url::Host::Domain(domain) => domain.eq_ignore_ascii_case("localhost"),
        url::Host::Ipv4(address) => address == std::net::Ipv4Addr::LOCALHOST,
        url::Host::Ipv6(address) => address == std::net::Ipv6Addr::LOCALHOST,
    };
    match parsed.scheme() {
        "http" | "https" if exact_local_host => true,
        "http" | "https" => {
            parsed.port().is_none()
                && matches!(host, url::Host::Domain(domain) if domain.eq_ignore_ascii_case("tauri.localhost"))
        }
        "tauri" => {
            parsed.port().is_none()
                && matches!(host, url::Host::Domain(domain) if domain.eq_ignore_ascii_case("localhost"))
        }
        _ => false,
    }
}

/// Enforce all four mandatory local-operator approver checks.
pub(crate) fn require_local_operator_request(
    req: &Request,
    peer_ip: Option<std::net::IpAddr>,
    auth: Option<&AuthContext>,
) -> Result<LocalOperatorIdentity, LocalOperatorError> {
    let Some(peer_ip) = peer_ip else {
        return Err(LocalOperatorError::NonLoopbackPeer);
    };
    if !peer_ip.is_loopback() {
        return Err(LocalOperatorError::NonLoopbackPeer);
    }
    if FORWARDING_HEADERS
        .iter()
        .any(|name| req.headers().contains_key(*name))
    {
        return Err(LocalOperatorError::ForwardingHeaderPresent);
    }
    let Some(auth) = auth else {
        return Err(LocalOperatorError::NoAuth);
    };
    if !auth.is_local_operator_session() {
        return Err(LocalOperatorError::NotLocalOperator);
    }
    let confirm = header_value(req, LOCAL_OPERATOR_CONFIRM_HEADER);
    if confirm != Some("1") {
        return Err(LocalOperatorError::ConfirmationRequired);
    }
    if let Some(origin) = header_value(req, "origin") {
        if !is_allowed_local_origin(origin) {
            return Err(LocalOperatorError::InvalidOrigin);
        }
    }
    let user_agent = header_value(req, "user-agent").unwrap_or_default();
    let channel = if user_agent.to_ascii_lowercase().contains("webcodexdesktop")
        || user_agent.to_ascii_lowercase().contains("tauri")
    {
        "desktop_local"
    } else {
        "cli_local"
    };
    Ok(LocalOperatorIdentity {
        principal: auth.canonical_principal_key(),
        kind: "local_operator_session",
        channel,
        peer_ip: peer_ip.to_string(),
    })
}

/// True for the strict local-operator security-plane admin API paths.
pub(crate) fn is_security_plane_admin_path(path: &str) -> bool {
    let path = path.trim_end_matches('/');
    if path == "/api/admin/secrets" || path.starts_with("/api/admin/secrets/") {
        return true;
    }
    if path == "/api/admin/secret-leases" || path.starts_with("/api/admin/secret-leases/") {
        return true;
    }
    if path == "/api/admin/approvals" || path.starts_with("/api/admin/approvals/") {
        return true;
    }
    if path == "/api/admin/egress-audit" {
        return true;
    }
    if let Some(rest) = path.strip_prefix("/api/admin/projects/") {
        return rest.ends_with("/security-policy");
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request_with_headers(headers: &[(&str, &str)]) -> Request {
        let mut request = Request::new();
        for (name, value) in headers {
            request.headers_mut().insert(
                salvo::http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                salvo::http::HeaderValue::from_str(value).unwrap(),
            );
        }
        request
    }

    #[test]
    fn operator_token_is_random_and_only_digest_kept() {
        let dir = tempfile::tempdir().unwrap();
        let auth = LocalOperatorAuth::initialize(dir.path()).unwrap();
        let token = std::fs::read_to_string(auth.token_path()).unwrap();
        assert!(token.starts_with("wc_op_"));
        assert!(auth.authenticate(&token).is_some());
        assert!(auth.authenticate("wc_op_wrongwrongwrong").is_none());
        let ctx = auth.authenticate(&token).unwrap();
        assert_eq!(ctx.kind, AuthKind::LocalOperatorSession);
        assert_eq!(ctx.canonical_principal_key(), "local_operator:local");
    }

    #[test]
    fn requires_loopback_no_forwarding_confirm_origin_and_local_session() {
        let dir = tempfile::tempdir().unwrap();
        let auth_state = LocalOperatorAuth::initialize(dir.path()).unwrap();
        let token = std::fs::read_to_string(auth_state.token_path()).unwrap();
        let ctx = auth_state.authenticate(&token).unwrap();
        let mut req = request_with_headers(&[
            ("x-webcodex-operator-confirm", "1"),
            ("origin", "https://tauri.localhost"),
            ("user-agent", "WebCodexDesktop/1.0"),
        ]);
        let loopback = Some(std::net::IpAddr::from([127, 0, 0, 1]));
        let id = require_local_operator_request(&req, loopback, Some(&ctx)).unwrap();
        assert_eq!(id.principal, "local_operator:local");
        assert_eq!(id.kind, "local_operator_session");
        assert_eq!(id.channel, "desktop_local");

        let forwarded = request_with_headers(&[
            ("x-webcodex-operator-confirm", "1"),
            ("x-forwarded-for", "127.0.0.1"),
        ]);
        assert_eq!(
            require_local_operator_request(&forwarded, loopback, Some(&ctx)).unwrap_err(),
            LocalOperatorError::ForwardingHeaderPresent
        );

        let remote = Some(std::net::IpAddr::from([192, 168, 1, 5]));
        assert_eq!(
            require_local_operator_request(&req, remote, Some(&ctx)).unwrap_err(),
            LocalOperatorError::NonLoopbackPeer
        );

        let bootstrap = crate::auth::bootstrap_context();
        assert_eq!(
            require_local_operator_request(&req, loopback, Some(&bootstrap)).unwrap_err(),
            LocalOperatorError::NotLocalOperator
        );

        let mut admin_pat = AuthContext::new(AuthKind::ApiToken);
        admin_pat.scopes = vec![crate::auth::SCOPE_ADMIN.to_string()];
        assert_eq!(
            require_local_operator_request(&req, loopback, Some(&admin_pat)).unwrap_err(),
            LocalOperatorError::NotLocalOperator
        );

        let _ = &mut req;
    }

    #[test]
    fn local_origin_parser_allows_only_exact_loopback_and_tauri_origins() {
        for allowed in [
            "http://localhost",
            "http://localhost:1420",
            "https://localhost:8443",
            "http://127.0.0.1",
            "https://127.0.0.1:8443",
            "http://[::1]",
            "https://[::1]:9000",
            "http://tauri.localhost",
            "https://tauri.localhost",
            "tauri://localhost",
        ] {
            assert!(
                is_allowed_local_origin(allowed),
                "{allowed} should be allowed"
            );
        }
        for rejected in [
            "https://evil.com",
            "http://localhost.evil.com",
            "http://localhost/path",
            "http://user@localhost",
            "http://localhost?query",
            "http://localhost#fragment",
            "http://[evil.com]",
            "https://[evil.com]:8443",
            "http://[::1].evil.com",
            "http://tauri.localhost:1420",
            "tauri://evil.localhost",
            "file://localhost",
            "",
            " http://localhost",
        ] {
            assert!(
                !is_allowed_local_origin(rejected),
                "{rejected} should be rejected"
            );
        }
    }
}
