//! In-memory Runner secret-lease verification and revocation state.
//!
//! Leases carry only opaque metadata; raw secret material is resolved strictly
//! in memory from the Runner-local `ProtectedSecretVault` (or an explicit
//! `env:<VAR>` backward-compatible source) after binding and revocation checks.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{compiler_fence, Ordering};
use std::sync::Mutex;

use webcodex_core::runner_protocol::{RevokeSecretLeaseAck, RevokeSecretLeaseRequest};
use webcodex_core::security_plane::{
    compute_secret_lease_binding_digest, is_ambient_secret_env_key, is_webcodex_sensitive_env_key,
    OpaqueSecretLeaseRef, SecretLeaseStatus, SecretLeaseTargetKind,
};
use webcodex_environment::secret_vault::ProtectedSecretVault;

/// Maximum number of remembered revoked lease IDs before oldest entries are
/// pruned.
const MAX_TRACKED_REVOCATIONS: usize = 10_000;

/// Secret string whose backing bytes are overwritten with `write_volatile`
/// zeroes on drop.
pub(crate) struct SecretString(String);

impl SecretString {
    pub(crate) fn new(value: String) -> Self {
        Self(value)
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::ops::Deref for SecretString {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl PartialEq<&str> for SecretString {
    fn eq(&self, other: &&str) -> bool {
        self.0 == *other
    }
}

impl PartialEq<str> for SecretString {
    fn eq(&self, other: &str) -> bool {
        self.0 == other
    }
}

impl std::fmt::Debug for SecretString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<redacted>")
    }
}

impl Drop for SecretString {
    fn drop(&mut self) {
        // SAFETY: we exclusively own the String buffer and only overwrite its
        // initialized bytes before the normal drop releases the allocation.
        let bytes = unsafe { self.0.as_bytes_mut() };
        for byte in bytes.iter_mut() {
            // SAFETY: valid, aligned, exclusively owned byte pointer.
            unsafe { std::ptr::write_volatile(byte, 0) };
        }
        compiler_fence(Ordering::SeqCst);
    }
}

/// Resolved secret bytes for one verified lease. Never serialized or logged.
pub(crate) struct ResolvedLeaseSecret {
    pub(crate) lease_id: String,
    pub(crate) secret_ref: String,
    pub(crate) value: SecretString,
}

impl std::fmt::Debug for ResolvedLeaseSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolvedLeaseSecret")
            .field("lease_id", &self.lease_id)
            .field("secret_ref", &self.secret_ref)
            .field("value", &"<redacted>")
            .finish()
    }
}

pub(crate) struct SecretLeaseManager {
    /// Revoked lease IDs mapped to the Unix timestamp of revocation, bounded
    /// so a hostile or long-lived server cannot grow Runner memory unboundedly.
    revoked: Mutex<BTreeMap<String, i64>>,
    vault_path: Option<PathBuf>,
}

impl Default for SecretLeaseManager {
    fn default() -> Self {
        Self::new(None)
    }
}

impl SecretLeaseManager {
    pub(crate) fn new(vault_path: Option<PathBuf>) -> Self {
        Self {
            revoked: Mutex::new(BTreeMap::new()),
            vault_path,
        }
    }

    pub(crate) fn from_env() -> Self {
        let explicit = std::env::var_os("WEBCODEX_SECRET_VAULT_PATH")
            .map(PathBuf::from)
            .filter(|path| !path.as_os_str().is_empty());
        let path = explicit.unwrap_or_else(|| {
            let data_dir = std::env::var_os("WEBCODEX_DATA")
                .map(PathBuf::from)
                .filter(|path| !path.as_os_str().is_empty())
                .unwrap_or_else(|| PathBuf::from("./data"));
            data_dir.join("secret-vault.v1.json")
        });
        Self::new(Some(path))
    }

    pub(crate) fn with_vault_path(vault_path: PathBuf) -> Self {
        Self::new(Some(vault_path))
    }

    pub(crate) fn record_revoked(&self, lease_id: &str) {
        let now = now_unix_secs();
        let mut revoked = self
            .revoked
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        revoked.insert(lease_id.to_string(), now);
        while revoked.len() > MAX_TRACKED_REVOCATIONS {
            let Some(oldest) = revoked
                .iter()
                .min_by_key(|(_, recorded_at)| **recorded_at)
                .map(|(id, _)| id.clone())
            else {
                break;
            };
            revoked.remove(&oldest);
        }
    }

    pub(crate) fn is_revoked(&self, lease_id: &str) -> bool {
        self.revoked
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .contains_key(lease_id)
    }

    /// Record a lease revocation and produce the acknowledgement. Callers that
    /// own live provider sessions add the retired session count.
    pub(crate) fn record_revocation(
        &self,
        request: &RevokeSecretLeaseRequest,
    ) -> RevokeSecretLeaseAck {
        self.record_revoked(&request.lease_id);
        RevokeSecretLeaseAck {
            lease_id: request.lease_id.clone(),
            retired_sessions: 0,
            status: SecretLeaseStatus::Revoked,
        }
    }

    /// Verify lease metadata/revocation and resolve the secret locally in
    /// memory. Failures use the stable fail-closed codes
    /// `lease_revoked`, `lease_expired`, `lease_binding_mismatch`, and
    /// `secret_ref_unavailable_on_runner`.
    pub(crate) fn resolve_leased_secret(
        &self,
        lease: &OpaqueSecretLeaseRef,
        expected_kind: SecretLeaseTargetKind,
        expected_target_id: &str,
        now: i64,
    ) -> Result<ResolvedLeaseSecret, &'static str> {
        if self.is_revoked(&lease.lease_id) {
            return Err("lease_revoked");
        }
        if lease.expires_at <= now {
            return Err("lease_expired");
        }
        if lease.target_kind != expected_kind || lease.target_id != expected_target_id {
            return Err("lease_binding_mismatch");
        }
        let digest = compute_secret_lease_binding_digest(
            &lease.secret_ref,
            &lease.target_kind,
            &lease.target_id,
            lease.project.as_deref(),
        );
        if lease.binding_digest != digest {
            return Err("lease_binding_mismatch");
        }
        let value = if let Some(var) = lease.secret_ref.strip_prefix("env:") {
            if var.is_empty()
                || is_webcodex_sensitive_env_key(var)
                || is_ambient_secret_env_key(var)
            {
                // Never let a lease read Runner credentials or ambient cloud
                // secrets out of the Runner process environment.
                return Err("secret_ref_unavailable_on_runner");
            }
            std::env::var(var).map_err(|_| "secret_ref_unavailable_on_runner")?
        } else {
            let Some(path) = self.vault_path.as_ref() else {
                return Err("secret_ref_unavailable_on_runner");
            };
            let vault =
                ProtectedSecretVault::open(path).map_err(|_| "secret_ref_unavailable_on_runner")?;
            let secret = vault
                .get_secret(&lease.secret_ref)
                .map_err(|_| "secret_ref_unavailable_on_runner")?
                .ok_or("secret_ref_unavailable_on_runner")?;
            String::from_utf8(secret.as_slice().to_vec())
                .map_err(|_| "secret_ref_unavailable_on_runner")?
        };
        Ok(ResolvedLeaseSecret {
            lease_id: lease.lease_id.clone(),
            secret_ref: lease.secret_ref.clone(),
            value: SecretString::new(value),
        })
    }
}

/// Compute the current Unix timestamp used for lease expiry checks.
pub(crate) fn now_unix_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}
