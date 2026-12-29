//! Shared OAuth protocol contracts.

use serde::{Deserialize, Serialize};

/// Refresh-token behavior persisted for each dynamic OAuth client.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RefreshTokenPolicy {
    /// Revoke and replace the presented token after each successful refresh.
    #[default]
    Rotating,
    /// Keep the presented token active and extend its sliding idle expiry.
    Reusable,
}
