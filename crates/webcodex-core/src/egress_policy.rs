//! Unified network egress policy contracts and host/IP classifiers.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::security_plane::SandboxMode;

/// Outbound network mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EgressMode {
    #[default]
    DenyAll,
    Allowlist,
    PublicOnly,
    Unrestricted,
}

/// Truthful enforcement level for an egress policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EgressEnforcementLevel {
    KernelDenyAll,
    GatewayAllowlist,
    ProxyMediatedAdvisory,
    Unrestricted,
}

/// One exact or wildcard host allowlist rule.
///
/// A pattern is either an exact lowercase domain or `*.suffix` (strict dot
/// boundary). An empty `ports` list means the standard web ports 80 and 443.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressHostRule {
    pub host_pattern: String,
    #[serde(default)]
    pub ports: Vec<u16>,
}

impl EgressHostRule {
    pub fn new(host_pattern: impl Into<String>, ports: Vec<u16>) -> Self {
        Self {
            host_pattern: host_pattern.into(),
            ports,
        }
    }

    fn matches(&self, normalized_host: &str, port: u16) -> bool {
        if !self.ports.is_empty() && !self.ports.contains(&port) {
            return false;
        }
        if self.ports.is_empty() && port != 80 && port != 443 {
            return false;
        }
        let pattern = self.host_pattern.as_str();
        if !is_canonical_pattern(pattern) {
            return false;
        }
        if let Some(suffix) = pattern.strip_prefix("*.") {
            let Some(prefix) = normalized_host.strip_suffix(suffix) else {
                return false;
            };
            prefix.len() >= 2 && prefix.ends_with('.')
        } else {
            normalized_host == pattern
        }
    }
}

fn is_canonical_pattern(pattern: &str) -> bool {
    if pattern.is_empty()
        || pattern.len() > 253
        || pattern != pattern.to_ascii_lowercase()
        || pattern.ends_with('.')
    {
        return false;
    }
    let valid_char = |byte: u8| {
        byte.is_ascii_lowercase()
            || byte.is_ascii_digit()
            || matches!(byte, b'.' | b'-' | b'_' | b':')
    };
    if let Some(suffix) = pattern.strip_prefix("*.") {
        suffix.len() >= 2
            && !suffix.starts_with('.')
            && !suffix.ends_with('.')
            && !suffix.contains('*')
            && !suffix.contains(':')
            && suffix.bytes().all(valid_char)
    } else {
        !pattern.contains('*') && pattern.bytes().all(valid_char)
    }
}

/// Outbound egress policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct EgressPolicy {
    pub mode: EgressMode,
    pub allowed_hosts: Vec<EgressHostRule>,
    pub allow_loopback: bool,
    pub allow_private_ips: bool,
    pub enforce_https_only: bool,
    pub require_kernel_egress_enforcement: bool,
}

impl Default for EgressPolicy {
    fn default() -> Self {
        Self {
            mode: EgressMode::DenyAll,
            allowed_hosts: Vec::new(),
            allow_loopback: false,
            allow_private_ips: false,
            enforce_https_only: true,
            require_kernel_egress_enforcement: false,
        }
    }
}

/// Why a host, port, or resolved address was denied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EgressDenialReason {
    HostNotAllowed,
    PortNotAllowed,
    HttpsRequired,
    LoopbackNotAllowed,
    PrivateIpNotAllowed,
    CloudMetadata,
    InvalidHost,
    InvalidPort,
    NoResolvedAddresses,
}

/// Validate that a sandbox mode can truthfully satisfy an egress policy.
pub fn validate_sandbox_egress_combination(
    sandbox_mode: SandboxMode,
    policy: &EgressPolicy,
) -> Result<EgressEnforcementLevel, &'static str> {
    if policy.mode == EgressMode::Unrestricted {
        return if policy.require_kernel_egress_enforcement {
            Err("kernel_egress_unrestricted_incompatible")
        } else {
            Ok(EgressEnforcementLevel::Unrestricted)
        };
    }
    if sandbox_mode == SandboxMode::OsSandbox {
        return match policy.mode {
            EgressMode::DenyAll => Ok(EgressEnforcementLevel::KernelDenyAll),
            // Unprivileged AppContainer cannot enforce a host allowlist at the
            // kernel level, and the AppContainer grant is all-or-nothing
            // internet/private access. Fail closed regardless of whether the
            // operator set `require_kernel_egress_enforcement`.
            EgressMode::Allowlist | EgressMode::PublicOnly => {
                Err("kernel_egress_allowlist_unsupported_unprivileged")
            }
            EgressMode::Unrestricted => Ok(EgressEnforcementLevel::Unrestricted),
        };
    }
    if policy.require_kernel_egress_enforcement {
        return if policy.mode == EgressMode::DenyAll {
            Err("kernel_egress_deny_all_requires_os_sandbox")
        } else {
            Err("kernel_egress_allowlist_requires_os_sandbox")
        };
    }
    Ok(EgressEnforcementLevel::ProxyMediatedAdvisory)
}

fn normalize_host(host: &str) -> Option<String> {
    let trimmed = host.trim();
    if trimmed.is_empty()
        || trimmed.len() > 300
        || trimmed.bytes().any(|byte| {
            byte <= 0x20 || byte == 0x7f || matches!(byte, b'/' | b'\\' | b'@' | b'#' | b'?')
        })
    {
        return None;
    }
    let lowered = trimmed.trim_end_matches('.').to_ascii_lowercase();
    if lowered.is_empty()
        || lowered.matches('.').count() > 0 && lowered.split('.').any(str::is_empty)
    {
        return None;
    }
    Some(lowered)
}

fn parse_ip_literal(host: &str) -> Option<IpAddr> {
    if let Some(inner) = host
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
    {
        return inner.parse::<Ipv6Addr>().ok().map(IpAddr::V6);
    }
    host.parse::<IpAddr>().ok()
}

fn is_loopback_hostname(host: &str) -> bool {
    host == "localhost" || host.ends_with(".localhost")
}

fn is_private_local_hostname(host: &str) -> bool {
    host == "local"
        || host.ends_with(".local")
        || host.ends_with(".internal")
        || host.ends_with(".arpa")
        || !host.contains('.')
}

fn host_matches_allowlist(policy: &EgressPolicy, host: &str, port: u16) -> bool {
    policy
        .allowed_hosts
        .iter()
        .any(|rule| rule.matches(host, port))
}

/// Evaluate one host/port pair against an egress policy.
pub fn evaluate_egress_host_port(
    policy: &EgressPolicy,
    scheme: Option<&str>,
    host: &str,
    port: u16,
) -> Result<(), EgressDenialReason> {
    if port == 0 {
        return Err(EgressDenialReason::InvalidPort);
    }
    let Some(normalized) = normalize_host(host) else {
        return Err(EgressDenialReason::InvalidHost);
    };
    let parsed_ip = parse_ip_literal(&normalized);
    if let Some(ip) = parsed_ip {
        if ip_is_cloud_metadata(ip) {
            return Err(EgressDenialReason::CloudMetadata);
        }
    }
    if policy.mode == EgressMode::DenyAll {
        return Err(EgressDenialReason::HostNotAllowed);
    }
    if policy.enforce_https_only {
        let is_https = scheme.is_some_and(|value| value.eq_ignore_ascii_case("https"));
        if !is_https {
            return Err(EgressDenialReason::HttpsRequired);
        }
    }
    if policy.mode == EgressMode::Unrestricted {
        return Ok(());
    }
    if let Some(ip) = parsed_ip {
        if policy.mode == EgressMode::Allowlist
            && !host_matches_allowlist(policy, &normalized, port)
        {
            return Err(EgressDenialReason::HostNotAllowed);
        }
        let loopback = ip_is_loopback(ip);
        if loopback {
            if policy.mode == EgressMode::PublicOnly || !policy.allow_loopback {
                return Err(EgressDenialReason::LoopbackNotAllowed);
            }
        } else if !ip_is_public(ip) {
            if policy.mode == EgressMode::PublicOnly || !policy.allow_private_ips {
                return Err(EgressDenialReason::PrivateIpNotAllowed);
            }
        }
        return Ok(());
    }
    match policy.mode {
        EgressMode::DenyAll | EgressMode::Unrestricted => Ok(()),
        EgressMode::Allowlist => {
            if !host_matches_allowlist(policy, &normalized, port) {
                return Err(EgressDenialReason::HostNotAllowed);
            }
            if is_loopback_hostname(&normalized) && !policy.allow_loopback {
                return Err(EgressDenialReason::LoopbackNotAllowed);
            }
            Ok(())
        }
        EgressMode::PublicOnly => {
            if is_loopback_hostname(&normalized) {
                return Err(EgressDenialReason::LoopbackNotAllowed);
            }
            if is_private_local_hostname(&normalized) {
                return Err(EgressDenialReason::PrivateIpNotAllowed);
            }
            Ok(())
        }
    }
}

/// Evaluate DNS-resolved addresses against an egress policy. Cloud metadata
/// addresses are always rejected, regardless of policy flags or mode.
pub fn evaluate_resolved_ips(
    policy: &EgressPolicy,
    ips: &[IpAddr],
) -> Result<(), EgressDenialReason> {
    if ips.is_empty() {
        return Err(EgressDenialReason::NoResolvedAddresses);
    }
    if ips.iter().any(|ip| ip_is_cloud_metadata(*ip)) {
        return Err(EgressDenialReason::CloudMetadata);
    }
    if policy.mode == EgressMode::DenyAll {
        return Err(EgressDenialReason::HostNotAllowed);
    }
    if policy.mode == EgressMode::Unrestricted {
        return Ok(());
    }
    for ip in ips {
        if ip_is_loopback(*ip) {
            if policy.mode == EgressMode::PublicOnly || !policy.allow_loopback {
                return Err(EgressDenialReason::LoopbackNotAllowed);
            }
        } else if !ip_is_public(*ip)
            && (policy.mode == EgressMode::PublicOnly || !policy.allow_private_ips)
        {
            return Err(EgressDenialReason::PrivateIpNotAllowed);
        }
    }
    Ok(())
}

fn ipv4_is_cloud_metadata(ip: Ipv4Addr) -> bool {
    let [a, b, c, d] = ip.octets();
    matches!(
        (a, b, c, d),
        (169, 254, 169, 254)
            | (169, 254, 170, 2)
            | (169, 254, 169, 253)
            | (169, 254, 169, 123)
            | (100, 100, 100, 200)
            | (192, 0, 0, 192)
    )
}

fn ipv6_mapped_ipv4(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    let segments = ip.segments();
    if segments[..6] == [0, 0, 0, 0, 0, 0xffff] {
        return Some(Ipv4Addr::new(
            (segments[6] >> 8) as u8,
            segments[6] as u8,
            (segments[7] >> 8) as u8,
            segments[7] as u8,
        ));
    }
    None
}

fn ipv6_compatible_ipv4(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    let segments = ip.segments();
    if segments[..6] == [0, 0, 0, 0, 0, 0] && (segments[6] != 0 || segments[7] > 1) {
        return Some(Ipv4Addr::new(
            (segments[6] >> 8) as u8,
            segments[6] as u8,
            (segments[7] >> 8) as u8,
            segments[7] as u8,
        ));
    }
    None
}

/// True only for publicly routable IPv4 addresses.
pub fn ipv4_is_public(ip: Ipv4Addr) -> bool {
    let [a, b, c, _d] = ip.octets();
    !(a == 0
        || a == 10
        || a == 127
        || (a == 100 && (64..=127).contains(&b))
        || (a == 169 && b == 254)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 0 && c == 0)
        || (a == 192 && b == 0 && c == 2)
        || (a == 192 && b == 88 && c == 99)
        || (a == 192 && b == 168)
        || (a == 198 && (b == 18 || b == 19))
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
        || a >= 224)
}

/// Fail-closed IPv6 public-address allowlist.
pub fn ipv6_is_public(ip: Ipv6Addr) -> bool {
    if let Some(ipv4) = ipv6_mapped_ipv4(ip) {
        return ipv4_is_public(ipv4);
    }
    if ipv6_compatible_ipv4(ip).is_some() {
        return false;
    }
    let segments = ip.segments();
    let first = segments[0];
    if first & 0xe000 != 0x2000 {
        return false;
    }
    !(first == 0x2002
        || (first == 0x2001 && segments[1] <= 0x01ff)
        || (first == 0x2001 && segments[1] == 0x0db8)
        || (first == 0x3fff && segments[1] & 0xf000 == 0))
}

/// True only for publicly routable IP addresses.
pub fn ip_is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ipv4_is_public(ip),
        IpAddr::V6(ip) => ipv6_is_public(ip),
    }
}

fn ip_is_loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.is_loopback(),
        IpAddr::V6(ip) => {
            ip.is_loopback()
                || ipv6_mapped_ipv4(ip).is_some_and(|mapped| mapped.is_loopback())
                || ipv6_compatible_ipv4(ip).is_some_and(|mapped| mapped.is_loopback())
        }
    }
}

/// True for well-known cloud instance metadata endpoints (and their IPv6 or
/// IPv4-mapped representations).
pub fn ip_is_cloud_metadata(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ipv4_is_cloud_metadata(ip),
        IpAddr::V6(ip) => {
            if let Some(mapped) = ipv6_mapped_ipv4(ip) {
                return ipv4_is_cloud_metadata(mapped);
            }
            if let Some(mapped) = ipv6_compatible_ipv4(ip) {
                return ipv4_is_cloud_metadata(mapped);
            }
            ip.segments() == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254]
                || ip.segments() == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0253]
                || ip.segments() == [0xfe80, 0, 0, 0, 0, 0, 0xa9fe, 0xa9fe]
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn allowlist(hosts: Vec<EgressHostRule>) -> EgressPolicy {
        EgressPolicy {
            mode: EgressMode::Allowlist,
            allowed_hosts: hosts,
            enforce_https_only: true,
            ..EgressPolicy::default()
        }
    }

    #[test]
    fn allowlist_matches_exact_and_strict_wildcard() {
        let policy = allowlist(vec![
            EgressHostRule::new("api.example.com", vec![]),
            EgressHostRule::new("*.github.com", vec![443]),
        ]);
        assert_eq!(
            evaluate_egress_host_port(&policy, Some("https"), "api.example.com", 443),
            Ok(())
        );
        assert_eq!(
            evaluate_egress_host_port(&policy, Some("https"), "API.EXAMPLE.COM.", 443),
            Ok(())
        );
        assert_eq!(
            evaluate_egress_host_port(&policy, Some("https"), "raw.githubusercontent.com", 443),
            Err(EgressDenialReason::HostNotAllowed)
        );
        assert_eq!(
            evaluate_egress_host_port(&policy, Some("https"), "a.github.com", 443),
            Ok(())
        );
        assert_eq!(
            evaluate_egress_host_port(&policy, Some("https"), "github.com", 443),
            Err(EgressDenialReason::HostNotAllowed)
        );
        assert_eq!(
            evaluate_egress_host_port(&policy, Some("https"), "badgithub.com", 443),
            Err(EgressDenialReason::HostNotAllowed)
        );
        assert_eq!(
            evaluate_egress_host_port(&policy, Some("https"), "a.github.com", 8443),
            Err(EgressDenialReason::HostNotAllowed)
        );
        assert_eq!(
            evaluate_egress_host_port(&policy, Some("http"), "api.example.com", 80),
            Err(EgressDenialReason::HttpsRequired)
        );
    }

    #[test]
    fn deny_all_blocks_everything_and_public_only_rejects_private() {
        let deny_all = EgressPolicy::default();
        assert!(evaluate_egress_host_port(&deny_all, Some("https"), "example.com", 443).is_err());

        let public = EgressPolicy {
            mode: EgressMode::PublicOnly,
            ..EgressPolicy::default()
        };
        assert_eq!(
            evaluate_egress_host_port(&public, Some("https"), "example.com", 443),
            Ok(())
        );
        assert!(evaluate_egress_host_port(&public, Some("https"), "localhost", 443).is_err());
        assert!(evaluate_egress_host_port(&public, Some("https"), "10.0.0.1", 443).is_err());
    }

    #[test]
    fn metadata_and_special_ranges_are_rejected() {
        for ip in [
            "169.254.169.254",
            "169.254.170.2",
            "100.100.100.200",
            "fd00:ec2::254",
            "::ffff:169.254.169.254",
        ] {
            let parsed = ip.parse::<IpAddr>().unwrap();
            assert!(ip_is_cloud_metadata(parsed), "{ip}");
            let policy = EgressPolicy {
                mode: EgressMode::Unrestricted,
                allow_private_ips: true,
                allow_loopback: true,
                enforce_https_only: false,
                ..EgressPolicy::default()
            };
            assert_eq!(
                evaluate_resolved_ips(&policy, &[parsed]),
                Err(EgressDenialReason::CloudMetadata),
                "{ip}"
            );
        }
        for ip in [
            "0.0.0.0",
            "10.1.2.3",
            "127.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.1.1",
            "100.64.0.1",
            "::1",
            "fe80::1",
            "fd00::1",
        ] {
            assert!(!ip_is_public(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "8.8.8.8",
            "1.1.1.1",
            "2606:4700:4700::1111",
            "::ffff:8.8.8.8",
        ] {
            assert!(ip_is_public(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn sandbox_egress_combinations_are_honest() {
        let deny_all = EgressPolicy::default();
        assert_eq!(
            validate_sandbox_egress_combination(SandboxMode::OsSandbox, &deny_all),
            Ok(EgressEnforcementLevel::KernelDenyAll)
        );
        let allowlist_with_kernel = EgressPolicy {
            mode: EgressMode::Allowlist,
            require_kernel_egress_enforcement: true,
            ..EgressPolicy::default()
        };
        assert_eq!(
            validate_sandbox_egress_combination(SandboxMode::OsSandbox, &allowlist_with_kernel),
            Err("kernel_egress_allowlist_unsupported_unprivileged")
        );
        let allowlist_reconcile = EgressPolicy {
            mode: EgressMode::Allowlist,
            require_kernel_egress_enforcement: false,
            ..EgressPolicy::default()
        };
        assert_eq!(
            validate_sandbox_egress_combination(SandboxMode::OsSandbox, &allowlist_reconcile),
            Err("kernel_egress_allowlist_unsupported_unprivileged")
        );
        let public_only = EgressPolicy {
            mode: EgressMode::PublicOnly,
            require_kernel_egress_enforcement: false,
            ..EgressPolicy::default()
        };
        assert_eq!(
            validate_sandbox_egress_combination(SandboxMode::OsSandbox, &public_only),
            Err("kernel_egress_allowlist_unsupported_unprivileged")
        );
        assert_eq!(
            validate_sandbox_egress_combination(
                SandboxMode::ResourceLimitsOnly,
                &allowlist_reconcile
            ),
            Ok(EgressEnforcementLevel::ProxyMediatedAdvisory)
        );
    }

    #[test]
    fn resolved_ips_reject_loopback_and_private_without_flags() {
        let policy = EgressPolicy {
            mode: EgressMode::Allowlist,
            ..EgressPolicy::default()
        };
        assert_eq!(
            evaluate_resolved_ips(&policy, &["8.8.8.8".parse().unwrap()]),
            Ok(())
        );
        assert_eq!(
            evaluate_resolved_ips(&policy, &["127.0.0.1".parse().unwrap()]),
            Err(EgressDenialReason::LoopbackNotAllowed)
        );
        assert_eq!(
            evaluate_resolved_ips(&policy, &["10.0.0.1".parse().unwrap()]),
            Err(EgressDenialReason::PrivateIpNotAllowed)
        );
        assert_eq!(
            evaluate_resolved_ips(&policy, &[]),
            Err(EgressDenialReason::NoResolvedAddresses)
        );
    }
}
