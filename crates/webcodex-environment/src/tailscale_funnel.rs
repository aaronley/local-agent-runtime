//! Shared, read-only Tailscale Funnel preflight.
//!
//! This module only invokes the local Tailscale CLI with fixed read-only
//! commands. It never stores node keys, machine keys or tailnet addresses.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub const TAILSCALE_FUNNEL_PORTS: [u16; 3] = [443, 8443, 10000];
const COMMAND_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_OUTPUT_BYTES: usize = 64 * 1024;
const POLL_INTERVAL: Duration = Duration::from_millis(20);

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct TailscaleFunnelPreflight {
    pub installed: bool,
    pub version: Option<String>,
    pub running: bool,
    pub online: bool,
    pub dns_name: Option<String>,
    pub https_cert_ready: bool,
    pub funnel_capability: bool,
    pub allowed_ports: Vec<u16>,
    pub occupied_ports: Vec<u16>,
    pub available_ports: Vec<u16>,
    pub recommended_port: Option<u16>,
    pub recommended_origin: Option<String>,
    pub ready: bool,
    pub reason_code: Option<String>,
}

pub fn canonical_tailscale_origin(dns_name: &str, port: u16) -> Result<String, String> {
    if !TAILSCALE_FUNNEL_PORTS.contains(&port) {
        return Err("tailscale_funnel_port".into());
    }
    let dns_name = dns_name.trim_end_matches('.');
    let labels = dns_name.split('.').collect::<Vec<_>>();
    if dns_name.is_empty()
        || dns_name.len() > 253
        || !dns_name.ends_with(".ts.net")
        || labels.len() < 4
        || labels.iter().any(|label| label.is_empty())
        || dns_name.chars().any(|c| {
            c.is_control() || c.is_whitespace() || matches!(c, ':' | '/' | '\\' | '@' | '?' | '#')
        })
    {
        return Err("tailscale_origin".into());
    }
    if port == 443 {
        Ok(format!("https://{dns_name}"))
    } else {
        Ok(format!("https://{dns_name}:{port}"))
    }
}

/// Resolve the local Tailscale executable. The override must be non-empty.
pub fn resolve_tailscale_binary() -> Result<PathBuf, &'static str> {
    if let Some(value) = std::env::var_os("WEBCODEX_TAILSCALE_BIN") {
        let value = value.to_string_lossy();
        let trimmed = value.trim();
        if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
            return Err("tailscale_status_invalid");
        }
        return Ok(PathBuf::from(trimmed));
    }
    if let Some(path) = std::env::var_os("PATH") {
        for directory in std::env::split_paths(&path) {
            for name in tailscale_binary_names() {
                let candidate = directory.join(name);
                if candidate.is_file() {
                    return Ok(candidate);
                }
            }
        }
    }
    for candidate in standard_tailscale_paths() {
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    Err("tailscale_not_installed")
}

fn tailscale_binary_names() -> &'static [&'static str] {
    #[cfg(windows)]
    {
        &["tailscale.exe", "tailscale"]
    }
    #[cfg(not(windows))]
    {
        &["tailscale", "tailscale.exe"]
    }
}

fn standard_tailscale_paths() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    #[cfg(windows)]
    {
        paths.push(PathBuf::from(r"C:\Program Files\Tailscale\tailscale.exe"));
    }
    #[cfg(target_os = "macos")]
    {
        paths.push(PathBuf::from(
            "/Applications/Tailscale.app/Contents/MacOS/Tailscale",
        ));
        paths.push(PathBuf::from("/usr/bin/tailscale"));
        paths.push(PathBuf::from("/usr/local/bin/tailscale"));
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        paths.push(PathBuf::from("/usr/bin/tailscale"));
        paths.push(PathBuf::from("/usr/local/bin/tailscale"));
    }
    let _ = &paths;
    paths
}

struct ExecOutput {
    success: bool,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

fn allowed_environment(name: &std::ffi::OsStr) -> bool {
    matches!(
        name.to_str().map(str::to_ascii_uppercase).as_deref(),
        Some(
            "PATH"
                | "SYSTEMROOT"
                | "WINDIR"
                | "TEMP"
                | "TMP"
                | "TMPDIR"
                | "HOME"
                | "USERPROFILE"
                | "LOCALAPPDATA"
                | "APPDATA"
                | "PROGRAMDATA"
                | "XDG_RUNTIME_DIR"
        )
    )
}

fn run_bounded(binary: &Path, args: &[&str]) -> Result<ExecOutput, ()> {
    let mut command = Command::new(binary);
    command.args(args);
    command.env_clear();
    command.envs(
        std::env::vars_os()
            .filter(|(name, _)| allowed_environment(name))
            .collect::<BTreeMap<OsString, OsString>>(),
    );
    command
        .current_dir(std::env::temp_dir())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    let options = webcodex_process::SpawnOptions {
        windows_creation_flags: windows_sys::Win32::System::Threading::CREATE_NO_WINDOW,
        ..Default::default()
    };
    #[cfg(not(windows))]
    let options = webcodex_process::SpawnOptions::default();
    let mut child = webcodex_process::ManagedChild::spawn_with_options(&mut command, options)
        .map_err(|_| ())?;
    let stdout = child.child_mut().stdout.take().ok_or(())?;
    let stderr = child.child_mut().stderr.take().ok_or(())?;
    let (stdout_tx, stdout_rx) = std::sync::mpsc::channel();
    let (stderr_tx, stderr_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = stdout_tx.send(read_capped(stdout));
    });
    std::thread::spawn(move || {
        let _ = stderr_tx.send(read_capped(stderr));
    });
    let deadline = Instant::now() + COMMAND_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.terminate_tree();
                let _ = child.wait();
                break None;
            }
            Ok(None) => std::thread::sleep(POLL_INTERVAL),
            Err(_) => {
                let _ = child.terminate_tree();
                let _ = child.wait();
                break None;
            }
        }
    };
    // A leaked descendant may keep a pipe open. Never block the caller
    // indefinitely waiting for the reader threads to observe EOF.
    let collect_timeout = Duration::from_millis(250);
    let stdout = stdout_rx.recv_timeout(collect_timeout).unwrap_or_default();
    let stderr = stderr_rx.recv_timeout(collect_timeout).unwrap_or_default();
    let status = status.ok_or(())?;
    Ok(ExecOutput {
        success: status.success(),
        stdout,
        stderr,
    })
}

fn read_capped(mut reader: impl Read) -> Vec<u8> {
    let mut kept = Vec::new();
    let mut buffer = [0_u8; 4096];
    loop {
        match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(count) => {
                let remaining = MAX_OUTPUT_BYTES.saturating_sub(kept.len());
                let take = remaining.min(count);
                kept.extend_from_slice(&buffer[..take]);
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    kept
}

fn permission_denied(stderr: &[u8]) -> bool {
    let text = String::from_utf8_lossy(stderr).to_ascii_lowercase();
    text.contains("permission denied")
        || text.contains("access denied")
        || text.contains("access is denied")
        || text.contains("requires elevation")
        || text.contains("administrator privileges")
}

pub fn preflight(expected_local_target: Option<&str>) -> TailscaleFunnelPreflight {
    let mut result = TailscaleFunnelPreflight::default();
    let binary = match resolve_tailscale_binary() {
        Ok(binary) => binary,
        Err(code) => {
            result.reason_code = Some(code.to_string());
            return result;
        }
    };
    if !binary.is_file() {
        result.reason_code = Some("tailscale_not_installed".into());
        return result;
    }
    result.installed = true;

    let version = match run_bounded(&binary, &["version"]) {
        Ok(output) if output.success => output,
        Ok(output) => {
            result.reason_code = Some(if permission_denied(&output.stderr) {
                "tailscale_permission_denied".into()
            } else {
                "tailscale_status_invalid".into()
            });
            return result;
        }
        Err(()) => {
            result.reason_code = Some("tailscale_status_invalid".into());
            return result;
        }
    };
    match parse_version(&version.stdout) {
        Some(version) => result.version = Some(version),
        None => {
            result.reason_code = Some("tailscale_status_invalid".into());
            return result;
        }
    }

    let status_output = match run_bounded(&binary, &["status", "--json"]) {
        Ok(output) => output,
        Err(()) => {
            result.reason_code = Some("tailscale_status_invalid".into());
            return result;
        }
    };
    if !status_output.success {
        result.reason_code = Some(if permission_denied(&status_output.stderr) {
            "tailscale_permission_denied".into()
        } else {
            "tailscale_status_invalid".into()
        });
        return result;
    }
    let status: serde_json::Value = match serde_json::from_slice(&status_output.stdout) {
        Ok(value) => value,
        Err(_) => {
            result.reason_code = Some("tailscale_status_invalid".into());
            return result;
        }
    };
    let Some(status) = status.as_object() else {
        result.reason_code = Some("tailscale_status_invalid".into());
        return result;
    };
    let Some(backend_state) = status.get("BackendState").and_then(|value| value.as_str()) else {
        result.reason_code = Some("tailscale_status_invalid".into());
        return result;
    };
    let self_node = status.get("Self").and_then(|value| value.as_object());
    result.running = backend_state == "Running";
    result.online = self_node
        .and_then(|node| node.get("Online"))
        .and_then(|value| value.as_bool())
        .unwrap_or(false);
    result.dns_name = self_node
        .and_then(|node| node.get("DNSName"))
        .and_then(|value| value.as_str())
        .map(|name| name.trim_end_matches('.').to_ascii_lowercase())
        .filter(|name| canonical_tailscale_origin(name, 443).is_ok());
    let cert_domains = status
        .get("CertDomains")
        .and_then(|value| value.as_array())
        .map(|domains| {
            domains
                .iter()
                .filter_map(|value| value.as_str())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    result.https_cert_ready = result.dns_name.as_deref().is_some_and(|dns| {
        cert_domains
            .iter()
            .any(|domain| domain.trim_end_matches('.').eq_ignore_ascii_case(dns))
    });
    let capabilities = self_node.and_then(|node| node.get("Capabilities"));
    result.funnel_capability = has_funnel_capability(capabilities);
    result.allowed_ports = allowed_ports_from_capabilities(capabilities);

    if !result.running || !result.online {
        result.reason_code = Some(
            if matches!(backend_state, "NoState" | "NeedsLogin")
                || backend_state.eq_ignore_ascii_case("logged out")
            {
                "tailscale_logged_out".into()
            } else {
                "tailscale_not_running".into()
            },
        );
        finish_derived(&mut result);
        return result;
    }
    if !result.https_cert_ready {
        result.reason_code = Some("tailscale_https_disabled".into());
        finish_derived(&mut result);
        return result;
    }
    if !result.funnel_capability {
        result.reason_code = Some("tailscale_funnel_unavailable".into());
        finish_derived(&mut result);
        return result;
    }

    let mut scans = BTreeMap::<u16, PortScan>::new();
    for args in [
        vec!["funnel", "status", "--json"],
        vec!["serve", "status", "--json"],
    ] {
        let output = match run_bounded(&binary, &args) {
            Ok(output) => output,
            Err(()) => {
                result.reason_code = Some("tailscale_status_invalid".into());
                finish_derived(&mut result);
                return result;
            }
        };
        if !output.success {
            result.reason_code = Some(if permission_denied(&output.stderr) {
                "tailscale_permission_denied".into()
            } else {
                "tailscale_status_invalid".into()
            });
            finish_derived(&mut result);
            return result;
        }
        let value: serde_json::Value = match serde_json::from_slice(&output.stdout) {
            Ok(value) => value,
            Err(_) => {
                result.reason_code = Some("tailscale_status_invalid".into());
                finish_derived(&mut result);
                return result;
            }
        };
        if !value.is_object() {
            result.reason_code = Some("tailscale_status_invalid".into());
            finish_derived(&mut result);
            return result;
        }
        scan_handlers(&value, expected_local_target, &mut scans, 0);
    }
    result.occupied_ports = TAILSCALE_FUNNEL_PORTS
        .into_iter()
        .filter(|port| {
            scans.get(port).is_some_and(|scan| {
                scan.web_external || scan.tcp_external || (scan.tcp_entry && !scan.web_self)
            })
        })
        .collect();
    finish_derived(&mut result);
    if result.available_ports.is_empty() {
        result.reason_code = Some("tailscale_all_ports_occupied".into());
    } else {
        result.ready = true;
        result.reason_code = None;
        result.recommended_port = result.available_ports.first().copied();
        result.recommended_origin = result
            .recommended_port
            .zip(result.dns_name.as_deref())
            .and_then(|(port, dns)| canonical_tailscale_origin(dns, port).ok());
    }
    result
}

fn finish_derived(result: &mut TailscaleFunnelPreflight) {
    let occupied = result.occupied_ports.clone();
    result.allowed_ports = TAILSCALE_FUNNEL_PORTS
        .into_iter()
        .filter(|port| result.allowed_ports.contains(port))
        .collect();
    result.available_ports = result
        .allowed_ports
        .iter()
        .copied()
        .filter(|port| !occupied.contains(port))
        .collect();
    result.recommended_port = None;
    result.recommended_origin = None;
}

fn parse_version(stdout: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(stdout);
    let line = text.lines().map(str::trim).find(|line| !line.is_empty())?;
    let line = line.strip_prefix("tailscale ").unwrap_or(line);
    let line = line.split_whitespace().next().unwrap_or_default();
    if line.is_empty() || line.len() > 128 || line.chars().any(char::is_control) {
        return None;
    }
    Some(line.to_string())
}

fn has_funnel_capability(capabilities: Option<&serde_json::Value>) -> bool {
    let Some(capabilities) = capabilities else {
        return false;
    };
    if let Some(array) = capabilities.as_array() {
        return array
            .iter()
            .filter_map(|value| value.as_str())
            .any(|cap| cap == "funnel" || cap == "https://tailscale.com/cap/funnel");
    }
    let Some(object) = capabilities.as_object() else {
        return false;
    };
    let enabled = |value: &serde_json::Value| !matches!(value, serde_json::Value::Bool(false));
    object.get("funnel").is_some_and(enabled)
        || object
            .get("https://tailscale.com/cap/funnel")
            .is_some_and(enabled)
}

fn allowed_ports_from_capabilities(capabilities: Option<&serde_json::Value>) -> Vec<u16> {
    let mut explicit: Option<Vec<u16>> = None;
    let mut record = |cap: &str| {
        if let Some(ports) = cap.strip_prefix("https://tailscale.com/cap/funnel-ports?") {
            for pair in ports.split('&') {
                let Some(value) = pair.strip_prefix("ports=") else {
                    continue;
                };
                let value = value.replace("%2C", ",").replace("%2c", ",");
                let mut parsed = Vec::new();
                for piece in value.split(',') {
                    if let Ok(port) = piece.trim().parse::<u16>() {
                        if TAILSCALE_FUNNEL_PORTS.contains(&port) && !parsed.contains(&port) {
                            parsed.push(port);
                        }
                    }
                }
                explicit.get_or_insert_with(Vec::new).extend(parsed);
            }
        }
    };
    if let Some(capabilities) = capabilities {
        if let Some(array) = capabilities.as_array() {
            for cap in array.iter().filter_map(|value| value.as_str()) {
                record(cap);
            }
        } else if let Some(object) = capabilities.as_object() {
            for (cap, value) in object {
                if !matches!(value, serde_json::Value::Bool(false)) {
                    record(cap);
                }
            }
        }
    }
    match explicit {
        Some(ports) => TAILSCALE_FUNNEL_PORTS
            .into_iter()
            .filter(|port| ports.contains(port))
            .collect(),
        None => TAILSCALE_FUNNEL_PORTS.to_vec(),
    }
}

#[derive(Default)]
struct PortScan {
    web_self: bool,
    web_external: bool,
    tcp_entry: bool,
    tcp_external: bool,
}

fn scan_handlers(
    value: &serde_json::Value,
    expected: Option<&str>,
    scans: &mut BTreeMap<u16, PortScan>,
    depth: u8,
) {
    if depth > 4 {
        return;
    }
    let Some(object) = value.as_object() else {
        return;
    };
    if let Some(web) = object.get("Web").and_then(|value| value.as_object()) {
        scan_web(web, expected, scans);
    }
    if let Some(tcp) = object.get("TCP").and_then(|value| value.as_object()) {
        scan_tcp(tcp, scans);
    }
    if let Some(foreground) = object.get("Foreground") {
        match foreground {
            serde_json::Value::Array(entries) => {
                for entry in entries {
                    scan_handlers(entry, expected, scans, depth + 1);
                }
            }
            serde_json::Value::Object(entries) => {
                for entry in entries.values() {
                    scan_handlers(entry, expected, scans, depth + 1);
                }
            }
            _ => {}
        }
    }
}

fn parse_entry_port(key: &str, value: &serde_json::Value) -> Option<u16> {
    if let Ok(port) = key.parse::<u16>() {
        if TAILSCALE_FUNNEL_PORTS.contains(&port) {
            return Some(port);
        }
    }
    if let Some((_, suffix)) = key.rsplit_once(':') {
        if let Ok(port) = suffix.parse::<u16>() {
            if TAILSCALE_FUNNEL_PORTS.contains(&port) {
                return Some(port);
            }
        }
    }
    value
        .get("Port")
        .and_then(|port| port.as_u64())
        .and_then(|port| u16::try_from(port).ok())
        .filter(|port| TAILSCALE_FUNNEL_PORTS.contains(port))
}

fn scan_web(
    web: &serde_json::Map<String, serde_json::Value>,
    expected: Option<&str>,
    local: &mut BTreeMap<u16, PortScan>,
) {
    for (key, entry) in web {
        let Some(port) = parse_entry_port(key, entry) else {
            continue;
        };
        let scan = local.entry(port).or_default();
        let handlers = entry
            .get("Handlers")
            .and_then(|value| value.as_object())
            .or_else(|| {
                entry
                    .as_object()
                    .filter(|object| object.contains_key("Proxy"))
            });
        let Some(handlers) = handlers else {
            scan.web_external = true;
            continue;
        };
        if handlers.is_empty() {
            scan.web_external = true;
            continue;
        }
        for handler in handlers.values() {
            let proxy = handler.get("Proxy").and_then(|value| value.as_str());
            match (proxy, expected) {
                (Some(target), Some(expected)) if target == expected => scan.web_self = true,
                _ => scan.web_external = true,
            }
        }
    }
}

fn scan_tcp(tcp: &serde_json::Map<String, serde_json::Value>, local: &mut BTreeMap<u16, PortScan>) {
    for (key, entry) in tcp {
        let Some(port) = parse_entry_port(key, entry) else {
            continue;
        };
        let scan = local.entry(port).or_default();
        scan.tcp_entry = true;
        let synthetic_https = entry.as_object().is_some_and(|object| {
            object.len() == 1 && object.get("HTTPS").and_then(|value| value.as_bool()) == Some(true)
        });
        if !synthetic_https {
            scan.tcp_external = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FAKE_SOURCE: &str = r#"
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::Write;
use std::process;

fn main() {
    let exe = env::current_exe().unwrap();
    let mut cfg = exe.clone();
    cfg.set_extension("cfg");
    let text = fs::read_to_string(&cfg).unwrap_or_default();
    let mut values = BTreeMap::new();
    for line in text.lines() {
        if let Some((key, value)) = line.split_once('=') {
            values.insert(key.to_string(), value.to_string());
        }
    }
    let args = env::args().skip(1).collect::<Vec<_>>();
    let joined = args.join(" ");
    let mut log = exe.clone();
    log.set_extension("log");
    if let Ok(mut file) = fs::OpenOptions::new().create(true).append(true).open(log) {
        let _ = writeln!(file, "{joined}");
    }
    let key = match joined.as_str() {
        "version" => "version",
        "status --json" => "status",
        "funnel status --json" => "funnel",
        "serve status --json" => "serve",
        _ => "unknown",
    };
    if let Some(error) = values.get(&format!("{key}_stderr")) {
        let _ = std::io::stderr().write_all(error.as_bytes());
    }
    if let Some(output) = values.get(&format!("{key}_stdout")) {
        let _ = std::io::stdout().write_all(output.as_bytes());
        let _ = std::io::stdout().flush();
    }
    let code = values
        .get(&format!("{key}_code"))
        .and_then(|value| value.parse::<i32>().ok())
        .unwrap_or(0);
    process::exit(code);
}
"#;

    struct CleanupDirectory(std::path::PathBuf);
    impl Drop for CleanupDirectory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn fake_tailscale() -> (CleanupDirectory, PathBuf) {
        let directory =
            std::env::temp_dir().join(format!("webcodex-tailscale-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&directory).unwrap();
        let guard = CleanupDirectory(directory.clone());
        let source = directory.join("fake_tailscale.rs");
        let binary = directory.join(format!("tailscale-fake{}", std::env::consts::EXE_SUFFIX));
        std::fs::write(&source, FAKE_SOURCE).unwrap();
        let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
        let status = std::process::Command::new(rustc)
            .arg(&source)
            .arg("-o")
            .arg(&binary)
            .status()
            .unwrap();
        assert!(status.success(), "fake tailscale helper must compile");
        (guard, binary)
    }

    fn configure(binary: &Path, entries: &[(&str, &str)]) {
        let mut cfg = binary.to_path_buf();
        cfg.set_extension("cfg");
        let content = entries
            .iter()
            .map(|(key, value)| format!("{key}={value}\n"))
            .collect::<String>();
        std::fs::write(cfg, content).unwrap();
        let mut log = binary.to_path_buf();
        log.set_extension("log");
        let _ = std::fs::remove_file(log);
    }

    fn ready_status(cert: bool, funnel: bool) -> String {
        let cert_domains = if cert {
            r#"["node.tailnet.ts.net."]"#
        } else {
            "[]"
        };
        let capabilities = if funnel { r#"{"funnel":true}"# } else { "{}" };
        format!(
            r#"{{"BackendState":"Running","Self":{{"Online":true,"DNSName":"node.tailnet.ts.net.","Capabilities":{capabilities}}},"CertDomains":{cert_domains},"TailscaleIPs":["100.64.0.1"],"NodeKey":"secret-node-key"}}"#
        )
    }

    fn config_for(binary: &Path, status_json: &str, funnel_json: &str, serve_json: &str) {
        configure(
            binary,
            &[
                ("version_stdout", "1.72.0"),
                ("status_stdout", status_json),
                ("funnel_stdout", funnel_json),
                ("serve_stdout", serve_json),
            ],
        );
    }

    #[test]
    fn canonical_origin_requires_a_four_label_ts_net_host() {
        assert_eq!(
            canonical_tailscale_origin("node.tailnet.ts.net", 443).unwrap(),
            "https://node.tailnet.ts.net"
        );
        assert_eq!(
            canonical_tailscale_origin("node.tailnet.ts.net.", 8443).unwrap(),
            "https://node.tailnet.ts.net:8443"
        );
        for host in [
            "node.example.com",
            "tailnet.ts.net",
            "node.ts.net",
            "node.tailnet.ts.net.evil",
            "node..ts.net",
            ".ts.net",
            "ts.net",
        ] {
            assert!(
                canonical_tailscale_origin(host, 443).is_err(),
                "{host} must be rejected"
            );
        }
    }

    #[test]
    fn preflight_matrix_reports_only_bounded_read_only_readiness() {
        let (_directory, binary) = fake_tailscale();
        std::env::set_var("WEBCODEX_TAILSCALE_BIN", "");
        let empty = preflight(None);
        assert!(!empty.installed);
        assert_eq!(
            empty.reason_code.as_deref(),
            Some("tailscale_status_invalid")
        );

        let missing = _directory.0.join("missing-tailscale");
        std::env::set_var("WEBCODEX_TAILSCALE_BIN", &missing);
        let absent = preflight(None);
        assert!(!absent.installed);
        assert_eq!(
            absent.reason_code.as_deref(),
            Some("tailscale_not_installed")
        );

        std::env::set_var("WEBCODEX_TAILSCALE_BIN", &binary);

        config_for(&binary, r#"{"BackendState":"NoState"}"#, "{}", "{}");
        let logged_out = preflight(None);
        assert!(logged_out.installed);
        assert_eq!(logged_out.version.as_deref(), Some("1.72.0"));
        assert!(!logged_out.running);
        assert!(!logged_out.online);
        assert_eq!(
            logged_out.reason_code.as_deref(),
            Some("tailscale_logged_out")
        );
        assert!(!logged_out.ready);

        config_for(&binary, &ready_status(false, true), "{}", "{}");
        let no_https = preflight(None);
        assert!(!no_https.https_cert_ready);
        assert_eq!(
            no_https.reason_code.as_deref(),
            Some("tailscale_https_disabled")
        );

        config_for(&binary, &ready_status(true, false), "{}", "{}");
        let no_funnel = preflight(None);
        assert!(no_funnel.https_cert_ready);
        assert!(!no_funnel.funnel_capability);
        assert_eq!(
            no_funnel.reason_code.as_deref(),
            Some("tailscale_funnel_unavailable")
        );

        configure(
            &binary,
            &[
                ("version_stdout", "1.72.0"),
                ("status_stdout", &ready_status(true, true)),
                ("status_stderr", "permission denied"),
                ("status_code", "1"),
            ],
        );
        let denied = preflight(None);
        assert_eq!(
            denied.reason_code.as_deref(),
            Some("tailscale_permission_denied")
        );

        configure(
            &binary,
            &[("version_stdout", "1.72.0"), ("status_stdout", "not-json")],
        );
        let invalid = preflight(None);
        assert_eq!(
            invalid.reason_code.as_deref(),
            Some("tailscale_status_invalid")
        );

        let top_level_conflict = r#"{"Web":{"node.tailnet.ts.net:443":{"Handlers":{"/":{"Proxy":"http://127.0.0.1:9999"}}}},"TCP":{"443":{"HTTPS":true}}}"#;
        config_for(&binary, &ready_status(true, true), top_level_conflict, "{}");
        let occupied_top = preflight(Some("http://127.0.0.1:45678"));
        assert_eq!(occupied_top.occupied_ports, vec![443]);
        assert_eq!(occupied_top.available_ports, vec![8443, 10000]);
        assert_eq!(occupied_top.recommended_port, Some(8443));
        assert_eq!(
            occupied_top.recommended_origin.as_deref(),
            Some("https://node.tailnet.ts.net:8443")
        );
        assert!(occupied_top.ready);
        assert_eq!(occupied_top.reason_code, None);

        let foreground_conflict = r#"{"Web":{},"TCP":{},"Foreground":{"svc":{"Web":{"node.tailnet.ts.net:443":{"Handlers":{"/":{"Proxy":"http://127.0.0.1:9999"}}}},"TCP":{"443":{"HTTPS":true}}}}}"#;
        config_for(
            &binary,
            &ready_status(true, true),
            "{}",
            foreground_conflict,
        );
        let occupied_foreground = preflight(Some("http://127.0.0.1:45678"));
        assert_eq!(occupied_foreground.occupied_ports, vec![443]);
        assert_eq!(occupied_foreground.recommended_port, Some(8443));
        assert!(occupied_foreground.ready);

        let all_handlers = r#"{"Web":{"node.tailnet.ts.net:443":{"Handlers":{"/":{"Proxy":"http://127.0.0.1:1"}}}},"TCP":{"8443":{"HTTPS":true}},"Foreground":{"a":{"Web":{"node.tailnet.ts.net:8443":{"Handlers":{"/":{"Proxy":"http://127.0.0.1:2"}}}},"TCP":{"8443":{"HTTPS":true}}},"b":{"Web":{"node.tailnet.ts.net:10000":{"Handlers":{"/":{"Proxy":"http://127.0.0.1:3"}}}},"TCP":{"10000":{"HTTPS":true}}}}}"#;
        config_for(&binary, &ready_status(true, true), "{}", all_handlers);
        let all = preflight(Some("http://127.0.0.1:45678"));
        assert_eq!(all.occupied_ports, vec![443, 8443, 10000]);
        assert!(all.available_ports.is_empty());
        assert_eq!(all.recommended_port, None);
        assert_eq!(all.recommended_origin, None);
        assert!(!all.ready);
        assert_eq!(
            all.reason_code.as_deref(),
            Some("tailscale_all_ports_occupied")
        );

        let self_handler = r#"{"Web":{"node.tailnet.ts.net:443":{"Handlers":{"/":{"Proxy":"http://127.0.0.1:45678"}}}},"TCP":{"443":{"HTTPS":true}}}"#;
        config_for(&binary, &ready_status(true, true), self_handler, "{}");
        let ready = preflight(Some("http://127.0.0.1:45678"));
        assert_eq!(ready.occupied_ports, Vec::<u16>::new());
        assert_eq!(ready.recommended_port, Some(443));
        assert_eq!(
            ready.recommended_origin.as_deref(),
            Some("https://node.tailnet.ts.net")
        );
        assert!(ready.ready);
        let foreign = preflight(None);
        assert_eq!(foreign.occupied_ports, vec![443]);
        assert_eq!(foreign.recommended_port, Some(8443));

        let narrowed_status = r#"{"BackendState":"Running","Self":{"Online":true,"DNSName":"node.tailnet.ts.net","Capabilities":["funnel","https://tailscale.com/cap/funnel-ports?ports=443,8443"]},"CertDomains":["node.tailnet.ts.net"]}"#;
        config_for(&binary, narrowed_status, "{}", "{}");
        let narrowed = preflight(None);
        assert_eq!(narrowed.allowed_ports, vec![443, 8443]);
        assert_eq!(narrowed.available_ports, vec![443, 8443]);
        assert_eq!(narrowed.recommended_port, Some(443));
        assert!(narrowed.ready);

        let mut log = binary.clone();
        log.set_extension("log");
        let log = std::fs::read_to_string(log).unwrap();
        for line in log.lines() {
            assert!(
                matches!(
                    line,
                    "version" | "status --json" | "funnel status --json" | "serve status --json"
                ),
                "unexpected tailscale command: {line}"
            );
        }
        assert!(log.contains("funnel status --json"));
        assert!(log.contains("serve status --json"));
        std::env::remove_var("WEBCODEX_TAILSCALE_BIN");
    }
}
