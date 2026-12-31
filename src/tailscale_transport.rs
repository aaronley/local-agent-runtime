//! Foreground Tailscale Funnel transport.
//!
//! Tailscale owns the public listener. This transport only starts and supervises
//! an isolated foreground `tailscale funnel` child for an already-admitted
//! local target. Output is never retained; only bounded permission facts are
//! observed so credential-like stderr can never leak.

use super::setup_service::create_private_dir;
use super::ProductError;
use std::ffi::{OsStr, OsString};
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use webcodex_environment::tailscale_funnel::{
    canonical_tailscale_origin, preflight, resolve_tailscale_binary, TailscaleFunnelPreflight,
};
use webcodex_process::ManagedChild;

const PROCESS_POLL: Duration = Duration::from_millis(50);
const CLEANUP_TIMEOUT: Duration = Duration::from_secs(2);
const STARTUP_HEALTH: Duration = Duration::from_millis(500);
const MAX_LINE_BYTES: usize = 4096;

#[derive(Default)]
struct Signals {
    permission_denied: bool,
    readers_finished: usize,
}

struct OutputState {
    facts: Mutex<Signals>,
}

impl Default for OutputState {
    fn default() -> Self {
        Self {
            facts: Mutex::new(Signals::default()),
        }
    }
}

/// The handle always owns the complete process tree, including during startup
/// and cancellation. Its private directory outlives child shutdown.
pub(crate) struct TailscaleFunnelTransport {
    child: ManagedChild,
    output: Arc<OutputState>,
    _directory: tempfile::TempDir,
}

pub(crate) enum PublicIngressTransport {
    Cloudflare(super::cloudflare_transport::CloudflareTransport),
    Tailscale(TailscaleFunnelTransport),
}

impl PublicIngressTransport {
    pub(crate) async fn wait_for_exit(&mut self) -> Result<(), ProductError> {
        match self {
            Self::Cloudflare(transport) => transport.wait_for_exit().await,
            Self::Tailscale(transport) => transport.wait_for_exit().await,
        }
    }
}

fn tunnel_error(message: impl Into<String>) -> ProductError {
    ProductError::new(
        "tunnel_unavailable",
        message,
        Some("Check Tailscale, its Funnel capability and the profile configuration, then retry."),
    )
}

fn reason_error(code: &str, message: impl Into<String>) -> ProductError {
    let code = match code {
        "tailscale_not_installed" => "tailscale_not_installed",
        "tailscale_not_running" => "tailscale_not_running",
        "tailscale_logged_out" => "tailscale_logged_out",
        "tailscale_https_disabled" => "tailscale_https_disabled",
        "tailscale_funnel_unavailable" => "tailscale_funnel_unavailable",
        "tailscale_all_ports_occupied" => "tailscale_port_occupied",
        "tailscale_permission_denied" => "tailscale_permission_denied",
        "tailscale_status_invalid" => "tailscale_status_invalid",
        "tailscale_origin_mismatch" => "tailscale_origin_mismatch",
        "tailscale_port_occupied" => "tailscale_port_occupied",
        "tailscale_funnel_port" => "tailscale_funnel_port",
        _ => "tunnel_unavailable",
    };
    ProductError::new(
        code,
        message,
        Some("Run `webcodex environment tailscale-preflight --json` and resolve the reported condition, then retry."),
    )
}

impl TailscaleFunnelTransport {
    pub(crate) async fn start(
        public_origin: &str,
        funnel_port: u16,
        local_target: &str,
        deadline: Instant,
    ) -> Result<Self, ProductError> {
        if Instant::now() >= deadline {
            return Err(tunnel_error("Tailscale Funnel startup timed out"));
        }
        validate_ingress(local_target)?;
        let origin = url::Url::parse(public_origin).map_err(|_| {
            reason_error(
                "tailscale_origin_mismatch",
                "Tailscale Funnel origin is invalid",
            )
        })?;
        let expected_host = origin
            .host_str()
            .filter(|host| !host.is_empty())
            .ok_or_else(|| {
                reason_error(
                    "tailscale_origin_mismatch",
                    "Tailscale Funnel origin has no host",
                )
            })?
            .to_string();
        if origin.scheme() != "https"
            || !origin.username().is_empty()
            || origin.password().is_some()
            || origin.query().is_some()
            || origin.fragment().is_some()
            || !matches!(origin.path(), "" | "/")
        {
            return Err(reason_error(
                "tailscale_origin_mismatch",
                "Tailscale Funnel origin must be a canonical HTTPS origin",
            ));
        }
        if canonical_tailscale_origin(&expected_host, funnel_port)
            .map(|canonical| canonical != public_origin)
            .unwrap_or(true)
        {
            return Err(reason_error(
                "tailscale_origin_mismatch",
                "Tailscale Funnel origin does not match its funnel port",
            ));
        }
        let binary = resolve_tailscale_binary()
            .map_err(|code| reason_error(code, "Tailscale executable is unavailable"))?;
        if !binary.is_file() {
            return Err(reason_error(
                "tailscale_not_installed",
                "Tailscale executable is unavailable",
            ));
        }
        let binary = std::fs::canonicalize(&binary).map_err(|_| {
            reason_error(
                "tailscale_not_installed",
                "Tailscale executable is unavailable",
            )
        })?;
        let preflight_target = local_target.to_string();
        let preflight = tokio::task::spawn_blocking(move || preflight(Some(&preflight_target)))
            .await
            .map_err(|_| tunnel_error("Tailscale preflight could not be completed"))?;
        verify_preflight(&preflight, &expected_host, funnel_port)?;
        if Instant::now() >= deadline {
            return Err(tunnel_error("Tailscale Funnel startup timed out"));
        }

        let directory = tempfile::Builder::new()
            .prefix("webcodex-tailscale-")
            .tempdir()
            .map_err(|_| tunnel_error("Could not create private Tailscale runtime state"))?;
        create_private_dir(directory.path())
            .map_err(|_| tunnel_error("Could not protect private Tailscale runtime state"))?;
        let mut command = isolated_command(&binary, directory.path());
        command
            .arg("funnel")
            .arg("--yes")
            .arg(format!("--https={funnel_port}"))
            .arg(local_target);
        let (child, output) = spawn_drained(&mut command)?;
        let mut transport = Self {
            child,
            output,
            _directory: directory,
        };
        let health_deadline = (Instant::now() + STARTUP_HEALTH).min(deadline);
        loop {
            if !transport.is_alive()? {
                transport.stop().await?;
                if transport.permission_denied() {
                    return Err(reason_error(
                        "tailscale_permission_denied",
                        "Tailscale Funnel permission was denied",
                    ));
                }
                return Err(tunnel_error(
                    "Tailscale Funnel exited before startup health",
                ));
            }
            if transport.permission_denied() {
                transport.stop().await?;
                return Err(reason_error(
                    "tailscale_permission_denied",
                    "Tailscale Funnel permission was denied",
                ));
            }
            if Instant::now() >= health_deadline {
                return Ok(transport);
            }
            tokio::time::sleep(
                PROCESS_POLL.min(health_deadline.saturating_duration_since(Instant::now())),
            )
            .await;
        }
    }

    fn permission_denied(&self) -> bool {
        self.output
            .facts
            .lock()
            .is_ok_and(|facts| facts.permission_denied)
    }

    fn is_alive(&mut self) -> Result<bool, ProductError> {
        self.child
            .try_wait()
            .map(|status| status.is_none())
            .map_err(|_| tunnel_error("Could not inspect the Tailscale Funnel process"))
    }

    pub(crate) async fn wait_for_exit(&mut self) -> Result<(), ProductError> {
        while self.is_alive()? {
            tokio::time::sleep(PROCESS_POLL).await;
        }
        self.stop().await?;
        if self.permission_denied() {
            return Err(reason_error(
                "tailscale_permission_denied",
                "Tailscale Funnel permission was denied",
            ));
        }
        Err(tunnel_error("Tailscale Funnel connector exited"))
    }

    pub(crate) async fn stop(&mut self) -> Result<(), ProductError> {
        cleanup_child(&mut self.child, &self.output).await
    }
}

fn verify_preflight(
    preflight: &TailscaleFunnelPreflight,
    expected_host: &str,
    funnel_port: u16,
) -> Result<(), ProductError> {
    if !preflight.installed || !preflight.running || !preflight.online {
        let code = preflight
            .reason_code
            .as_deref()
            .unwrap_or("tailscale_not_running");
        return Err(reason_error(
            code,
            format!("Tailscale Funnel preflight is not ready ({code})"),
        ));
    }
    if let Some(dns) = preflight.dns_name.as_deref() {
        if !dns.eq_ignore_ascii_case(expected_host) {
            return Err(reason_error(
                "tailscale_origin_mismatch",
                "Tailscale Funnel origin does not match the tailnet DNS name",
            ));
        }
    }
    if preflight.occupied_ports.contains(&funnel_port) {
        return Err(reason_error(
            "tailscale_port_occupied",
            "The selected Tailscale Funnel port is already served by another handler",
        ));
    }
    if !preflight.ready || preflight.reason_code.is_some() {
        let code = preflight
            .reason_code
            .as_deref()
            .unwrap_or("tailscale_status_invalid");
        return Err(reason_error(
            code,
            format!("Tailscale Funnel preflight is not ready ({code})"),
        ));
    }
    if !preflight.allowed_ports.contains(&funnel_port) {
        return Err(reason_error(
            "tailscale_funnel_port",
            "The selected Tailscale Funnel port is not allowed by this tailnet",
        ));
    }
    let dns = preflight
        .dns_name
        .as_deref()
        .ok_or_else(|| reason_error("tailscale_origin_mismatch", "Tailscale has no DNS name"))?;
    if !dns.eq_ignore_ascii_case(expected_host) {
        return Err(reason_error(
            "tailscale_origin_mismatch",
            "Tailscale Funnel origin does not match the tailnet DNS name",
        ));
    }
    Ok(())
}

fn validate_ingress(ingress: &str) -> Result<(), ProductError> {
    let parsed =
        url::Url::parse(ingress).map_err(|_| tunnel_error("Tailscale local ingress is invalid"))?;
    if parsed.scheme() != "http"
        || !matches!(
            parsed.host_str(),
            Some("127.0.0.1" | "localhost" | "[::1]" | "::1")
        )
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || !matches!(parsed.path(), "" | "/")
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(tunnel_error(
            "Tailscale ingress must be a loopback HTTP origin",
        ));
    }
    Ok(())
}

fn allowed_environment(name: &OsStr) -> bool {
    // Positive selection prevents new credential variables from leaking as
    // providers add them. HOME and all Tailscale config inputs are replaced.
    matches!(
        name.to_str().map(str::to_ascii_uppercase).as_deref(),
        Some(
            "PATH"
                | "SYSTEMROOT"
                | "WINDIR"
                | "PROGRAMDATA"
                | "XDG_RUNTIME_DIR"
                | "TEMP"
                | "TMP"
                | "TMPDIR"
        )
    )
}

fn isolated_command(binary: &Path, directory: &Path) -> Command {
    isolated_command_with(binary, directory, std::env::vars_os())
}

fn isolated_command_with(
    binary: &Path,
    directory: &Path,
    environment: impl IntoIterator<Item = (OsString, OsString)>,
) -> Command {
    let mut command = Command::new(binary);
    command.env_clear();
    command.envs(
        environment
            .into_iter()
            .filter(|(name, _)| allowed_environment(name)),
    );
    command
        .env("HOME", directory)
        .env("USERPROFILE", directory)
        .env("APPDATA", directory)
        .env("XDG_CONFIG_HOME", directory)
        .current_dir(directory)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

fn spawn_drained(command: &mut Command) -> Result<(ManagedChild, Arc<OutputState>), ProductError> {
    let mut child = ManagedChild::spawn_with_options(
        command,
        webcodex_process::SpawnOptions {
            #[cfg(windows)]
            windows_creation_flags: windows_sys::Win32::System::Threading::CREATE_NO_WINDOW,
            ..Default::default()
        },
    )
    .map_err(|_| tunnel_error("Could not start the Tailscale executable"))?;
    let stdout = child
        .child_mut()
        .stdout
        .take()
        .ok_or_else(|| tunnel_error("Could not capture Tailscale output"))?;
    let stderr = child
        .child_mut()
        .stderr
        .take()
        .ok_or_else(|| tunnel_error("Could not capture Tailscale output"))?;
    let output = Arc::new(OutputState::default());
    spawn_reader(stdout, output.clone())?;
    spawn_reader(stderr, output.clone())?;
    Ok((child, output))
}

fn spawn_reader<R: Read + Send + 'static>(
    reader: R,
    output: Arc<OutputState>,
) -> Result<(), ProductError> {
    std::thread::Builder::new()
        .name("webcodex-tailscale-output".to_string())
        .spawn(move || {
            drain_output(reader, &output);
            if let Ok(mut facts) = output.facts.lock() {
                facts.readers_finished += 1;
            }
        })
        .map(|_| ())
        .map_err(|_| tunnel_error("Could not drain Tailscale output"))
}

fn drain_output(mut reader: impl Read, output: &OutputState) {
    let mut buffer = [0_u8; 4096];
    let mut window = Vec::with_capacity(MAX_LINE_BYTES);
    loop {
        match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(count) => {
                for byte in &buffer[..count] {
                    let byte = byte.to_ascii_lowercase();
                    window.push(byte);
                    if window.len() > 512 {
                        window.remove(0);
                    }
                    if contains(&window, b"permission denied")
                        || contains(&window, b"access denied")
                        || contains(&window, b"access is denied")
                        || contains(&window, b"requires elevation")
                    {
                        if let Ok(mut facts) = output.facts.lock() {
                            facts.permission_denied = true;
                        }
                    }
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

async fn cleanup_child(child: &mut ManagedChild, output: &OutputState) -> Result<(), ProductError> {
    child
        .terminate_tree()
        .map_err(|_| tunnel_error("Could not terminate the Tailscale Funnel process tree"))?;
    let deadline = Instant::now() + CLEANUP_TIMEOUT;
    loop {
        let reaped = child
            .try_wait()
            .map_err(|_| tunnel_error("Could not reap the Tailscale Funnel process"))?
            .is_some();
        let tree_exited = child
            .try_tree_exit()
            .map_err(|_| tunnel_error("Could not inspect the Tailscale Funnel process tree"))?;
        let drained = output
            .facts
            .lock()
            .is_ok_and(|facts| facts.readers_finished == 2);
        if reaped && tree_exited && drained {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(tunnel_error(
                "Tailscale Funnel process tree cleanup timed out",
            ));
        }
        tokio::time::sleep(PROCESS_POLL).await;
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use std::path::PathBuf;
    use std::sync::{Arc, OnceLock};

    const FAKE_SOURCE: &str = r#"
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::time::Duration;

fn decode_hex(value: &str) -> Vec<u8> {
    let bytes = value.trim().as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut index = 0;
    while index + 1 < bytes.len() {
        let high = (bytes[index] as char).to_digit(16).unwrap_or(0) as u8;
        let low = (bytes[index + 1] as char).to_digit(16).unwrap_or(0) as u8;
        out.push((high << 4) | low);
        index += 2;
    }
    out
}

fn main() {
    let exe = std::env::current_exe().unwrap();
    let mut config = String::new();
    let _ = std::fs::File::open(exe.with_extension("cfg"))
        .and_then(|mut file| file.read_to_string(&mut config));
    let entries: BTreeMap<String, String> = config
        .lines()
        .filter_map(|line| line.split_once('='))
        .map(|(key, value)| (key.trim().to_string(), value.trim().to_string()))
        .collect();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let log_line = {
        let mut hex = String::new();
        for byte in args.join(" ").as_bytes() { hex.push_str(&format!("{byte:02x}")); }
        hex
    };
    if let Ok(mut log) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(exe.with_extension("log"))
    {
        let _ = writeln!(log, "{log_line}");
    }
    let first = args.first().map(String::as_str);
    let key = if first == Some("funnel") && args.get(1).map(String::as_str) == Some("status") {
        "funnel_status"
    } else if first == Some("funnel") {
        "funnel_run"
    } else if first == Some("serve") {
        "serve_status"
    } else if first == Some("status") {
        "status"
    } else if first == Some("version") {
        "version"
    } else { "other" };
    let value = |name: &str| entries.get(name).map(|v| decode_hex(v));
    let mode = value(&format!("{key}_mode"));
    if mode.as_deref() == Some(b"sleep") {
        std::thread::sleep(Duration::from_secs(30));
        return;
    }
    if mode.as_deref() == Some(b"exit_soon") {
        std::thread::sleep(Duration::from_millis(1200));
        std::process::exit(7);
    }
    if mode.as_deref() == Some(b"deny_late") {
        std::thread::sleep(Duration::from_millis(600));
        let _ = std::io::stderr().write_all(b"access is denied\n");
        std::process::exit(1);
    }
    if let Some(stderr) = value(&format!("{key}_stderr")) {
        let _ = std::io::stderr().write_all(&stderr);
    }
    if let Some(stdout) = value(&format!("{key}_stdout")) {
        let _ = std::io::stdout().write_all(&stdout);
    }
    let code = value(&format!("{key}_code"))
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .and_then(|text| text.parse::<i32>().ok())
        .unwrap_or(0);
    std::process::exit(code);
}
"#;

    struct Helper {
        _temp: tempfile::TempDir,
        path: PathBuf,
    }

    static HELPER: OnceLock<Arc<Helper>> = OnceLock::new();

    pub(crate) static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn helper() -> PathBuf {
        HELPER
            .get_or_init(|| {
                let temp = tempfile::Builder::new()
                    .prefix("webcodex-tailscale-fixture-")
                    .tempdir()
                    .expect("fixture tempdir");
                let source = temp.path().join("tailscale_fake.rs");
                let output = temp
                    .path()
                    .join(format!("tailscale-fake{}", std::env::consts::EXE_SUFFIX));
                std::fs::write(&source, FAKE_SOURCE).expect("write fake source");
                let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
                let result = std::process::Command::new(rustc)
                    .arg("--edition=2021")
                    .arg("--crate-name=webcodex_tailscale_fake")
                    .arg(&source)
                    .arg("-o")
                    .arg(&output)
                    .output()
                    .expect("run rustc for tailscale fake");
                assert!(
                    result.status.success(),
                    "fake tailscale compilation failed: {}",
                    String::from_utf8_lossy(&result.stderr)
                );
                Arc::new(Helper {
                    _temp: temp,
                    path: output,
                })
            })
            .path
            .clone()
    }

    fn hex(value: &str) -> String {
        value.bytes().map(|byte| format!("{byte:02x}")).collect()
    }

    /// Build a fake executable with per-command responses. Keys are
    /// `<command>_stdout`, `<command>_stderr`, `<command>_code` and
    /// `<command>_mode` where command is version/status/funnel_status/serve_status/funnel_run.
    pub(crate) fn fake_tailscale(entries: &[(&str, &str)]) -> (tempfile::TempDir, PathBuf) {
        let source = helper();
        let directory = tempfile::Builder::new()
            .prefix("webcodex-tailscale-case-")
            .tempdir()
            .expect("case tempdir");
        let target = directory
            .path()
            .join(format!("tailscale-fake{}", std::env::consts::EXE_SUFFIX));
        std::fs::copy(&source, &target).expect("copy fake tailscale");
        let config = entries
            .iter()
            .map(|(key, value)| format!("{key}={}", hex(value)))
            .collect::<Vec<_>>()
            .join("\n");
        std::fs::write(target.with_extension("cfg"), config).expect("write fake config");
        (directory, target)
    }

    pub(crate) fn fake_invocations(binary: &std::path::Path) -> Vec<String> {
        let path = binary.with_extension("log");
        std::fs::read_to_string(path)
            .unwrap_or_default()
            .lines()
            .filter_map(|line| {
                let bytes = line
                    .as_bytes()
                    .chunks_exact(2)
                    .filter_map(|pair| {
                        let text = std::str::from_utf8(pair).ok()?;
                        u8::from_str_radix(text, 16).ok()
                    })
                    .collect::<Vec<_>>();
                String::from_utf8(bytes).ok()
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::{fake_invocations, fake_tailscale, ENV_LOCK};
    use super::*;

    fn ready_entries<'a>(funnel_status: &'a str, serve_status: &'a str) -> Vec<(&'a str, &'a str)> {
        vec![
            ("version_stdout", "1.70.0\n"),
            (
                "status_stdout",
                r#"{"BackendState":"Running","Self":{"Online":true,"DNSName":"node.tailnet.ts.net.","Capabilities":{"funnel":true}},"CertDomains":["node.tailnet.ts.net"]}"#,
            ),
            ("funnel_status_stdout", funnel_status),
            ("serve_status_stdout", serve_status),
        ]
    }

    #[tokio::test]
    async fn tailscale_transport_fails_closed_on_origin_mismatch_and_occupied_port() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|error| error.into_inner());
        let occupied = r#"{"Foreground":{"abc":{"Web":{"443":{"Handlers":{"/":{"Proxy":"http://127.0.0.1:9999"}}}}}}}"#;
        let (_directory, binary) = fake_tailscale(&ready_entries(occupied, "{}"));
        std::env::set_var("WEBCODEX_TAILSCALE_BIN", &binary);
        let deadline = Instant::now() + Duration::from_secs(10);
        let mismatch = TailscaleFunnelTransport::start(
            "https://other.tailnet.ts.net",
            443,
            "http://127.0.0.1:45678",
            deadline,
        )
        .await
        .err()
        .expect("origin mismatch must fail");
        assert_eq!(mismatch.code, "tailscale_origin_mismatch");
        let conflict = TailscaleFunnelTransport::start(
            "https://node.tailnet.ts.net",
            443,
            "http://127.0.0.1:45678",
            deadline,
        )
        .await
        .err()
        .expect("occupied port must fail");
        assert_eq!(conflict.code, "tailscale_port_occupied");
        let invocations = fake_invocations(&binary);
        assert!(!invocations
            .iter()
            .any(|line| line.starts_with("funnel --yes")));
        assert!(!invocations.iter().any(|line| line.contains("reset")));
        std::env::remove_var("WEBCODEX_TAILSCALE_BIN");
    }

    #[tokio::test]
    async fn tailscale_transport_owns_supervises_and_stops_foreground_child() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|error| error.into_inner());
        let mut entries = ready_entries("{}", "{}");
        entries.push(("funnel_run_mode", "sleep"));
        let (_directory, binary) = fake_tailscale(&entries);
        std::env::set_var("WEBCODEX_TAILSCALE_BIN", &binary);
        let deadline = Instant::now() + Duration::from_secs(10);
        let started = TailscaleFunnelTransport::start(
            "https://node.tailnet.ts.net",
            443,
            "http://127.0.0.1:45678",
            deadline,
        )
        .await
        .expect("foreground child should start");
        let invocations = fake_invocations(&binary);
        assert!(invocations
            .iter()
            .any(|line| line == "funnel --yes --https=443 http://127.0.0.1:45678"));
        let mut started = started;
        started.stop().await.expect("process tree should stop");
        let exited = started
            .wait_for_exit()
            .await
            .expect_err("stopped child must report exit");
        assert_eq!(exited.code, "tunnel_unavailable");
        std::env::remove_var("WEBCODEX_TAILSCALE_BIN");
    }

    #[tokio::test]
    async fn tailscale_transport_preserves_late_permission_denied_after_startup_health() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|error| error.into_inner());
        let mut entries = ready_entries("{}", "{}");
        entries.push(("funnel_run_mode", "deny_late"));
        let (_directory, binary) = fake_tailscale(&entries);
        std::env::set_var("WEBCODEX_TAILSCALE_BIN", &binary);
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut started = TailscaleFunnelTransport::start(
            "https://node.tailnet.ts.net",
            443,
            "http://127.0.0.1:45678",
            deadline,
        )
        .await
        .expect("child should outlive the startup health window");
        let exited = started
            .wait_for_exit()
            .await
            .expect_err("late permission denial must fail closed");
        assert_eq!(exited.code, "tailscale_permission_denied");
        assert!(!format!("{exited:?}").contains("access is denied"));
        std::env::remove_var("WEBCODEX_TAILSCALE_BIN");
    }

    #[tokio::test]
    async fn tailscale_transport_reports_permission_denied_without_retaining_output() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|error| error.into_inner());
        let mut entries = ready_entries("{}", "{}");
        entries.push(("funnel_run_stderr", "access is denied\n"));
        entries.push(("funnel_run_code", "1"));
        let (_directory, binary) = fake_tailscale(&entries);
        std::env::set_var("WEBCODEX_TAILSCALE_BIN", &binary);
        let deadline = Instant::now() + Duration::from_secs(10);
        let denied = TailscaleFunnelTransport::start(
            "https://node.tailnet.ts.net",
            443,
            "http://127.0.0.1:45678",
            deadline,
        )
        .await
        .err()
        .expect("permission denied must fail closed");
        assert_eq!(denied.code, "tailscale_permission_denied");
        assert!(!format!("{denied:?}").contains("access is denied"));
        std::env::remove_var("WEBCODEX_TAILSCALE_BIN");
    }
}
