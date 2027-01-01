//! Runner-owned authenticated local HTTP/HTTPS CONNECT egress proxy.
//!
//! The proxy is advisory only (`EgressEnforcementLevel::ProxyMediatedAdvisory`)
//! and is never claimed as kernel enforcement. It evaluates the shared
//! `webcodex_core::egress_policy` rules, resolves DNS with a bounded timeout,
//! dials only the validated pinned IP, and rejects blocked targets with 403.

use std::io::{Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use webcodex_core::egress_policy::{
    evaluate_egress_host_port, evaluate_resolved_ips, EgressEnforcementLevel, EgressPolicy,
};

const MAX_ACTIVE_CONNECTIONS: usize = 64;
const MAX_REQUEST_HEADER_BYTES: usize = 16 * 1024;
const REQUEST_READ_TIMEOUT: Duration = Duration::from_secs(5);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const TUNNEL_TIMEOUT: Duration = Duration::from_secs(30);
const DNS_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_CONNECT_ATTEMPTS: usize = 16;

/// Environment variables that route child egress through an advisory proxy.
/// Lowercase aliases match POSIX tooling; empty NO_PROXY overrides any
/// inherited bypass list.
pub(crate) fn proxy_env_pairs(proxy_url: &str) -> [(&'static str, &str); 8] {
    [
        ("HTTP_PROXY", proxy_url),
        ("HTTPS_PROXY", proxy_url),
        ("ALL_PROXY", proxy_url),
        ("http_proxy", proxy_url),
        ("https_proxy", proxy_url),
        ("all_proxy", proxy_url),
        ("NO_PROXY", ""),
        ("no_proxy", ""),
    ]
}

pub(crate) struct EgressProxy {
    address: SocketAddr,
    token: String,
    shutdown: Arc<AtomicBool>,
    active: Arc<AtomicUsize>,
    listener_thread: Option<thread::JoinHandle<()>>,
}

impl EgressProxy {
    pub(crate) fn start(policy: EgressPolicy) -> std::io::Result<Self> {
        let listener = TcpListener::bind(("127.0.0.1", 0))?;
        let address = listener.local_addr()?;
        listener.set_nonblocking(true)?;
        let token = format!("wc_egress_{}", uuid::Uuid::new_v4().simple());
        let shutdown = Arc::new(AtomicBool::new(false));
        let active = Arc::new(AtomicUsize::new(0));
        let policy = Arc::new(policy);
        let accept_shutdown = Arc::clone(&shutdown);
        let accept_active = Arc::clone(&active);
        let accept_token = token.clone();
        let listener_thread = thread::Builder::new()
            .name("webcodex-egress-proxy".to_string())
            .spawn(move || {
                while !accept_shutdown.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((stream, _peer)) => {
                            let current = accept_active.fetch_add(1, Ordering::AcqRel);
                            if current >= MAX_ACTIVE_CONNECTIONS {
                                accept_active.fetch_sub(1, Ordering::AcqRel);
                                let mut stream = stream;
                                let _ = write_response(&mut stream, 503, "Service Unavailable");
                                continue;
                            }
                            let policy = Arc::clone(&policy);
                            let token = accept_token.clone();
                            let active = Arc::clone(&accept_active);
                            let _ = thread::Builder::new()
                                .name("webcodex-egress-conn".to_string())
                                .spawn(move || {
                                    handle_client(stream, &policy, &token);
                                    active.fetch_sub(1, Ordering::AcqRel);
                                });
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
            })?;
        Ok(Self {
            address,
            token,
            shutdown,
            active,
            listener_thread: Some(listener_thread),
        })
    }

    pub(crate) fn address(&self) -> SocketAddr {
        self.address
    }

    pub(crate) fn token(&self) -> &str {
        &self.token
    }

    /// `http://webcodex:<token>@127.0.0.1:<port>` proxy URL for child env.
    pub(crate) fn proxy_url(&self) -> String {
        format!("http://webcodex:{}@{}", self.token, self.address)
    }

    pub(crate) fn authorization_header(&self) -> String {
        let credentials = format!("webcodex:{}", self.token);
        format!("Basic {}", STANDARD.encode(credentials.as_bytes()))
    }

    /// Honest enforcement level for this advisory proxy.
    pub(crate) fn enforcement_level(&self) -> EgressEnforcementLevel {
        EgressEnforcementLevel::ProxyMediatedAdvisory
    }

    pub(crate) fn active_connections(&self) -> usize {
        self.active.load(Ordering::Acquire)
    }
}

impl Drop for EgressProxy {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        if let Some(handle) = self.listener_thread.take() {
            let _ = handle.join();
        }
    }
}

fn write_response(stream: &mut TcpStream, code: u16, reason: &str) -> std::io::Result<()> {
    let body =
        format!("HTTP/1.1 {code} {reason}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    stream.write_all(body.as_bytes())
}

fn read_request_headers(stream: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    stream.set_read_timeout(Some(REQUEST_READ_TIMEOUT))?;
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let read = stream.read(&mut chunk)?;
        if read == 0 {
            break;
        }
        buffer.extend_from_slice(&chunk[..read]);
        if buffer.windows(4).any(|window| window == b"\r\n\r\n") {
            break;
        }
        if buffer.len() > MAX_REQUEST_HEADER_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "proxy request headers exceed bound",
            ));
        }
    }
    Ok(buffer)
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        difference |= a ^ b;
    }
    difference == 0
}

fn header_value<'a>(headers: &'a str, name: &str) -> Option<&'a str> {
    for line in headers.lines().skip(1) {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        if key.trim().eq_ignore_ascii_case(name) {
            return Some(value.trim());
        }
    }
    None
}

const MAX_DNS_IN_FLIGHT: usize = 32;
static DNS_IN_FLIGHT: AtomicUsize = AtomicUsize::new(0);

struct DnsFlightGuard;

impl Drop for DnsFlightGuard {
    fn drop(&mut self) {
        DNS_IN_FLIGHT.fetch_sub(1, Ordering::AcqRel);
    }
}

fn resolve_bounded(host: &str, port: u16) -> Result<Vec<IpAddr>, &'static str> {
    let current = DNS_IN_FLIGHT.fetch_add(1, Ordering::AcqRel);
    if current >= MAX_DNS_IN_FLIGHT {
        DNS_IN_FLIGHT.fetch_sub(1, Ordering::AcqRel);
        return Err("dns_capacity_exhausted");
    }
    let guard = DnsFlightGuard;
    let (tx, rx) = mpsc::channel();
    let host = host.to_string();
    thread::Builder::new()
        .name("webcodex-egress-dns".to_string())
        .spawn(move || {
            let _guard = guard;
            let result = (host.as_str(), port)
                .to_socket_addrs()
                .map(|addrs| addrs.map(|addr| addr.ip()).collect::<Vec<_>>());
            let _ = tx.send(result);
        })
        .map_err(|_| "dns_failed")?;
    match rx.recv_timeout(DNS_TIMEOUT) {
        Ok(Ok(ips)) => Ok(ips),
        _ => Err("dns_failed"),
    }
}

/// Evaluate the policy and resolve to validated pinned socket addresses.
fn validate_target(
    policy: &EgressPolicy,
    scheme: &str,
    host: &str,
    port: u16,
) -> Result<Vec<SocketAddr>, &'static str> {
    evaluate_egress_host_port(policy, Some(scheme), host, port).map_err(|_| "egress_denied")?;
    let literal = host
        .trim_matches(|c| c == '[' || c == ']')
        .parse::<IpAddr>()
        .ok();
    let ips: Vec<IpAddr> = match literal {
        Some(ip) => vec![ip],
        None => resolve_bounded(host, port)?,
    };
    evaluate_resolved_ips(policy, &ips).map_err(|_| "egress_denied")?;
    let pinned: Vec<SocketAddr> = ips
        .into_iter()
        .take(MAX_CONNECT_ATTEMPTS)
        .map(|ip| SocketAddr::new(ip, port))
        .collect();
    if pinned.is_empty() {
        return Err("no_resolved_addresses");
    }
    Ok(pinned)
}

fn connect_pinned(addrs: &[SocketAddr]) -> std::io::Result<TcpStream> {
    let mut last_error = None;
    for addr in addrs.iter().take(MAX_CONNECT_ATTEMPTS) {
        match TcpStream::connect_timeout(addr, CONNECT_TIMEOUT) {
            Ok(stream) => return Ok(stream),
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(|| std::io::Error::other("no pinned address to dial")))
}

fn split_host_port(authority: &str) -> Option<(&str, u16)> {
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        let port = after.strip_prefix(':')?.parse::<u16>().ok()?;
        return Some((host, port));
    }
    let (host, port) = authority.rsplit_once(':')?;
    if host.is_empty() {
        return None;
    }
    Some((host, port.parse::<u16>().ok()?))
}

fn handle_client(mut client: TcpStream, policy: &EgressPolicy, token: &str) {
    let headers = match read_request_headers(&mut client) {
        Ok(headers) if !headers.is_empty() => headers,
        _ => return,
    };
    let header_text = String::from_utf8_lossy(&headers);
    let Some(first_line) = header_text.lines().next() else {
        return;
    };
    let mut parts = first_line.split_whitespace();
    let Some(method) = parts.next() else { return };
    let Some(target) = parts.next() else { return };

    let expected = format!(
        "Basic {}",
        STANDARD.encode(format!("webcodex:{token}").as_bytes())
    );
    let authorized = header_value(&header_text, "proxy-authorization")
        .is_some_and(|value| constant_time_eq(value.as_bytes(), expected.as_bytes()));
    if !authorized {
        let _ = write_response(&mut client, 407, "Proxy Authentication Required");
        return;
    }

    if method.eq_ignore_ascii_case("CONNECT") {
        let Some((host, port)) = split_host_port(target) else {
            let _ = write_response(&mut client, 400, "Bad Request");
            return;
        };
        // CONNECT establishes an opaque TLS tunnel; the scheme is https for
        // policy evaluation, and the actual authority port is preserved.
        let addrs = match validate_target(policy, "https", host, port) {
            Ok(addrs) => addrs,
            Err(_) => {
                let _ = write_response(&mut client, 403, "Forbidden");
                return;
            }
        };
        let upstream = match connect_pinned(&addrs) {
            Ok(stream) => stream,
            Err(_) => {
                let _ = write_response(&mut client, 502, "Bad Gateway");
                return;
            }
        };
        if client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .is_err()
        {
            return;
        }
        tunnel(client, upstream);
        return;
    }

    // Plain absolute-form HTTP proxy request.
    let Ok(url) = url::Url::parse(target) else {
        let _ = write_response(&mut client, 400, "Bad Request");
        return;
    };
    if url.scheme() != "http" && url.scheme() != "https" {
        let _ = write_response(&mut client, 403, "Forbidden");
        return;
    }
    let Some(host) = url.host_str().map(str::to_string) else {
        let _ = write_response(&mut client, 400, "Bad Request");
        return;
    };
    let Some(port) = url.port_or_known_default() else {
        let _ = write_response(&mut client, 400, "Bad Request");
        return;
    };
    let Some(addrs) = validate_target(policy, url.scheme(), &host, port).ok() else {
        let _ = write_response(&mut client, 403, "Forbidden");
        return;
    };
    let Ok(mut upstream) = connect_pinned(&addrs) else {
        let _ = write_response(&mut client, 502, "Bad Gateway");
        return;
    };
    let path = url.path();
    let path = if path.is_empty() { "/" } else { path };
    let target_path = match url.query() {
        Some(query) => format!("{path}?{query}"),
        None => path.to_string(),
    };
    let mut forwarded = format!("{method} {target_path} HTTP/1.1\r\n");
    // Parse Connection-nominated hop-by-hop headers and strip them together
    // with the standard hop-by-hop set and all Proxy-* headers.
    let mut connection_tokens: Vec<String> = Vec::new();
    for line in header_text.lines().skip(1) {
        if line.is_empty() {
            break;
        }
        if let Some((key, value)) = line.split_once(':') {
            if key.trim().eq_ignore_ascii_case("connection") {
                for token in value.split(',') {
                    let token = token.trim().to_ascii_lowercase();
                    if !token.is_empty() {
                        connection_tokens.push(token);
                    }
                }
            }
        }
    }
    for line in header_text.lines().skip(1) {
        if line.is_empty() {
            break;
        }
        let Some((key, _)) = line.split_once(':') else {
            continue;
        };
        let lower_key = key.trim().to_ascii_lowercase();
        let hop_by_hop = matches!(
            lower_key.as_str(),
            "connection"
                | "keep-alive"
                | "proxy-connection"
                | "te"
                | "trailer"
                | "transfer-encoding"
                | "upgrade"
                | "proxy-authenticate"
                | "proxy-authorization"
        ) || lower_key.starts_with("proxy-")
            || connection_tokens.iter().any(|token| token == &lower_key);
        if hop_by_hop {
            continue;
        }
        forwarded.push_str(line);
        forwarded.push_str("\r\n");
    }
    forwarded.push_str("Connection: close\r\n\r\n");
    if upstream_write_all(&mut upstream, forwarded.as_bytes()).is_err() {
        return;
    }
    tunnel(client, upstream);
}

fn upstream_write_all(stream: &mut TcpStream, bytes: &[u8]) -> std::io::Result<()> {
    stream.write_all(bytes)
}

fn tunnel(client: TcpStream, upstream: TcpStream) {
    let _ = client.set_read_timeout(Some(TUNNEL_TIMEOUT));
    let _ = client.set_write_timeout(Some(TUNNEL_TIMEOUT));
    let _ = upstream.set_read_timeout(Some(TUNNEL_TIMEOUT));
    let _ = upstream.set_write_timeout(Some(TUNNEL_TIMEOUT));
    let Ok(mut client_read) = client.try_clone() else {
        return;
    };
    let Ok(mut upstream_write) = upstream.try_clone() else {
        return;
    };
    let forward = thread::spawn(move || {
        let mut buffer = [0u8; 16 * 1024];
        loop {
            match client_read.read(&mut buffer) {
                Ok(0) | Err(_) => break,
                Ok(read) => {
                    if upstream_write.write_all(&buffer[..read]).is_err() {
                        break;
                    }
                }
            }
        }
        let _ = upstream_write.shutdown(Shutdown::Write);
    });
    let mut client_write = client;
    let mut upstream_read = upstream;
    let mut buffer = [0u8; 16 * 1024];
    loop {
        match upstream_read.read(&mut buffer) {
            Ok(0) | Err(_) => break,
            Ok(read) => {
                if client_write.write_all(&buffer[..read]).is_err() {
                    break;
                }
            }
        }
    }
    let _ = client_write.shutdown(Shutdown::Both);
    let _ = forward.join();
}
