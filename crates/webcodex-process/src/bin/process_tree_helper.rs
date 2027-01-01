//! Test helper for `webcodex-process` integration tests.
//!
//! Self-contained (no cmd, PowerShell, bash, or Git Bash) so the same binary
//! runs on Windows and Unix. Modes are selected by `argv[1]`:
//!
//! * `sleep <secs> [exit_code]` — sleep then exit; used for normal completion.
//! * `spawn-grandchild <marker> <delay> <total>` — spawn ourself again as a
//!   grandchild, print `GRANDCHILD_PID=<pid>`, then exit immediately while the
//!   grandchild keeps running.
//! * `spawn-grandchild-keepalive <marker> <delay> <total> <keepalive>` — spawn
//!   ourself again as a grandchild, print `GRANDCHILD_PID=<pid>`, then sleep
//!   `keepalive` so the direct child stays alive while the grandchild runs.
//! * `grandchild <marker> <delay> <total>` — sleep `delay`, write our own PID
//!   to `marker`, sleep until `total`, then exit 0.
//! * `hold-stdout` — write `PING` and keep the stdout write end open forever.
//! * `spawn-parent-lease-child <marker>` — spawn a child with piped stdin and
//!   exit immediately; used to model an owner process disappearing.
//! * `parent-lease-child <marker>` — wait for stdin EOF, write `marker`, exit.

use std::io::{Read, Write};
use std::process::{Command, Stdio};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mode = args.get(1).map(String::as_str).unwrap_or("sleep");

    match mode {
        "sleep" => {
            let secs: u64 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(5);
            let code: i32 = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(0);
            std::thread::sleep(std::time::Duration::from_secs(secs));
            std::process::exit(code);
        }
        "spawn-grandchild" => {
            spawn_grandchild(&args);
            std::process::exit(0);
        }
        "spawn-grandchild-keepalive" => {
            spawn_grandchild(&args);
            let keepalive: u64 = args.get(5).and_then(|s| s.parse().ok()).unwrap_or(60);
            std::thread::sleep(std::time::Duration::from_secs(keepalive));
            std::process::exit(0);
        }
        "grandchild" => {
            let marker = args.get(2).expect("marker path");
            let delay: u64 = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(3);
            let total: u64 = args.get(4).and_then(|s| s.parse().ok()).unwrap_or(60);
            std::thread::sleep(std::time::Duration::from_secs(delay));
            std::fs::write(marker, std::process::id().to_string()).expect("write marker");
            let rest = total.saturating_sub(delay);
            std::thread::sleep(std::time::Duration::from_secs(rest));
        }
        "hold-stdout" => {
            println!("PING");
            std::io::stdout().flush().expect("flush stdout");
            loop {
                std::thread::sleep(std::time::Duration::from_secs(3600));
            }
        }
        "spawn-parent-lease-child" => {
            let marker = args.get(2).expect("marker path");
            let self_exe = std::env::current_exe().expect("current_exe");
            let mut cmd = Command::new(self_exe);
            cmd.args(["parent-lease-child", marker])
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            #[allow(clippy::zombie_processes)]
            let child = cmd.spawn().expect("spawn parent-lease child");
            println!("LEASE_CHILD_PID={}", child.id());
            std::io::stdout().flush().expect("flush stdout");
            // process::exit intentionally skips Rust destructors. The kernel
            // still closes the parent's pipe write handle, exactly as it does
            // when the owning Desktop process disappears unexpectedly.
            std::process::exit(0);
        }
        "parent-lease-child" => {
            let marker = args.get(2).expect("marker path");
            let mut bytes = Vec::new();
            std::io::stdin()
                .read_to_end(&mut bytes)
                .expect("read parent lease stdin");
            std::fs::write(marker, b"parent_eof").expect("write parent EOF marker");
        }
        "probe-read" => {
            let path = args.get(2).expect("probe path");
            match std::fs::read_to_string(path) {
                Ok(contents) => {
                    println!("OK:{}", contents.len());
                    std::process::exit(0);
                }
                Err(err) => {
                    println!("ERR:{}:{:?}", err.raw_os_error().unwrap_or(-1), err.kind());
                    std::process::exit(1);
                }
            }
        }
        "probe-write" => {
            let path = args.get(2).expect("probe path");
            let content = args.get(3).map(String::as_str).unwrap_or("");
            match std::fs::write(path, content) {
                Ok(()) => {
                    println!("OK");
                    std::process::exit(0);
                }
                Err(err) => {
                    println!("ERR:{}:{:?}", err.raw_os_error().unwrap_or(-1), err.kind());
                    std::process::exit(1);
                }
            }
        }
        "probe-remove" => {
            let path = args.get(2).expect("probe path");
            let result = match std::fs::symlink_metadata(path) {
                Ok(meta) if meta.file_type().is_dir() => std::fs::remove_dir(path),
                _ => std::fs::remove_file(path),
            };
            match result {
                Ok(()) => {
                    println!("OK");
                    std::process::exit(0);
                }
                Err(err) => {
                    println!("ERR:{}:{:?}", err.raw_os_error().unwrap_or(-1), err.kind());
                    std::process::exit(1);
                }
            }
        }
        "probe-rename" => {
            let from = args.get(2).expect("probe from");
            let to = args.get(3).expect("probe to");
            match std::fs::rename(from, to) {
                Ok(()) => {
                    println!("OK");
                    std::process::exit(0);
                }
                Err(err) => {
                    println!("ERR:{}:{:?}", err.raw_os_error().unwrap_or(-1), err.kind());
                    std::process::exit(1);
                }
            }
        }
        "probe-mkdir" => {
            let path = args.get(2).expect("probe path");
            match std::fs::create_dir(path) {
                Ok(()) => {
                    println!("OK");
                    std::process::exit(0);
                }
                Err(err) => {
                    println!("ERR:{}:{:?}", err.raw_os_error().unwrap_or(-1), err.kind());
                    std::process::exit(1);
                }
            }
        }
        "probe-tcp" => {
            for var in [
                "HTTP_PROXY",
                "HTTPS_PROXY",
                "ALL_PROXY",
                "http_proxy",
                "https_proxy",
                "all_proxy",
            ] {
                std::env::remove_var(var);
            }
            let addr = args.get(2).expect("probe addr");
            let parsed: std::net::SocketAddr = addr.parse().expect("socket addr");
            match std::net::TcpStream::connect_timeout(&parsed, std::time::Duration::from_secs(2)) {
                Ok(_) => {
                    println!("CONNECTED");
                    std::process::exit(0);
                }
                Err(err) => {
                    println!("ERR:{}:{:?}", err.raw_os_error().unwrap_or(-1), err.kind());
                    std::process::exit(1);
                }
            }
        }
        "probe-fork-children" => {
            let count: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(1);
            let self_exe = std::env::current_exe().expect("current_exe");
            let mut spawned = Vec::new();
            let mut errors = Vec::new();
            for _ in 0..count {
                let mut cmd = Command::new(&self_exe);
                cmd.args(["sleep", "3"])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null());
                match cmd.spawn() {
                    Ok(child) => spawned.push(child),
                    Err(err) => errors.push(format!(
                        "{}:{:?}",
                        err.raw_os_error().unwrap_or(-1),
                        err.kind()
                    )),
                }
            }
            println!("SPAWNED:{}", spawned.len());
            println!("FAILED:{}", errors.len());
            println!("ERRORS:{}", errors.join(","));
            let _ = std::io::stdout().flush();
            for mut child in spawned {
                let _ = child.wait();
            }
            std::process::exit(0);
        }
        other => {
            eprintln!("process-tree-helper: unknown mode: {other}");
            std::process::exit(2);
        }
    }
}

/// Spawn ourself again as a `grandchild` that inherits stdin/stdout/stderr so
/// it keeps the piped stdout write end open, and print its pid on the parent's
/// stdout. Args are indexed as in the `spawn-grandchild` family of modes.
fn spawn_grandchild(args: &[String]) {
    let marker = args.get(2).expect("marker path");
    let delay: u64 = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(3);
    let total: u64 = args.get(4).and_then(|s| s.parse().ok()).unwrap_or(60);
    let self_exe = std::env::current_exe().expect("current_exe");
    let mut cmd = Command::new(self_exe);
    cmd.args(["grandchild", marker, &delay.to_string(), &total.to_string()]);
    cmd.stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    // The grandchild must survive this process: `spawn-grandchild` exits
    // immediately so tests can verify process-tree termination (Job Object /
    // process group) reaches the orphaned grandchild. Waiting for it here
    // would change the test contract.
    #[allow(clippy::zombie_processes)]
    let child = cmd.spawn().expect("spawn grandchild");
    println!("GRANDCHILD_PID={}", child.id());
    std::io::stdout().flush().expect("flush stdout");
}
