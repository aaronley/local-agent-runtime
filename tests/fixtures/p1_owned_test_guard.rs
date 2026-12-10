//! Consolidated P1 isolated owned regression guard; original R8 guard unchanged.
#![cfg(windows)]
use sha2::{Digest, Sha256};
use std::{env, fs::{self, File, OpenOptions}, io::{self, Read}, os::windows::fs::{MetadataExt, OpenOptionsExt},
          path::{Path, PathBuf}, process::{Command, Stdio}, thread, time::{Duration, Instant}};
use webcodex_process::ManagedChild;

const TEST: &str = env!("P1_PIN_TEST");
const TEST_SHA: &str = env!("P1_PIN_TEST_SHA");
const DUAL: &str = env!("P1_PIN_DUAL");
const DUAL_SHA: &str = env!("P1_PIN_DUAL_SHA");
const VALIDATION: &str = env!("P1_PIN_VALIDATION");
const VALIDATION_SHA: &str = env!("P1_PIN_VALIDATION_SHA");
const PROBE: &str = env!("P1_PIN_PROBE");
const PROBE_SHA: &str = env!("P1_PIN_PROBE_SHA");
const SHELL: &str = env!("P1_PIN_SHELL");
const SHELL_SHA: &str = env!("P1_PIN_SHELL_SHA");
const ASM: &str = env!("P1_PIN_ASM");
const ASM_SHA: &str = env!("P1_PIN_ASM_SHA");
const RUN_ROOT: &str = env!("P1_PIN_RUN_ROOT");
const SYSTEM_ROOT: &str = env!("P1_PIN_SYSTEM_ROOT");
const SHELL_PATH: &str = env!("P1_PIN_PATH");
const ADMISSION_ID: &str = env!("P1_PIN_ADMISSION_ID");

fn regular_ancestry(path: &Path) -> io::Result<()> {
    if !path.is_absolute() { return Err(io::Error::other("nonabsolute pinned path")); }
    for p in path.ancestors() {
        let md = fs::symlink_metadata(p)?;
        if md.file_attributes() & 0x400 != 0 { return Err(io::Error::other("reparse point in pinned path")); }
    }
    Ok(())
}
fn pin(path: &str, expected: &str) -> io::Result<File> {
    let path = Path::new(path);
    regular_ancestry(path)?;
    if !fs::metadata(path)?.is_file() { return Err(io::Error::other("not a regular artifact")); }
    // Read-sharing only: deny write/delete while verifying and executing.
    let mut file = OpenOptions::new().read(true).share_mode(1).open(path)?;
    let mut hash = Sha256::new();
    let mut buf = [0_u8; 65536];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 { break; }
        hash.update(&buf[..n]);
    }
    if format!("{:x}", hash.finalize()) != expected { return Err(io::Error::other("artifact fingerprint mismatch")); }
    Ok(file)
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = env::args().collect();
    if args.len() != 4 || args[1] != "--pinned-input-id" || args[2] != ADMISSION_ID {
        return Err("exact input identity required; user authorization is separate".into());
    }
    let case = &args[3];
    let mode = match case.as_str() {
        "webcodex_runner::job_manager::job_manager_tests::p1_guarded_invalid_config" => "invalid-config",
        "webcodex_runner::job_manager::job_manager_tests::p1_guarded_prepared_profiles" => "profiles",
        "webcodex_runner::job_manager::job_manager_tests::p1_guarded_complete" => "complete",
        "webcodex_runner::job_manager::job_manager_tests::p1_guarded_unconfirmed" => "unconfirmed",
        "webcodex_runner::job_manager::job_manager_tests::p1_guarded_stop" => "stop",
        "webcodex_runner::job_manager::job_manager_tests::p1_guarded_timeout" => "timeout",
        _ => return Err("case outside consolidated P1 allowlist".into()),
    };
    let _test_pin = pin(TEST, TEST_SHA)?;
    let _dual_pin = pin(DUAL, DUAL_SHA)?;
    let _validation_pin = pin(VALIDATION, VALIDATION_SHA)?;
    let _probe_pin = pin(PROBE, PROBE_SHA)?;
    let _shell_pin = pin(SHELL, SHELL_SHA)?;
    let _asm_pin = pin(ASM, ASM_SHA)?;
    let root = Path::new(RUN_ROOT);
    regular_ancestry(root)?;
    let run = root.join(mode);
    fs::create_dir(&run)?; // No reuse or overwrite.
    let home = run.join("home");
    let temp = run.join("temp");
    let evidence = run.join("evidence");
    for p in [&home, &temp, &evidence] { fs::create_dir(p)?; }
    let local = home.join("Local"); let roaming = home.join("Roaming");
    fs::create_dir(&local)?; fs::create_dir(&roaming)?;
    let mut command = Command::new(TEST);
    command.args(["--ignored", "--exact", case, "--test-threads=1", "--nocapture"])
        .current_dir(&run).env_clear()
        .env("SystemRoot", SYSTEM_ROOT).env("WINDIR", SYSTEM_ROOT)
        .env("PATH", SHELL_PATH)
        .env("COMSPEC", PathBuf::from(SYSTEM_ROOT).join("System32").join("cmd.exe"))
        .env("TEMP", &temp).env("TMP", &temp).env("HOME", &home)
        .env("USERPROFILE", &home).env("LOCALAPPDATA", &local).env("APPDATA", &roaming)
        .env("P1_CASE_EVIDENCE", &evidence)
        .env("P1_DUAL_FIXTURE", DUAL).env("P1_PROBE_FIXTURE", PROBE).env("P1_VALIDATION_FIXTURE", VALIDATION)
        .env("RUST_TEST_THREADS", "1").env("RUST_MIN_STACK", "8388608")
        .env("CARGO_NET_OFFLINE", "true").env("GIT_TERMINAL_PROMPT", "0")
        .env("HTTP_PROXY", "http://127.0.0.1:1").env("HTTPS_PROXY", "http://127.0.0.1:1")
        .env("ALL_PROXY", "http://127.0.0.1:1")
        .stdin(Stdio::null())
        .stdout(Stdio::from(File::create_new(run.join("stdout.log"))?))
        .stderr(Stdio::from(File::create_new(run.join("stderr.log"))?));
    // Standard isolated guard baseline, except the deliberately absent
    // PATHEXT lane. The product must repair this lane, not the guard.
    if mode != "complete" {
        command.env("PATHEXT", ".COM;.EXE;.BAT;.CMD");
    }
    let mut owned = ManagedChild::spawn_background(&mut command)?;
    let start = Instant::now();
    let status = loop {
        if let Some(status) = owned.try_wait()? { break Some(status); }
        if start.elapsed() >= Duration::from_secs(90) { break None; }
        thread::sleep(Duration::from_millis(20));
    };
    let before = owned.try_tree_exit()?;
    let direct = owned.try_wait()?.is_some();
    println!("inner_status={status:?}\nouter_tree_empty_before_cleanup={before}\ndirect_exit_signaled={direct}");
    if !before { owned.terminate_tree()?; }
    let after = owned.wait_tree_exit(Duration::from_secs(10))?;
    println!("outer_tree_empty_after_cleanup={after}");
    if !after || !before || !direct || !status.is_some_and(|s| s.success()) {
        return Err("guarded case failed, timed out, or required outer cleanup".into());
    }
    Ok(())
}
