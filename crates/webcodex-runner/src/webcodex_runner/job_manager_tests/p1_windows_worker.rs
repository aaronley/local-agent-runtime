// Exact real Worker cases; execute only in the separately owned, pinned fixture guard.
use crate::webcodex_runner::config::{ShellDialect, ShellEnvironmentMode, ShellProfileConfig};

fn p1_fixture(name: &str) -> PathBuf {
    let key = match name {
        "dual" => "P1_DUAL_FIXTURE",
        "probe" => "P1_PROBE_FIXTURE",
        "validation" => "P1_VALIDATION_FIXTURE",
        "native" => "P1_NATIVE_FIXTURE",
        _ => panic!("unknown fixture"),
    };
    let path = PathBuf::from(std::env::var_os(key).expect("guard-owned fixture required"));
    assert!(path.is_absolute() && path.is_file());
    path
}
fn p1_dir(mode: &str) -> PathBuf {
    let root =
        PathBuf::from(std::env::var_os("P1_CASE_EVIDENCE").expect("guard-owned evidence required"));
    assert!(root.is_absolute() && root.is_dir());
    let dir = root.join(mode);
    std::fs::create_dir(&dir).expect("fresh evidence directory");
    dir
}
fn p1_nonce() -> String {
    format!(
        "{:032x}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
            ^ ((std::process::id() as u128) << 64)
    )
}
fn p1_quote(p: &Path) -> String {
    p.to_string_lossy().replace('\'', "''")
}
fn p1_shell(isolated: bool) -> ShellConfig {
    let mut shell = ShellConfig {
        program: r"C:\WINDOWS\System32\WindowsPowerShell\v1.0\powershell.exe".into(),
        dialect: Some(ShellDialect::PowerShell),
        ..ShellConfig::default()
    };
    if isolated {
        shell.environment_mode = ShellEnvironmentMode::Isolated;
    }
    shell
}
fn p1_start(
    mode: &str,
    shell: ShellConfig,
    temp: &Path,
    command: String,
    timeout: u64,
    inject: bool,
) -> (
    String,
    JobManager,
    tokio::sync::mpsc::Receiver<RunnerEnvelope>,
) {
    let id = format!("p1-guarded-{mode}");
    p1_observer::arm(&id, inject);
    let (sink, rx) = structured_test_sink("structured-agent", "structured-instance");
    let manager = JobManager::new(1);
    manager.enqueue(sink, PendingJobStart::from_wire(1,
        RunnerPolicy { allow_cwd_anywhere: true, ..RunnerPolicy::default() },
        shell, SshConfig::default(), temp.join("project-registry"),
        serde_json::from_value(json!({
            "request_id": format!("request-{id}"), "client_id": "structured-agent",
            "kind": "start_job", "job_id": id, "cwd": temp, "command": command,
            "timeout_secs": timeout, "requested_by": "test", "created_at": chrono::Utc::now().timestamp(),
            "job_context": test_job_context(temp, Vec::new()),
        })).unwrap()));
    (id, manager, rx)
}
fn p1_finish(
    id: &str,
    dir: &Path,
    manager: JobManager,
    mut rx: tokio::sync::mpsc::Receiver<RunnerEnvelope>,
) -> (p1_observer::Capture, RunnerJobUpdateRequest) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut updates = Vec::new();
    loop {
        let done = manager.worker_count() == 0
            && {
                let _order = lock_unpoison(&manager.job_update_delivery_order);
                lock_unpoison(&manager.pending_job_updates).is_empty()
            }
            && manager
                .inventory()
                .jobs
                .iter()
                .any(|j| j.job_id == id && runner_job_is_terminal(&j.status));
        if done {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "worker/queue closure unconfirmed"
        );
        let next = (Instant::now() + Duration::from_millis(20)).min(deadline);
        if let Ok(Some(RunnerEnvelope::JobUpdate { payload })) =
            recv_envelope_until(&rt, &mut rx, next)
        {
            if payload.job_id == id {
                updates.push(payload);
            }
        }
        assert!(updates.len() <= 8192);
    }
    assert!(lock_unpoison(&manager.queued).is_empty());
    {
        let jobs = lock_unpoison(&manager.jobs);
        let job = jobs.get(id).unwrap();
        assert!(runner_job_is_terminal(&job.snapshot.status));
        assert!(job.child.is_none() && !job.slot_reserved);
    }
    assert_eq!(
        Arc::strong_count(manager.owner_lifetime.as_ref().unwrap()),
        1
    );
    let producers = lock_unpoison(&manager.test_producer_threads)
        .take()
        .unwrap();
    // Do not close the receiver. The only owner is released after normal
    // worker/queue convergence. Both actual producer threads must exit.
    drop(manager);
    loop {
        assert!(
            Instant::now() < deadline,
            "delivery sender closure unconfirmed"
        );
        match recv_envelope_until(
            &rt,
            &mut rx,
            (Instant::now() + Duration::from_millis(20)).min(deadline),
        ) {
            Ok(Some(RunnerEnvelope::JobUpdate { payload })) => {
                if payload.job_id == id {
                    updates.push(payload);
                }
            }
            Ok(None) => break,
            _ => {}
        }
        assert!(updates.len() <= 8192);
    }
    for producer in producers {
        while !producer.is_finished() {
            assert!(Instant::now() < deadline, "producer thread did not finish");
            std::thread::sleep(Duration::from_millis(1));
        }
        producer.join().unwrap();
    }
    assert!(matches!(
        rx.try_recv(),
        Err(tokio::sync::mpsc::error::TryRecvError::Disconnected)
    ));
    let cap = p1_observer::take(id);
    std::fs::write(dir.join("stdout.full"), &cap.stdout).unwrap();
    std::fs::write(dir.join("stderr.full"), &cap.stderr).unwrap();
    std::fs::write(dir.join("worker-events.tsv"), cap.events.join("\n")).unwrap();
    std::fs::write(
        dir.join("updates.json"),
        serde_json::to_vec_pretty(&updates).unwrap(),
    )
    .unwrap();
    let summary = format!("frequency={}\nstart_before={}\nstart_after={}\nbudget_secs={}\nstop_before={:?}\nstop_after={:?}\ncleanup={:?}\nnative={:?}\nattempted_terminal={}\naccepted={:?}\noverflow={}\nworker_count=0\npending=0\nproducer_threads_joined=2\nreceiver_disconnected=true\n", p1_observer::frequency(), cap.start_before, cap.start_after, cap.budget_secs, cap.stop_before, cap.stop_after, cap.cleanup, cap.native, cap.attempted_terminal, cap.accepted, cap.overflow);
    std::fs::write(dir.join("summary.txt"), &summary).unwrap();
    println!("{id}: {summary}");
    assert!(!cap.overflow);
    assert_eq!(cap.attempted_terminal, 1);
    assert_eq!(cap.accepted.iter().filter(|u| u.1).count(), 1);
    assert!(cap.accepted.last().unwrap().1);
    assert_eq!(updates.iter().filter(|u| u.finished).count(), 1);
    let terminal = updates.last().unwrap().clone();
    assert!(terminal.finished);
    (cap, terminal)
}
fn p1_confirmed(cap: &p1_observer::Capture, budget: u64) {
    assert_eq!(cap.budget_secs, budget);
    assert_eq!(cap.cleanup, Some((true, 0, 0, false)));
    assert!(cap
        .native
        .is_some_and(|(_, empty, signaled)| empty && signaled));
}
fn p1_prestart(cap: &p1_observer::Capture, terminal: &RunnerJobUpdateRequest) {
    assert_eq!(cap.start_before, 0);
    assert!(cap.native.is_none());
    assert!(cap.stdout.is_empty() && cap.stderr.is_empty());
    assert_eq!(terminal.status, "failed");
    assert_eq!(terminal.exit_code, None);
    assert_eq!(
        terminal.command_execution_state,
        Some(ShellCommandExecutionState::NotStarted)
    );
    assert!(terminal
        .error
        .as_deref()
        .unwrap_or("")
        .starts_with("shell_environment_invalid:"));
}
fn p1_frames(cap: &p1_observer::Capture, nonce: &str, probe: bool) {
    for (stream, content, fill) in [("stdout", &cap.stdout, 'x'), ("stderr", &cap.stderr, 'y')] {
        let mut lines = content.lines();
        let version = if probe { "R7" } else { "R6" };
        if probe {
            assert_eq!(
                lines.next(),
                Some(format!("R7:{nonce}:{stream}:NATIVE").as_str())
            );
            assert_eq!(
                lines.next(),
                Some(format!("R7:{nonce}:{stream}:STD").as_str())
            );
        }
        for seq in 0..160 {
            let line = lines.next().expect("missing frame");
            let prefix = format!("{version}:{nonce}:{stream}:{seq:04}:");
            assert!(line.starts_with(&prefix));
            assert_eq!(line.len(), 8191);
            assert!(line[prefix.len()..].chars().all(|c| c == fill));
        }
        assert_eq!(
            lines.next(),
            Some(format!("{version}:{nonce}:{stream}:END:160").as_str())
        );
        assert!(lines.next().is_none());
    }
}

#[test]
#[ignore = "requires a pinned, owned Windows Worker fixture guard"]
fn p1_guarded_invalid_config() {
    for (mode, value, alias) in [
        ("missing-exe", ".BAT", None),
        ("blank", "", None),
        ("illegal-extension", ".EXE;.bad/path", None),
        ("conflict", ".EXE", Some(".BAT")),
        ("same-value", ".EXE", Some(".EXE")),
    ] {
        let dir = p1_dir(mode);
        let temp = tempfile::tempdir().unwrap();
        let sentinel = dir.join("should-not-run");
        let mut shell = p1_shell(true);
        shell.env.insert("PATHEXT".into(), value.into());
        if let Some(alias) = alias {
            shell.env.insert("pathext".into(), alias.into());
        }
        let command = format!(
            "[IO.File]::WriteAllText('{}','unexpected')",
            p1_quote(&sentinel)
        );
        let (id, manager, rx) = p1_start(mode, shell, temp.path(), command, 15, false);
        let (cap, terminal) = p1_finish(&id, &dir, manager, rx);
        p1_prestart(&cap, &terminal);
        assert!(!sentinel.exists());
    }
}

#[test]
#[ignore = "requires a pinned, owned Windows Worker fixture guard"]
fn p1_guarded_prepared_profiles() {
    for mode in [
        "profile-valid",
        "profile-invalid",
        "profile-override",
        "profile-conflict",
    ] {
        let dir = p1_dir(mode);
        let temp = tempfile::tempdir().unwrap();
        let init_value = dir.join("init-pathext");
        let effective = dir.join("worker-pathext");
        let trace = dir.join("producer.tsv");
        let nonce = p1_nonce();
        let mut shell = p1_shell(true);
        let mut profile = ShellProfileConfig::default();
        if mode == "profile-override" {
            shell.env.insert("PATHEXT".into(), ".BAT".into());
            profile.env.insert("pAtHeXt".into(), ".eXe;.CUSTOM".into());
        } else if mode == "profile-conflict" {
            profile.env.insert("PATHEXT".into(), ".EXE".into());
            profile.env.insert("pathext".into(), ".BAT".into());
        }
        let selected = if mode == "profile-invalid" {
            ".BAT"
        } else {
            ".eXe;.CUSTOM"
        };
        profile.init_script = Some(format!(
            "[IO.File]::WriteAllText('{}',[string]$env:PATHEXT); $env:PATHEXT = '{selected}'",
            p1_quote(&init_value)
        ));
        shell.default_profile = Some("p1".into());
        shell.profiles.insert("p1".into(), profile);
        let command = format!(
            "[IO.File]::WriteAllText('{}',[string]$env:PATHEXT); & '{}' complete {nonce} '{}'",
            p1_quote(&effective),
            p1_quote(&p1_fixture("probe")),
            p1_quote(&trace)
        );
        let (id, manager, rx) = p1_start(mode, shell, temp.path(), command, 15, false);
        let (cap, terminal) = p1_finish(&id, &dir, manager, rx);
        if mode == "profile-conflict" {
            p1_prestart(&cap, &terminal);
            assert!(!init_value.exists() && !effective.exists() && !trace.exists());
        } else {
            let initial = if mode == "profile-override" {
                ".eXe;.CUSTOM;.CPL"
            } else {
                ".COM;.EXE;.BAT;.CMD;.CPL"
            };
            assert_eq!(std::fs::read_to_string(&init_value).unwrap(), initial);
            if mode == "profile-invalid" {
                p1_prestart(&cap, &terminal);
                assert!(!effective.exists() && !trace.exists());
            } else {
                p1_confirmed(&cap, 15);
                assert_eq!(terminal.status, "failed");
                assert_eq!(terminal.exit_code, Some(37));
                assert_eq!(
                    terminal.command_execution_state,
                    Some(ShellCommandExecutionState::Completed)
                );
                assert_eq!(
                    std::fs::read_to_string(&effective).unwrap(),
                    ".eXe;.CUSTOM;.CPL"
                );
                p1_frames(&cap, &nonce, true);
                let trace_text = std::fs::read_to_string(&trace).unwrap();
                for stream in ["stdout", "stderr"] {
                    assert!(trace_text.lines().any(|line| line
                        .contains(&format!("\thandle\t{stream}\tvalid=true"))
                        && line.contains("\ttype=3\t")
                        && line.contains("\tpipe_ok=1\t")));
                    assert!(trace_text.lines().any(|line| line.contains(&format!(
                        "\tnative_end\t{stream}\tok=1\twritten=51\trequested=51\terror=0"
                    ))));
                }
            }
        }
    }
}

fn p1_native_control(mode: &str) {
    let dir = p1_dir(mode);
    let temp = tempfile::tempdir().unwrap();
    let nonce = p1_nonce();
    let ready = dir.join("native-ready.tsv");
    let go = dir.join("native-go");
    let timeout = if mode == "native-timeout" { 5 } else { 15 };
    // The fixture is the configured shell executable: its process is the
    // actual directly owned Worker child, not an inferred descendant PID.
    let mut shell = p1_shell(true);
    shell.program = p1_fixture("native").to_string_lossy().into_owned();
    shell.dialect = Some(ShellDialect::Posix);
    shell.args = vec!["--native-pipe".into()];
    shell.env.insert(
        "P1_NATIVE_READY".into(),
        ready.to_string_lossy().into_owned(),
    );
    shell
        .env
        .insert("P1_NATIVE_GO".into(), go.to_string_lossy().into_owned());
    let (id, manager, rx) = p1_start(mode, shell, temp.path(), nonce.clone(), timeout, false);
    let start = Instant::now();
    let handshake = loop {
        if let Ok(value) = std::fs::read_to_string(&ready) {
            if value.ends_with('\n') {
                break value;
            }
        }
        assert!(
            start.elapsed() < Duration::from_secs(4),
            "fixture handshake absent"
        );
        std::thread::sleep(Duration::from_millis(1));
    };
    let fields: Vec<_> = handshake.trim().split('\t').collect();
    assert_eq!(fields.len(), 4);
    let pid: u32 = fields[0].parse().unwrap();
    assert_eq!(fields[1], nonce);
    let tids = [fields[2].parse().unwrap(), fields[3].parse().unwrap()];
    let child = {
        let jobs = lock_unpoison(&manager.jobs);
        jobs.get(&id)
            .unwrap()
            .child
            .clone()
            .expect("direct managed child")
    };
    {
        let mut owned = lock_unpoison(&child);
        assert_eq!(owned.id(), pid);
        assert!(owned.try_wait().unwrap().is_none());
    }
    // Hold the ManagedChild identity through handle acquisition and checks.
    p1_observer::attach_native(&id, pid, tids).unwrap();
    assert_eq!(
        p1_observer::sample_native(&id, "idle", true).unwrap(),
        [false, false]
    );
    drop(child);
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&go)
        .unwrap();
    file.write_all(nonce.as_bytes()).unwrap();
    file.flush().unwrap();
    drop(file);
    loop {
        if p1_observer::sample_native(&id, "armed-before", false).unwrap() == [true, true] {
            break;
        }
        assert!(
            start.elapsed() < Duration::from_secs(4),
            "both native writers not pending"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    p1_observer::grant_native_progress(&id);
    loop {
        if p1_observer::native_progress_received(&id)
            .iter()
            .all(Option::is_some)
        {
            break;
        }
        assert!(
            start.elapsed() < Duration::from_secs(4),
            "both streams must advance within the pending window"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(
        p1_observer::sample_native(&id, "progress-after", true).unwrap(),
        [true, true]
    );
    if mode == "native-stop" {
        manager.stop(&id).unwrap();
    }
    let (cap, terminal) = p1_finish(&id, &dir, manager, rx);
    let native = cap.native_io.as_ref().expect("native observation missing");
    let evidence = format!("pid={} tids={:?}\nstart_before={} start_after={} budget_secs={}\nstop_before={:?} stop_after={:?}\nerror={:?}\nthreads_signaled={}\nprogress_grant={:?}\nprogress_received={:?}\n{:?}\n",
        native.pid, native.tids, cap.start_before, cap.start_after, cap.budget_secs, cap.stop_before, cap.stop_after,
        cap.native_error, native.threads_signaled(), native.progress_grant, native.progress_received, native.samples);
    std::fs::write(dir.join("native-io.txt"), &evidence).unwrap();
    println!("{evidence}");
    p1_confirmed(&cap, timeout);
    assert!(cap.native_error.is_none());
    assert_eq!(native.pid, pid);
    assert_eq!(native.tids, tids);
    assert!(native.threads_signaled());
    assert_eq!(cap.native.map(|n| n.0), Some(pid));
    for (stream, data, fill) in [("stdout", &cap.stdout, 'x'), ("stderr", &cap.stderr, 'y')] {
        let mut expected = String::new();
        for seq in 0..=128 {
            let tag = format!("P1:{nonce}:{stream}:{seq:04}:");
            expected.push_str(&tag);
            expected.push_str(&fill.to_string().repeat(8191 - tag.len()));
            expected.push('\n');
        }
        // Interrupted writes need not finish. Every received byte must be
        // the correct prefix, including at least frame 1 of the pending write.
        assert!(
            data.len() >= 16384 && expected.starts_with(data),
            "{stream}: invalid or insufficient ordered data"
        );
    }
    let sample = |label| {
        native
            .samples
            .iter()
            .find(|s| s.label == label)
            .expect("required sample absent")
    };
    assert_eq!(sample("idle").pending, [false, false]);
    let before = sample("armed-before");
    assert_eq!(before.pending, [true, true]);
    let grant = native.progress_grant.unwrap();
    let progress = sample("progress-after");
    assert_eq!(progress.pending, [true, true]);
    assert!(before.after <= grant);
    for received in native.progress_received {
        let tick = received.expect("missing actual Worker receipt");
        assert!(grant <= tick && tick <= progress.before);
    }
    if mode == "native-stop" {
        let pre = sample("stop-before");
        let post = sample("stop-after");
        assert_eq!(pre.pending, [true, true]);
        assert_eq!(post.pending, [true, true]);
        assert!(progress.after <= pre.before);
        assert!(pre.after <= cap.stop_before.unwrap());
        assert!(post.before >= cap.stop_after.unwrap());
        assert_eq!(terminal.status, "stopped");
        assert_eq!(
            terminal.command_execution_state,
            Some(ShellCommandExecutionState::Completed)
        );
    } else {
        let deadline_lo = cap.start_before + timeout as i64 * p1_observer::frequency();
        let deadline_hi = cap.start_after + timeout as i64 * p1_observer::frequency();
        let post = sample("timeout-after");
        assert!(progress.after <= deadline_lo);
        assert!(post.before >= deadline_hi);
        assert_eq!(post.pending, [true, true]);
        assert!(cap.stop_before.is_none() && cap.stop_after.is_none());
        assert_eq!(terminal.status, "timeout");
        assert_eq!(
            terminal.command_execution_state,
            Some(ShellCommandExecutionState::TimedOut)
        );
    }
    println!("NATIVE_IO_OVERLAP=PASS (controlled backpressure; direct owned Worker child)");
    println!("DUAL_STREAM_PROGRESS_IN_PENDING_WINDOW=PASS");
}
#[test]
#[ignore = "requires pinned, owned native Worker guard"]
fn p1_guarded_native_stop() {
    p1_native_control("native-stop");
}
#[test]
#[ignore = "requires pinned, owned native Worker guard"]
fn p1_guarded_native_timeout() {
    p1_native_control("native-timeout");
}

fn p1_stream_case(mode: &str) {
    let dir = p1_dir(mode);
    let temp = tempfile::tempdir().unwrap();
    let nonce = p1_nonce();
    let trace = dir.join("producer.tsv");
    let fixture_mode = if mode == "complete" {
        "complete"
    } else {
        "active"
    };
    let timeout = if mode == "timeout" { 5 } else { 15 };
    let command = format!(
        "& '{}' {fixture_mode} {nonce} '{}'",
        p1_quote(&p1_fixture("dual")),
        p1_quote(&trace)
    );
    if mode == "complete" {
        assert!(std::env::var_os("PATHEXT").is_none());
    }
    let (id, manager, rx) = p1_start(mode, p1_shell(false), temp.path(), command, timeout, false);
    if mode == "stop" {
        assert!(wait_until(Duration::from_secs(5), || {
            std::fs::read_to_string(&trace).is_ok_and(|t| {
                t.contains("\tstdout\t0\twrite_end")
                    && t.contains("\tstderr\t0\twrite_end")
                    && !t.contains("natural_end")
            })
        }));
        manager.stop(&id).unwrap();
    }
    let (cap, terminal) = p1_finish(&id, &dir, manager, rx);
    p1_confirmed(&cap, timeout);
    if mode == "complete" {
        assert_eq!(terminal.status, "completed");
        assert_eq!(terminal.exit_code, Some(0));
        assert_eq!(
            terminal.command_execution_state,
            Some(ShellCommandExecutionState::Completed)
        );
        p1_frames(&cap, &nonce, false);
    } else {
        assert_eq!(
            terminal.status,
            if mode == "stop" { "stopped" } else { "timeout" }
        );
        assert_eq!(
            terminal.command_execution_state,
            Some(if mode == "stop" {
                ShellCommandExecutionState::Completed
            } else {
                ShellCommandExecutionState::TimedOut
            })
        );
        let text = std::fs::read_to_string(&trace).unwrap();
        assert!(text.contains("\tstdout\t0\twrite_end") && text.contains("\tstderr\t0\twrite_end"));
        assert!(!text.contains("natural_end"));
        assert!(cap.stdout.contains(&format!("R6:{nonce}:stdout:0000:")));
        assert!(cap.stderr.contains(&format!("R6:{nonce}:stderr:0000:")));
        // This is a real lifecycle regression, not a claim of independent
        // kernel-I/O overlap. That historical gate remains separately open.
        println!("KERNEL_IO_OVERLAP=NOT_PROVEN");
    }
}
#[test]
#[ignore = "requires a pinned, owned Windows Worker fixture guard"]
fn p1_guarded_complete() {
    p1_stream_case("complete");
}
#[test]
#[ignore = "requires a pinned, owned Windows Worker fixture guard"]
fn p1_guarded_stop() {
    p1_stream_case("stop");
}
#[test]
#[ignore = "requires a pinned, owned Windows Worker fixture guard"]
fn p1_guarded_timeout() {
    p1_stream_case("timeout");
}

#[test]
#[ignore = "requires a pinned, owned Windows Worker fixture guard"]
fn p1_guarded_unconfirmed() {
    let dir = p1_dir("unconfirmed");
    let temp = tempfile::tempdir().unwrap();
    let bin = temp.path().join("bin");
    std::fs::create_dir(&bin).unwrap();
    let fixture = p1_fixture("validation");
    let fake_cargo = bin.join("cargo.exe");
    std::fs::copy(&fixture, &fake_cargo).unwrap();
    assert_eq!(
        std::fs::read(&fake_cargo).unwrap(),
        std::fs::read(&fixture).unwrap()
    );
    let mut shell = p1_shell(false);
    shell.path_prepend.push(bin);
    let resolved = crate::webcodex_runner::shell::configured_validation_job_command(
        &shell,
        None,
        "cargo",
        &["check".to_owned(), "--all-targets".to_owned()],
        temp.path(),
    )
    .unwrap();
    assert_eq!(
        std::fs::canonicalize(resolved.get_program()).unwrap(),
        std::fs::canonicalize(&fake_cargo).unwrap()
    );
    let steps = vec![
        ShellJobValidationStep {
            name: "check".into(),
            program: "cargo".into(),
            args: vec!["check".into(), "--all-targets".into()],
            env: Vec::new(),
        },
        ShellJobValidationStep {
            name: "test".into(),
            program: "cargo".into(),
            args: vec!["test".into()],
            env: Vec::new(),
        },
    ];
    let id = "p1-guarded-unconfirmed";
    p1_observer::arm(id, true);
    let (sink, rx) = structured_test_sink("structured-agent", "structured-instance");
    let manager = JobManager::new(1);
    manager.enqueue(sink, PendingJobStart::from_wire(1,
        RunnerPolicy { allow_cwd_anywhere: true, ..RunnerPolicy::default() },
        shell, SshConfig::default(), temp.path().join("project-registry"),
        serde_json::from_value(json!({
            "request_id": "request-p1-unconfirmed", "client_id": "structured-agent", "kind": "start_validation_job",
            "job_id": id, "cwd": temp.path(), "command": serde_json::to_string(&steps).unwrap(),
            "timeout_secs": 15, "requested_by": "test", "created_at": chrono::Utc::now().timestamp(),
            "job_context": test_job_context(temp.path(), vec!["check".into(), "test".into()]),
        })).unwrap()));
    let (cap, terminal) = p1_finish(id, &dir, manager, rx);
    p1_confirmed(&cap, 15);
    assert!(temp.path().join("r6-first-step").exists());
    assert!(!temp.path().join("r6-next-step").exists());
    assert_eq!(terminal.status, "failed");
    assert_eq!(
        terminal.error.as_deref(),
        Some(VALIDATION_STEP_WAIT_FAILED_CODE)
    );
    assert_eq!(terminal.exit_code, None);
    assert!(terminal
        .validation_progress
        .as_ref()
        .unwrap()
        .failed_step
        .is_none());
    println!("INJECTION=reader outcome after confirmed real cleanup; not actual OS failure");
}
