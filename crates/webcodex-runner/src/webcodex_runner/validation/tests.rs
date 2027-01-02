use super::*;
use std::fs;
use std::path::PathBuf;
use webcodex_core::validation_bridge::{
    failure_kinds, value_contains_absolute_path_leak, ValidationBridgeRequest,
    MAX_BRIDGE_DIAGNOSTICS, MAX_VALIDATION_STDERR_CAPTURE_BYTES,
    MAX_VALIDATION_STDERR_SUMMARY_CHARS, MAX_VALIDATION_STDOUT_BYTES,
    VALIDATION_BRIDGE_PROTOCOL_VERSION,
};

fn typecheck_request(project_id: &str) -> ValidationBridgeRequest {
    ValidationBridgeRequest {
        protocol_version: VALIDATION_BRIDGE_PROTOCOL_VERSION,
        adapter_id: "pyright".into(),
        language: "python".into(),
        validation_kind: "typecheck".into(),
        project_id: project_id.into(),
        cwd: None,
        targets: vec![],
        timeout_secs: 30,
        capture_verification_snapshot: None,
        ignored_policy: None,
    }
}

/// Spec for a fake `pyright` program. Payloads are written to sidecar files
/// and emitted by the platform fixture, so tests never shell-escape JSON,
/// quotes, `%`, or Unicode into a script body.
struct FakePyrightSpec {
    stdout: String,
    stderr: String,
    exit_code: i32,
    delay_ms: u64,
    mutate_file: Option<(PathBuf, Vec<u8>)>,
}

impl FakePyrightSpec {
    fn new(stdout: impl Into<String>, exit_code: i32) -> Self {
        Self {
            stdout: stdout.into(),
            stderr: String::new(),
            exit_code,
            delay_ms: 0,
            mutate_file: None,
        }
    }

    fn with_stderr(mut self, stderr: impl Into<String>) -> Self {
        self.stderr = stderr.into();
        self
    }

    fn with_delay(mut self, delay_ms: u64) -> Self {
        self.delay_ms = delay_ms;
        self
    }

    fn with_mutation(mut self, target: &std::path::Path, bytes: &[u8]) -> Self {
        self.mutate_file = Some((target.to_path_buf(), bytes.to_vec()));
        self
    }
}

#[cfg(unix)]
fn shell_single_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

/// Write a platform-native fake `pyright` executable into `bin_dir`:
///
/// - Unix: a `pyright` shell script that cats the payload files.
/// - Windows: a `pyright.cmd` batch script that `type`s the payload files
///   under `chcp 65001` (UTF-8). Batch is the real npm-style layout for
///   pyright on Windows and is resolved through the PATHEXT rules; no sh,
///   Git Bash or WSL is involved.
///
/// Returns the resolved fixture path.
fn write_fake_pyright(bin_dir: &std::path::Path, spec: &FakePyrightSpec) -> PathBuf {
    fs::create_dir_all(bin_dir).unwrap();
    fs::write(bin_dir.join("pyright.stdout"), &spec.stdout).unwrap();
    if !spec.stderr.is_empty() {
        fs::write(bin_dir.join("pyright.stderr"), &spec.stderr).unwrap();
    }
    if let Some((_, bytes)) = &spec.mutate_file {
        fs::write(bin_dir.join("pyright.mutation"), bytes).unwrap();
    }
    #[cfg(unix)]
    {
        let mut script = String::from("#!/bin/sh\n");
        if spec.delay_ms > 0 {
            script.push_str(&format!("sleep {}\n", spec.delay_ms.div_ceil(1000)));
        }
        if let Some((target, _)) = &spec.mutate_file {
            script.push_str(&format!(
                "cat \"$(dirname \"$0\")/pyright.mutation\" >> {}\n",
                shell_single_quote(&target.to_string_lossy())
            ));
        }
        script.push_str("cat \"$(dirname \"$0\")/pyright.stdout\"\n");
        if !spec.stderr.is_empty() {
            script.push_str("cat \"$(dirname \"$0\")/pyright.stderr\" >&2\n");
        }
        script.push_str(&format!("exit {}\n", spec.exit_code));
        let path = bin_dir.join("pyright");
        // Do not open an executable for writing in the multi-threaded test
        // process: an unrelated concurrent fork can inherit that descriptor
        // until exec, causing ETXTBSY after our own descriptor has closed.
        // A dedicated writer owns the descriptor, closes it, then publishes a
        // new inode. Completion also leaves no writer child behind.
        use std::process::{Command, Stdio};
        let unpublished = bin_dir.join(".pyright-unpublished");
        let result = Command::new("/bin/sh")
            .arg("-c")
            .arg(
                "umask 077; printf '%s' \"$3\" > \"$1\" && chmod 755 \"$1\" && mv -f \"$1\" \"$2\"",
            )
            .arg("pyright-fixture-writer")
            .arg(&unpublished)
            .arg(&path)
            .arg(&script)
            .stdin(Stdio::null())
            .output()
            .expect("start isolated pyright fixture writer");
        assert!(
            result.status.success(),
            "fixture writer failed: {:?}",
            result.status
        );
        assert!(!unpublished.exists());
        path
    }
    #[cfg(windows)]
    {
        // `type` reads the payload files with the current code page; chcp
        // 65001 makes the bytes pass through as UTF-8. Delay uses ping (the
        // classic batch sleep; `timeout.exe` needs stdin in pipelines).
        let mut script = String::from("@echo off\r\nchcp 65001 >nul\r\n");
        if spec.delay_ms > 0 {
            let seconds = spec.delay_ms.div_ceil(1000);
            script.push_str(&format!("ping -n {} 127.0.0.1 >nul\r\n", seconds + 1));
        }
        if let Some((target, _)) = &spec.mutate_file {
            let escaped = target.to_string_lossy().replace('%', "%%");
            script.push_str(&format!(
                "type \"%~dp0pyright.mutation\" >> \"{escaped}\"\r\n"
            ));
        }
        script.push_str("type \"%~dp0pyright.stdout\"\r\n");
        if !spec.stderr.is_empty() {
            script.push_str("type \"%~dp0pyright.stderr\" 1>&2\r\n");
        }
        script.push_str(&format!("exit /b {}\r\n", spec.exit_code));
        let path = bin_dir.join("pyright.cmd");
        fs::write(&path, script).unwrap();
        path
    }
}

#[cfg(target_os = "linux")]
#[test]
fn pyright_fixture_publication_does_not_reuse_a_writer_held_inode() {
    use std::os::unix::fs::MetadataExt;
    use std::process::{Command, Stdio};
    let bin = crate::tests::executable_tempdir();
    let path = write_fake_pyright(bin.path(), &FakePyrightSpec::new("old", 1));
    // Model an open-file description inherited by an unrelated concurrent
    // child. Keeping it open must not make the newly published fixture ETXTBSY.
    let writer = fs::OpenOptions::new().write(true).open(&path).unwrap();
    let published = write_fake_pyright(bin.path(), &FakePyrightSpec::new("new", 0));
    assert_ne!(
        writer.metadata().unwrap().ino(),
        fs::metadata(&published).unwrap().ino(),
        "publication must not reuse a writable/inherited executable inode"
    );
    let output = Command::new(&published)
        .stdin(Stdio::null())
        .output()
        .expect("published fixture must be executable while the old writer is alive");
    assert!(output.status.success());
    assert_eq!(output.stdout, b"new");
    drop(writer);
}

fn with_path<T>(bin_dir: &std::path::Path, f: impl FnOnce(Option<std::path::PathBuf>) -> T) -> T {
    with_path_mode(bin_dir, true, f)
}

/// Pass an explicit fixture executable into the same adapter implementation.
/// No PATH or override variable is changed. `available = false` supplies None;
/// environment lookup and executable validation have their own focused tests.
fn with_path_mode<T>(
    bin_dir: &std::path::Path,
    available: bool,
    f: impl FnOnce(Option<std::path::PathBuf>) -> T,
) -> T {
    let program = if available {
        #[cfg(unix)]
        {
            bin_dir.join("pyright")
        }
        #[cfg(windows)]
        {
            let exe = bin_dir.join("pyright.exe");
            if exe.is_file() {
                exe
            } else {
                bin_dir.join("pyright.cmd")
            }
        }
    } else {
        bin_dir.join("webcodex-missing-pyright")
    };
    f(available.then_some(program))
}

#[test]
fn registry_exposes_pyright_only_for_now() {
    assert_eq!(registered_adapter_ids(), vec!["pyright"]);
    let meta = adapter_metadata("pyright").unwrap();
    assert_eq!(meta.language, "python");
    assert_eq!(meta.validation_kind, "typecheck");
}

#[test]
fn unknown_adapter_is_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    let mut req = typecheck_request("demo");
    req.adapter_id = "does-not-exist".into();
    let err = execute_validation_at_root(tmp.path(), &req, 120).unwrap_err();
    assert!(!err.success);
    assert_eq!(
        err.error.as_ref().unwrap().code,
        failure_kinds::ADAPTER_NOT_FOUND
    );
}

#[test]
fn language_mismatch_is_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    let mut req = typecheck_request("demo");
    req.language = "typescript".into();
    let err = execute_validation_at_root(tmp.path(), &req, 120).unwrap_err();
    assert_eq!(
        err.error.as_ref().unwrap().code,
        failure_kinds::LANGUAGE_ADAPTER_MISMATCH
    );
}

#[test]
fn absolute_cwd_is_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    let mut req = typecheck_request("demo");
    req.cwd = Some("/etc".into());
    let err = execute_validation_at_root(tmp.path(), &req, 120).unwrap_err();
    assert_eq!(
        err.error.as_ref().unwrap().code,
        failure_kinds::INVALID_ARGUMENTS
    );
}

#[test]
fn path_traversal_target_is_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    let mut req = typecheck_request("demo");
    req.targets = vec!["../secret.py".into()];
    let err = execute_validation_at_root(tmp.path(), &req, 120).unwrap_err();
    assert_eq!(
        err.error.as_ref().unwrap().code,
        failure_kinds::INVALID_ARGUMENTS
    );
}

#[test]
fn end_to_end_fake_pyright_success_and_diagnostics() {
    let project = tempfile::tempdir().unwrap();
    let root = project.path();
    fs::create_dir_all(root.join("src")).unwrap();
    let file = root.join("src/app.py");
    fs::write(&file, "x: int = 'nope'\n").unwrap();
    let abs = fs::canonicalize(&file).unwrap();
    let abs_json = abs.to_string_lossy().replace('\\', "\\\\");

    let bin = crate::tests::executable_tempdir();
    let stdout = format!(
        r#"{{
  "version": "1.1.382",
  "generalDiagnostics": [
    {{
      "file": "{abs_json}",
      "severity": "error",
      "message": "Type mismatch",
      "rule": "reportAssignmentType",
      "range": {{
        "start": {{ "line": 0, "character": 0 }},
        "end": {{ "line": 0, "character": 1 }}
      }}
    }}
  ],
  "summary": {{
    "filesAnalyzed": 1,
    "errorCount": 1,
    "warningCount": 0,
    "informationCount": 0,
    "timeInSec": 0.01
  }}
}}"#
    );
    write_fake_pyright(bin.path(), &FakePyrightSpec::new(stdout, 1));

    let response = with_path(bin.path(), |program| {
        execute_validation_at_root_with_program(root, &typecheck_request("demo"), 120, program)
            .unwrap()
    });

    assert!(response.command_started);
    assert!(!response.success);
    assert_eq!(
        response.failure_kind.as_deref(),
        Some(failure_kinds::COMPILE_ERROR)
    );
    assert_eq!(response.adapter_id, "pyright");
    assert_eq!(response.language, "python");
    assert_eq!(response.validation_kind, "typecheck");
    let diags = response.diagnostics.as_ref().unwrap();
    assert_eq!(diags.diagnostics.len(), 1);
    assert_eq!(diags.diagnostics[0].file.as_deref(), Some("src/app.py"));
    assert_eq!(diags.diagnostics[0].line, Some(1));
    assert_eq!(diags.diagnostics[0].column, Some(1));
    assert_eq!(diags.diagnostics[0].severity, "error");
    assert_eq!(diags.summary_error_count, Some(1));

    let encoded = serde_json::to_value(&response).unwrap();
    assert!(
        !value_contains_absolute_path_leak(&encoded),
        "response leaked absolute path: {encoded}"
    );
    let raw = serde_json::to_string(&response).unwrap();
    assert!(!raw.contains("generalDiagnostics"));
    assert!(!raw.contains(abs.to_str().unwrap()));
    // Project files unchanged.
    assert_eq!(fs::read_to_string(&file).unwrap(), "x: int = 'nope'\n");
}

#[test]
fn end_to_end_exit_zero_no_diagnostics_is_success() {
    let project = tempfile::tempdir().unwrap();
    let root = project.path();
    fs::write(root.join("ok.py"), "x = 1\n").unwrap();
    let bin = crate::tests::executable_tempdir();
    let stdout = r#"{
  "version": "1.1.382",
  "generalDiagnostics": [],
  "summary": {
    "filesAnalyzed": 1,
    "errorCount": 0,
    "warningCount": 0,
    "informationCount": 0,
    "timeInSec": 0.01
  }
}
"#;
    write_fake_pyright(bin.path(), &FakePyrightSpec::new(stdout, 0));
    let response = with_path(bin.path(), |program| {
        execute_validation_at_root_with_program(root, &typecheck_request("demo"), 120, program)
            .unwrap()
    });
    assert!(response.success);
    assert!(response.command_started);
    assert!(response.failure_kind.is_none());
    assert_eq!(
        response.diagnostics.as_ref().unwrap().summary_error_count,
        Some(0)
    );
}

#[test]
fn fake_pyright_missing_reports_tool_unavailable() {
    let project = tempfile::tempdir().unwrap();
    let empty_bin = tempfile::tempdir().unwrap();
    // Point directly at a guaranteed-missing pyright; process PATH stays untouched.
    let response = with_path_mode(empty_bin.path(), false, |program| {
        execute_validation_at_root_with_program(
            project.path(),
            &typecheck_request("demo"),
            120,
            program,
        )
        .unwrap()
    });
    assert!(!response.command_started);
    assert!(!response.tool_available);
    assert_eq!(
        response.failure_kind.as_deref(),
        Some(failure_kinds::TOOL_UNAVAILABLE)
    );
}

#[test]
fn invalid_cwd_reports_available_tool_without_starting_command() {
    let project = tempfile::tempdir().unwrap();
    let bin = crate::tests::executable_tempdir();
    write_fake_pyright(bin.path(), &FakePyrightSpec::new("", 0));
    let mut request = typecheck_request("demo");
    request.cwd = Some("missing-directory".to_string());

    let response = with_path(bin.path(), |program| {
        execute_validation_at_root_with_program(project.path(), &request, 120, program).unwrap()
    });
    assert!(!response.success);
    assert!(!response.command_started);
    assert!(response.tool_available);
    assert_eq!(
        response.failure_kind.as_deref(),
        Some(failure_kinds::INVALID_ARGUMENTS)
    );
}

#[test]
fn spawn_failure_does_not_report_command_started() {
    let project = tempfile::tempdir().unwrap();
    let bin = crate::tests::executable_tempdir();
    // A file that resolves as a program but cannot be started. Executable text
    // without a shebang is not portable here: macOS Command::spawn may run it
    // through the platform shell. A shebang naming a definitely missing
    // interpreter instead produces a pre-start spawn failure on Unix. On
    // Windows, executing a corrupt PE can trigger an interactive compatibility
    // dialog, so use a real PE held with an exclusive share mode instead.
    #[cfg(unix)]
    {
        let path = bin.path().join("pyright");
        fs::write(
            &path,
            "#!/definitely/missing/webcodex-validation-interpreter\n",
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    }
    #[cfg(windows)]
    let _locked_executable = {
        use std::os::windows::fs::OpenOptionsExt;

        let path = bin.path().join("pyright.exe");
        fs::copy(std::env::current_exe().unwrap(), &path).unwrap();
        fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(path)
            .unwrap()
    };

    let response = with_path(bin.path(), |program| {
        execute_validation_at_root_with_program(
            project.path(),
            &typecheck_request("demo"),
            120,
            program,
        )
        .unwrap()
    });
    assert!(!response.success);
    assert!(!response.command_started);
    assert!(response.tool_available);
    assert_eq!(
        response.failure_kind.as_deref(),
        Some(failure_kinds::SPAWN_FAILED)
    );
    assert!(!serde_json::to_string(&response)
        .unwrap()
        .contains(bin.path().to_string_lossy().as_ref()));
}

#[test]
fn timeout_reports_started_and_available_tool() {
    let project = tempfile::tempdir().unwrap();
    let bin = crate::tests::executable_tempdir();
    // Long enough to outlive the 1s request timeout on either platform.
    write_fake_pyright(bin.path(), &FakePyrightSpec::new("", 0).with_delay(120_000));
    let mut request = typecheck_request("demo");
    request.timeout_secs = 1;

    let response = with_path(bin.path(), |program| {
        execute_validation_at_root_with_program(project.path(), &request, 120, program).unwrap()
    });
    assert!(!response.success);
    assert!(response.command_started);
    assert!(response.tool_available);
    assert_eq!(
        response.failure_kind.as_deref(),
        Some(failure_kinds::TIMEOUT)
    );
}

#[test]
fn oversized_stdout_is_not_parsed() {
    let project = tempfile::tempdir().unwrap();
    let root = project.path();
    let bin = crate::tests::executable_tempdir();
    let over = MAX_VALIDATION_STDOUT_BYTES + 8192;
    // Payload past the hard capture cap; emitted byte-for-byte by the
    // platform fixture (no shell loop needed).
    let payload = "a".repeat(over);
    write_fake_pyright(bin.path(), &FakePyrightSpec::new(payload, 0));
    let response = with_path(bin.path(), |program| {
        execute_validation_at_root_with_program(root, &typecheck_request("demo"), 30, program)
            .unwrap()
    });
    assert!(response.command_started, "{response:?}");
    assert!(
        response.stdout_capped,
        "expected stdout cap; got failure_kind={:?} message={:?} bytes={}",
        response.failure_kind, response.message, response.stdout_bytes
    );
    assert_eq!(
        response.failure_kind.as_deref(),
        Some(failure_kinds::OUTPUT_TOO_LARGE)
    );
    assert!(response.diagnostics.is_none());
}

#[test]
fn oversized_stderr_is_capped_while_stdout_json_remains_parseable() {
    let project = tempfile::tempdir().unwrap();
    let bin = crate::tests::executable_tempdir();
    let over = MAX_VALIDATION_STDERR_CAPTURE_BYTES + 8192;
    let spec = FakePyrightSpec::new(
        r#"{
  "generalDiagnostics": [],
  "summary": { "errorCount": 0, "warningCount": 0, "informationCount": 0 }
}
"#,
        0,
    )
    .with_stderr(format!(
        "{}TAIL_MARKER_MUST_NOT_CROSS_BRIDGE",
        "e".repeat(over)
    ));
    write_fake_pyright(bin.path(), &spec);

    let response = with_path(bin.path(), |program| {
        execute_validation_at_root_with_program(
            project.path(),
            &typecheck_request("demo"),
            120,
            program,
        )
        .unwrap()
    });

    assert!(response.success, "{response:?}");
    assert!(response.stderr_capped);
    let stderr = response.stderr_summary.as_deref().unwrap();
    assert!(stderr.chars().count() <= MAX_VALIDATION_STDERR_SUMMARY_CHARS);
    assert!(!stderr.contains("TAIL_MARKER_MUST_NOT_CROSS_BRIDGE"));
    assert!(!response.stdout_capped);
    assert_eq!(
        response.diagnostics.as_ref().unwrap().summary_error_count,
        Some(0)
    );
}

#[test]
fn malformed_json_is_structured_failure() {
    let project = tempfile::tempdir().unwrap();
    let root = project.path();
    let bin = crate::tests::executable_tempdir();
    write_fake_pyright(bin.path(), &FakePyrightSpec::new("not-json\n", 1));
    let response = with_path(bin.path(), |program| {
        execute_validation_at_root_with_program(root, &typecheck_request("demo"), 120, program)
            .unwrap()
    });
    assert!(response.command_started);
    assert_eq!(
        response.failure_kind.as_deref(),
        Some(failure_kinds::MALFORMED_OUTPUT)
    );
    assert!(!response.success);
}

#[test]
fn bridge_response_free_text_is_sanitized_before_serialization() {
    let project = tempfile::tempdir().unwrap();
    let root = project.path();
    let file = root.join("app.py");
    fs::write(&file, "x = 1\n").unwrap();
    let abs = fs::canonicalize(&file).unwrap();
    let abs_json = abs.to_string_lossy().replace('\\', "\\\\");
    let injected = [
        "/root/git/private-drop/src/app.py",
        "/etc/passwd",
        "/tmp/private-file",
        r"C:\Users\alice\project\app.py",
        "D:/work/project/app.py",
        r"\\server\share\secret.py",
    ];
    let bin = crate::tests::executable_tempdir();
    let stdout = format!(
        r#"{{
  "generalDiagnostics": [{{
    "file": "{abs_json}",
    "severity": "warning",
    "message": "normal error mentions /tmp/private-file and D:/work/project/app.py",
    "range": {{
      "start": {{ "line": 0, "character": 0 }},
      "end": {{ "line": 0, "character": 1 }}
    }}
  }}],
  "summary": {{ "errorCount": 0, "warningCount": 1, "informationCount": 0 }}
}}"#
    );
    let stderr = r"stderr /root/git/private-drop/src/app.py /etc/passwd C:\Users\alice\project\app.py \\server\share\secret.py";
    let spec = FakePyrightSpec::new(stdout, 0).with_stderr(stderr);
    write_fake_pyright(bin.path(), &spec);

    let response = with_path(bin.path(), |program| {
        execute_validation_at_root_with_program(root, &typecheck_request("demo"), 120, program)
            .unwrap()
    });
    let stderr = response.stderr_summary.as_deref().unwrap();
    assert!(stderr.contains("stderr"));
    let diagnostic_message = &response.diagnostics.as_ref().unwrap().diagnostics[0].message;
    assert!(diagnostic_message.contains("normal error mentions"));
    let envelope = ValidationBridgeResultEnvelope::ok(response.clone()).to_stdout_json();
    for path in injected {
        assert!(!stderr.contains(path), "stderr leaked {path}: {stderr}");
        assert!(
            !diagnostic_message.contains(path),
            "diagnostic leaked {path}: {diagnostic_message}"
        );
        assert!(
            !envelope.contains(path),
            "envelope leaked {path}: {envelope}"
        );
    }
}

#[test]
fn malformed_json_containing_absolute_path_does_not_echo_it() {
    let project = tempfile::tempdir().unwrap();
    let bin = crate::tests::executable_tempdir();
    let injected = "/root/git/private-drop/private.py";
    write_fake_pyright(
        bin.path(),
        &FakePyrightSpec::new(format!("{{\"generalDiagnostics\":[\"{injected}"), 1),
    );
    let response = with_path(bin.path(), |program| {
        execute_validation_at_root_with_program(
            project.path(),
            &typecheck_request("demo"),
            120,
            program,
        )
        .unwrap()
    });
    assert_eq!(
        response.failure_kind.as_deref(),
        Some(failure_kinds::MALFORMED_OUTPUT)
    );
    assert!(!response
        .message
        .as_deref()
        .unwrap_or_default()
        .contains(injected));
    assert!(!serde_json::to_string(&response).unwrap().contains(injected));
}

#[test]
fn pyright_exit_code_and_diagnostics_status_matrix() {
    struct Case {
        name: &'static str,
        exit_code: i32,
        severity: Option<&'static str>,
        summary_errors: u64,
        success: bool,
        failure_kind: Option<&'static str>,
    }
    let cases = [
        Case {
            name: "exit_0_no_errors",
            exit_code: 0,
            severity: None,
            summary_errors: 0,
            success: true,
            failure_kind: None,
        },
        Case {
            name: "exit_0_errors",
            exit_code: 0,
            severity: Some("error"),
            summary_errors: 1,
            success: false,
            failure_kind: Some(failure_kinds::COMPILE_ERROR),
        },
        Case {
            name: "exit_1_errors",
            exit_code: 1,
            severity: Some("error"),
            summary_errors: 1,
            success: false,
            failure_kind: Some(failure_kinds::COMPILE_ERROR),
        },
        Case {
            name: "exit_1_no_errors",
            exit_code: 1,
            severity: None,
            summary_errors: 0,
            success: false,
            failure_kind: Some(failure_kinds::PROCESS_EXIT),
        },
        Case {
            name: "exit_2_no_errors",
            exit_code: 2,
            severity: None,
            summary_errors: 0,
            success: false,
            failure_kind: Some(failure_kinds::PROCESS_EXIT),
        },
        Case {
            name: "exit_1_warning_only",
            exit_code: 1,
            severity: Some("warning"),
            summary_errors: 0,
            success: false,
            failure_kind: Some(failure_kinds::PROCESS_EXIT),
        },
        Case {
            name: "exit_0_warning_only",
            exit_code: 0,
            severity: Some("warning"),
            summary_errors: 0,
            success: true,
            failure_kind: None,
        },
    ];

    for case in cases {
        let project = tempfile::tempdir().unwrap();
        let root = project.path();
        let file = root.join("app.py");
        fs::write(&file, "x = 1\n").unwrap();
        let diagnostics = case.severity.map_or_else(Vec::new, |severity| {
            vec![serde_json::json!({
                "file": fs::canonicalize(&file).unwrap(),
                "severity": severity,
                "message": "fixture diagnostic"
            })]
        });
        let json = serde_json::json!({
            "generalDiagnostics": diagnostics,
            "summary": {
                "errorCount": case.summary_errors,
                "warningCount": u64::from(case.severity == Some("warning")),
                "informationCount": 0
            }
        });
        let bin = crate::tests::executable_tempdir();
        write_fake_pyright(
            bin.path(),
            &FakePyrightSpec::new(json.to_string(), case.exit_code),
        );
        let response = with_path(bin.path(), |program| {
            execute_validation_at_root_with_program(root, &typecheck_request("demo"), 120, program)
                .unwrap()
        });
        assert_eq!(
            response.success, case.success,
            "{}: {response:?}",
            case.name
        );
        assert_eq!(
            response.failure_kind.as_deref(),
            case.failure_kind,
            "{}: {response:?}",
            case.name
        );
        assert!(response.command_started, "{}: {response:?}", case.name);
        assert!(response.tool_available, "{}: {response:?}", case.name);
    }
}

#[test]
fn missing_summary_counts_errors_before_diagnostic_truncation() {
    let project = tempfile::tempdir().unwrap();
    let root = project.path();
    let mut diagnostics = Vec::new();
    for index in 0..MAX_BRIDGE_DIAGNOSTICS {
        let file = root.join(format!("a{index:02}.py"));
        fs::write(&file, "x = 1\n").unwrap();
        diagnostics.push(serde_json::json!({
            "file": fs::canonicalize(file).unwrap(),
            "severity": "warning",
            "message": format!("warning {index}")
        }));
    }
    let error_file = root.join("z_error.py");
    fs::write(&error_file, "x: int = 'bad'\n").unwrap();
    diagnostics.push(serde_json::json!({
        "file": fs::canonicalize(error_file).unwrap(),
        "severity": "error",
        "message": "error outside returned diagnostic window"
    }));
    let json = serde_json::json!({ "generalDiagnostics": diagnostics });
    let bin = crate::tests::executable_tempdir();
    write_fake_pyright(bin.path(), &FakePyrightSpec::new(json.to_string(), 0));

    let response = with_path(bin.path(), |program| {
        execute_validation_at_root_with_program(root, &typecheck_request("demo"), 120, program)
            .unwrap()
    });
    assert!(!response.success, "{response:?}");
    assert_eq!(
        response.failure_kind.as_deref(),
        Some(failure_kinds::COMPILE_ERROR)
    );
    let parsed = response.diagnostics.as_ref().unwrap();
    assert!(parsed.diagnostics_truncated);
    assert_eq!(parsed.returned_diagnostic_count, MAX_BRIDGE_DIAGNOSTICS);
    assert!(parsed
        .diagnostics
        .iter()
        .all(|item| item.severity == "warning"));
    assert_eq!(parsed.summary_error_count, None);
}

#[test]
fn unicode_paths_and_messages_are_preserved_relative() {
    let project = tempfile::tempdir().unwrap();
    let root = project.path();
    fs::create_dir_all(root.join("源")).unwrap();
    let file = root.join("源/测试.py");
    fs::write(&file, "x = 1\n").unwrap();
    let abs = fs::canonicalize(&file).unwrap();
    let abs_json = abs.to_string_lossy().replace('\\', "\\\\");
    let bin = crate::tests::executable_tempdir();
    let stdout = format!(
        r#"{{
  "generalDiagnostics": [
    {{
      "file": "{abs_json}",
      "severity": "information",
      "message": "你好 world",
      "rule": "reportGeneralTypeIssues",
      "range": {{
        "start": {{ "line": 0, "character": 0 }},
        "end": {{ "line": 0, "character": 1 }}
      }}
    }}
  ],
  "summary": {{ "errorCount": 0, "warningCount": 0, "informationCount": 1 }}
}}"#
    );
    write_fake_pyright(bin.path(), &FakePyrightSpec::new(stdout, 0));
    let response = with_path(bin.path(), |program| {
        execute_validation_at_root_with_program(root, &typecheck_request("demo"), 120, program)
            .unwrap()
    });
    assert!(response.success); // information only → no errors
    let diag = &response.diagnostics.as_ref().unwrap().diagnostics[0];
    assert_eq!(diag.file.as_deref(), Some("源/测试.py"));
    assert_eq!(diag.message, "你好 world");
    assert_eq!(diag.severity, "information");
}

struct ValidationGitProject {
    _temp: tempfile::TempDir,
    root: PathBuf,
    empty_config: PathBuf,
}

fn validation_test_git_program() -> PathBuf {
    let executable = if cfg!(windows) { "git.exe" } else { "git" };
    let path = std::env::var_os("PATH").expect("PATH for git");
    for directory in std::env::split_paths(&path) {
        if directory.as_os_str().is_empty() || !directory.is_absolute() {
            continue;
        }
        let candidate = directory.join(executable);
        if candidate.is_file() {
            return candidate;
        }
    }
    panic!("git executable not available");
}

impl ValidationGitProject {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(temp.path()).unwrap();
        let root = base.join("project");
        let empty_config = temp.path().join("empty.gitconfig");
        fs::create_dir_all(&root).unwrap();
        fs::write(&empty_config, "").unwrap();
        let project = Self {
            _temp: temp,
            root,
            empty_config,
        };
        project.git_ok(&["init", "-q", "-b", "main"]);
        project.git_ok(&["config", "user.email", "validation@example.com"]);
        project.git_ok(&["config", "user.name", "Validation Tester"]);
        project.git_ok(&["config", "core.autocrlf", "false"]);
        project.git_ok(&["config", "commit.gpgsign", "false"]);
        fs::create_dir_all(project.root.join("src")).unwrap();
        fs::write(project.root.join("src/app.py"), "value = 1\n").unwrap();
        project.git_ok(&["add", "-A"]);
        project.git_ok(&["commit", "-q", "-m", "initial"]);
        project
    }

    fn git_ok(&self, args: &[&str]) {
        use std::process::{Command, Stdio};
        let mut command = Command::new(validation_test_git_program());
        command
            .args(args)
            .current_dir(&self.root)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command.env_clear();
        #[cfg(windows)]
        for name in ["SystemRoot", "PATH", "TEMP", "TMP"] {
            if let Some(value) = std::env::var_os(name) {
                command.env(name, value);
            }
        }
        #[cfg(not(windows))]
        for name in ["PATH", "HOME", "TMPDIR", "TEMP", "TMP"] {
            if let Some(value) = std::env::var_os(name) {
                command.env(name, value);
            }
        }
        command
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", &self.empty_config);
        let output = command.output().expect("run git");
        assert!(
            output.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

fn successful_pyright_json() -> &'static str {
    r#"{
  "generalDiagnostics": [],
  "summary": { "errorCount": 0, "warningCount": 0, "informationCount": 0 }
}"#
}

#[test]
fn validation_capture_snapshots_pre_post_and_detects_adapter_mutation() {
    use webcodex_core::control_plane::{VerificationIgnoredPolicy, VerificationSnapshotAlgorithm};
    use webcodex_core::runner_protocol::ExecutionSecurityContext;

    let project = ValidationGitProject::new();
    let bin = crate::tests::executable_tempdir();
    write_fake_pyright(
        bin.path(),
        &FakePyrightSpec::new(successful_pyright_json(), 0),
    );
    let mut request = typecheck_request("demo");
    request.capture_verification_snapshot = Some(true);
    request.ignored_policy = Some(VerificationIgnoredPolicy::ExcludeBuildCachesOnly);

    let response = with_path(bin.path(), |program| {
        execute_validation_at_root_with_program(&project.root, &request, 120, program).unwrap()
    });
    assert!(response.success, "{response:?}");
    let pre = response.pre_snapshot.clone().expect("pre snapshot");
    let post = response.post_snapshot.clone().expect("post snapshot");
    assert_eq!(pre.algorithm, VerificationSnapshotAlgorithm::WcVerifyTreeV1);
    assert_eq!(
        pre.ignored_policy,
        VerificationIgnoredPolicy::ExcludeBuildCachesOnly
    );
    assert!(pre.is_complete());
    assert!(post.is_complete());
    assert!(pre.same_complete_tree(&post));
    assert_eq!(pre.tree_snapshot_sha256, post.tree_snapshot_sha256);
    assert!(pre.entry_count >= 1);
    assert_eq!(response.diff_sha256, post.diff_sha256);
    assert!(response.diff_sha256.is_some());

    request.capture_verification_snapshot = None;
    let legacy = with_path(bin.path(), |program| {
        execute_validation_at_root_with_program(&project.root, &request, 120, program).unwrap()
    });
    assert!(legacy.success);
    assert!(legacy.pre_snapshot.is_none());
    assert!(legacy.post_snapshot.is_none());
    assert!(legacy.diff_sha256.is_none());

    request.capture_verification_snapshot = Some(false);
    let legacy_false = with_path(bin.path(), |program| {
        execute_validation_at_root_with_program(&project.root, &request, 120, program).unwrap()
    });
    assert!(legacy_false.success);
    assert!(legacy_false.pre_snapshot.is_none());
    assert!(legacy_false.post_snapshot.is_none());
    assert!(legacy_false.diff_sha256.is_none());

    let target = project.root.join("src/app.py");
    write_fake_pyright(
        bin.path(),
        &FakePyrightSpec::new(successful_pyright_json(), 0).with_mutation(&target, b"# mutated\n"),
    );
    request.capture_verification_snapshot = Some(true);
    let context = ExecutionSecurityContext {
        sandbox_override: None,
        egress_policy: None,
        secret_lease: None,
    };
    let policy = crate::webcodex_runner::config::RunnerPolicy::default();
    let mutated = with_path(bin.path(), |program| {
        execute_validation_at_root_with_program_and_context(
            &project.root,
            &request,
            120,
            program,
            &policy,
            Some(&context),
        )
        .unwrap()
    });
    assert!(mutated.success, "{mutated:?}");
    let pre = mutated.pre_snapshot.clone().expect("pre snapshot");
    let post = mutated.post_snapshot.clone().expect("post snapshot");
    assert_eq!(pre.head_sha, post.head_sha);
    assert_ne!(pre.tree_snapshot_sha256, post.tree_snapshot_sha256);
    assert!(!pre.same_complete_tree(&post));
    assert_ne!(pre.diff_sha256, post.diff_sha256);
    assert_eq!(mutated.diff_sha256, post.diff_sha256);
    assert_eq!(
        fs::read_to_string(&target).unwrap(),
        "value = 1\n# mutated\n"
    );
}

#[test]
fn validation_snapshot_incomplete_fails_closed_without_running_adapter() {
    let project = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(project.path()).unwrap();
    let bin = crate::tests::executable_tempdir();
    write_fake_pyright(
        bin.path(),
        &FakePyrightSpec::new(successful_pyright_json(), 0),
    );
    let mut request = typecheck_request("demo");
    request.capture_verification_snapshot = Some(true);
    let response = with_path(bin.path(), |program| {
        execute_validation_at_root_with_program(&root, &request, 120, program).unwrap()
    });
    assert!(!response.success);
    assert_eq!(
        response.failure_kind.as_deref(),
        Some(failure_kinds::SNAPSHOT_INCOMPLETE)
    );
    assert!(!response.command_started);
    assert!(response.pre_snapshot.is_none());
    assert!(response.post_snapshot.is_none());
    assert!(response.diff_sha256.is_none());
    let message = response.message.as_deref().unwrap_or_default();
    assert!(message.chars().count() <= 240);
    assert!(!message.contains(root.to_str().unwrap()));

    request.capture_verification_snapshot = None;
    let legacy = with_path(bin.path(), |program| {
        execute_validation_at_root_with_program(&root, &request, 120, program).unwrap()
    });
    assert!(legacy.success, "{legacy:?}");
}
