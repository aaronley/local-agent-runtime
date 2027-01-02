//! Phase 3 Wave 3 Runner-side Gate 4(c)-(e) / Gate 5(b)-(d) regression suite.
//!
//! These tests exercise the real Runner tree snapshot, hardened managed
//! worktree lifecycle, and streaming ACP permission waiter paths without
//! `#[ignore]` on Windows x64.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use webcodex_core::coding_agent::{
    CodingAgentRequest, CodingAgentResponsePayload, CodingAgentRunSnapshot, CodingAgentRunState,
    CodingAgentStartRequest,
};
use webcodex_core::control_plane::{
    VerificationIgnoredPolicy, VerificationSnapshotAlgorithm, VerificationSnapshotCompleteness,
    VerificationTreeSnapshot,
};
use webcodex_core::runner_operation::{RunnerProjectOperation, RunnerProjectOperationKind};
use webcodex_core::runner_protocol::RunnerEnvelope;
use webcodex_core::validation_source::ValidationFreshness;

use super::config::{AcpAgentConfig, AcpConfig, RunnerPolicy};
use super::projects::{
    handle_managed_worktree_lifecycle_operation, handle_prepare_managed_worktree_operation,
    project_root_fingerprint,
};
use super::validation::tree_snapshot::{
    capture_verification_tree_snapshot, capture_verification_tree_snapshot_with_limits,
    TreeSnapshotLimits, MAX_TREE_SNAPSHOT_BYTES, MAX_TREE_SNAPSHOT_FILES,
};
use super::CommandResult;

fn wave3_git_program() -> PathBuf {
    static GIT: OnceLock<PathBuf> = OnceLock::new();
    GIT.get_or_init(|| {
        let path = std::env::var_os("PATH").expect("PATH available");
        let name = if cfg!(windows) { "git.exe" } else { "git" };
        super::util::find_executable_in_path(name, path.as_os_str())
            .expect("git executable available")
    })
    .clone()
}

fn wave3_git_cli_path(path: &Path) -> String {
    let text = path.to_string_lossy();
    #[cfg(windows)]
    if let Some(stripped) = text.strip_prefix(r"\\?\") {
        return stripped.to_string();
    }
    text.into_owned()
}

fn wave3_apply_allowlisted_git_environment(command: &mut Command) {
    #[cfg(windows)]
    for name in ["SystemRoot", "PATH", "TEMP", "TMP"] {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    #[cfg(not(windows))]
    for name in ["PATH", "TMPDIR", "TEMP", "TMP", "HOME"] {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
}

fn wave3_git_output(cwd: &Path, global_config: &Path, args: &[&str]) -> std::process::Output {
    let mut command = Command::new(wave3_git_program());
    command
        .args(args)
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command.env_clear();
    wave3_apply_allowlisted_git_environment(&mut command);
    command.env("GIT_CONFIG_NOSYSTEM", "1");
    command.env("GIT_CONFIG_GLOBAL", wave3_git_cli_path(global_config));
    command.env("GIT_ATTR_NOSYSTEM", "1");
    command.env("GIT_TERMINAL_PROMPT", "0");
    command.output().expect("run git")
}

fn wave3_git_ok(cwd: &Path, global_config: &Path, args: &[&str]) -> String {
    let output = wave3_git_output(cwd, global_config, args);
    assert!(
        output.status.success(),
        "git {:?} failed in {}: {}\nstdout={}",
        args,
        cwd.display(),
        String::from_utf8_lossy(&output.stderr),
        String::from_utf8_lossy(&output.stdout)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

struct SnapshotRepo {
    _temp: tempfile::TempDir,
    root: PathBuf,
    source: PathBuf,
    empty_config: PathBuf,
}

impl SnapshotRepo {
    fn new() -> Self {
        let temp = tempfile::tempdir().expect("tempdir");
        let root = fs::canonicalize(temp.path()).expect("canonical temp root");
        let source = root.join("source");
        fs::create_dir_all(&source).expect("source dir");
        let empty_config = root.join("empty.gitconfig");
        fs::write(&empty_config, []).expect("empty gitconfig");
        let repo = Self {
            _temp: temp,
            root,
            source,
            empty_config,
        };
        repo.git_ok(&["init", "-q", "-b", "main"]);
        repo.git_ok(&["config", "user.email", "snapshot@example.com"]);
        repo.git_ok(&["config", "user.name", "Snapshot Tester"]);
        repo.git_ok(&["config", "core.autocrlf", "false"]);
        repo.git_ok(&["config", "commit.gpgsign", "false"]);
        repo
    }

    fn git_ok(&self, args: &[&str]) -> String {
        wave3_git_ok(&self.source, &self.empty_config, args)
    }

    fn write(&self, relative: &str, bytes: &[u8]) {
        let path = self.source.join(relative);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create parent");
        }
        fs::write(path, bytes).expect("write file");
    }

    fn commit_all(&self, message: &str) {
        self.git_ok(&["add", "-A"]);
        self.git_ok(&["commit", "-q", "-m", message]);
    }

    fn add_detached_worktree(&self, relative: &str) -> PathBuf {
        let worktree = self.root.join(relative);
        let worktree_text = wave3_git_cli_path(&worktree);
        self.git_ok(&["worktree", "add", "--detach", &worktree_text, "HEAD"]);
        worktree
    }
}

fn snapshot(worktree: &Path) -> VerificationTreeSnapshot {
    capture_verification_tree_snapshot(worktree, VerificationIgnoredPolicy::ExcludeBuildCachesOnly)
        .expect("complete wc-verify-tree-v1 snapshot")
}

fn assert_stale(previous: &VerificationTreeSnapshot, next: &VerificationTreeSnapshot, label: &str) {
    assert_eq!(
        previous.algorithm,
        VerificationSnapshotAlgorithm::WcVerifyTreeV1
    );
    assert_eq!(
        next.algorithm,
        VerificationSnapshotAlgorithm::WcVerifyTreeV1
    );
    assert!(previous.is_complete(), "{label}: previous incomplete");
    assert!(next.is_complete(), "{label}: next incomplete");
    assert_ne!(
        previous.tree_snapshot_sha256, next.tree_snapshot_sha256,
        "{label}: wc-verify-tree-v1 tree hash must change"
    );
    assert_eq!(
        ValidationFreshness::from_verification_snapshots(Some(previous), Some(next)),
        ValidationFreshness::Stale,
        "{label}: freshness must be stale"
    );
}

#[test]
fn wave3_verify_tree_v1_detects_one_byte_edits_and_mtime_preserving_edit() {
    let repo = SnapshotRepo::new();
    let mut big = vec![b'a'; 2 * 1024 * 1024 + 512];
    big.push(b'\n');
    repo.write("tracked-big.txt", &big);
    repo.write("tracked-small.txt", b"hello\n");
    repo.write(".gitignore", b"*.env\nconfig.local\n");
    repo.commit_all("initial");
    let worktree = repo.add_detached_worktree("worktree");

    let untracked = worktree.join("untracked.txt");
    fs::write(&untracked, b"untracked-v1\n").expect("write untracked");
    let config = worktree.join("config.local");
    fs::write(&config, b"ignored-config-v1\n").expect("write included config");
    fs::write(worktree.join("ignored.env"), b"env=v1\n").expect("write ignored env");

    let pre = snapshot(&worktree);
    assert_eq!(pre.algorithm, VerificationSnapshotAlgorithm::WcVerifyTreeV1);
    assert!(pre.is_complete());
    assert_eq!(pre.entry_count, 6);

    // 1) 1-byte edit inside a tracked >2 MiB file.
    let big_path = worktree.join("tracked-big.txt");
    {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .open(&big_path)
            .expect("open big tracked file");
        file.seek(SeekFrom::Start(1024 * 1024))
            .expect("seek big file");
        file.write_all(b"B").expect("write one byte");
    }
    let after_big = snapshot(&worktree);
    assert_stale(&pre, &after_big, "tracked >2MiB 1-byte edit");
    assert_eq!(after_big.entry_count, pre.entry_count);
    assert_eq!(after_big.total_bytes, pre.total_bytes);

    // 2) 1-byte edit in an untracked file.
    fs::write(&untracked, b"untracked-v2\n").expect("edit untracked");
    let after_untracked = snapshot(&worktree);
    assert_stale(&after_big, &after_untracked, "untracked file edit");

    // 3) 1-byte edit in an ignored config file that is included in the tree.
    fs::write(&config, b"ignored-config-v2\n").expect("edit included config");
    let after_config = snapshot(&worktree);
    assert_stale(
        &after_untracked,
        &after_config,
        "included ignored config edit",
    );

    // 4) Byte edit preserving both mtime and size on a tracked file.
    let small = worktree.join("tracked-small.txt");
    let before = fs::metadata(&small).expect("small metadata");
    let modified = before.modified().expect("modified time");
    fs::write(&small, b"hallo\n").expect("overwrite with same size");
    let file = fs::OpenOptions::new()
        .write(true)
        .open(&small)
        .expect("open small for set_times");
    file.set_times(fs::FileTimes::new().set_modified(modified))
        .expect("restore mtime");
    drop(file);
    let after_metadata = fs::metadata(&small).expect("after metadata");
    assert_eq!(before.len(), after_metadata.len());
    assert_eq!(modified, after_metadata.modified().expect("modified after"));
    let after_mtime_preserving = snapshot(&worktree);
    assert_stale(
        &after_config,
        &after_mtime_preserving,
        "mtime+size-preserving edit",
    );
    assert_eq!(pre.head_sha, after_mtime_preserving.head_sha);
    assert_eq!(pre.head_tree_sha, after_mtime_preserving.head_tree_sha);
    assert_eq!(pre.index_sha256, after_mtime_preserving.index_sha256);
}

#[test]
fn wave3_verify_tree_v1_adversarial_attributes_and_repo_config() {
    let repo = SnapshotRepo::new();
    repo.write(
        ".gitattributes",
        b"*.txt filter=evil diff=evil merge=evil binary\n*.txt -text -diff\n",
    );
    repo.write("victim.txt", b"aaaa\n");
    repo.commit_all("initial");
    repo.git_ok(&["config", "core.hooksPath", "evil-hooks"]);
    repo.git_ok(&["config", "core.fsmonitor", "evil-fsmonitor"]);
    repo.git_ok(&["config", "diff.external", "evil-diff"]);
    repo.git_ok(&["config", "filter.evil.clean", "evil-filter"]);
    repo.git_ok(&["config", "filter.evil.smudge", "evil-filter"]);
    repo.git_ok(&["config", "filter.evil.process", "evil-filter"]);
    fs::create_dir_all(repo.source.join(".git").join("info")).expect("git info dir");
    fs::write(
        repo.source.join(".git").join("info").join("attributes"),
        b"*.txt -diff binary\n",
    )
    .expect("hostile info attributes");

    let pre = snapshot(&repo.source);
    repo.write("victim.txt", b"aaab\n");
    let post = snapshot(&repo.source);
    assert_stale(&pre, &post, "adversarial attributes/config one-byte edit");
    assert_ne!(
        pre.diff_sha256, post.diff_sha256,
        "neutralized secondary diff digest must still change"
    );
}

fn create_directory_reparse(link: &Path, target: &Path) {
    #[cfg(windows)]
    {
        fs::create_dir_all(target).unwrap();
        let status = Command::new("cmd.exe")
            .args([
                "/C",
                "mklink",
                "/J",
                link.to_str().unwrap(),
                target.to_str().unwrap(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("run mklink /J");
        assert!(status.success(), "junction creation failed");
    }
    #[cfg(unix)]
    {
        fs::create_dir_all(target).unwrap();
        std::os::unix::fs::symlink(target, link).unwrap();
    }
}

fn remove_directory_reparse(link: &Path) {
    #[cfg(windows)]
    {
        let _ = fs::remove_dir(link);
    }
    #[cfg(unix)]
    {
        let _ = fs::remove_file(link);
    }
}

#[test]
fn wave3_verify_tree_v1_caps_and_reparse_are_incomplete_unproven() {
    assert_eq!(MAX_TREE_SNAPSHOT_FILES, 10_000);
    assert_eq!(MAX_TREE_SNAPSHOT_BYTES, 256 * 1024 * 1024);

    let repo = SnapshotRepo::new();
    repo.write("a.txt", b"0123456789abcdef\n");
    repo.write("b.txt", b"second\n");
    repo.commit_all("initial");

    let file_cap = capture_verification_tree_snapshot_with_limits(
        &repo.source,
        VerificationIgnoredPolicy::ExcludeBuildCachesOnly,
        TreeSnapshotLimits {
            max_files: 1,
            ..TreeSnapshotLimits::default()
        },
    )
    .expect_err("file cap must fail closed");
    assert_eq!(file_cap.reason, "file_count_cap_exceeded");

    let index_len = fs::metadata(repo.source.join(".git").join("index"))
        .expect("index metadata")
        .len();
    let byte_cap = capture_verification_tree_snapshot_with_limits(
        &repo.source,
        VerificationIgnoredPolicy::ExcludeBuildCachesOnly,
        TreeSnapshotLimits {
            max_bytes: index_len + 4,
            ..TreeSnapshotLimits::default()
        },
    )
    .expect_err("byte cap must fail closed");
    assert_eq!(byte_cap.reason, "byte_cap_exceeded");

    let timeout = capture_verification_tree_snapshot_with_limits(
        &repo.source,
        VerificationIgnoredPolicy::ExcludeBuildCachesOnly,
        TreeSnapshotLimits {
            wall_deadline: Duration::ZERO,
            ..TreeSnapshotLimits::default()
        },
    )
    .expect_err("zero deadline must fail closed");
    assert_eq!(timeout.reason, "deadline_exceeded");

    let outside = repo.root.join("outside");
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("secret.txt"), b"secret\n").unwrap();
    let link = repo.source.join("linked");
    create_directory_reparse(&link, &outside);
    let reparse = capture_verification_tree_snapshot(
        &repo.source,
        VerificationIgnoredPolicy::ExcludeBuildCachesOnly,
    )
    .expect_err("reparse point must fail closed");
    remove_directory_reparse(&link);
    assert_eq!(reparse.reason, "reparse_point");

    let complete = snapshot(&repo.source);
    assert!(complete.is_complete());
    assert_eq!(
        ValidationFreshness::from_verification_snapshots(Some(&complete), None),
        ValidationFreshness::Unproven
    );
    assert_eq!(
        ValidationFreshness::from_verification_snapshots(None, Some(&complete)),
        ValidationFreshness::Unproven
    );
    let mut incomplete = complete.clone();
    incomplete.completeness = VerificationSnapshotCompleteness::Incomplete;
    incomplete.incomplete_reason = Some("reparse_point".to_string());
    assert_eq!(
        ValidationFreshness::from_verification_snapshots(Some(&incomplete), Some(&incomplete)),
        ValidationFreshness::Unproven
    );
}

// ---------------------------------------------------------------------------
// Managed worktree lifecycle (Gate 4(d)-(e))
// ---------------------------------------------------------------------------

struct ManagedFixture {
    _temp: tempfile::TempDir,
    root: PathBuf,
    source: PathBuf,
    registry: PathBuf,
    empty_config: PathBuf,
    policy: RunnerPolicy,
}

impl ManagedFixture {
    fn new() -> Self {
        let temp = tempfile::tempdir().expect("tempdir");
        let root = fs::canonicalize(temp.path()).expect("canonical temp root");
        let empty_config = root.join("empty.gitconfig");
        fs::write(&empty_config, []).expect("empty gitconfig");
        let source = root.join("source");
        fs::create_dir_all(&source).expect("source dir");
        wave3_git_ok(&source, &empty_config, &["init", "-q", "-b", "main"]);
        wave3_git_ok(
            &source,
            &empty_config,
            &["config", "user.email", "test@example.com"],
        );
        wave3_git_ok(
            &source,
            &empty_config,
            &["config", "user.name", "Test Operator"],
        );
        wave3_git_ok(
            &source,
            &empty_config,
            &["config", "core.autocrlf", "false"],
        );
        wave3_git_ok(
            &source,
            &empty_config,
            &["config", "commit.gpgsign", "false"],
        );
        fs::write(source.join("README.md"), "base\n").expect("readme");
        fs::write(source.join(".gitignore"), "*.lock\nblocked/\n").expect("gitignore");
        wave3_git_ok(&source, &empty_config, &["add", "-A"]);
        wave3_git_ok(&source, &empty_config, &["commit", "-q", "-m", "initial"]);
        let registry = root.join("registry");
        fs::create_dir_all(&registry).expect("registry");
        let source_text = source.to_string_lossy();
        let escaped = source_text.replace('\\', "\\\\").replace('"', "\\\"");
        fs::write(
            registry.join("source.toml"),
            format!(
                "id = \"source\"\nname = \"Source\"\npath = \"{escaped}\"\nregistration_source = \"auto_registered\"\nallow_patch = true\n"
            ),
        )
        .expect("source project");
        let mut policy = RunnerPolicy::default();
        policy.allowed_roots = vec![root.clone()];
        policy.allow_cwd_anywhere = false;
        Self {
            _temp: temp,
            root,
            source,
            registry,
            empty_config,
            policy,
        }
    }

    fn git(&self, cwd: &Path, args: &[&str]) -> String {
        wave3_git_ok(cwd, &self.empty_config, args)
    }

    fn prepare(&self, payload: serde_json::Value) -> (CommandResult, serde_json::Value) {
        let result = handle_prepare_managed_worktree_operation(
            &self.policy,
            &self.registry,
            "test-client",
            &RunnerProjectOperation {
                kind: RunnerProjectOperationKind::PrepareManagedWorktree,
                payload: payload.to_string(),
            },
        );
        let value = serde_json::from_str(result.stdout.as_deref().unwrap_or("null"))
            .unwrap_or(serde_json::Value::Null);
        (result, value)
    }

    fn prepare_ok(&self) -> serde_json::Value {
        let operation_id = uuid::Uuid::new_v4().to_string();
        let (result, output) = self.prepare(serde_json::json!({
            "path": self.source.to_string_lossy(),
            "base_ref": "HEAD",
            "operation_id": operation_id,
            "resume_project_id": serde_json::Value::Null,
        }));
        assert_eq!(result.exit_code, Some(0), "{result:?} {output:?}");
        output
    }

    fn lifecycle(
        &self,
        kind: RunnerProjectOperationKind,
        payload: serde_json::Value,
    ) -> (CommandResult, serde_json::Value) {
        let result = handle_managed_worktree_lifecycle_operation(
            &self.policy,
            &self.registry,
            "test-client",
            &RunnerProjectOperation {
                kind,
                payload: payload.to_string(),
            },
        );
        let value = serde_json::from_str(result.stdout.as_deref().unwrap_or("null"))
            .unwrap_or(serde_json::Value::Null);
        (result, value)
    }

    fn clean_status(&self, cwd: &Path) -> String {
        self.git(cwd, &["status", "--porcelain"])
    }
}

fn project_identity(output: &serde_json::Value) -> (String, String) {
    (
        output["agent_project_id"].as_str().unwrap().to_string(),
        output["path"].as_str().unwrap().to_string(),
    )
}

#[test]
fn wave3_integrate_conflicting_base_sha_rolls_back_cleanly() {
    let fixture = ManagedFixture::new();
    let prepared = fixture.prepare_ok();
    let (project_id, worktree) = project_identity(&prepared);
    let base_sha = prepared["base_sha"].as_str().unwrap().to_string();
    let worktree_path = Path::new(&worktree);
    fs::write(worktree_path.join("feature.txt"), "worktree\n").expect("worktree edit");

    fs::write(fixture.source.join("feature.txt"), "concurrent\n").expect("source edit");
    fixture.git(&fixture.source, &["add", "feature.txt"]);
    fixture.git(
        &fixture.source,
        &["commit", "-q", "-m", "concurrent source commit"],
    );
    let concurrent_head = fixture.git(&fixture.source, &["rev-parse", "HEAD"]);
    assert_ne!(concurrent_head, base_sha);

    // Conflicting expected_base_sha (stale base) fails before any Git mutation.
    let (result, error) = fixture.lifecycle(
        RunnerProjectOperationKind::IntegrateManagedWorktree,
        serde_json::json!({
            "project_id": project_id,
            "path": worktree,
            "expected_base_sha": base_sha,
            "lease_state": "integrating",
        }),
    );
    assert_ne!(result.exit_code, Some(0));
    assert_eq!(
        error["error_code"]
            .as_str()
            .or_else(|| error["error_kind"].as_str()),
        Some("managed_worktree_base_drift")
    );
    assert_eq!(error["state_changed"], false);
    assert_eq!(
        fixture.git(&fixture.source, &["rev-parse", "HEAD"]),
        concurrent_head
    );
    assert_eq!("", fixture.clean_status(&fixture.source));
    assert_eq!(
        fs::read_to_string(fixture.source.join("feature.txt")).unwrap(),
        "concurrent\n"
    );
    assert!(worktree_path.exists());
    assert!(!fixture.source.join(".git").join("MERGE_HEAD").exists());

    // The source head matches expected_base_sha, but it conflicts with the
    // worktree commit's base; ff-only merge must fail and roll back cleanly.
    let (result, error) = fixture.lifecycle(
        RunnerProjectOperationKind::IntegrateManagedWorktree,
        serde_json::json!({
            "project_id": project_id,
            "path": worktree,
            "expected_base_sha": concurrent_head,
            "lease_state": "integrating",
            "commit_message": "conflicting integration",
        }),
    );
    assert_ne!(result.exit_code, Some(0));
    assert_eq!(
        error["error_code"]
            .as_str()
            .or_else(|| error["error_kind"].as_str()),
        Some("managed_worktree_merge_conflict")
    );
    assert_eq!(error["state_changed"], false);
    assert_eq!(
        fixture.git(&fixture.source, &["rev-parse", "HEAD"]),
        concurrent_head
    );
    assert_eq!("", fixture.clean_status(&fixture.source));
    assert_eq!(
        fs::read_to_string(fixture.source.join("feature.txt")).unwrap(),
        "concurrent\n"
    );
    assert!(!fixture.source.join(".git").join("MERGE_HEAD").exists());
    assert!(worktree_path.exists());
    assert_eq!(
        fs::read_to_string(worktree_path.join("feature.txt")).unwrap(),
        "worktree\n"
    );
}

#[test]
fn wave3_integrate_rejects_stale_snapshot_hostile_attributes_and_reparse() {
    let fixture = ManagedFixture::new();
    let prepared = fixture.prepare_ok();
    let (project_id, worktree) = project_identity(&prepared);
    let base_sha = prepared["base_sha"].as_str().unwrap().to_string();
    let worktree_path = Path::new(&worktree);

    // Out-of-whitelist edit after evidence capture must fail closed before any
    // source Git mutation (Gate 4(c) / Gate 5(d) Runner-side boundary).
    let expected_snapshot = capture_verification_tree_snapshot(
        worktree_path,
        VerificationIgnoredPolicy::ExcludeBuildCachesOnly,
    )
    .expect("fresh worktree snapshot");
    fs::write(worktree_path.join("out-of-whitelist.txt"), "edited\n").unwrap();
    let (result, error) = fixture.lifecycle(
        RunnerProjectOperationKind::IntegrateManagedWorktree,
        serde_json::json!({
            "project_id": project_id,
            "path": worktree,
            "expected_base_sha": base_sha,
            "lease_state": "integrating",
            "expected_tree_snapshot_sha256": expected_snapshot.tree_snapshot_sha256,
        }),
    );
    assert_ne!(result.exit_code, Some(0));
    assert_eq!(
        error["error_code"]
            .as_str()
            .or_else(|| error["error_kind"].as_str()),
        Some("verification_snapshot_mismatch")
    );
    assert_eq!(error["state_changed"], false);
    assert_eq!(
        fixture.git(&fixture.source, &["rev-parse", "HEAD"]),
        base_sha
    );
    assert!(worktree_path.exists());

    // Hostile attributes are rejected before snapshot/merge.
    fs::remove_file(worktree_path.join("out-of-whitelist.txt")).unwrap();
    fs::write(worktree_path.join(".gitattributes"), "*.txt filter=evil\n").unwrap();
    let (result, error) = fixture.lifecycle(
        RunnerProjectOperationKind::IntegrateManagedWorktree,
        serde_json::json!({
            "project_id": project_id,
            "path": worktree,
            "expected_base_sha": base_sha,
            "lease_state": "integrating",
            "expected_tree_snapshot_sha256": expected_snapshot.tree_snapshot_sha256,
        }),
    );
    assert_ne!(result.exit_code, Some(0));
    assert_eq!(
        error["error_code"]
            .as_str()
            .or_else(|| error["error_kind"].as_str()),
        Some("unsafe_git_attributes")
    );
    assert_eq!(error["state_changed"], false);
    assert_eq!(
        fixture.git(&fixture.source, &["rev-parse", "HEAD"]),
        base_sha
    );
    fs::remove_file(worktree_path.join(".gitattributes")).unwrap();

    // A reparse point makes the snapshot incomplete and blocks integration.
    let outside = fixture.root.join("outside-reparse");
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("secret.txt"), "secret\n").unwrap();
    let link = worktree_path.join("linked");
    create_directory_reparse(&link, &outside);
    let (result, error) = fixture.lifecycle(
        RunnerProjectOperationKind::IntegrateManagedWorktree,
        serde_json::json!({
            "project_id": project_id,
            "path": worktree,
            "expected_base_sha": base_sha,
            "lease_state": "integrating",
            "expected_tree_snapshot_sha256": "c".repeat(64),
        }),
    );
    remove_directory_reparse(&link);
    assert_ne!(result.exit_code, Some(0));
    assert_eq!(
        error["error_code"]
            .as_str()
            .or_else(|| error["error_kind"].as_str()),
        Some("verification_snapshot_incomplete")
    );
    assert_eq!(error["state_changed"], false);
    assert_eq!(
        fixture.git(&fixture.source, &["rev-parse", "HEAD"]),
        base_sha
    );
    assert!(worktree_path.exists());
}

struct RemovalBlocker {
    #[cfg(windows)]
    _handle: fs::File,
    #[cfg(unix)]
    locked_dir: PathBuf,
}

impl RemovalBlocker {
    fn arm(worktree: &Path) -> Self {
        fs::write(worktree.join("ignored.lock"), "locked\n").expect("write ignored lock");
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            let handle = fs::OpenOptions::new()
                .read(true)
                .share_mode(0)
                .open(worktree.join("ignored.lock"))
                .expect("open exclusive ignored lock");
            Self { _handle: handle }
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir = worktree.join("blocked");
            fs::create_dir_all(&dir).expect("blocked dir");
            fs::write(dir.join("keep.txt"), "locked\n").expect("blocked file");
            let mut permissions = fs::metadata(&dir).unwrap().permissions();
            permissions.set_mode(0o555);
            fs::set_permissions(&dir, permissions).expect("lock blocked dir");
            Self { locked_dir: dir }
        }
        #[cfg(not(any(windows, unix)))]
        {
            let _ = worktree;
            panic!("unsupported platform for removal blocker");
        }
    }
}

impl Drop for RemovalBlocker {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(metadata) = fs::metadata(&self.locked_dir) {
                let mut permissions = metadata.permissions();
                permissions.set_mode(0o755);
                let _ = fs::set_permissions(&self.locked_dir, permissions);
            }
        }
    }
}

#[test]
fn wave3_integrate_post_merge_removal_failure_reports_state_changed() {
    let fixture = ManagedFixture::new();
    let prepared = fixture.prepare_ok();
    let (project_id, worktree) = project_identity(&prepared);
    let base_sha = prepared["base_sha"].as_str().unwrap().to_string();
    let worktree_path = Path::new(&worktree);
    fs::write(worktree_path.join("README.md"), "integrated\n").expect("worktree edit");
    let blocker = RemovalBlocker::arm(worktree_path);

    let (result, output) = fixture.lifecycle(
        RunnerProjectOperationKind::IntegrateManagedWorktree,
        serde_json::json!({
            "project_id": project_id,
            "path": worktree,
            "expected_base_sha": base_sha,
            "lease_state": "integrating",
            "commit_message": "integrate with blocked cleanup",
        }),
    );
    assert_ne!(result.exit_code, Some(0), "{output:?}");
    assert_eq!(output["error_code"], "managed_worktree_removal_failed");
    assert_eq!(output["state_changed"], true, "{output:?}");
    assert_eq!(output["integrated"], true, "{output:?}");
    let commit_sha = output["commit_sha"].as_str().expect("commit_sha");
    let source_head = output["source_head"].as_str().expect("source_head");
    let actual_head = fixture.git(&fixture.source, &["rev-parse", "HEAD"]);
    assert_eq!(commit_sha, actual_head);
    assert_eq!(source_head, actual_head);
    assert_ne!(actual_head, base_sha);
    assert_eq!(
        fs::read_to_string(fixture.source.join("README.md")).unwrap(),
        "integrated\n"
    );
    assert!(
        worktree_path.exists(),
        "failed post-merge removal keeps worktree visible"
    );
    drop(blocker);
}

#[test]
fn wave3_prepare_managed_worktree_payload_widths_4_5_6_8_compatible() {
    let fixture = ManagedFixture::new();
    let fingerprint = project_root_fingerprint(&fixture.source);
    let source_text = fixture.source.to_string_lossy().to_string();

    let base_payload = |operation_id: &str| {
        let mut payload = serde_json::Map::new();
        payload.insert("path".into(), serde_json::json!(source_text));
        payload.insert("base_ref".into(), serde_json::json!("HEAD"));
        payload.insert("operation_id".into(), serde_json::json!(operation_id));
        payload.insert("resume_project_id".into(), serde_json::Value::Null);
        payload
    };
    let valid_shapes: Vec<(
        &str,
        Box<dyn Fn(&mut serde_json::Map<String, serde_json::Value>)>,
    )> = vec![
        ("4-field legacy", Box::new(|_| {})),
        (
            "5-field branch",
            Box::new(|payload| {
                payload.insert(
                    "branch_name".into(),
                    serde_json::json!("feature/branch-name"),
                );
            }),
        ),
        (
            "5-field grant",
            Box::new(|payload| {
                payload.insert(
                    "project_root_scopes".into(),
                    serde_json::json!([fixture.root.to_string_lossy()]),
                );
            }),
        ),
        (
            "6-field branch+grant",
            Box::new(|payload| {
                payload.insert("branch_name".into(), serde_json::json!("feature/six"));
                payload.insert(
                    "project_root_scopes".into(),
                    serde_json::json!([fixture.root.to_string_lossy()]),
                );
            }),
        ),
        (
            "6-field expected source identity",
            Box::new(|payload| {
                payload.insert(
                    "expected_source_project_id".into(),
                    serde_json::json!("source"),
                );
                payload.insert(
                    "expected_source_root_fingerprint".into(),
                    serde_json::json!(fingerprint),
                );
            }),
        ),
        (
            "8-field branch+grant+identity",
            Box::new(|payload| {
                payload.insert("branch_name".into(), serde_json::json!("feature/seven"));
                payload.insert(
                    "project_root_scopes".into(),
                    serde_json::json!([fixture.root.to_string_lossy()]),
                );
                payload.insert(
                    "expected_source_project_id".into(),
                    serde_json::json!("source"),
                );
                payload.insert(
                    "expected_source_root_fingerprint".into(),
                    serde_json::json!(fingerprint),
                );
            }),
        ),
    ];
    for (label, configure) in valid_shapes {
        let operation_id = uuid::Uuid::new_v4().to_string();
        let mut payload = base_payload(&operation_id);
        configure(&mut payload);
        let (result, output) = fixture.prepare(serde_json::Value::Object(payload));
        assert_eq!(result.exit_code, Some(0), "{label}: {result:?} {output:?}");
        let (_, worktree) = project_identity(&output);
        assert!(Path::new(&worktree).is_dir(), "{label}: worktree missing");
    }
    assert!(fixture.root.join(".webcodex-worktrees").is_dir());

    // Strict field-count/unknown-field rejection remains fail-closed.
    let operation_id = uuid::Uuid::new_v4().to_string();
    let mut unknown = base_payload(&operation_id);
    unknown.insert("unexpected".into(), serde_json::json!(true));
    let (result, error) = fixture.prepare(serde_json::Value::Object(unknown));
    assert_ne!(result.exit_code, Some(0));
    assert_eq!(error["error_code"], "invalid_request");

    let operation_id = uuid::Uuid::new_v4().to_string();
    let mut partial_identity = base_payload(&operation_id);
    partial_identity.insert(
        "expected_source_project_id".into(),
        serde_json::json!("source"),
    );
    let (result, error) = fixture.prepare(serde_json::Value::Object(partial_identity));
    assert_ne!(result.exit_code, Some(0));
    assert_eq!(error["error_code"], "invalid_request");
}

fn remove_config_line(path: &Path, prefix: &str) {
    let content = fs::read_to_string(path).expect("read config");
    let mut filtered = String::new();
    for line in content.lines() {
        if !line.starts_with(prefix) {
            filtered.push_str(line);
            filtered.push('\n');
        }
    }
    fs::write(path, filtered).expect("write config");
}

fn worktree_admin_gitdir_file(worktree: &Path) -> PathBuf {
    let pointer = fs::read_to_string(worktree.join(".git")).expect("read worktree .git pointer");
    let gitdir = pointer
        .trim()
        .strip_prefix("gitdir:")
        .expect("gitdir pointer")
        .trim();
    PathBuf::from(gitdir).join("gitdir")
}

#[test]
fn wave3_remove_managed_worktree_ownership_dirty_and_payload_guards() {
    let fixture = ManagedFixture::new();

    // Registered non-managed source project is not an owned managed worktree.
    let (result, error) = fixture.lifecycle(
        RunnerProjectOperationKind::RemoveManagedWorktree,
        serde_json::json!({
            "project_id": "source",
            "path": fixture.source.to_string_lossy(),
        }),
    );
    assert_ne!(result.exit_code, Some(0));
    assert_eq!(
        error["error_code"]
            .as_str()
            .or_else(|| error["error_kind"].as_str()),
        Some("managed_worktree_unowned")
    );
    assert!(fixture.source.join("README.md").is_file());

    // Unregistered path is rejected as unowned.
    let rogue = fixture.root.join("rogue");
    fs::create_dir_all(&rogue).unwrap();
    fs::write(rogue.join("keep.txt"), "keep\n").unwrap();
    let (result, error) = fixture.lifecycle(
        RunnerProjectOperationKind::RemoveManagedWorktree,
        serde_json::json!({"path": rogue.to_string_lossy()}),
    );
    assert_ne!(result.exit_code, Some(0));
    assert_eq!(
        error["error_code"]
            .as_str()
            .or_else(|| error["error_kind"].as_str()),
        Some("managed_worktree_unowned")
    );
    assert!(rogue.join("keep.txt").is_file());

    let prepared = fixture.prepare_ok();
    let (project_id, worktree) = project_identity(&prepared);
    let worktree_path = Path::new(&worktree);
    let config_path = fixture.registry.join(format!("{project_id}.toml"));

    // Old-Runner record missing managed lineage is rejected and preserved.
    let original_config = fs::read_to_string(&config_path).unwrap();
    remove_config_line(&config_path, "managed_operation_id =");
    let (result, error) = fixture.lifecycle(
        RunnerProjectOperationKind::RemoveManagedWorktree,
        serde_json::json!({"project_id": project_id, "path": worktree}),
    );
    assert_ne!(result.exit_code, Some(0));
    assert_eq!(
        error["error_code"]
            .as_str()
            .or_else(|| error["error_kind"].as_str()),
        Some("managed_worktree_unowned")
    );
    assert!(worktree_path.exists());
    assert!(config_path.exists());
    fs::write(&config_path, original_config).unwrap();

    // Dirty worktree requires explicit force_discard_cancelled.
    fs::write(worktree_path.join("dirty.txt"), "dirty\n").unwrap();
    let (result, error) = fixture.lifecycle(
        RunnerProjectOperationKind::RemoveManagedWorktree,
        serde_json::json!({"project_id": project_id, "path": worktree}),
    );
    assert_ne!(result.exit_code, Some(0));
    assert_eq!(
        error["error_code"]
            .as_str()
            .or_else(|| error["error_kind"].as_str()),
        Some("managed_worktree_dirty")
    );
    assert_eq!(error["state_changed"], false);
    assert!(worktree_path.exists());

    // Unknown payload fields fail closed without touching the worktree.
    let (result, error) = fixture.lifecycle(
        RunnerProjectOperationKind::RemoveManagedWorktree,
        serde_json::json!({
            "project_id": project_id,
            "path": worktree,
            "force_discard_cancelled": true,
            "unexpected": true,
        }),
    );
    assert_ne!(result.exit_code, Some(0));
    assert_eq!(error["error_code"], "invalid_request");
    assert!(worktree_path.exists());

    let (result, output) = fixture.lifecycle(
        RunnerProjectOperationKind::RemoveManagedWorktree,
        serde_json::json!({
            "project_id": project_id,
            "path": worktree,
            "force_discard_cancelled": true,
            "lease_state": "integrating",
        }),
    );
    assert_eq!(result.exit_code, Some(0), "{result:?} {output:?}");
    assert_eq!(output["outcome"], "managed_worktree_removed");
    assert_eq!(output["removed"], true);
    assert_eq!(output["changed"], true);
    assert!(!worktree_path.exists());
    assert!(!config_path.exists());
    assert!(fixture.source.join("README.md").is_file());
}

#[test]
fn wave3_prune_managed_worktrees_ownership_dirty_and_orphan_guards() {
    let fixture = ManagedFixture::new();

    // Dirty stale worktree blocks non-force prune. Re-point only the admin
    // `gitdir` metadata so the worktree is still a valid managed checkout on
    // disk but is no longer reported by `git worktree list`.
    let dirty = fixture.prepare_ok();
    let (dirty_id, dirty_path) = project_identity(&dirty);
    fs::write(Path::new(&dirty_path).join("dirty.txt"), "dirty\n").unwrap();
    let dirty_admin_gitdir = worktree_admin_gitdir_file(Path::new(&dirty_path));
    let dirty_admin_original = fs::read(&dirty_admin_gitdir).unwrap();
    fs::write(
        &dirty_admin_gitdir,
        format!(
            "{}\n",
            wave3_git_cli_path(&fixture.root.join("pruned-elsewhere").join(".git"))
        ),
    )
    .unwrap();
    let (result, error) = fixture.lifecycle(
        RunnerProjectOperationKind::PruneManagedWorktrees,
        serde_json::json!({"source": fixture.source.to_string_lossy()}),
    );
    assert_ne!(result.exit_code, Some(0), "{result:?} {error:?}");
    assert_eq!(
        error["error_code"]
            .as_str()
            .or_else(|| error["error_kind"].as_str()),
        Some("managed_worktree_dirty")
    );
    assert_eq!(error["state_changed"], false);
    assert!(Path::new(&dirty_path).exists());
    assert!(fixture.registry.join(format!("{dirty_id}.toml")).exists());
    fs::write(&dirty_admin_gitdir, dirty_admin_original).unwrap();

    // Force-remove the dirty worktree, then exercise live/orphan/legacy guards.
    let (result, output) = fixture.lifecycle(
        RunnerProjectOperationKind::RemoveManagedWorktree,
        serde_json::json!({
            "project_id": dirty_id,
            "path": dirty_path,
            "force_discard_cancelled": true,
        }),
    );
    assert_eq!(result.exit_code, Some(0), "{result:?} {output:?}");

    let live = fixture.prepare_ok();
    let (live_id, live_path) = project_identity(&live);
    let orphan = fixture.prepare_ok();
    let (orphan_id, orphan_path) = project_identity(&orphan);
    fs::remove_dir_all(&orphan_path).expect("remove orphan directory");
    let legacy = fixture.prepare_ok();
    let (legacy_id, legacy_path) = project_identity(&legacy);
    let legacy_config = fixture.registry.join(format!("{legacy_id}.toml"));
    remove_config_line(&legacy_config, "managed_operation_id =");

    let (result, output) = fixture.lifecycle(
        RunnerProjectOperationKind::PruneManagedWorktrees,
        serde_json::json!({"source_path": fixture.source.to_string_lossy()}),
    );
    assert_eq!(result.exit_code, Some(0), "{result:?} {output:?}");
    assert_eq!(output["outcome"], "managed_worktrees_pruned");
    let removed = output["removed"].as_array().expect("removed array");
    assert_eq!(removed.len(), 1, "{output:?}");
    assert_eq!(removed[0]["agent_project_id"], orphan_id.as_str());
    assert_eq!(
        removed[0]["id"],
        format!("agent:test-client:{orphan_id}").as_str()
    );
    assert_eq!(output["pruned_count"], 1);
    assert_eq!(output["changed"], true);
    assert!(!fixture.registry.join(format!("{orphan_id}.toml")).exists());
    assert!(Path::new(&live_path).exists());
    assert!(fixture.registry.join(format!("{live_id}.toml")).exists());
    assert!(Path::new(&legacy_path).exists());
    assert!(legacy_config.exists());
    let worktree_listing = fixture.git(&fixture.source, &["worktree", "list", "--porcelain"]);
    assert!(!worktree_listing.contains(&wave3_git_cli_path(Path::new(&orphan_path))));

    // Invalid source filter fails closed; unknown fields are rejected.
    let (result, error) = fixture.lifecycle(
        RunnerProjectOperationKind::PruneManagedWorktrees,
        serde_json::json!({"source_path": "relative/path"}),
    );
    assert_ne!(result.exit_code, Some(0));
    assert_eq!(error["error_code"], "invalid_project_path");
    let (result, error) = fixture.lifecycle(
        RunnerProjectOperationKind::PruneManagedWorktrees,
        serde_json::json!({
            "source_path": fixture.source.to_string_lossy(),
            "unexpected": true,
        }),
    );
    assert_ne!(result.exit_code, Some(0));
    assert_eq!(error["error_code"], "invalid_request");

    // A clean live worktree is still preserved by force prune while the
    // old-Runner unowned record is skipped.
    let (result, output) = fixture.lifecycle(
        RunnerProjectOperationKind::PruneManagedWorktrees,
        serde_json::json!({
            "source_path": fixture.source.to_string_lossy(),
            "force_discard_cancelled": true,
        }),
    );
    assert_eq!(result.exit_code, Some(0), "{result:?} {output:?}");
    assert_eq!(
        output["removed"].as_array().map(Vec::len),
        Some(0),
        "{output:?}"
    );
    assert!(Path::new(&live_path).exists());
    assert!(fixture.registry.join(format!("{live_id}.toml")).exists());
    assert!(Path::new(&legacy_path).exists());
    assert!(legacy_config.exists());

    // Force prune removes a dirty stale worktree while still skipping the
    // old-Runner unowned record.
    fs::write(Path::new(&live_path).join("dirty.txt"), "dirty-again\n").unwrap();
    let live_admin_gitdir = worktree_admin_gitdir_file(Path::new(&live_path));
    fs::write(
        &live_admin_gitdir,
        format!(
            "{}\n",
            wave3_git_cli_path(&fixture.root.join("pruned-live-elsewhere").join(".git"))
        ),
    )
    .unwrap();
    let (result, output) = fixture.lifecycle(
        RunnerProjectOperationKind::PruneManagedWorktrees,
        serde_json::json!({
            "source_path": fixture.source.to_string_lossy(),
            "force_discard_cancelled": true,
        }),
    );
    assert_eq!(result.exit_code, Some(0), "{result:?} {output:?}");
    let removed = output["removed"].as_array().expect("removed array");
    assert!(
        removed
            .iter()
            .any(|entry| entry["agent_project_id"] == live_id.as_str()),
        "{output:?}"
    );
    assert!(!Path::new(&live_path).exists());
    assert!(!fixture.registry.join(format!("{live_id}.toml")).exists());
    assert!(Path::new(&legacy_path).exists());
    assert!(legacy_config.exists());
}

// ---------------------------------------------------------------------------
// Runner ACP permission waiter (cross-platform, executes on Windows x64)
// ---------------------------------------------------------------------------

#[cfg(any(windows, unix))]
fn fake_acp_agent(temp: &tempfile::TempDir) -> (String, Vec<String>) {
    let log_path = temp.path().join("fake-acp.log");
    #[cfg(windows)]
    {
        let script = temp.path().join("fake-acp.ps1");
        fs::write(&script, FAKE_ACP_POWERSHELL).expect("write fake ACP PowerShell script");
        let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        let powershell = Path::new(&system_root)
            .join("System32")
            .join("WindowsPowerShell")
            .join("v1.0")
            .join("powershell.exe");
        let args = vec![
            "-NoProfile".to_string(),
            "-NonInteractive".to_string(),
            "-ExecutionPolicy".to_string(),
            "Bypass".to_string(),
            "-File".to_string(),
            script.to_string_lossy().into_owned(),
            log_path.to_string_lossy().into_owned(),
        ];
        return (powershell.to_string_lossy().into_owned(), args);
    }
    #[cfg(unix)]
    {
        let script = temp.path().join("fake-acp.py");
        fs::write(&script, FAKE_ACP_PYTHON).expect("write fake ACP Python script");
        static PYTHON: OnceLock<String> = OnceLock::new();
        let python = PYTHON.get_or_init(|| {
            let output = Command::new("python3")
                .args(["-IS", "-c", "import sys; print(sys.executable)"])
                .stdin(Stdio::null())
                .output()
                .expect("fake ACP provider requires python3");
            assert!(
                output.status.success(),
                "python3 fixture initialization failed"
            );
            let executable = String::from_utf8(output.stdout).unwrap().trim().to_owned();
            assert!(Path::new(&executable).is_absolute());
            executable
        });
        let args = vec![
            "-IS".to_string(),
            script.to_string_lossy().into_owned(),
            log_path.to_string_lossy().into_owned(),
        ];
        return (python.clone(), args);
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = temp;
        panic!("unsupported platform for fake ACP agent");
    }
}

#[cfg(windows)]
const FAKE_ACP_POWERSHELL: &str = r#"
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$logPath = $args[0]
:acp while ($true) {
    $line = [Console]::In.ReadLine()
    if ($null -eq $line) { break }
    if ($line.Trim().Length -eq 0) { continue }
    $msg = $line | ConvertFrom-Json
    $id = $msg.id
    switch ($msg.method) {
        'initialize' {
            [Console]::Out.WriteLine('{"jsonrpc":"2.0","id":' + $id + ',"result":{"protocolVersion":1,"agentCapabilities":{}}}')
        }
        'session/new' {
            [Console]::Out.WriteLine('{"jsonrpc":"2.0","id":' + $id + ',"result":{"sessionId":"s1","configOptions":[]}}')
        }
        'session/prompt' {
            [Console]::Out.WriteLine('{"jsonrpc":"2.0","id":99,"method":"session/request_permission","params":{"sessionId":"s1","toolCall":{"toolCallId":"t1","title":"permission","status":"pending"},"options":[{"optionId":"allow","name":"Allow","kind":"allow_once"},{"optionId":"always","name":"Always","kind":"allow_always"}]}}')
            [Console]::Out.Flush()
            $resp = [Console]::In.ReadLine()
            [System.IO.File]::AppendAllText($logPath, $resp + "`n")
            $respObj = $resp | ConvertFrom-Json
            $outcome = $respObj.result.outcome.outcome
            if ($outcome -eq 'selected') { $stop = 'end_turn' } else { $stop = 'cancelled' }
            [Console]::Out.WriteLine('{"jsonrpc":"2.0","id":' + $id + ',"result":{"stopReason":"' + $stop + '"}}')
            [Console]::Out.Flush()
            break acp
        }
        default { }
    }
    [Console]::Out.Flush()
}
"#;

#[cfg(unix)]
const FAKE_ACP_PYTHON: &str = r#"
import json, sys
log_path = sys.argv[1]
def send(x):
    sys.stdout.write(json.dumps(x, separators=(',', ':')) + '\n')
    sys.stdout.flush()
for line in sys.stdin:
    m = json.loads(line)
    method = m.get('method')
    rid = m.get('id')
    if method == 'initialize':
        send({'jsonrpc': '2.0', 'id': rid, 'result': {'protocolVersion': 1, 'agentCapabilities': {}}})
    elif method == 'session/new':
        send({'jsonrpc': '2.0', 'id': rid, 'result': {'sessionId': 's1', 'configOptions': []}})
    elif method == 'session/prompt':
        send({'jsonrpc': '2.0', 'id': 99, 'method': 'session/request_permission', 'params': {'sessionId': 's1', 'toolCall': {'toolCallId': 't1', 'title': 'permission', 'status': 'pending'}, 'options': [{'optionId': 'allow', 'name': 'Allow', 'kind': 'allow_once'}, {'optionId': 'always', 'name': 'Always', 'kind': 'allow_always'}]}})
        response = sys.stdin.readline()
        with open(log_path, 'a', encoding='utf-8') as f:
            f.write(response)
        parsed = json.loads(response)
        outcome = parsed.get('result', {}).get('outcome', {}).get('outcome')
        send({'jsonrpc': '2.0', 'id': rid, 'result': {'stopReason': 'end_turn' if outcome == 'selected' else 'cancelled'}})
        break
"#;

#[cfg(any(windows, unix))]
fn fake_acp_config(
    executable: String,
    args: Vec<String>,
    permission_timeout_secs: u64,
) -> AcpConfig {
    #[cfg(windows)]
    let env_from_env = BTreeMap::from([("SystemRoot".to_string(), "SystemRoot".to_string())]);
    #[cfg(not(windows))]
    let env_from_env = BTreeMap::new();
    AcpConfig {
        max_concurrent_runs: 1,
        permission_timeout_secs,
        forced_config: BTreeMap::new(),
        agents: vec![AcpAgentConfig {
            id: "codex".to_string(),
            name: "Codex".to_string(),
            executable,
            args,
            env_from_env,
            allowed_config_options: Vec::new(),
            cumulative_token_usage_v1: false,
        }],
    }
}

#[cfg(any(windows, unix))]
fn wait_for_acp_snapshot(
    manager: &super::coding_agent::CodingAgentManager,
    run_id: &str,
    deadline: Instant,
    label: &str,
    predicate: impl Fn(&CodingAgentRunSnapshot) -> bool,
) -> CodingAgentRunSnapshot {
    loop {
        let inventory = manager.inventory();
        let snapshot = inventory
            .runs
            .into_iter()
            .find(|snapshot| snapshot.run_id == run_id);
        match snapshot {
            Some(snapshot) if predicate(&snapshot) => return snapshot,
            Some(snapshot) => {
                assert!(
                    Instant::now() < deadline,
                    "{label}: timed out waiting for ACP state; last={snapshot:?}"
                );
            }
            None => assert!(
                Instant::now() < deadline,
                "{label}: run disappeared from inventory"
            ),
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[cfg(any(windows, unix))]
#[test]
fn wave3_acp_permission_waiter_allow_once_deny_always_and_disconnect() {
    use super::coding_agent::CodingAgentManager;
    use tokio::sync::mpsc::error::TryRecvError;

    #[derive(Clone, Copy)]
    enum DecisionCase {
        AllowOnce,
        DenyOnce,
        AllowAlways,
        ClearSession,
    }

    let cases = [
        (
            DecisionCase::AllowOnce,
            "allow_once",
            Some("allow"),
            CodingAgentRunState::Completed,
            true,
            10,
            "allow-once",
        ),
        (
            DecisionCase::DenyOnce,
            "deny_once",
            None,
            CodingAgentRunState::Cancelled,
            false,
            10,
            "deny-once",
        ),
        (
            DecisionCase::AllowAlways,
            "allow_always",
            Some("always"),
            CodingAgentRunState::Cancelled,
            false,
            10,
            "allow-always-rejected",
        ),
        (
            DecisionCase::ClearSession,
            "allow_once",
            Some("allow"),
            CodingAgentRunState::Cancelled,
            false,
            20,
            "clear-session-disconnect",
        ),
    ];

    for (
        case,
        decision,
        option_id,
        expected_state,
        expect_selected,
        permission_timeout_secs,
        label,
    ) in cases
    {
        let temp = crate::tests::executable_tempdir();
        let (executable, args) = fake_acp_agent(&temp);
        let cfg = fake_acp_config(executable, args, permission_timeout_secs);
        let root = temp.path().join("repo");
        fs::create_dir_all(&root).unwrap();
        let projects = temp.path().join("projects");
        fs::create_dir_all(&projects).unwrap();
        let root_text = root.to_string_lossy().replace('\\', "\\\\");
        fs::write(
            projects.join("p.toml"),
            format!("id = \"demo\"\npath = \"{root_text}\"\n"),
        )
        .unwrap();
        let manager = CodingAgentManager::with_store(&cfg, temp.path().join("store")).unwrap();
        let (out_tx, mut out_rx) = tokio::sync::mpsc::channel::<RunnerEnvelope>(16);
        manager.set_permission_outbound(Some(out_tx));
        let provider = manager.providers().remove(0);
        let run_id = format!("wc_agent_run_perm_{}", label.replace('-', "_"));
        let start = CodingAgentRequest::Start(CodingAgentStartRequest {
            run_id: run_id.clone(),
            intent_fingerprint: format!("intent-{label}"),
            authority_fingerprint: "auth_test".to_string(),
            runtime_project_id: "agent:test:demo".to_string(),
            project_root: root.to_string_lossy().to_string(),
            provider_id: "codex".to_string(),
            provider_instance_id: provider.provider_instance_id,
            instruction: "inspect".to_string(),
            config: BTreeMap::new(),
            timeout_secs: 30,
        });
        let response =
            manager.handle_with_security(start, &projects, &RunnerPolicy::default(), None);
        assert!(
            response.error.is_none(),
            "{label}: start failed: {:?}",
            response.error
        );
        assert!(
            matches!(
                response.payload,
                Some(CodingAgentResponsePayload::Start { .. })
            ),
            "{label}: unexpected start payload"
        );

        wait_for_acp_snapshot(
            &manager,
            &run_id,
            Instant::now() + Duration::from_secs(10),
            label,
            |snapshot| snapshot.state == CodingAgentRunState::WaitingPermission,
        );

        let envelope_deadline = Instant::now() + Duration::from_secs(10);
        let (session_id, rpc_request_id, tool_call_hash, options) = loop {
            match out_rx.try_recv() {
                Ok(RunnerEnvelope::AcpPermissionRequest {
                    run_id: envelope_run_id,
                    session_id,
                    rpc_request_id,
                    tool_call_hash,
                    option_id: selected,
                    options,
                    ..
                }) => {
                    assert_eq!(envelope_run_id, run_id, "{label}");
                    assert_eq!(selected.as_deref(), Some("allow"), "{label}");
                    break (session_id, rpc_request_id, tool_call_hash, options);
                }
                Ok(other) => panic!("{label}: unexpected envelope {}", other.kind()),
                Err(TryRecvError::Empty) => {
                    assert!(
                        Instant::now() < envelope_deadline,
                        "{label}: permission request envelope never arrived"
                    );
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(TryRecvError::Disconnected) => {
                    panic!("{label}: permission outbound channel disconnected")
                }
            }
        };
        assert!(
            options.len() == 1
                && options[0].get("kind").and_then(serde_json::Value::as_str) == Some("allow_once"),
            "{label}: allow_always/persistent options must be filtered out: {options:?}"
        );

        let disconnect_started = Instant::now();
        match case {
            DecisionCase::ClearSession => {
                manager.clear_permission_session();
                assert!(
                    !manager.handle_acp_permission_decision(
                        &run_id,
                        &session_id,
                        &rpc_request_id,
                        &tool_call_hash,
                        "allow_once",
                        Some("allow"),
                    ),
                    "{label}: cleared waiter must reject stale decision"
                );
            }
            _ => {
                assert!(
                    manager.handle_acp_permission_decision(
                        &run_id,
                        &session_id,
                        &rpc_request_id,
                        &tool_call_hash,
                        decision,
                        option_id,
                    ),
                    "{label}: permission decision must reach waiter"
                );
            }
        }

        let terminal = wait_for_acp_snapshot(
            &manager,
            &run_id,
            Instant::now() + Duration::from_secs(15),
            label,
            |snapshot| snapshot.state.terminal(),
        );
        assert_eq!(terminal.state, expected_state, "{label}: {terminal:?}");
        if matches!(case, DecisionCase::ClearSession) {
            let elapsed = disconnect_started.elapsed();
            assert!(
                elapsed < Duration::from_secs(10),
                "{label}: disconnect must cancel immediately, waited {elapsed:?} (permission timeout {permission_timeout_secs}s)"
            );
        }

        let log_deadline = Instant::now() + Duration::from_secs(5);
        let response_line = loop {
            if let Ok(log) = fs::read_to_string(temp.path().join("fake-acp.log")) {
                if let Some(line) = log.lines().last() {
                    break line.to_string();
                }
            }
            assert!(
                Instant::now() < log_deadline,
                "{label}: fake ACP agent did not log the permission response"
            );
            std::thread::sleep(Duration::from_millis(20));
        };
        let response_json: serde_json::Value =
            serde_json::from_str(&response_line).expect("agent logged JSON response");
        if expect_selected {
            assert_eq!(
                response_json["result"]["outcome"]["outcome"], "selected",
                "{label}: {response_json}"
            );
            assert_eq!(response_json["result"]["outcome"]["optionId"], "allow");
        } else {
            assert_eq!(
                response_json["result"]["outcome"]["outcome"], "cancelled",
                "{label}: {response_json}"
            );
        }

        let drain = manager.drain_workers_until(Instant::now() + Duration::from_secs(10));
        assert_eq!(
            drain.timed_out, 0,
            "{label}: ACP worker drain timed out: {drain:?}"
        );
    }
}
