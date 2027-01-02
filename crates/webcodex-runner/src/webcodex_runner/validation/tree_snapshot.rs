//! Canonical `wc-verify-tree-v1` verification tree snapshots.
//!
//! Snapshots are computed Runner-side outside any AppContainer using hardened Git
//! invocations and pinned non-reparse filesystem reads. Every failure mode is
//! reported as [`SnapshotIncompleteError`]; a partial or truncated hash is
//! never returned.

use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};
use webcodex_core::control_plane::{
    SnapshotIncompleteError, VerificationIgnoredPolicy, VerificationSnapshotAlgorithm,
    VerificationSnapshotCompleteness, VerificationTreeSnapshot,
};
use webcodex_process::ManagedChild;

pub(crate) const TREE_SNAPSHOT_ALGORITHM_PREFIX: &[u8] = b"wc-verify-tree-v1\0";
pub(crate) const MAX_TREE_SNAPSHOT_FILES: usize = 10_000;
pub(crate) const MAX_TREE_SNAPSHOT_BYTES: u64 = 256 * 1024 * 1024;
pub(crate) const DEFAULT_TREE_SNAPSHOT_WALL_DEADLINE: Duration = Duration::from_secs(30);

const IGNORED_BUILD_CACHE_SEGMENTS: &[&str] = &[
    "target",
    "node_modules",
    "dist",
    "build",
    ".next",
    ".vite",
    "__pycache__",
];
const MAX_GIT_POINTER_BYTES: usize = 8192;
const MAX_CONFIG_WORKTREE_BYTES: usize = 1024 * 1024;
const MAX_UNTRACKED_MANIFEST_BYTES: usize = 16 * 1024 * 1024;
const SNAPSHOT_GIT_CLEANUP_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Copy)]
pub(crate) struct TreeSnapshotLimits {
    pub(crate) max_files: usize,
    pub(crate) max_bytes: u64,
    pub(crate) wall_deadline: Duration,
}

impl Default for TreeSnapshotLimits {
    fn default() -> Self {
        Self {
            max_files: MAX_TREE_SNAPSHOT_FILES,
            max_bytes: MAX_TREE_SNAPSHOT_BYTES,
            wall_deadline: DEFAULT_TREE_SNAPSHOT_WALL_DEADLINE,
        }
    }
}

fn incomplete(reason: &'static str) -> SnapshotIncompleteError {
    SnapshotIncompleteError::new(reason)
}

/// Captures a complete `wc-verify-tree-v1` snapshot of `worktree`.
///
/// Returns `Err(SnapshotIncomplete)` when the repository layout is invalid,
/// the index is missing/locked/reparse, any reparse point is encountered in the
/// tree, a cap or deadline is exceeded, or any read/Git operation fails.
pub(crate) fn capture_verification_tree_snapshot(
    worktree: &Path,
    policy: VerificationIgnoredPolicy,
) -> Result<VerificationTreeSnapshot, SnapshotIncompleteError> {
    capture_verification_tree_snapshot_with_limits(worktree, policy, TreeSnapshotLimits::default())
}

pub(crate) fn capture_verification_tree_snapshot_with_limits(
    worktree: &Path,
    policy: VerificationIgnoredPolicy,
    limits: TreeSnapshotLimits,
) -> Result<VerificationTreeSnapshot, SnapshotIncompleteError> {
    let deadline = Instant::now()
        .checked_add(limits.wall_deadline)
        .unwrap_or_else(Instant::now);
    check_deadline(deadline)?;

    let layout = validate_snapshot_git_layout(worktree)?;
    let git = SnapshotGitContext::create(&layout.worktree, &layout.git_dir)?;

    let head_raw = run_git_text(
        &git,
        &["rev-parse", "--verify", "HEAD"],
        deadline,
        "git_head_unavailable",
    )?;
    let head_sha = normalize_oid(head_raw, "git_head_unavailable")?;
    let head_tree_raw = run_git_text(
        &git,
        &["rev-parse", "--verify", "HEAD^{tree}"],
        deadline,
        "git_head_unavailable",
    )?;
    let head_tree_sha = normalize_oid(head_tree_raw, "git_head_unavailable")?;

    let mut stream_budget = StreamBudget::new(limits.max_bytes);
    let (index_sha256_hex, index_sha256_raw) =
        hash_index_file(&layout.git_dir, &mut stream_budget, deadline)?;
    let (mut entries, total_bytes) = collect_tree_entries(
        &layout.worktree,
        policy,
        &limits,
        deadline,
        &mut stream_budget,
    )?;
    entries.sort_by(|a, b| a.rel_path.as_bytes().cmp(b.rel_path.as_bytes()));
    for pair in entries.windows(2) {
        if pair[0].rel_path == pair[1].rel_path {
            return Err(incomplete("duplicate_tree_entry"));
        }
    }

    let entry_count = entries.len() as u64;
    let mut tree_hasher = Sha256::new();
    tree_hasher.update(TREE_SNAPSHOT_ALGORITHM_PREFIX);
    update_len_prefixed(&mut tree_hasher, head_sha.as_bytes());
    update_len_prefixed(&mut tree_hasher, head_tree_sha.as_bytes());
    tree_hasher.update(index_sha256_raw);
    update_len_prefixed(&mut tree_hasher, policy.as_str().as_bytes());
    tree_hasher.update(entry_count.to_be_bytes());
    for entry in &entries {
        update_len_prefixed(&mut tree_hasher, entry.rel_path.as_bytes());
        tree_hasher.update([0x01u8]);
        tree_hasher.update(entry.canonical_mode.to_be_bytes());
        tree_hasher.update(entry.content_sha256);
    }
    let tree_snapshot_sha256 = format!("{:x}", tree_hasher.finalize());

    let empty_tree_oid = if head_sha.len() == 64 {
        hex_lower(&Sha256::digest(b"tree 0\0"))
    } else {
        "4b825dc642cb6eb9a060e54bf8d69288fbee4904".to_string()
    };
    let diff_sha256 = compute_diff_sha256(
        &git,
        &layout.worktree,
        &entries,
        deadline,
        &empty_tree_oid,
        &mut stream_budget,
    )?;

    Ok(VerificationTreeSnapshot {
        algorithm: VerificationSnapshotAlgorithm::WcVerifyTreeV1,
        completeness: VerificationSnapshotCompleteness::Complete,
        ignored_policy: policy,
        head_sha,
        head_tree_sha,
        index_sha256: index_sha256_hex,
        tree_snapshot_sha256,
        diff_sha256: Some(diff_sha256),
        entry_count,
        total_bytes,
        incomplete_reason: None,
    })
}

fn check_deadline(deadline: Instant) -> Result<(), SnapshotIncompleteError> {
    if Instant::now() >= deadline {
        Err(incomplete("deadline_exceeded"))
    } else {
        Ok(())
    }
}

struct StreamBudget {
    limit: u64,
    used: u64,
}

impl StreamBudget {
    fn new(limit: u64) -> Self {
        Self { limit, used: 0 }
    }

    fn consume(&mut self, amount: u64) -> Result<(), SnapshotIncompleteError> {
        if self.used.saturating_add(amount) > self.limit {
            return Err(incomplete("byte_cap_exceeded"));
        }
        self.used += amount;
        Ok(())
    }
}

fn update_len_prefixed(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_be_bytes());
    hasher.update(bytes);
}

fn normalize_oid(value: String, reason: &'static str) -> Result<String, SnapshotIncompleteError> {
    let trimmed = value.trim();
    if matches!(trimmed.len(), 40 | 64) && trimmed.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        Ok(trimmed.to_ascii_lowercase())
    } else {
        Err(incomplete(reason))
    }
}

struct SnapshotGitLayout {
    worktree: PathBuf,
    git_dir: PathBuf,
}

fn metadata_is_reparse(metadata: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        metadata.file_attributes() & 0x400 != 0
    }
    #[cfg(not(windows))]
    {
        metadata.file_type().is_symlink()
    }
}

fn canonical_non_reparse_directory(path: &Path) -> Result<PathBuf, SnapshotIncompleteError> {
    let absolute = std::path::absolute(path).map_err(|_| incomplete("worktree_inaccessible"))?;
    for candidate in absolute
        .ancestors()
        .filter(|candidate| !candidate.as_os_str().is_empty())
    {
        let metadata =
            fs::symlink_metadata(candidate).map_err(|_| incomplete("worktree_inaccessible"))?;
        if metadata_is_reparse(&metadata) {
            return Err(incomplete("reparse_point"));
        }
    }
    let metadata =
        fs::symlink_metadata(&absolute).map_err(|_| incomplete("worktree_inaccessible"))?;
    if metadata_is_reparse(&metadata) {
        return Err(incomplete("reparse_point"));
    }
    if !metadata.file_type().is_dir() {
        return Err(incomplete("invalid_git_layout"));
    }
    let canonical = fs::canonicalize(&absolute).map_err(|_| incomplete("worktree_inaccessible"))?;
    let canonical_metadata =
        fs::symlink_metadata(&canonical).map_err(|_| incomplete("worktree_inaccessible"))?;
    if metadata_is_reparse(&canonical_metadata) || !canonical_metadata.file_type().is_dir() {
        return Err(incomplete("reparse_point"));
    }
    Ok(canonical)
}

fn open_pinned_file(path: &Path) -> std::io::Result<File> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS
        const FLAGS: u32 = 0x0020_0000 | 0x0200_0000;
        fs::OpenOptions::new()
            .read(true)
            .custom_flags(FLAGS)
            .open(path)
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
    }
    #[cfg(not(any(windows, unix)))]
    {
        fs::File::open(path)
    }
}

fn read_pinned_small_file(
    path: &Path,
    max_bytes: usize,
    missing_reason: &'static str,
    invalid_reason: &'static str,
) -> Result<Vec<u8>, SnapshotIncompleteError> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(incomplete(missing_reason))
        }
        Err(_) => return Err(incomplete(invalid_reason)),
    };
    if metadata_is_reparse(&metadata) {
        return Err(incomplete("reparse_point"));
    }
    if !metadata.file_type().is_file() || metadata.len() > max_bytes as u64 {
        return Err(incomplete(invalid_reason));
    }
    let file = match open_pinned_file(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(incomplete(missing_reason))
        }
        Err(_) => return Err(incomplete(invalid_reason)),
    };
    let metadata = file.metadata().map_err(|_| incomplete(invalid_reason))?;
    if metadata_is_reparse(&metadata) {
        return Err(incomplete("reparse_point"));
    }
    if !metadata.file_type().is_file() || metadata.len() > max_bytes as u64 {
        return Err(incomplete(invalid_reason));
    }
    let mut bytes = Vec::new();
    file.take(max_bytes as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| incomplete(invalid_reason))?;
    if bytes.len() > max_bytes {
        return Err(incomplete(invalid_reason));
    }
    Ok(bytes)
}

fn reject_unsafe_config_worktree(path: &Path) -> Result<(), SnapshotIncompleteError> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err(incomplete("invalid_git_layout")),
    };
    if metadata_is_reparse(&metadata) {
        return Err(incomplete("reparse_point"));
    }
    if !metadata.file_type().is_file() {
        return Err(incomplete("unsafe_git_config"));
    }
    let bytes = read_pinned_small_file(
        path,
        MAX_CONFIG_WORKTREE_BYTES,
        "invalid_git_layout",
        "unsafe_git_config",
    )?;
    let text = std::str::from_utf8(&bytes).map_err(|_| incomplete("unsafe_git_config"))?;
    let mut section = "";
    for raw_line in text.lines() {
        let line = raw_line.split(['#', ';']).next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if lower.starts_with('[') {
            if !matches!(lower.as_str(), "[core]" | "[extensions]") {
                return Err(incomplete("unsafe_git_config"));
            }
            section = if lower == "[core]" {
                "[core]"
            } else {
                "[extensions]"
            };
            continue;
        }
        let Some((key, _value)) = lower.split_once('=') else {
            return Err(incomplete("unsafe_git_config"));
        };
        let key = key.trim();
        let allowed = if section == "[core]" {
            matches!(
                key,
                "bare"
                    | "repositoryformatversion"
                    | "worktree"
                    | "ignorecase"
                    | "filemode"
                    | "symlinks"
                    | "autocrlf"
                    | "precomposeunicode"
                    | "safecrlf"
            )
        } else if section == "[extensions]" {
            matches!(key, "worktreeconfig")
        } else {
            false
        };
        if !allowed {
            return Err(incomplete("unsafe_git_config"));
        }
    }
    Ok(())
}

fn validate_snapshot_git_layout(
    worktree: &Path,
) -> Result<SnapshotGitLayout, SnapshotIncompleteError> {
    let canonical_worktree = canonical_non_reparse_directory(worktree)?;
    let dot_git = canonical_worktree.join(".git");
    let metadata = match fs::symlink_metadata(&dot_git) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(incomplete("git_metadata_missing"))
        }
        Err(_) => return Err(incomplete("worktree_inaccessible")),
    };
    if metadata_is_reparse(&metadata) {
        return Err(incomplete("reparse_point"));
    }
    if metadata.file_type().is_dir() {
        let git_dir = canonical_non_reparse_directory(&dot_git)?;
        if !git_dir.parent().is_some_and(|parent| {
            webcodex_runner_config::paths::paths_equal(parent, &canonical_worktree)
        }) {
            return Err(incomplete("invalid_git_layout"));
        }
        reject_unsafe_config_worktree(&git_dir.join("config.worktree"))?;
        return Ok(SnapshotGitLayout {
            worktree: canonical_worktree,
            git_dir,
        });
    }
    if !metadata.file_type().is_file() {
        return Err(incomplete("invalid_git_layout"));
    }
    let pointer_bytes = read_pinned_small_file(
        &dot_git,
        MAX_GIT_POINTER_BYTES,
        "git_metadata_missing",
        "invalid_git_layout",
    )?;
    let pointer_text =
        std::str::from_utf8(&pointer_bytes).map_err(|_| incomplete("invalid_git_layout"))?;
    let trimmed = pointer_text.trim_end_matches(['\r', '\n']);
    if trimmed.contains('\n') || trimmed.contains('\r') || trimmed.contains('\0') {
        return Err(incomplete("invalid_git_layout"));
    }
    let gitdir_ref = trimmed
        .strip_prefix("gitdir:")
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| incomplete("invalid_git_layout"))?;
    if Path::new(gitdir_ref).components().count() == 0 {
        return Err(incomplete("invalid_git_layout"));
    }
    let resolved_gitdir = if Path::new(gitdir_ref).is_absolute() {
        PathBuf::from(gitdir_ref)
    } else {
        canonical_worktree.join(gitdir_ref)
    };
    let canonical_gitdir = canonical_non_reparse_directory(&resolved_gitdir)?;

    let commondir_bytes = read_pinned_small_file(
        &canonical_gitdir.join("commondir"),
        MAX_GIT_POINTER_BYTES,
        "invalid_git_layout",
        "invalid_git_layout",
    )?;
    let commondir_text =
        std::str::from_utf8(&commondir_bytes).map_err(|_| incomplete("invalid_git_layout"))?;
    if commondir_text.contains('\r') || commondir_text.contains('\0') {
        return Err(incomplete("invalid_git_layout"));
    }
    let commondir_ref = commondir_text.trim();
    if commondir_ref.is_empty() || commondir_ref.contains('\n') {
        return Err(incomplete("invalid_git_layout"));
    }
    let commondir_candidate = if Path::new(commondir_ref).is_absolute() {
        PathBuf::from(commondir_ref)
    } else {
        canonical_gitdir.join(commondir_ref)
    };
    let canonical_commondir = canonical_non_reparse_directory(&commondir_candidate)?;
    if canonical_commondir
        .file_name()
        .and_then(|name| name.to_str())
        != Some(".git")
    {
        return Err(incomplete("invalid_git_layout"));
    }
    let Some(canonical_source_root) = canonical_commondir.parent() else {
        return Err(incomplete("invalid_git_layout"));
    };
    let canonical_source_root = canonical_non_reparse_directory(canonical_source_root)?;
    if !webcodex_runner_config::paths::paths_equal(
        &canonical_source_root.join(".git"),
        &canonical_commondir,
    ) {
        return Err(incomplete("invalid_git_layout"));
    }
    let expected_parent = canonical_commondir.join("worktrees");
    if !canonical_gitdir
        .parent()
        .is_some_and(|parent| webcodex_runner_config::paths::paths_equal(parent, &expected_parent))
    {
        return Err(incomplete("invalid_git_layout"));
    }
    let Some(name) = canonical_gitdir.file_name().and_then(|name| name.to_str()) else {
        return Err(incomplete("invalid_git_layout"));
    };
    if name.is_empty() || name == "." || name == ".." {
        return Err(incomplete("invalid_git_layout"));
    }
    reject_unsafe_config_worktree(&canonical_gitdir.join("config.worktree"))?;
    Ok(SnapshotGitLayout {
        worktree: canonical_worktree,
        git_dir: canonical_gitdir,
    })
}

fn git_cli_path(path: &Path) -> String {
    #[cfg(windows)]
    {
        use std::path::{Component, Prefix};

        let mut components = path.components();
        if let Some(Component::Prefix(prefix)) = components.next() {
            if let Prefix::VerbatimDisk(drive) = prefix.kind() {
                let mut rendered = PathBuf::from(format!("{}:\\", char::from(drive)));
                for component in components {
                    match component {
                        Component::RootDir => {}
                        Component::Normal(part) => rendered.push(part),
                        _ => return path.to_string_lossy().into_owned(),
                    }
                }
                return rendered.to_string_lossy().into_owned();
            }
        }
    }
    path.to_string_lossy().into_owned()
}

struct SnapshotGitGuard {
    root: PathBuf,
    hooks: PathBuf,
    attributes: PathBuf,
}

impl SnapshotGitGuard {
    fn create() -> Result<Self, SnapshotIncompleteError> {
        let root =
            std::env::temp_dir().join(format!("webcodex-tree-snapshot-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&root).map_err(|_| incomplete("git_guard_unavailable"))?;
        let hooks = root.join("hooks");
        let attributes = root.join("attributes");
        if fs::create_dir(&hooks).is_err() || fs::write(&attributes, []).is_err() {
            let _ = fs::remove_file(&attributes);
            let _ = fs::remove_dir_all(&root);
            return Err(incomplete("git_guard_unavailable"));
        }
        set_path_readonly(&hooks, true);
        set_path_readonly(&attributes, true);
        Ok(Self {
            root,
            hooks,
            attributes,
        })
    }
}

impl Drop for SnapshotGitGuard {
    fn drop(&mut self) {
        set_path_readonly(&self.hooks, false);
        set_path_readonly(&self.attributes, false);
        let _ = fs::remove_file(&self.attributes);
        let _ = fs::remove_dir(&self.hooks);
        let _ = fs::remove_dir(&self.root);
    }
}

fn set_path_readonly(path: &Path, readonly: bool) {
    if let Ok(metadata) = fs::symlink_metadata(path) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if metadata.is_dir() {
                let mode = if readonly { 0o555 } else { 0o755 };
                let mut permissions = metadata.permissions();
                permissions.set_mode(mode);
                let _ = fs::set_permissions(path, permissions);
            } else {
                let mode = if readonly { 0o444 } else { 0o644 };
                let mut permissions = metadata.permissions();
                permissions.set_mode(mode);
                let _ = fs::set_permissions(path, permissions);
            }
        }
        #[cfg(not(unix))]
        {
            let _ = metadata;
            let mut permissions = metadata.permissions();
            permissions.set_readonly(readonly);
            let _ = fs::set_permissions(path, permissions);
        }
    }
}

struct SnapshotGitContext {
    program: PathBuf,
    _guard: SnapshotGitGuard,
    worktree: PathBuf,
    git_dir: PathBuf,
}

impl SnapshotGitContext {
    fn create(worktree: &Path, git_dir: &Path) -> Result<Self, SnapshotIncompleteError> {
        let program = resolve_git_executable()?;
        let guard = SnapshotGitGuard::create()?;
        Ok(Self {
            program,
            _guard: guard,
            worktree: worktree.to_path_buf(),
            git_dir: git_dir.to_path_buf(),
        })
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(&self.program);
        let worktree = git_cli_path(&self.worktree);
        let git_dir = git_cli_path(&self.git_dir);
        let hooks = git_cli_path(&self._guard.hooks);
        let attributes = git_cli_path(&self._guard.attributes);
        let mut full_args: Vec<String> = vec![
            "--no-pager".to_string(),
            "--git-dir".to_string(),
            git_dir,
            "--work-tree".to_string(),
            worktree,
            "-c".to_string(),
            format!("core.hooksPath={hooks}"),
            "-c".to_string(),
            "core.fsmonitor=false".to_string(),
            "-c".to_string(),
            format!("core.attributesFile={attributes}"),
            "-c".to_string(),
            "core.bare=false".to_string(),
            "-c".to_string(),
            "core.quotepath=false".to_string(),
            "-c".to_string(),
            "core.autocrlf=false".to_string(),
            "-c".to_string(),
            "diff.external=".to_string(),
            "-c".to_string(),
            "commit.gpgsign=false".to_string(),
            "-c".to_string(),
            "filter.lfs.clean=".to_string(),
            "-c".to_string(),
            "filter.lfs.smudge=".to_string(),
            "-c".to_string(),
            "filter.lfs.process=".to_string(),
        ];
        full_args.extend(args.iter().map(|value| (*value).to_string()));
        command
            .args(full_args)
            .current_dir(&self.worktree)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command.env_clear();
        allowlisted_git_environment(&mut command);
        command.env("GIT_CONFIG_NOSYSTEM", "1");
        command.env("GIT_CONFIG_GLOBAL", git_cli_path(&self._guard.attributes));
        command.env("GIT_ATTR_NOSYSTEM", "1");
        command.env("GIT_TERMINAL_PROMPT", "0");
        command.env("GIT_OPTIONAL_LOCKS", "0");
        command
    }
}

fn allowlisted_git_environment(command: &mut Command) {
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

fn resolve_git_executable() -> Result<PathBuf, SnapshotIncompleteError> {
    let executable = if cfg!(windows) { "git.exe" } else { "git" };
    let path = std::env::var_os("PATH").ok_or_else(|| incomplete("git_executable_unavailable"))?;
    for directory in std::env::split_paths(&path) {
        if directory.as_os_str().is_empty() || !directory.is_absolute() {
            continue;
        }
        let Ok(directory) = std::path::absolute(&directory) else {
            continue;
        };
        if !directory.is_absolute() {
            continue;
        }
        let candidate = directory.join(executable);
        if candidate.is_file() && candidate.is_absolute() {
            return Ok(candidate);
        }
    }
    Err(incomplete("git_executable_unavailable"))
}

fn spawn_git_outside_appcontainer(command: &mut Command) -> std::io::Result<ManagedChild> {
    let policy = crate::webcodex_runner::config::RunnerPolicy::default();
    let options = webcodex_process::SpawnOptions {
        windows_creation_flags: if cfg!(windows) { 0x0800_0000 } else { 0 },
        windows_silent_child_breakaway: false,
        resource_limits: Some(policy.resource_limits()),
        sandbox: None,
    };
    ManagedChild::spawn_with_policy(command, options)
}

fn terminate_snapshot_child(child: &mut ManagedChild, budget: Duration) {
    let deadline = Instant::now() + budget;
    let _ = child.terminate_tree();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if Instant::now() >= deadline {
                    break;
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(_) => break,
        }
    }
    let remaining = deadline.saturating_duration_since(Instant::now());
    let _ = child.wait_tree_exit(remaining);
}

fn run_git_capture(
    context: &SnapshotGitContext,
    args: &[&str],
    deadline: Instant,
    max_output: usize,
    failure_reason: &'static str,
) -> Result<Vec<u8>, SnapshotIncompleteError> {
    check_deadline(deadline)?;
    let mut command = context.command(args);
    let mut child =
        spawn_git_outside_appcontainer(&mut command).map_err(|_| incomplete(failure_reason))?;
    let Some(stdout) = child.child_mut().stdout.take() else {
        terminate_snapshot_child(&mut child, SNAPSHOT_GIT_CLEANUP_TIMEOUT);
        return Err(incomplete(failure_reason));
    };
    let stderr = child.child_mut().stderr.take();
    let (stdout_tx, stdout_rx) = mpsc::sync_channel::<(Vec<u8>, bool)>(1);
    let stdout_thread = thread::spawn(move || {
        let mut reader = stdout;
        let mut collected = Vec::new();
        let mut capped = false;
        let mut buf = [0u8; 8192];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    let remaining = max_output.saturating_sub(collected.len());
                    let retain = remaining.min(n);
                    collected.extend_from_slice(&buf[..retain]);
                    if retain < n {
                        capped = true;
                    }
                }
                Err(_) => {
                    capped = true;
                    break;
                }
            }
        }
        let _ = stdout_tx.send((collected, capped));
    });
    let stderr_thread = stderr.map(|mut reader| {
        thread::spawn(move || {
            let mut buf = [0u8; 8192];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
        })
    });

    let mut status = None;
    let mut wait_error = false;
    loop {
        if Instant::now() >= deadline {
            terminate_snapshot_child(&mut child, SNAPSHOT_GIT_CLEANUP_TIMEOUT);
            return Err(incomplete("deadline_exceeded"));
        }
        match child.try_wait() {
            Ok(Some(exit)) => {
                status = Some(exit);
                break;
            }
            Ok(None) => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                thread::sleep(Duration::from_millis(10).min(remaining));
            }
            Err(_) => {
                wait_error = true;
                break;
            }
        }
    }
    if wait_error {
        terminate_snapshot_child(&mut child, SNAPSHOT_GIT_CLEANUP_TIMEOUT);
    } else {
        match child.try_tree_exit() {
            Ok(true) => {}
            _ => terminate_snapshot_child(&mut child, SNAPSHOT_GIT_CLEANUP_TIMEOUT),
        }
    }
    let cleanup_deadline = Instant::now() + SNAPSHOT_GIT_CLEANUP_TIMEOUT;
    let (stdout_bytes, stdout_capped) = stdout_rx
        .recv_timeout(cleanup_deadline.saturating_duration_since(Instant::now()))
        .unwrap_or((Vec::new(), true));
    if stdout_thread.is_finished() {
        let _ = stdout_thread.join();
    }
    if let Some(handle) = stderr_thread {
        if handle.is_finished() {
            let _ = handle.join();
        }
    }
    if wait_error || !matches!(status, Some(exit) if exit.success()) {
        return Err(incomplete(failure_reason));
    }
    if stdout_capped {
        return Err(incomplete(failure_reason));
    }
    Ok(stdout_bytes)
}

fn run_git_text(
    context: &SnapshotGitContext,
    args: &[&str],
    deadline: Instant,
    failure_reason: &'static str,
) -> Result<String, SnapshotIncompleteError> {
    let bytes = run_git_capture(context, args, deadline, 4096, failure_reason)?;
    String::from_utf8(bytes).map_err(|_| incomplete(failure_reason))
}

fn hash_index_file(
    git_dir: &Path,
    stream_budget: &mut StreamBudget,
    deadline: Instant,
) -> Result<(String, [u8; 32]), SnapshotIncompleteError> {
    let lock_path = git_dir.join("index.lock");
    match fs::symlink_metadata(&lock_path) {
        Ok(metadata) => {
            if metadata_is_reparse(&metadata) {
                return Err(incomplete("reparse_point"));
            }
            return Err(incomplete("index_locked"));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err(incomplete("index_locked")),
    }
    let index_path = git_dir.join("index");
    let metadata = match fs::symlink_metadata(&index_path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(incomplete("index_missing"))
        }
        Err(_) => return Err(incomplete("index_locked")),
    };
    if metadata_is_reparse(&metadata) {
        return Err(incomplete("reparse_point"));
    }
    if !metadata.file_type().is_file() {
        return Err(incomplete("index_invalid"));
    }
    let mut file = match open_pinned_file(&index_path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(incomplete("index_missing"))
        }
        Err(_) => return Err(incomplete("index_locked")),
    };
    let metadata = file.metadata().map_err(|_| incomplete("index_locked"))?;
    if metadata_is_reparse(&metadata) {
        return Err(incomplete("reparse_point"));
    }
    if !metadata.file_type().is_file() {
        return Err(incomplete("index_invalid"));
    }
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        check_deadline(deadline)?;
        let read = file
            .read(&mut buf)
            .map_err(|_| incomplete("index_locked"))?;
        if read == 0 {
            break;
        }
        stream_budget.consume(read as u64)?;
        hasher.update(&buf[..read]);
    }
    let raw: [u8; 32] = hasher.finalize().into();
    Ok((hex_lower(&raw), raw))
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(output, "{byte:02x}");
    }
    output
}

struct TreeWalkEntry {
    rel_path: String,
    canonical_mode: u32,
    content_sha256: [u8; 32],
}

fn is_build_cache_segment(segment: &str) -> bool {
    let folded = segment.to_lowercase();
    IGNORED_BUILD_CACHE_SEGMENTS
        .iter()
        .any(|candidate| *candidate == folded)
}

#[cfg(windows)]
fn record_case_collision(
    seen: &mut BTreeMap<String, String>,
    rel_path: &str,
) -> Result<(), SnapshotIncompleteError> {
    let folded = rel_path.to_lowercase();
    if let Some(existing) = seen.insert(folded, rel_path.to_string()) {
        if existing != rel_path {
            return Err(incomplete("case_collision"));
        }
    }
    Ok(())
}

fn canonical_mode(metadata: &fs::Metadata) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o111 != 0 {
            0o100755
        } else {
            0o100644
        }
    }
    #[cfg(not(unix))]
    {
        let _ = metadata;
        0o100644
    }
}

fn is_root_git_entry(rel_dir: &str, name: &str) -> bool {
    if !rel_dir.is_empty() {
        return false;
    }
    #[cfg(windows)]
    {
        name.trim_end_matches(['.', ' '])
            .eq_ignore_ascii_case(".git")
    }
    #[cfg(not(windows))]
    {
        name == ".git"
    }
}

fn collect_tree_entries(
    worktree: &Path,
    policy: VerificationIgnoredPolicy,
    limits: &TreeSnapshotLimits,
    deadline: Instant,
    stream_budget: &mut StreamBudget,
) -> Result<(Vec<TreeWalkEntry>, u64), SnapshotIncompleteError> {
    let mut entries = Vec::new();
    let mut total_bytes = 0u64;
    let mut stack: Vec<(PathBuf, String)> = vec![(worktree.to_path_buf(), String::new())];
    #[cfg(windows)]
    let mut case_seen: BTreeMap<String, String> = BTreeMap::new();

    while let Some((dir_path, rel_dir)) = stack.pop() {
        check_deadline(deadline)?;
        let read_dir = fs::read_dir(&dir_path).map_err(|_| incomplete("read_dir_failed"))?;
        for dir_entry in read_dir {
            check_deadline(deadline)?;
            let dir_entry = dir_entry.map_err(|_| incomplete("read_dir_failed"))?;
            let file_name = dir_entry.file_name();
            let name = file_name
                .to_str()
                .ok_or_else(|| incomplete("non_utf8_path"))?;
            if name.is_empty() || name == "." || name == ".." {
                return Err(incomplete("invalid_git_layout"));
            }
            let rel_path = if rel_dir.is_empty() {
                name.to_string()
            } else {
                format!("{rel_dir}/{name}")
            };
            if is_root_git_entry(&rel_dir, name) {
                continue;
            }
            let path = dir_entry.path();
            let metadata =
                fs::symlink_metadata(&path).map_err(|_| incomplete("metadata_failed"))?;
            if metadata_is_reparse(&metadata) {
                return Err(incomplete("reparse_point"));
            }
            if metadata.file_type().is_dir() {
                #[cfg(windows)]
                record_case_collision(&mut case_seen, &rel_path)?;
                if policy == VerificationIgnoredPolicy::ExcludeBuildCachesOnly
                    && is_build_cache_segment(name)
                {
                    continue;
                }
                stack.push((path, rel_path));
                continue;
            }
            if !metadata.file_type().is_file() {
                return Err(incomplete("unsupported_entry_type"));
            }
            #[cfg(windows)]
            record_case_collision(&mut case_seen, &rel_path)?;
            if entries.len() >= limits.max_files {
                return Err(incomplete("file_count_cap_exceeded"));
            }
            let mut file = open_pinned_file(&path).map_err(|_| incomplete("read_failed"))?;
            let handle_metadata = file.metadata().map_err(|_| incomplete("read_failed"))?;
            if metadata_is_reparse(&handle_metadata) {
                return Err(incomplete("reparse_point"));
            }
            if !handle_metadata.file_type().is_file() {
                return Err(incomplete("unsupported_entry_type"));
            }
            let mode = canonical_mode(&handle_metadata);
            let mut hasher = Sha256::new();
            let mut buf = [0u8; 64 * 1024];
            loop {
                check_deadline(deadline)?;
                let read = file.read(&mut buf).map_err(|_| incomplete("read_failed"))?;
                if read == 0 {
                    break;
                }
                stream_budget.consume(read as u64)?;
                total_bytes += read as u64;
                hasher.update(&buf[..read]);
            }
            let content_sha256: [u8; 32] = hasher.finalize().into();
            entries.push(TreeWalkEntry {
                rel_path,
                canonical_mode: mode,
                content_sha256,
            });
        }
    }
    Ok((entries, total_bytes))
}

fn compute_diff_sha256(
    git: &SnapshotGitContext,
    worktree: &Path,
    entries: &[TreeWalkEntry],
    deadline: Instant,
    empty_tree_oid: &str,
    stream_budget: &mut StreamBudget,
) -> Result<String, SnapshotIncompleteError> {
    let mut diff_hasher = Sha256::new();
    stream_git_diff(
        git,
        &[
            "diff",
            "--no-renames",
            "--full-index",
            "--no-textconv",
            "--no-ext-diff",
            "--binary",
            "HEAD",
            "--",
        ],
        deadline,
        stream_budget,
        &mut diff_hasher,
        empty_tree_oid,
    )?;

    let untracked_bytes = run_git_capture(
        git,
        &["ls-files", "--others", "--exclude-standard", "-z"],
        deadline,
        MAX_UNTRACKED_MANIFEST_BYTES,
        "invalid_git_manifest",
    )?;
    stream_budget.consume(untracked_bytes.len() as u64)?;
    let mut untracked_paths: Vec<String> = Vec::new();
    for raw in untracked_bytes.split(|byte| *byte == 0) {
        if raw.is_empty() {
            continue;
        }
        let path = std::str::from_utf8(raw).map_err(|_| incomplete("non_utf8_path"))?;
        validate_manifest_path(path)?;
        untracked_paths.push(path.to_string());
    }
    untracked_paths.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    untracked_paths.dedup();

    let entry_digests: BTreeMap<&str, [u8; 32]> = entries
        .iter()
        .map(|entry| (entry.rel_path.as_str(), entry.content_sha256))
        .collect();
    // Canonical manifest: sorted raw UTF-8 path framed as u64_be(path_len) +
    // path bytes followed by the 32-byte content digest. With no untracked
    // paths this contributes zero bytes.
    for rel_path in &untracked_paths {
        let digest = if let Some(digest) = entry_digests.get(rel_path.as_str()) {
            *digest
        } else {
            hash_untracked_file(worktree, rel_path, stream_budget, deadline)?
        };
        update_len_prefixed(&mut diff_hasher, rel_path.as_bytes());
        diff_hasher.update(digest);
    }
    Ok(format!("{:x}", diff_hasher.finalize()))
}

fn validate_manifest_path(path: &str) -> Result<(), SnapshotIncompleteError> {
    if path.is_empty() || path.len() > 4096 || path.contains('\0') {
        return Err(incomplete("invalid_git_manifest"));
    }
    if path.starts_with('/') || path.contains('\\') && cfg!(windows) {
        return Err(incomplete("invalid_git_manifest"));
    }
    for segment in path.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(incomplete("invalid_git_manifest"));
        }
    }
    Ok(())
}

fn hash_untracked_file(
    worktree: &Path,
    rel_path: &str,
    stream_budget: &mut StreamBudget,
    deadline: Instant,
) -> Result<[u8; 32], SnapshotIncompleteError> {
    let mut current = worktree.to_path_buf();
    let segments: Vec<&str> = rel_path.split('/').collect();
    for (index, segment) in segments.iter().enumerate() {
        current.push(segment);
        let metadata =
            fs::symlink_metadata(&current).map_err(|_| incomplete("diff_manifest_incomplete"))?;
        if metadata_is_reparse(&metadata) {
            return Err(incomplete("reparse_point"));
        }
        let is_last = index + 1 == segments.len();
        if is_last {
            if !metadata.file_type().is_file() {
                return Err(incomplete("diff_manifest_incomplete"));
            }
        } else if !metadata.file_type().is_dir() {
            return Err(incomplete("diff_manifest_incomplete"));
        }
    }
    let mut file =
        open_pinned_file(&current).map_err(|_| incomplete("diff_manifest_incomplete"))?;
    let metadata = file
        .metadata()
        .map_err(|_| incomplete("diff_manifest_incomplete"))?;
    if metadata_is_reparse(&metadata) || !metadata.file_type().is_file() {
        return Err(incomplete("diff_manifest_incomplete"));
    }
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        check_deadline(deadline)?;
        let read = file
            .read(&mut buf)
            .map_err(|_| incomplete("diff_manifest_incomplete"))?;
        if read == 0 {
            break;
        }
        stream_budget.consume(read as u64)?;
        hasher.update(&buf[..read]);
    }
    Ok(hasher.finalize().into())
}

fn stream_git_diff(
    context: &SnapshotGitContext,
    args: &[&str],
    deadline: Instant,
    stream_budget: &mut StreamBudget,
    hasher: &mut Sha256,
    empty_tree_oid: &str,
) -> Result<u64, SnapshotIncompleteError> {
    check_deadline(deadline)?;
    let mut command = context.command(args);
    // Read attributes from an empty tree so attacker-controlled worktree or
    // committed `.gitattributes` cannot trigger textconv/filter commands or
    // hide byte changes from the secondary diff digest.
    command.env("GIT_ATTR_SOURCE", empty_tree_oid);
    let mut child =
        spawn_git_outside_appcontainer(&mut command).map_err(|_| incomplete("git_diff_failed"))?;
    let Some(stdout) = child.child_mut().stdout.take() else {
        terminate_snapshot_child(&mut child, SNAPSHOT_GIT_CLEANUP_TIMEOUT);
        return Err(incomplete("git_diff_failed"));
    };
    let stderr = child.child_mut().stderr.take();
    let (tx, rx) = mpsc::sync_channel::<Vec<u8>>(8);
    let stdout_thread = thread::spawn(move || {
        let mut reader = stdout;
        let mut buf = [0u8; 8192];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if tx.send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });
    let stderr_thread = stderr.map(|mut reader| {
        thread::spawn(move || {
            let mut buf = [0u8; 8192];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
        })
    });

    let mut total = 0u64;
    let mut status = None;
    let mut wait_error = false;
    let mut stdout_closed = false;
    loop {
        if Instant::now() >= deadline {
            terminate_snapshot_child(&mut child, SNAPSHOT_GIT_CLEANUP_TIMEOUT);
            return Err(incomplete("deadline_exceeded"));
        }
        if !stdout_closed {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let wait = remaining.min(Duration::from_millis(20));
            match rx.recv_timeout(wait) {
                Ok(chunk) => {
                    let len = chunk.len() as u64;
                    if let Err(error) = stream_budget.consume(len) {
                        terminate_snapshot_child(&mut child, SNAPSHOT_GIT_CLEANUP_TIMEOUT);
                        return Err(error);
                    }
                    total += len;
                    hasher.update(&chunk);
                    continue;
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    stdout_closed = true;
                }
            }
        }
        if status.is_none() {
            match child.try_wait() {
                Ok(Some(exit)) => {
                    status = Some(exit);
                    match child.try_tree_exit() {
                        Ok(true) => {}
                        _ => {
                            let _ = child.terminate_tree();
                        }
                    }
                }
                Ok(None) => {
                    if stdout_closed {
                        let remaining = deadline.saturating_duration_since(Instant::now());
                        thread::sleep(Duration::from_millis(10).min(remaining));
                    }
                }
                Err(_) => {
                    wait_error = true;
                    break;
                }
            }
        } else if stdout_closed {
            break;
        }
    }
    if wait_error {
        terminate_snapshot_child(&mut child, SNAPSHOT_GIT_CLEANUP_TIMEOUT);
    }
    if stdout_thread.is_finished() {
        let _ = stdout_thread.join();
    }
    if let Some(handle) = stderr_thread {
        if handle.is_finished() {
            let _ = handle.join();
        }
    }
    if wait_error || !matches!(status, Some(exit) if exit.success()) {
        return Err(incomplete("git_diff_failed"));
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs as test_fs;

    struct TestRepo {
        _temp: tempfile::TempDir,
        root: PathBuf,
        source: PathBuf,
        empty_config: PathBuf,
    }

    fn git_program() -> PathBuf {
        resolve_git_executable().expect("git executable available")
    }

    fn git_env_command(repo: &TestRepo, program: &Path, args: &[&str]) -> Command {
        let mut command = Command::new(program);
        command
            .args(args)
            .current_dir(&repo.source)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command.env_clear();
        allowlisted_git_environment(&mut command);
        command.env("GIT_CONFIG_NOSYSTEM", "1");
        command.env("GIT_CONFIG_GLOBAL", git_cli_path(&repo.empty_config));
        command
    }

    impl TestRepo {
        fn new() -> Self {
            let temp = tempfile::tempdir().expect("tempdir");
            let root = std::fs::canonicalize(temp.path()).expect("canonical temp root");
            let source = root.join("source");
            test_fs::create_dir_all(&source).expect("source dir");
            let empty_config = root.join("empty.gitconfig");
            test_fs::write(&empty_config, []).expect("empty gitconfig");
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

        fn run_git_output(&self, args: &[&str]) -> std::process::Output {
            git_env_command(self, &git_program(), args)
                .output()
                .expect("run git")
        }

        fn git_ok(&self, args: &[&str]) -> String {
            let output = self.run_git_output(args);
            assert!(
                output.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&output.stderr)
            );
            String::from_utf8_lossy(&output.stdout).trim().to_string()
        }

        fn write(&self, relative: &str, bytes: &[u8]) {
            let path = self.source.join(relative);
            if let Some(parent) = path.parent() {
                test_fs::create_dir_all(parent).expect("create parent");
            }
            test_fs::write(path, bytes).expect("write file");
        }

        fn commit_all(&self, message: &str) {
            self.git_ok(&["add", "-A"]);
            self.git_ok(&["commit", "-q", "-m", message]);
        }
    }

    fn independent_write_len(hasher: &mut Sha256, bytes: &[u8]) {
        hasher.update((bytes.len() as u64).to_be_bytes());
        hasher.update(bytes);
    }

    fn independent_tree_hash(
        head_sha: &str,
        head_tree_sha: &str,
        index_sha: &[u8],
        policy: VerificationIgnoredPolicy,
        mut entries: Vec<(String, u32, [u8; 32])>,
    ) -> String {
        entries.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
        let mut hasher = Sha256::new();
        hasher.update(b"wc-verify-tree-v1\0");
        independent_write_len(&mut hasher, head_sha.as_bytes());
        independent_write_len(&mut hasher, head_tree_sha.as_bytes());
        hasher.update(index_sha);
        independent_write_len(&mut hasher, policy.as_str().as_bytes());
        hasher.update((entries.len() as u64).to_be_bytes());
        for (rel_path, mode, digest) in entries {
            independent_write_len(&mut hasher, rel_path.as_bytes());
            hasher.update([0x01u8]);
            hasher.update(mode.to_be_bytes());
            hasher.update(digest);
        }
        format!("{:x}", hasher.finalize())
    }

    fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
        Sha256::digest(bytes).into()
    }

    fn read_snapshot_file(path: &Path) -> Vec<u8> {
        test_fs::read(path).expect("read snapshot fixture file")
    }

    #[test]
    fn linked_worktree_byte_level_vectors_and_policy_grammar() {
        let repo = TestRepo::new();
        repo.write("README.md", b"root\n");
        repo.write("src/main.rs", b"fn main() {}\n");
        repo.write(".gitattributes", b"*.txt -diff\n");
        repo.write(".github/workflow.yml", b"name: ci\n");
        repo.write(".gitignore", b"*.env\nnode_modules/\ntarget/\n*.log\n");
        repo.commit_all("initial");
        let base_sha = repo.git_ok(&["rev-parse", "HEAD"]);
        let worktree = repo.root.join("worktree");
        let worktree_text = git_cli_path(&worktree);
        repo.git_ok(&["worktree", "add", "--detach", &worktree_text, "HEAD"]);

        test_fs::write(worktree.join("ignored.env"), b"secret=v1\n").unwrap();
        test_fs::create_dir_all(worktree.join("notes")).unwrap();
        test_fs::write(worktree.join("notes/plan.md"), b"plan\n").unwrap();
        test_fs::create_dir_all(worktree.join("node_modules/pkg")).unwrap();
        test_fs::write(
            worktree.join("node_modules/pkg/index.js"),
            b"module.exports = 1;\n",
        )
        .unwrap();
        test_fs::create_dir_all(worktree.join("target")).unwrap();
        test_fs::write(worktree.join("target/cache.bin"), b"cache bytes\n").unwrap();

        let pointer = test_fs::read_to_string(worktree.join(".git")).unwrap();
        let git_dir_text = pointer
            .trim()
            .strip_prefix("gitdir:")
            .expect("gitdir pointer")
            .trim();
        let git_dir = PathBuf::from(git_dir_text);
        let index_bytes = test_fs::read(git_dir.join("index")).unwrap();
        let index_digest: [u8; 32] = Sha256::digest(&index_bytes).into();

        let expected_head = repo.git_ok(&["rev-parse", "HEAD"]);
        let expected_tree = repo.git_ok(&["rev-parse", "HEAD^{tree}"]);
        assert_eq!(expected_head, base_sha);

        let files = |paths: &[&str]| -> Vec<(String, u32, [u8; 32])> {
            paths
                .iter()
                .map(|rel| {
                    let bytes = read_snapshot_file(&worktree.join(rel));
                    (rel.to_string(), 0o100644, sha256_bytes(&bytes))
                })
                .collect()
        };
        let exclude_paths = [
            ".gitattributes",
            ".github/workflow.yml",
            ".gitignore",
            "README.md",
            "ignored.env",
            "notes/plan.md",
            "src/main.rs",
        ];
        let strict_paths = [
            ".gitattributes",
            ".github/workflow.yml",
            ".gitignore",
            "README.md",
            "ignored.env",
            "node_modules/pkg/index.js",
            "notes/plan.md",
            "src/main.rs",
            "target/cache.bin",
        ];
        let expected_exclude_hash = independent_tree_hash(
            &expected_head,
            &expected_tree,
            &index_digest,
            VerificationIgnoredPolicy::ExcludeBuildCachesOnly,
            files(&exclude_paths),
        );
        let expected_strict_hash = independent_tree_hash(
            &expected_head,
            &expected_tree,
            &index_digest,
            VerificationIgnoredPolicy::StrictAllNonGit,
            files(&strict_paths),
        );

        let exclude = capture_verification_tree_snapshot(
            &worktree,
            VerificationIgnoredPolicy::ExcludeBuildCachesOnly,
        )
        .expect("exclude snapshot");
        let strict = capture_verification_tree_snapshot(
            &worktree,
            VerificationIgnoredPolicy::StrictAllNonGit,
        )
        .expect("strict snapshot");

        assert_eq!(
            exclude.algorithm,
            VerificationSnapshotAlgorithm::WcVerifyTreeV1
        );
        assert_eq!(
            exclude.completeness,
            VerificationSnapshotCompleteness::Complete
        );
        assert_eq!(
            exclude.ignored_policy,
            VerificationIgnoredPolicy::ExcludeBuildCachesOnly
        );
        assert_eq!(exclude.head_sha, expected_head);
        assert_eq!(exclude.head_tree_sha, expected_tree);
        assert_eq!(exclude.index_sha256, hex_lower(&index_digest));
        assert_eq!(exclude.entry_count, exclude_paths.len() as u64);
        assert_eq!(
            exclude.total_bytes,
            exclude_paths
                .iter()
                .map(|rel| test_fs::metadata(worktree.join(rel)).unwrap().len())
                .sum::<u64>()
        );
        assert_eq!(exclude.tree_snapshot_sha256, expected_exclude_hash);
        assert_eq!(strict.tree_snapshot_sha256, expected_strict_hash);
        assert_ne!(exclude.tree_snapshot_sha256, strict.tree_snapshot_sha256);
        assert_eq!(strict.entry_count, strict_paths.len() as u64);
        assert_eq!(strict.index_sha256, exclude.index_sha256);
        assert_eq!(strict.head_sha, exclude.head_sha);

        let expected_diff_manifest = {
            let mut hasher = Sha256::new();
            let path = "notes/plan.md";
            hasher.update((path.len() as u64).to_be_bytes());
            hasher.update(path.as_bytes());
            hasher.update(sha256_bytes(b"plan\n"));
            format!("{:x}", hasher.finalize())
        };
        assert_eq!(
            exclude.diff_sha256.as_deref(),
            Some(expected_diff_manifest.as_str())
        );
        assert_eq!(strict.diff_sha256, exclude.diff_sha256);
    }

    #[test]
    fn mtime_and_size_preserving_one_byte_edit_changes_snapshot() {
        let repo = TestRepo::new();
        repo.write("hello.txt", b"hello\n");
        repo.commit_all("initial");
        let first = capture_verification_tree_snapshot(
            &repo.source,
            VerificationIgnoredPolicy::ExcludeBuildCachesOnly,
        )
        .expect("first snapshot");

        let path = repo.source.join("hello.txt");
        let before = test_fs::metadata(&path).unwrap();
        let modified = before.modified().unwrap();
        test_fs::write(&path, b"hallo\n").unwrap();
        let file = test_fs::OpenOptions::new().write(true).open(&path).unwrap();
        file.set_times(std::fs::FileTimes::new().set_modified(modified))
            .unwrap();
        drop(file);
        let after = test_fs::metadata(&path).unwrap();
        assert_eq!(before.len(), after.len());
        assert_eq!(modified, after.modified().unwrap());

        let second = capture_verification_tree_snapshot(
            &repo.source,
            VerificationIgnoredPolicy::ExcludeBuildCachesOnly,
        )
        .expect("second snapshot");
        assert_eq!(first.head_sha, second.head_sha);
        assert_eq!(first.head_tree_sha, second.head_tree_sha);
        assert_eq!(first.index_sha256, second.index_sha256);
        assert_eq!(first.entry_count, second.entry_count);
        // The primary tree hash reads full file bytes and never trusts the
        // index stat cache or mtime; the secondary git-diff digest may remain
        // unchanged because Git itself skips the stat-identical worktree file.
        assert_ne!(first.tree_snapshot_sha256, second.tree_snapshot_sha256);
    }

    #[test]
    fn tracked_diff_over_two_megabytes_detects_one_byte_edit() {
        let repo = TestRepo::new();
        let mut content = vec![b'a'; 2 * 1024 * 1024 + 512];
        content.push(b'\n');
        repo.write("big.txt", &content);
        repo.commit_all("big file");
        let first = capture_verification_tree_snapshot(
            &repo.source,
            VerificationIgnoredPolicy::ExcludeBuildCachesOnly,
        )
        .expect("first big snapshot");

        content[1024 * 1024] = b'b';
        repo.write("big.txt", &content);
        let second = capture_verification_tree_snapshot(
            &repo.source,
            VerificationIgnoredPolicy::ExcludeBuildCachesOnly,
        )
        .expect("second big snapshot");
        assert_eq!(first.entry_count, second.entry_count);
        assert_ne!(first.tree_snapshot_sha256, second.tree_snapshot_sha256);
        assert_ne!(first.diff_sha256, second.diff_sha256);
    }

    #[test]
    fn ignored_config_edit_detected_and_build_cache_policy_exact() {
        let repo = TestRepo::new();
        repo.write(".gitignore", b"*.env\ntarget/\n");
        repo.write("src/lib.rs", b"pub fn one() {}\n");
        repo.commit_all("initial");
        repo.write("ignored.env", b"secret=v1\n");
        repo.write("target/cache.bin", b"cache-v1\n");

        let exclude1 = capture_verification_tree_snapshot(
            &repo.source,
            VerificationIgnoredPolicy::ExcludeBuildCachesOnly,
        )
        .expect("exclude1");
        let strict1 = capture_verification_tree_snapshot(
            &repo.source,
            VerificationIgnoredPolicy::StrictAllNonGit,
        )
        .expect("strict1");

        repo.write("ignored.env", b"secret=v2\n");
        let exclude2 = capture_verification_tree_snapshot(
            &repo.source,
            VerificationIgnoredPolicy::ExcludeBuildCachesOnly,
        )
        .expect("exclude2");
        assert_ne!(exclude1.tree_snapshot_sha256, exclude2.tree_snapshot_sha256);

        repo.write("target/cache.bin", b"cache-v2\n");
        let exclude3 = capture_verification_tree_snapshot(
            &repo.source,
            VerificationIgnoredPolicy::ExcludeBuildCachesOnly,
        )
        .expect("exclude3");
        assert_eq!(exclude2.tree_snapshot_sha256, exclude3.tree_snapshot_sha256);
        let strict3 = capture_verification_tree_snapshot(
            &repo.source,
            VerificationIgnoredPolicy::StrictAllNonGit,
        )
        .expect("strict3");
        assert_ne!(strict1.tree_snapshot_sha256, strict3.tree_snapshot_sha256);
        assert_eq!(strict1.entry_count, 4);
        assert_eq!(exclude1.entry_count, 3);
    }

    #[test]
    fn adversarial_git_attributes_and_repo_config_do_not_hide_edits() {
        let repo = TestRepo::new();
        repo.write(
            ".gitattributes",
            b"*.txt filter=evil diff=evil merge=evil binary\n*txt -text -diff\n",
        );
        repo.write("victim.txt", b"aaaa\n");
        repo.commit_all("initial");
        repo.git_ok(&["config", "core.hooksPath", "evil-hooks"]);
        repo.git_ok(&["config", "core.fsmonitor", "evil-fsmonitor"]);
        repo.git_ok(&["config", "diff.external", "evil-diff"]);
        repo.git_ok(&["config", "filter.evil.clean", "evil-filter"]);
        repo.git_ok(&["config", "filter.evil.smudge", "evil-filter"]);

        let first = capture_verification_tree_snapshot(
            &repo.source,
            VerificationIgnoredPolicy::ExcludeBuildCachesOnly,
        )
        .expect("first hostile snapshot");
        repo.write("victim.txt", b"aaab\n");
        let second = capture_verification_tree_snapshot(
            &repo.source,
            VerificationIgnoredPolicy::ExcludeBuildCachesOnly,
        )
        .expect("second hostile snapshot");
        assert_ne!(first.tree_snapshot_sha256, second.tree_snapshot_sha256);
        assert_ne!(first.diff_sha256, second.diff_sha256);
    }

    #[test]
    fn snapshot_limits_and_incomplete_conditions_fail_closed() {
        let repo = TestRepo::new();
        repo.write("data.txt", b"0123456789\n");
        repo.commit_all("initial");

        let file_cap = capture_verification_tree_snapshot_with_limits(
            &repo.source,
            VerificationIgnoredPolicy::ExcludeBuildCachesOnly,
            TreeSnapshotLimits {
                max_files: 0,
                ..TreeSnapshotLimits::default()
            },
        )
        .unwrap_err();
        assert_eq!(file_cap.reason, "file_count_cap_exceeded");

        let byte_cap = capture_verification_tree_snapshot_with_limits(
            &repo.source,
            VerificationIgnoredPolicy::ExcludeBuildCachesOnly,
            TreeSnapshotLimits {
                max_bytes: 5,
                ..TreeSnapshotLimits::default()
            },
        )
        .unwrap_err();
        assert_eq!(byte_cap.reason, "byte_cap_exceeded");

        let timeout = capture_verification_tree_snapshot_with_limits(
            &repo.source,
            VerificationIgnoredPolicy::ExcludeBuildCachesOnly,
            TreeSnapshotLimits {
                wall_deadline: Duration::ZERO,
                ..TreeSnapshotLimits::default()
            },
        )
        .unwrap_err();
        assert_eq!(timeout.reason, "deadline_exceeded");

        assert_eq!(MAX_TREE_SNAPSHOT_FILES, 10_000);
        assert_eq!(MAX_TREE_SNAPSHOT_BYTES, 256 * 1024 * 1024);

        test_fs::remove_file(repo.source.join(".git").join("index")).unwrap();
        let missing_index = capture_verification_tree_snapshot(
            &repo.source,
            VerificationIgnoredPolicy::ExcludeBuildCachesOnly,
        )
        .unwrap_err();
        assert_eq!(missing_index.reason, "index_missing");

        test_fs::write(repo.source.join(".git").join("index"), b"not-an-index").unwrap();
        test_fs::write(repo.source.join(".git").join("index.lock"), b"locked").unwrap();
        let locked_index = capture_verification_tree_snapshot(
            &repo.source,
            VerificationIgnoredPolicy::ExcludeBuildCachesOnly,
        )
        .unwrap_err();
        assert_eq!(locked_index.reason, "index_locked");
        test_fs::remove_file(repo.source.join(".git").join("index.lock")).unwrap();

        test_fs::write(
            repo.source.join(".git").join("config.worktree"),
            b"[core]\n\thooksPath = evil\n",
        )
        .unwrap();
        let unsafe_config = capture_verification_tree_snapshot(
            &repo.source,
            VerificationIgnoredPolicy::ExcludeBuildCachesOnly,
        )
        .unwrap_err();
        assert_eq!(unsafe_config.reason, "unsafe_git_config");
    }

    fn create_directory_reparse(link: &Path, target: &Path) {
        #[cfg(windows)]
        {
            test_fs::create_dir_all(target).unwrap();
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
            test_fs::create_dir_all(target).unwrap();
            std::os::unix::fs::symlink(target, link).unwrap();
        }
    }

    fn remove_directory_reparse(link: &Path) {
        #[cfg(windows)]
        {
            let _ = test_fs::remove_dir(link);
        }
        #[cfg(unix)]
        {
            let _ = test_fs::remove_file(link);
        }
    }

    #[test]
    fn reparse_point_inside_tree_fails_closed() {
        let repo = TestRepo::new();
        repo.write("README.md", b"root\n");
        repo.commit_all("initial");
        let outside = repo.root.join("outside");
        test_fs::create_dir_all(&outside).unwrap();
        test_fs::write(outside.join("secret.txt"), b"secret\n").unwrap();
        let link = repo.source.join("linked");
        create_directory_reparse(&link, &outside);
        let error = capture_verification_tree_snapshot(
            &repo.source,
            VerificationIgnoredPolicy::ExcludeBuildCachesOnly,
        )
        .unwrap_err();
        remove_directory_reparse(&link);
        assert_eq!(error.reason, "reparse_point");
    }

    #[cfg(windows)]
    #[test]
    fn windows_case_collision_detection_fails_closed() {
        let mut seen = BTreeMap::new();
        record_case_collision(&mut seen, "src/Readme.md").unwrap();
        let error = record_case_collision(&mut seen, "src/README.md").unwrap_err();
        assert_eq!(error.reason, "case_collision");
        let mut distinct = BTreeMap::new();
        record_case_collision(&mut distinct, "src/a.txt").unwrap();
        record_case_collision(&mut distinct, "src/b.txt").unwrap();

        // NTFS keeps U+0130 and `i` + combining dot distinct, while Rust
        // Unicode lowercasing folds both to the same path.
        let repo = TestRepo::new();
        repo.write("README.md", b"root\n");
        repo.commit_all("initial");
        test_fs::write(repo.source.join("\u{0130}.txt"), b"first\n").unwrap();
        test_fs::write(repo.source.join("i\u{0307}.txt"), b"second\n").unwrap();
        let error = capture_verification_tree_snapshot(
            &repo.source,
            VerificationIgnoredPolicy::ExcludeBuildCachesOnly,
        )
        .unwrap_err();
        assert_eq!(error.reason, "case_collision");
    }
}
