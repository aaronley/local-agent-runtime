use std::ffi::OsString;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use webcodex_core::control_plane::VerificationIgnoredPolicy;
use webcodex_core::runner_operation::{RunnerProjectOperation, RunnerProjectOperationKind};
use webcodex_runner_config::paths::paths_equal;

use crate::webcodex_runner::validation::tree_snapshot::capture_verification_tree_snapshot;

use super::super::config::RunnerPolicy;
use super::super::shell::canonicalize_existing;
use super::catalog::{
    effective_registration_source, parse_runner_project_toml, project_lineage, project_revision,
    project_root_fingerprint, project_wire_kind, run_git_bounded_with_env, BoundedGitOutput,
    AUTO_REGISTERED_REGISTRATION_SOURCE,
};
use super::lifecycle::{
    cleanup_unregister_tombstones, unregister_project_config, ProjectUnregisterError,
};
use super::registration::{
    bounded_project_name, build_project_toml_with_registration_source, choose_auto_project_id,
    load_project_files_for_path_resolution, projects_matching_canonical_path,
    resolve_managed_source_project, sanitized_project_basename, toml_basic_string,
    validate_model_network_project_ingress_authority, validate_project_op_id,
    validate_project_path_policy, validate_windows_project_root, write_project_toml_atomic,
    ProjectTomlWriteError,
};
use super::{project_registry_write_lock, structured_project_error_cmd, RunnerProjectFile};
use crate::webcodex_runner::output::{ok_cmd, CommandResult};

const MANAGED_WORKTREE_GIT_TIMEOUT: Duration = Duration::from_secs(20);
const MANAGED_WORKTREE_NAMESPACE: &str = ".webcodex-worktrees";
const MAX_GIT_POINTER_BYTES: usize = 8192;
const MAX_CONFIG_WORKTREE_BYTES: usize = 1024 * 1024;

fn metadata_is_reparse(metadata: &std::fs::Metadata) -> bool {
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

fn open_regular_file_no_reparse(path: &Path) -> Result<std::fs::File, &'static str> {
    #[cfg(windows)]
    let file = {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS
        const FLAGS: u32 = 0x0020_0000 | 0x0200_0000;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(FLAGS)
            .open(path)
            .map_err(|_| "worktree_git_failed")?
    };
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .map_err(|_| "worktree_git_failed")?
    };
    #[cfg(not(any(windows, unix)))]
    let file = std::fs::File::open(path).map_err(|_| "worktree_git_failed")?;
    let metadata = file.metadata().map_err(|_| "worktree_git_failed")?;
    if metadata_is_reparse(&metadata) || !metadata.file_type().is_file() {
        return Err("worktree_git_failed");
    }
    Ok(file)
}

fn read_bounded_regular_file(path: &Path, max_bytes: usize) -> Result<Vec<u8>, &'static str> {
    let file = open_regular_file_no_reparse(path)?;
    let metadata = file.metadata().map_err(|_| "worktree_git_failed")?;
    if metadata.len() > max_bytes as u64 {
        return Err("worktree_git_failed");
    }
    let mut bytes = Vec::new();
    file.take((max_bytes as u64) + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "worktree_git_failed")?;
    if bytes.len() > max_bytes {
        return Err("worktree_git_failed");
    }
    Ok(bytes)
}

fn non_reparse_directory(path: &Path) -> Result<PathBuf, &'static str> {
    let absolute = std::path::absolute(path).map_err(|_| "worktree_git_failed")?;
    for candidate in absolute
        .ancestors()
        .filter(|candidate| !candidate.as_os_str().is_empty())
    {
        let metadata = std::fs::symlink_metadata(candidate).map_err(|_| "worktree_git_failed")?;
        if metadata_is_reparse(&metadata) {
            return Err("worktree_git_failed");
        }
    }
    let metadata = std::fs::symlink_metadata(&absolute).map_err(|_| "worktree_git_failed")?;
    if metadata_is_reparse(&metadata) || !metadata.file_type().is_dir() {
        return Err("worktree_git_failed");
    }
    let canonical = canonicalize_existing(&absolute).map_err(|_| "worktree_git_failed")?;
    Ok(canonical)
}

fn reject_suspicious_config_worktree(path: &Path) -> Result<(), &'static str> {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err("worktree_git_failed"),
    };
    if metadata_is_reparse(&metadata) || !metadata.file_type().is_file() {
        return Err("worktree_git_failed");
    }
    let bytes = read_bounded_regular_file(path, MAX_CONFIG_WORKTREE_BYTES)?;
    let text = std::str::from_utf8(&bytes).map_err(|_| "worktree_git_failed")?;
    let mut section = "";
    for raw_line in text.lines() {
        let line = raw_line.split(['#', ';']).next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if lower.starts_with('[') {
            if !matches!(lower.as_str(), "[core]" | "[extensions]") {
                return Err("unsafe_git_config");
            }
            section = match lower.as_str() {
                "[core]" => "[core]",
                _ => "[extensions]",
            };
            continue;
        }
        let Some((key, _value)) = lower.split_once('=') else {
            return Err("unsafe_git_config");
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
            return Err("unsafe_git_config");
        }
    }
    Ok(())
}

fn reject_suspicious_source_config(path: &Path) -> Result<(), &'static str> {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err("worktree_git_failed"),
    };
    if metadata_is_reparse(&metadata) || !metadata.file_type().is_file() {
        return Err("worktree_git_failed");
    }
    let bytes = read_bounded_regular_file(path, MAX_CONFIG_WORKTREE_BYTES)?;
    let text = std::str::from_utf8(&bytes).map_err(|_| "worktree_git_failed")?;
    let mut section = String::new();
    for raw_line in text.lines() {
        let line = raw_line.split(['#', ';']).next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if lower.starts_with('[') {
            let Some(end) = lower.find(']') else {
                return Err("unsafe_git_config");
            };
            let header = &lower[1..end];
            let base = header
                .split(|ch: char| ch.is_whitespace() || ch == '.' || ch == '"')
                .next()
                .unwrap_or("");
            if matches!(base, "include" | "includeif") {
                return Err("unsafe_git_config");
            }
            section = base.to_string();
            continue;
        }
        let key = lower
            .split_once('=')
            .map(|(key, _)| key)
            .unwrap_or(lower.as_str())
            .trim();
        let forbidden = match section.as_str() {
            "core" => matches!(
                key,
                "hookspath" | "fsmonitor" | "sshcommand" | "editor" | "pager"
            ),
            "diff" => key == "external" || key.ends_with(".external"),
            "credential" => key == "helper" || key.ends_with(".helper"),
            "filter" => matches!(key, "clean" | "smudge" | "process"),
            "merge" => key == "driver" || key.ends_with(".driver"),
            _ => {
                matches!(
                    key,
                    "core.hookspath"
                        | "core.fsmonitor"
                        | "core.sshcommand"
                        | "core.editor"
                        | "core.pager"
                        | "diff.external"
                        | "credential.helper"
                ) || key.ends_with(".clean")
                    || key.ends_with(".smudge")
                    || key.ends_with(".process")
                    || key.ends_with(".driver")
            }
        };
        if forbidden {
            return Err("unsafe_git_config");
        }
    }
    Ok(())
}

fn check_git_attributes_file(path: &Path) -> Result<(), &'static str> {
    let bytes = read_bounded_regular_file(path, MAX_CONFIG_WORKTREE_BYTES)?;
    let text = std::str::from_utf8(&bytes).map_err(|_| "worktree_git_failed")?;
    for raw_line in text.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut tokens = line.split_whitespace();
        let Some(_pattern) = tokens.next() else {
            continue;
        };
        for token in tokens {
            let lower = token.to_ascii_lowercase();
            if lower == "filter"
                || lower == "diff"
                || lower == "merge"
                || lower.starts_with("filter=")
                || lower.starts_with("diff=")
                || lower.starts_with("merge=")
            {
                return Err("unsafe_git_attributes");
            }
        }
    }
    Ok(())
}

fn reject_suspicious_git_attributes(worktree: &Path) -> Result<(), &'static str> {
    const MAX_ATTRIBUTES_WALK_ENTRIES: usize = 200_000;
    let mut stack = vec![worktree.to_path_buf()];
    let mut visited = 0usize;
    while let Some(dir) = stack.pop() {
        let entries = std::fs::read_dir(&dir).map_err(|_| "worktree_git_failed")?;
        for entry in entries {
            visited += 1;
            if visited > MAX_ATTRIBUTES_WALK_ENTRIES {
                return Err("worktree_git_failed");
            }
            let entry = entry.map_err(|_| "worktree_git_failed")?;
            let path = entry.path();
            let file_name = entry.file_name();
            if file_name == ".git" || file_name == "target" || file_name == "node_modules" {
                continue;
            }
            let metadata = std::fs::symlink_metadata(&path).map_err(|_| "worktree_git_failed")?;
            if metadata_is_reparse(&metadata) {
                continue;
            }
            if metadata.is_dir() {
                stack.push(path);
            } else if file_name == ".gitattributes" {
                if !metadata.file_type().is_file() {
                    return Err("worktree_git_failed");
                }
                check_git_attributes_file(&path)?;
            }
        }
    }
    Ok(())
}

/// Validates the exact managed-worktree Git layout and returns the canonical
/// worktree and pinned worktree gitdir paths. The caller must already hold the
/// canonical source repository root.
fn validate_hardened_worktree_git(
    worktree: &Path,
    source_root: &Path,
) -> Result<(PathBuf, PathBuf, PathBuf), &'static str> {
    let canonical_worktree = non_reparse_directory(worktree)?;
    let canonical_source = non_reparse_directory(source_root)?;
    let source_git = non_reparse_directory(&canonical_source.join(".git"))?;
    reject_suspicious_source_config(&source_git.join("config"))?;
    let dot_git = canonical_worktree.join(".git");
    let pointer = read_bounded_regular_file(&dot_git, MAX_GIT_POINTER_BYTES)?;
    let pointer_text = std::str::from_utf8(&pointer).map_err(|_| "worktree_git_failed")?;
    let trimmed = pointer_text.trim_end_matches(['\r', '\n']);
    if trimmed.contains('\n') || trimmed.contains('\r') || trimmed.contains('\0') {
        return Err("worktree_git_failed");
    }
    let gitdir_ref = trimmed
        .strip_prefix("gitdir:")
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or("worktree_git_failed")?;
    if Path::new(gitdir_ref).components().count() == 0 {
        return Err("worktree_git_failed");
    }
    let resolved_gitdir = if Path::new(gitdir_ref).is_absolute() {
        PathBuf::from(gitdir_ref)
    } else {
        canonical_worktree.join(gitdir_ref)
    };
    let canonical_gitdir = non_reparse_directory(&resolved_gitdir)?;
    let expected_parent = source_git.join("worktrees");
    if canonical_gitdir.parent() != Some(expected_parent.as_path()) {
        return Err("worktree_git_failed");
    }
    let Some(name) = canonical_gitdir.file_name() else {
        return Err("worktree_git_failed");
    };
    if name.is_empty() || name == "." || name == ".." {
        return Err("worktree_git_failed");
    }
    let commondir_path = canonical_gitdir.join("commondir");
    let commondir_bytes = read_bounded_regular_file(&commondir_path, MAX_GIT_POINTER_BYTES)?;
    let commondir_text =
        std::str::from_utf8(&commondir_bytes).map_err(|_| "worktree_git_failed")?;
    if commondir_text.contains('\r') || commondir_text.contains('\0') {
        return Err("worktree_git_failed");
    }
    let commondir_ref = commondir_text.trim();
    if commondir_ref.is_empty() || commondir_ref.contains('\n') {
        return Err("worktree_git_failed");
    }
    let commondir_candidate = if Path::new(commondir_ref).is_absolute() {
        PathBuf::from(commondir_ref)
    } else {
        canonical_gitdir.join(commondir_ref)
    };
    let canonical_commondir = non_reparse_directory(&commondir_candidate)?;
    if !paths_equal(&canonical_commondir, &source_git) {
        return Err("worktree_git_failed");
    }
    reject_suspicious_config_worktree(&canonical_gitdir.join("config.worktree"))?;
    Ok((canonical_worktree, source_git, canonical_gitdir))
}

/// Resolves the Git metadata directory for an ordinary repository or a linked
/// managed worktree, validating non-reparse layout and commondir/pointer
/// consistency before returning `(worktree, git_dir)`.
fn resolve_git_metadata_for_path(path: &Path) -> Result<(PathBuf, PathBuf), &'static str> {
    let canonical_worktree = non_reparse_directory(path)?;
    let dot_git = canonical_worktree.join(".git");
    let metadata = std::fs::symlink_metadata(&dot_git).map_err(|_| "worktree_git_failed")?;
    if metadata_is_reparse(&metadata) {
        return Err("worktree_git_failed");
    }
    if metadata.file_type().is_dir() {
        let git_dir = non_reparse_directory(&dot_git)?;
        if git_dir.parent() != Some(canonical_worktree.as_path()) {
            return Err("worktree_git_failed");
        }
        return Ok((canonical_worktree, git_dir));
    }
    if !metadata.file_type().is_file() {
        return Err("worktree_git_failed");
    }
    let pointer = read_bounded_regular_file(&dot_git, MAX_GIT_POINTER_BYTES)?;
    let pointer_text = std::str::from_utf8(&pointer).map_err(|_| "worktree_git_failed")?;
    let trimmed = pointer_text.trim_end_matches(['\r', '\n']);
    if trimmed.contains('\n') || trimmed.contains('\r') || trimmed.contains('\0') {
        return Err("worktree_git_failed");
    }
    let gitdir_ref = trimmed
        .strip_prefix("gitdir:")
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or("worktree_git_failed")?;
    let resolved = if Path::new(gitdir_ref).is_absolute() {
        PathBuf::from(gitdir_ref)
    } else {
        canonical_worktree.join(gitdir_ref)
    };
    let canonical_gitdir = non_reparse_directory(&resolved)?;
    let commondir_bytes =
        read_bounded_regular_file(&canonical_gitdir.join("commondir"), MAX_GIT_POINTER_BYTES)?;
    let commondir_text =
        std::str::from_utf8(&commondir_bytes).map_err(|_| "worktree_git_failed")?;
    if commondir_text.contains('\r') || commondir_text.contains('\0') {
        return Err("worktree_git_failed");
    }
    let commondir_ref = commondir_text.trim();
    if commondir_ref.is_empty() || commondir_ref.contains('\n') {
        return Err("worktree_git_failed");
    }
    let commondir_candidate = if Path::new(commondir_ref).is_absolute() {
        PathBuf::from(commondir_ref)
    } else {
        canonical_gitdir.join(commondir_ref)
    };
    let source_git = non_reparse_directory(&commondir_candidate)?;
    let Some(source_root) = source_git.parent() else {
        return Err("worktree_git_failed");
    };
    let expected_parent = source_git.join("worktrees");
    if canonical_gitdir.parent() != Some(expected_parent.as_path()) {
        return Err("worktree_git_failed");
    }
    let source_root = non_reparse_directory(source_root)?;
    let (_, _, validated_gitdir) =
        validate_hardened_worktree_git(&canonical_worktree, &source_root)?;
    if !paths_equal(&validated_gitdir, &canonical_gitdir) {
        return Err("worktree_git_failed");
    }
    Ok((canonical_worktree, canonical_gitdir))
}

struct HardenedGitGuard {
    dir: PathBuf,
    attributes: PathBuf,
}

impl HardenedGitGuard {
    fn create() -> Result<Self, &'static str> {
        let dir = std::env::temp_dir().join(format!("webcodex-git-guard-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).map_err(|_| "worktree_git_failed")?;
        let attributes = dir.join("attributes");
        if std::fs::write(&attributes, []).is_err() {
            let _ = std::fs::remove_dir(&dir);
            return Err("worktree_git_failed");
        }
        if let Ok(metadata) = std::fs::metadata(&attributes) {
            let mut permissions = metadata.permissions();
            permissions.set_readonly(true);
            let _ = std::fs::set_permissions(&attributes, permissions);
        }
        Ok(Self { dir, attributes })
    }
}

impl Drop for HardenedGitGuard {
    fn drop(&mut self) {
        if let Ok(metadata) = std::fs::metadata(&self.attributes) {
            let mut permissions = metadata.permissions();
            permissions.set_readonly(false);
            let _ = std::fs::set_permissions(&self.attributes, permissions);
        }
        let _ = std::fs::remove_file(&self.attributes);
        let _ = std::fs::remove_dir(&self.dir);
    }
}

fn run_hardened_git(
    worktree: &Path,
    git_dir: &Path,
    args: &[&str],
    timeout: Duration,
    extra_env: &[(String, OsString)],
) -> Result<BoundedGitOutput, &'static str> {
    let guard = HardenedGitGuard::create()?;
    let worktree_string = managed_worktree_git_cli_path(worktree);
    let git_dir_string = managed_worktree_git_cli_path(git_dir);
    let guard_dir_string = managed_worktree_git_cli_path(&guard.dir);
    let guard_attr_string = managed_worktree_git_cli_path(&guard.attributes);
    let hooks_path = format!("core.hooksPath={guard_dir_string}");
    let attributes_file = format!("core.attributesFile={guard_attr_string}");
    let mut full_args: Vec<String> = vec![
        "--no-pager".to_string(),
        "--git-dir".to_string(),
        git_dir_string,
        "--work-tree".to_string(),
        worktree_string,
        "-c".to_string(),
        hooks_path,
        "-c".to_string(),
        "core.fsmonitor=false".to_string(),
        "-c".to_string(),
        attributes_file,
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
    let arg_refs: Vec<&str> = full_args.iter().map(String::as_str).collect();
    let mut hardened_env: Vec<(String, OsString)> = Vec::with_capacity(extra_env.len() + 2);
    hardened_env.push(("GIT_CONFIG_NOSYSTEM".to_string(), OsString::from("1")));
    hardened_env.push((
        "GIT_CONFIG_GLOBAL".to_string(),
        OsString::from(&guard_attr_string),
    ));
    hardened_env.extend(extra_env.iter().cloned());
    run_git_bounded_with_env(worktree, &arg_refs, timeout, None, &hardened_env)
        .map_err(|_| "worktree_git_failed")
}

fn hardened_git_text(
    worktree: &Path,
    git_dir: &Path,
    args: &[&str],
) -> Result<String, &'static str> {
    let output = run_hardened_git(worktree, git_dir, args, MANAGED_WORKTREE_GIT_TIMEOUT, &[])?;
    if output.status.success() && !output.stdout_capped && !output.stderr_capped {
        String::from_utf8(output.stdout)
            .map(|value| value.trim().to_string())
            .map_err(|_| "worktree_git_failed")
    } else {
        Err("worktree_git_failed")
    }
}

fn safe_branch_name(value: &str) -> bool {
    if value.is_empty() || value.len() > 255 || value == "HEAD" {
        return false;
    }
    if value.starts_with('/')
        || value.ends_with('/')
        || value.starts_with('.')
        || value.starts_with('-')
        || value.ends_with('.')
        || value.contains("..")
        || value.contains("//")
        || value.contains("@{")
        || value.contains('\0')
    {
        return false;
    }
    if value.chars().any(|ch| {
        ch.is_control()
            || ch.is_whitespace()
            || matches!(ch, '~' | '^' | ':' | '?' | '*' | '[' | '\\')
    }) {
        return false;
    }
    value.split('/').all(|component| {
        !component.is_empty()
            && !component.starts_with('.')
            && !component.ends_with('.')
            && !component.ends_with(".lock")
    })
}

/// The slug is routing text, not recovery identity. Only a registered exact
/// operation establishes whether an occupied path is ours or a collision.
fn choose_managed_destination(
    root: &Path,
    source: &Path,
    operation_id: &str,
    projects: &[RunnerProjectFile],
) -> Result<PathBuf, &'static str> {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    hash.update(b"webcodex/managed-worktree-routing/v1\0");
    hash.update(operation_id.as_bytes());
    let digest = format!("{:x}", hash.finalize());
    for length in [8, 12, 16, 24, 32, 48, 64] {
        let candidate = root.join(format!(
            "{}-{}",
            sanitized_project_basename(source),
            &digest[..length]
        ));
        match std::fs::symlink_metadata(&candidate) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(candidate),
            Err(_) => return Err("managed_worktree_recovery_conflict"),
            Ok(_) => {}
        }
        let existing =
            canonicalize_existing(&candidate).map_err(|_| "managed_worktree_recovery_conflict")?;
        let matches = projects_matching_canonical_path(projects, &existing);
        let [project] = matches.as_slice() else {
            return Err("managed_worktree_recovery_conflict");
        };
        let other = project
            .managed_operation_id
            .as_deref()
            .filter(|id| project.managed_worktree && uuid::Uuid::parse_str(id).is_ok())
            .ok_or("managed_worktree_recovery_conflict")?;
        if other == operation_id {
            return Ok(candidate);
        }
    }
    Err("managed_worktree_recovery_conflict")
}

fn managed_worktree_error(
    start: Instant,
    error_kind: &'static str,
    state_changed: bool,
    base_ref: Option<&str>,
    base_sha: Option<&str>,
    source_dirty: Option<bool>,
) -> CommandResult {
    structured_project_error_cmd(
        start,
        error_kind,
        state_changed,
        serde_json::json!({
            "base_ref": base_ref,
            "base_sha": base_sha,
            "source_dirty": source_dirty,
        }),
    )
}

fn managed_worktree_git_text(path: &Path, args: &[&str]) -> Result<String, &'static str> {
    let (worktree, git_dir) = resolve_git_metadata_for_path(path)?;
    hardened_git_text(&worktree, &git_dir, args)
}

fn exact_git_commit(source: &Path, base_ref: &str) -> Result<String, &'static str> {
    let (worktree, git_dir) =
        resolve_git_metadata_for_path(source).map_err(|_| "base_ref_resolution_failed")?;
    let commit_ref = format!("{base_ref}^{{commit}}");
    let output = run_hardened_git(
        &worktree,
        &git_dir,
        &[
            "rev-parse",
            "--verify",
            "--end-of-options",
            commit_ref.as_str(),
        ],
        MANAGED_WORKTREE_GIT_TIMEOUT,
        &[],
    )
    .map_err(|_| "base_ref_resolution_failed")?;
    if !output.status.success() || output.stdout_capped {
        return Err("base_ref_resolution_failed");
    }
    let sha = String::from_utf8(output.stdout)
        .map_err(|_| "base_ref_resolution_failed")?
        .trim()
        .to_string();
    if !matches!(sha.len(), 40 | 64) || !sha.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("base_ref_resolution_failed");
    }
    Ok(sha.to_ascii_lowercase())
}

fn managed_worktree_namespace_candidate(
    policy: &RunnerPolicy,
    source: &Path,
) -> Result<PathBuf, &'static str> {
    if policy.managed_worktree_root.is_some() {
        let root = validate_configured_managed_worktree_root(policy, Some(source))?;
        return Ok(root);
    }
    let mut roots = webcodex_runner_config::paths::canonicalize_usable_allowed_roots(
        &policy.allowed_roots,
        source,
    );
    roots.sort_by_key(|root| std::cmp::Reverse(root.components().count()));
    for root in roots {
        if !webcodex_runner_config::paths::path_is_within(source, &root) {
            continue;
        }

        let candidate = root.join(MANAGED_WORKTREE_NAMESPACE);
        if webcodex_runner_config::paths::path_is_within(&candidate, source) {
            continue;
        }
        return Ok(candidate);
    }
    if policy.allow_cwd_anywhere {
        let parent = source.parent().ok_or("managed_worktree_root_unavailable")?;
        let parent =
            canonicalize_existing(parent).map_err(|_| "managed_worktree_root_unavailable")?;
        if !paths_equal(&parent, source) {
            return Ok(parent.join(MANAGED_WORKTREE_NAMESPACE));
        }
    }
    Err("managed_worktree_root_unavailable")
}

fn validate_configured_managed_worktree_root(
    policy: &RunnerPolicy,
    source: Option<&Path>,
) -> Result<PathBuf, &'static str> {
    let Some(configured) = policy.managed_worktree_root.as_ref() else {
        return Err("managed_worktree_root_unavailable");
    };
    let metadata =
        std::fs::symlink_metadata(configured).map_err(|_| "managed_worktree_root_unavailable")?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err("managed_worktree_root_unsafe");
    }
    let root =
        canonicalize_existing(configured).map_err(|_| "managed_worktree_root_unavailable")?;
    if !paths_equal(&root, configured)
        || source.is_some_and(|source| webcodex_runner_config::paths::path_is_within(&root, source))
        || validate_project_path_policy(policy, &root).is_err()
    {
        return Err("managed_worktree_root_unsafe");
    }
    Ok(root)
}

/// Materialize the Runner-owned managed-worktree namespace inside the current
/// Runner filesystem policy. The caller never selects this destination, but the
/// resulting Project must remain usable by the ordinary file/shell/process paths,
/// which continue to enforce `allowed_roots`.
fn ensure_managed_worktree_root(
    policy: &RunnerPolicy,
    source: &Path,
) -> Result<PathBuf, &'static str> {
    if policy.managed_worktree_root.is_some() {
        return managed_worktree_namespace_candidate(policy, source);
    }
    let candidate = managed_worktree_namespace_candidate(policy, source)?;
    match std::fs::symlink_metadata(&candidate) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Err("managed_worktree_root_unsafe");
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            match std::fs::create_dir(&candidate) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(_) => return Err("managed_worktree_root_unavailable"),
            }
        }
        Err(_) => return Err("managed_worktree_root_unavailable"),
    }

    let root =
        canonicalize_existing(&candidate).map_err(|_| "managed_worktree_root_unavailable")?;
    if !paths_equal(&root, &candidate)
        || validate_project_path_policy(policy, &root).is_err()
        || webcodex_runner_config::paths::path_is_within(&root, source)
    {
        return Err("managed_worktree_root_unsafe");
    }
    Ok(root)
}
fn valid_project_root_fingerprint(value: &str) -> bool {
    value
        .strip_prefix(webcodex_core::runner_protocol::PROJECT_ROOT_FINGERPRINT_PREFIX)
        .is_some_and(|digest| {
            digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit())
        })
}

/// Render an already-authorized managed-worktree destination for Git's CLI.
///
/// Rust canonicalization commonly returns `\\?\C:\...` on Windows. Win32
/// filesystem APIs accept that identity, but Git for Windows does not reliably
/// accept the verbatim-disk spelling as a `git worktree add` destination. Keep
/// canonical PathBuf values for policy, registry, recovery, and identity checks;
/// only the child-process argv gets the equivalent ordinary local-disk spelling.
pub(super) fn managed_worktree_git_cli_path(path: &Path) -> String {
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

fn source_mentions_worktree_path(source: &Path, worktree: &Path) -> Result<bool, &'static str> {
    let listing = managed_worktree_git_text(source, &["worktree", "list", "--porcelain"])?;
    Ok(listing
        .lines()
        .filter_map(|line| line.strip_prefix("worktree "))
        .any(|path| paths_equal(Path::new(path), worktree)))
}

fn managed_worktree_project_toml(
    id: &str,
    name: &str,
    worktree: &str,
    source: &str,
    source_project_id: &str,
    source_root_fingerprint: &str,
    base_ref: &str,
    base_sha: &str,
    operation_id: &str,
) -> String {
    let mut content = build_project_toml_with_registration_source(
        id,
        name,
        worktree,
        Some(AUTO_REGISTERED_REGISTRATION_SOURCE),
        &None,
        true,
    );
    content.push_str("managed_worktree = true\n");
    content.push_str(&format!(
        "registration_incarnation = \"{}\"\n",
        uuid::Uuid::new_v4()
    ));
    content.push_str(&format!("managed_source = {}\n", toml_basic_string(source)));
    content.push_str(&format!(
        "managed_source_project_id = {}\n",
        toml_basic_string(source_project_id)
    ));
    content.push_str(&format!(
        "managed_source_root_fingerprint = {}\n",
        toml_basic_string(source_root_fingerprint)
    ));
    content.push_str(&format!(
        "managed_base_ref = {}\n",
        toml_basic_string(base_ref)
    ));
    content.push_str(&format!(
        "managed_base_sha = {}\n",
        toml_basic_string(base_sha)
    ));
    content.push_str(&format!(
        "managed_operation_id = {}\n",
        toml_basic_string(operation_id)
    ));
    content
}

fn managed_worktree_success(
    start: Instant,
    client_id: &str,
    project: &RunnerProjectFile,
    worktree: &Path,
    base_ref: &str,
    base_sha: &str,
    source_dirty: bool,
    outcome: &'static str,
    registered: bool,
    changed: bool,
) -> CommandResult {
    ok_cmd(
        start,
        serde_json::json!({
            "id": format!("agent:{}:{}", client_id, project.id),
            "agent_project_id": project.id,
            "client_id": client_id,
            "name": project.name,
            "path": worktree.to_string_lossy(),
            "kind": project_wire_kind(project),
            "registration_source": effective_registration_source(project).as_str(),
            "description": project.description,
            "allow_patch": project.allow_patch,
            "disabled": project.disabled,
            "revision": project_revision(project),
            "root_fingerprint": project_root_fingerprint(worktree),
            "registration_incarnation": project.registration_incarnation,
            "lineage": project_lineage(project),
            "source": "managed_worktree",
            "outcome": outcome,
            "registered": registered,
            "created_config": registered,
            "changed": changed,
            "recovered": outcome == "managed_worktree_recovered",
            "managed": true,
            "base_ref": base_ref,
            "base_sha": base_sha,
            "source_dirty": source_dirty,
        }),
    )
}

fn resume_managed_worktree(
    start: Instant,
    policy: &RunnerPolicy,
    project_registry_dir: &Path,
    client_id: &str,
    source_root: &Path,
    source_dirty: bool,
    requested_base_ref: Option<&str>,
    resume_project_id: &str,
) -> CommandResult {
    if policy.managed_worktree_root.is_some()
        && validate_configured_managed_worktree_root(policy, Some(source_root)).is_err()
    {
        return managed_worktree_error(
            start,
            "managed_worktree_root_unsafe",
            false,
            requested_base_ref,
            None,
            Some(source_dirty),
        );
    }
    if validate_project_op_id(resume_project_id).is_err() {
        return managed_worktree_error(
            start,
            "invalid_request",
            false,
            requested_base_ref,
            None,
            Some(source_dirty),
        );
    }
    let projects = match load_project_files_for_path_resolution(project_registry_dir) {
        Ok(projects) => projects,
        Err(error) => {
            return managed_worktree_error(
                start,
                error,
                false,
                requested_base_ref,
                None,
                Some(source_dirty),
            )
        }
    };
    let Some(project) = projects
        .iter()
        .find(|project| project.id == resume_project_id)
        .cloned()
    else {
        return managed_worktree_error(
            start,
            "managed_worktree_resume_mismatch",
            false,
            requested_base_ref,
            None,
            Some(source_dirty),
        );
    };
    let stored_base_sha = project.managed_base_sha.as_deref().filter(|sha| {
        matches!(sha.len(), 40 | 64) && sha.bytes().all(|byte| byte.is_ascii_hexdigit())
    });
    let stored_source = project
        .managed_source
        .as_deref()
        .and_then(|path| canonicalize_existing(Path::new(path)).ok());
    if project.disabled
        || !project.managed_worktree
        || stored_base_sha.is_none()
        || stored_source
            .as_ref()
            .is_none_or(|source| !paths_equal(source, source_root))
    {
        return managed_worktree_error(
            start,
            "managed_worktree_resume_mismatch",
            false,
            requested_base_ref,
            stored_base_sha,
            Some(source_dirty),
        );
    }
    if let (Some(stored_source_project_id), Some(stored_source_root_fingerprint)) = (
        project.managed_source_project_id.as_deref(),
        project.managed_source_root_fingerprint.as_deref(),
    ) {
        let current_lineage = resolve_managed_source_project(&projects, source_root);
        if current_lineage.as_ref().is_err()
            || current_lineage
                .as_ref()
                .is_ok_and(|(source_project_id, source_root_fingerprint)| {
                    source_project_id != stored_source_project_id
                        || source_root_fingerprint != stored_source_root_fingerprint
                })
        {
            return managed_worktree_error(
                start,
                "managed_worktree_resume_mismatch",
                false,
                requested_base_ref,
                stored_base_sha,
                Some(source_dirty),
            );
        }
    }
    let base_sha = stored_base_sha.expect("validated managed base SHA");
    if let Some(base_ref) = requested_base_ref {
        match exact_git_commit(source_root, base_ref) {
            Ok(resolved) if resolved == base_sha => {}
            Ok(_) => {
                return managed_worktree_error(
                    start,
                    "managed_worktree_resume_base_mismatch",
                    false,
                    Some(base_ref),
                    Some(base_sha),
                    Some(source_dirty),
                )
            }
            Err(error) => {
                return managed_worktree_error(
                    start,
                    error,
                    false,
                    Some(base_ref),
                    Some(base_sha),
                    Some(source_dirty),
                )
            }
        }
    }
    let worktree = match canonicalize_existing(Path::new(&project.path)) {
        Ok(worktree) => worktree,
        Err(_) => {
            return managed_worktree_error(
                start,
                "managed_worktree_recovery_conflict",
                false,
                project.managed_base_ref.as_deref(),
                Some(base_sha),
                Some(source_dirty),
            )
        }
    };
    // Persisted provenance proves identity, not current filesystem authority.
    // Re-apply the current Runner policy so narrowing allowed_roots takes effect
    // for exact resume just as it does for ordinary Projects.
    if validate_windows_project_root(&worktree).is_err()
        || validate_project_path_policy(policy, &worktree).is_err()
    {
        return managed_worktree_error(
            start,
            "managed_worktree_recovery_conflict",
            false,
            project.managed_base_ref.as_deref(),
            Some(base_sha),
            Some(source_dirty),
        );
    }
    if let Err(error) = validate_hardened_worktree_git(&worktree, source_root) {
        return managed_worktree_error(
            start,
            error,
            false,
            project.managed_base_ref.as_deref(),
            Some(base_sha),
            Some(source_dirty),
        );
    }
    let head = match managed_worktree_git_text(&worktree, &["rev-parse", "HEAD"]) {
        Ok(head) => head,
        Err(error) => {
            return managed_worktree_error(
                start,
                error,
                false,
                project.managed_base_ref.as_deref(),
                Some(base_sha),
                Some(source_dirty),
            )
        }
    };
    let listed = match source_mentions_worktree_path(source_root, &worktree) {
        Ok(listed) => listed,
        Err(error) => {
            return managed_worktree_error(
                start,
                error,
                false,
                project.managed_base_ref.as_deref(),
                Some(base_sha),
                Some(source_dirty),
            )
        }
    };
    if head != base_sha || !listed {
        return managed_worktree_error(
            start,
            "managed_worktree_recovery_conflict",
            false,
            project.managed_base_ref.as_deref(),
            Some(base_sha),
            Some(source_dirty),
        );
    }
    let projected_base_ref = project
        .managed_base_ref
        .as_deref()
        .unwrap_or(requested_base_ref.unwrap_or("HEAD"));
    managed_worktree_success(
        start,
        client_id,
        &project,
        &worktree,
        projected_base_ref,
        base_sha,
        source_dirty,
        "managed_worktree_recovered",
        false,
        false,
    )
}

struct ValidatedManagedWorktree {
    project: RunnerProjectFile,
    worktree: PathBuf,
    source: PathBuf,
    source_git: PathBuf,
    worktree_git_dir: PathBuf,
    base_ref: String,
    base_sha: String,
}

fn valid_commit_sha(value: &str) -> bool {
    matches!(value.len(), 40 | 64) && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn validate_managed_record(
    policy: &RunnerPolicy,
    project: RunnerProjectFile,
    start: Instant,
) -> Result<ValidatedManagedWorktree, CommandResult> {
    let base_ref = project
        .managed_base_ref
        .clone()
        .unwrap_or_else(|| "HEAD".to_string());
    let base_sha = project.managed_base_sha.clone().unwrap_or_default();
    if !project.managed_worktree
        || project.disabled
        || project
            .managed_operation_id
            .as_deref()
            .is_none_or(|id| uuid::Uuid::parse_str(id).is_err())
        || project
            .managed_source_project_id
            .as_deref()
            .is_none_or(str::is_empty)
        || project
            .managed_source_root_fingerprint
            .as_deref()
            .is_none_or(|fp| !valid_project_root_fingerprint(fp))
        || !valid_commit_sha(&base_sha)
    {
        return Err(managed_worktree_error(
            start,
            "managed_worktree_unowned",
            false,
            Some(&base_ref),
            None,
            None,
        ));
    }
    let Some(stored_source) = project.managed_source.as_deref() else {
        return Err(managed_worktree_error(
            start,
            "managed_worktree_unowned",
            false,
            Some(&base_ref),
            Some(&base_sha),
            None,
        ));
    };
    let source = canonicalize_existing(Path::new(stored_source)).map_err(|_| {
        managed_worktree_error(
            start,
            "managed_worktree_source_missing",
            false,
            Some(&base_ref),
            Some(&base_sha),
            None,
        )
    })?;
    if validate_windows_project_root(&source).is_err()
        || validate_project_path_policy(policy, &source).is_err()
    {
        return Err(managed_worktree_error(
            start,
            "managed_worktree_source_missing",
            false,
            Some(&base_ref),
            Some(&base_sha),
            None,
        ));
    }
    let current_source_fp = project_root_fingerprint(&source);
    if project.managed_source_root_fingerprint.as_deref() != Some(current_source_fp.as_str()) {
        return Err(managed_worktree_error(
            start,
            "managed_worktree_source_identity_changed",
            false,
            Some(&base_ref),
            Some(&base_sha),
            None,
        ));
    }
    let worktree = canonicalize_existing(Path::new(&project.path)).map_err(|_| {
        managed_worktree_error(
            start,
            "managed_worktree_unowned",
            false,
            Some(&base_ref),
            Some(&base_sha),
            None,
        )
    })?;
    if validate_windows_project_root(&worktree).is_err()
        || validate_project_path_policy(policy, &worktree).is_err()
    {
        return Err(managed_worktree_error(
            start,
            "managed_worktree_unowned",
            false,
            Some(&base_ref),
            Some(&base_sha),
            None,
        ));
    }
    let namespace = managed_worktree_namespace_candidate(policy, &source).map_err(|error| {
        managed_worktree_error(start, error, false, Some(&base_ref), Some(&base_sha), None)
    })?;
    let namespace = if namespace.exists() {
        canonicalize_existing(&namespace).map_err(|_| {
            managed_worktree_error(
                start,
                "managed_worktree_unowned",
                false,
                Some(&base_ref),
                Some(&base_sha),
                None,
            )
        })?
    } else {
        return Err(managed_worktree_error(
            start,
            "managed_worktree_unowned",
            false,
            Some(&base_ref),
            Some(&base_sha),
            None,
        ));
    };
    if worktree.parent() != Some(namespace.as_path()) {
        return Err(managed_worktree_error(
            start,
            "managed_worktree_unowned",
            false,
            Some(&base_ref),
            Some(&base_sha),
            None,
        ));
    }
    let (validated_worktree, validated_source_git, validated_gitdir) =
        validate_hardened_worktree_git(&worktree, &source).map_err(|error| {
            managed_worktree_error(start, error, false, Some(&base_ref), Some(&base_sha), None)
        })?;
    if !paths_equal(&validated_worktree, &worktree) {
        return Err(managed_worktree_error(
            start,
            "managed_worktree_unowned",
            false,
            Some(&base_ref),
            Some(&base_sha),
            None,
        ));
    }
    Ok(ValidatedManagedWorktree {
        project,
        worktree: validated_worktree,
        source,
        source_git: validated_source_git,
        worktree_git_dir: validated_gitdir,
        base_ref,
        base_sha,
    })
}

fn find_managed_project_for_payload(
    projects: &[RunnerProjectFile],
    project_id: Option<&str>,
    requested_path: Option<&str>,
    start: Instant,
) -> Result<RunnerProjectFile, CommandResult> {
    let project_id = match project_id {
        None => None,
        Some(value) if validate_project_op_id(value).is_ok() => Some(value),
        Some(_) => {
            return Err(managed_worktree_error(
                start,
                "invalid_request",
                false,
                None,
                None,
                None,
            ))
        }
    };
    let requested_path = match requested_path {
        None => None,
        Some(value)
            if !value.is_empty() && !value.contains('\0') && Path::new(value).is_absolute() =>
        {
            Some(value)
        }
        Some(_) => {
            return Err(managed_worktree_error(
                start,
                "invalid_project_path",
                false,
                None,
                None,
                None,
            ))
        }
    };
    if project_id.is_none() && requested_path.is_none() {
        return Err(managed_worktree_error(
            start,
            "invalid_request",
            false,
            None,
            None,
            None,
        ));
    }
    let path_matches: Vec<&RunnerProjectFile> = if let Some(path) = requested_path {
        let canonical = canonicalize_existing(Path::new(path)).map_err(|_| {
            managed_worktree_error(start, "managed_worktree_unowned", false, None, None, None)
        })?;
        projects
            .iter()
            .filter(|project| paths_equal(Path::new(&project.path), &canonical))
            .collect()
    } else {
        Vec::new()
    };
    if requested_path.is_some() && path_matches.is_empty() {
        return Err(managed_worktree_error(
            start,
            "managed_worktree_unowned",
            false,
            None,
            None,
            None,
        ));
    }
    if project_id.is_some() && path_matches.len() > 1 {
        return Err(managed_worktree_error(
            start,
            "ambiguous_project_path",
            false,
            None,
            None,
            None,
        ));
    }
    let project = if let Some(id) = project_id {
        let Some(project) = projects.iter().find(|project| project.id == id) else {
            return Err(managed_worktree_error(
                start,
                "project_not_found",
                false,
                None,
                None,
                None,
            ));
        };
        if !path_matches.is_empty() && !path_matches.iter().any(|matched| matched.id == project.id)
        {
            return Err(managed_worktree_error(
                start,
                "managed_worktree_unowned",
                false,
                None,
                None,
                None,
            ));
        }
        project.clone()
    } else {
        path_matches[0].clone()
    };
    Ok(project)
}

fn remove_validated_managed_worktree(
    start: Instant,
    project_registry_dir: &Path,
    client_id: &str,
    validated: &ValidatedManagedWorktree,
    force: bool,
    source_dirty: bool,
) -> Result<serde_json::Value, CommandResult> {
    let worktree = &validated.worktree;
    let worktree_string = managed_worktree_git_cli_path(worktree);
    let status = hardened_git_text(
        worktree,
        &validated.worktree_git_dir,
        &["status", "--porcelain"],
    )
    .map_err(|_| {
        managed_worktree_error(
            start,
            "worktree_git_failed",
            false,
            Some(&validated.base_ref),
            Some(&validated.base_sha),
            Some(source_dirty),
        )
    })?;
    if !status.is_empty() && !force {
        return Err(managed_worktree_error(
            start,
            "managed_worktree_dirty",
            false,
            Some(&validated.base_ref),
            Some(&validated.base_sha),
            Some(source_dirty),
        ));
    }
    let revision = project_revision(&validated.project);
    let root_fingerprint = project_root_fingerprint(worktree);
    let lineage = project_lineage(&validated.project);
    let mut remove_args = vec!["worktree", "remove"];
    if force {
        remove_args.push("--force");
    }
    remove_args.push(worktree_string.as_str());
    let remove_output = run_hardened_git(
        &validated.source,
        &validated.source_git,
        &remove_args,
        MANAGED_WORKTREE_GIT_TIMEOUT,
        &[],
    )
    .map_err(|_| {
        managed_worktree_error(
            start,
            "managed_worktree_removal_failed",
            false,
            Some(&validated.base_ref),
            Some(&validated.base_sha),
            Some(source_dirty),
        )
    })?;
    if !remove_output.status.success() {
        if !force && worktree.exists() {
            return Err(managed_worktree_error(
                start,
                "managed_worktree_removal_failed",
                false,
                Some(&validated.base_ref),
                Some(&validated.base_sha),
                Some(source_dirty),
            ));
        }
    }
    if worktree.exists() {
        if !force {
            return Err(managed_worktree_error(
                start,
                "managed_worktree_removal_failed",
                true,
                Some(&validated.base_ref),
                Some(&validated.base_sha),
                Some(source_dirty),
            ));
        }
        std::fs::remove_dir_all(worktree).map_err(|_| {
            managed_worktree_error(
                start,
                "managed_worktree_removal_failed",
                true,
                Some(&validated.base_ref),
                Some(&validated.base_sha),
                Some(source_dirty),
            )
        })?;
    }
    let prune_output = run_hardened_git(
        &validated.source,
        &validated.source_git,
        &["worktree", "prune"],
        MANAGED_WORKTREE_GIT_TIMEOUT,
        &[],
    )
    .map_err(|_| {
        managed_worktree_error(
            start,
            "worktree_git_failed",
            true,
            Some(&validated.base_ref),
            Some(&validated.base_sha),
            Some(source_dirty),
        )
    })?;
    if !prune_output.status.success() {
        return Err(managed_worktree_error(
            start,
            "worktree_git_failed",
            true,
            Some(&validated.base_ref),
            Some(&validated.base_sha),
            Some(source_dirty),
        ));
    }
    if source_mentions_worktree_path(&validated.source, worktree).unwrap_or(true) {
        return Err(managed_worktree_error(
            start,
            "managed_worktree_removal_failed",
            true,
            Some(&validated.base_ref),
            Some(&validated.base_sha),
            Some(source_dirty),
        ));
    }
    let config_path = project_registry_dir.join(format!("{}.toml", validated.project.id));
    if config_path.exists() {
        match unregister_project_config(&config_path) {
            Ok(()) => {}
            Err(ProjectUnregisterError::BeforeRename) => {
                return Err(managed_worktree_error(
                    start,
                    "project_unregister_failed",
                    true,
                    Some(&validated.base_ref),
                    Some(&validated.base_sha),
                    Some(source_dirty),
                ))
            }
            Err(ProjectUnregisterError::AfterRename) => {
                return Err(managed_worktree_error(
                    start,
                    "operation_indeterminate",
                    true,
                    Some(&validated.base_ref),
                    Some(&validated.base_sha),
                    Some(source_dirty),
                ))
            }
        }
    }
    let _ = cleanup_unregister_tombstones(project_registry_dir, &validated.project.id);
    Ok(serde_json::json!({
        "id": format!("agent:{}:{}", client_id, validated.project.id),
        "agent_project_id": validated.project.id,
        "client_id": client_id,
        "name": validated.project.name,
        "path": worktree.to_string_lossy(),
        "kind": project_wire_kind(&validated.project),
        "registration_source": effective_registration_source(&validated.project).as_str(),
        "description": validated.project.description,
        "allow_patch": validated.project.allow_patch,
        "disabled": validated.project.disabled,
        "revision": revision,
        "root_fingerprint": root_fingerprint,
        "registration_incarnation": validated.project.registration_incarnation,
        "lineage": lineage,
        "source": "managed_worktree",
        "outcome": "managed_worktree_removed",
        "registered": false,
        "created_config": false,
        "changed": true,
        "recovered": false,
        "managed": true,
        "removed": true,
        "base_ref": validated.base_ref,
        "base_sha": validated.base_sha,
        "source_dirty": source_dirty,
    }))
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RemoveManagedWorktreePayload {
    #[serde(default)]
    project_id: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    force_discard_cancelled: Option<bool>,
    #[serde(default)]
    lease_state: Option<String>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PruneManagedWorktreesPayload {
    #[serde(default)]
    force_discard_cancelled: Option<bool>,
    #[serde(default)]
    force: Option<bool>,
    #[serde(default)]
    source_path: Option<String>,
    #[serde(default)]
    source: Option<String>,
    #[serde(default)]
    path: Option<String>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct IntegrateManagedWorktreePayload {
    #[serde(default)]
    project_id: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    expected_base_sha: Option<String>,
    #[serde(default)]
    lease_state: Option<String>,
    #[serde(default)]
    expected_tree_snapshot_sha256: Option<serde_json::Value>,
    #[serde(default)]
    ignored_policy: Option<VerificationIgnoredPolicy>,
    #[serde(default)]
    author_name: Option<String>,
    #[serde(default)]
    author_email: Option<String>,
    #[serde(default)]
    committer_name: Option<String>,
    #[serde(default)]
    committer_email: Option<String>,
    #[serde(default)]
    commit_message: Option<String>,
}

fn parse_lifecycle_payload<T: serde::de::DeserializeOwned>(
    payload: &serde_json::Map<String, serde_json::Value>,
) -> Option<T> {
    serde_json::from_value(serde_json::Value::Object(payload.clone())).ok()
}

fn handle_remove_managed_worktree_locked(
    start: Instant,
    policy: &RunnerPolicy,
    project_registry_dir: &Path,
    client_id: &str,
    payload: &serde_json::Map<String, serde_json::Value>,
) -> CommandResult {
    let Some(payload) = parse_lifecycle_payload::<RemoveManagedWorktreePayload>(payload) else {
        return managed_worktree_error(start, "invalid_request", false, None, None, None);
    };
    let force = payload.force_discard_cancelled.unwrap_or(false);
    let _ = payload.lease_state.as_deref();
    let projects = match load_project_files_for_path_resolution(project_registry_dir) {
        Ok(projects) => projects,
        Err(error) => return managed_worktree_error(start, error, false, None, None, None),
    };
    let project = match find_managed_project_for_payload(
        &projects,
        payload.project_id.as_deref(),
        payload.path.as_deref(),
        start,
    ) {
        Ok(project) => project,
        Err(result) => return result,
    };
    let validated = match validate_managed_record(policy, project, start) {
        Ok(validated) => validated,
        Err(result) => return result,
    };
    match remove_validated_managed_worktree(
        start,
        project_registry_dir,
        client_id,
        &validated,
        force,
        false,
    ) {
        Ok(value) => ok_cmd(start, value),
        Err(result) => result,
    }
}

fn handle_prune_managed_worktrees_locked(
    start: Instant,
    policy: &RunnerPolicy,
    project_registry_dir: &Path,
    client_id: &str,
    payload: &serde_json::Map<String, serde_json::Value>,
) -> CommandResult {
    let Some(payload) = parse_lifecycle_payload::<PruneManagedWorktreesPayload>(payload) else {
        return managed_worktree_error(start, "invalid_request", false, None, None, None);
    };
    let force = payload
        .force_discard_cancelled
        .or(payload.force)
        .unwrap_or(false);
    let source_filter = match payload.source_path.or(payload.source).or(payload.path) {
        None => None,
        Some(value) => {
            if value.is_empty() || value.contains('\0') || !Path::new(&value).is_absolute() {
                return managed_worktree_error(
                    start,
                    "invalid_project_path",
                    false,
                    None,
                    None,
                    None,
                );
            }
            match canonicalize_existing(Path::new(&value)) {
                Ok(path) => Some(path),
                Err(_) => {
                    return managed_worktree_error(
                        start,
                        "invalid_project_path",
                        false,
                        None,
                        None,
                        None,
                    )
                }
            }
        }
    };
    let projects = match load_project_files_for_path_resolution(project_registry_dir) {
        Ok(projects) => projects,
        Err(error) => return managed_worktree_error(start, error, false, None, None, None),
    };
    let mut removed = Vec::new();
    let mut pruned_sources: Vec<(PathBuf, PathBuf)> = Vec::new();
    for project in projects
        .into_iter()
        .filter(|project| project.managed_worktree)
    {
        if let Some(filter) = source_filter.as_deref() {
            let matches_filter = project
                .managed_source
                .as_deref()
                .and_then(|source| canonicalize_existing(Path::new(source)).ok())
                .is_some_and(|source| paths_equal(&source, filter));
            if !matches_filter {
                continue;
            }
        }
        let worktree_path = PathBuf::from(&project.path);
        if std::fs::symlink_metadata(&worktree_path).is_err() {
            let has_lineage = project
                .managed_operation_id
                .as_deref()
                .is_some_and(|value| uuid::Uuid::parse_str(value).is_ok())
                && project
                    .managed_source
                    .as_deref()
                    .is_some_and(|value| !value.is_empty())
                && project
                    .managed_source_project_id
                    .as_deref()
                    .is_some_and(|value| !value.is_empty())
                && project
                    .managed_source_root_fingerprint
                    .as_deref()
                    .is_some_and(valid_project_root_fingerprint)
                && project
                    .managed_base_sha
                    .as_deref()
                    .is_some_and(valid_commit_sha);
            if !has_lineage {
                continue;
            }
            if let Some(source) = project
                .managed_source
                .as_deref()
                .and_then(|value| canonicalize_existing(Path::new(value)).ok())
            {
                if let Ok(source_git) = non_reparse_directory(&source.join(".git")) {
                    if !pruned_sources
                        .iter()
                        .any(|(existing, _)| paths_equal(existing, &source))
                    {
                        pruned_sources.push((source, source_git));
                    }
                }
            }
            let config_path = project_registry_dir.join(format!("{}.toml", project.id));
            if config_path.exists() {
                match unregister_project_config(&config_path) {
                    Ok(()) => {}
                    Err(ProjectUnregisterError::BeforeRename) => {
                        return structured_project_error_cmd(
                            start,
                            "project_unregister_failed",
                            true,
                            serde_json::json!({}),
                        );
                    }
                    Err(ProjectUnregisterError::AfterRename) => {
                        return structured_project_error_cmd(
                            start,
                            "operation_indeterminate",
                            true,
                            serde_json::json!({}),
                        );
                    }
                }
                let _ = cleanup_unregister_tombstones(project_registry_dir, &project.id);
            }
            removed.push(serde_json::json!({
                "agent_project_id": project.id,
                "path": project.path,
                "id": format!("agent:{client_id}:{}", project.id),
                "name": project.name,
            }));
            continue;
        }
        let validated = match validate_managed_record(policy, project, start) {
            Ok(validated) => validated,
            Err(_) => continue,
        };
        if source_mentions_worktree_path(&validated.source, &validated.worktree).unwrap_or(true) {
            continue;
        }
        if !pruned_sources
            .iter()
            .any(|(existing, _)| paths_equal(existing, &validated.source))
        {
            pruned_sources.push((validated.source.clone(), validated.source_git.clone()));
        }
        match remove_validated_managed_worktree(
            start,
            project_registry_dir,
            client_id,
            &validated,
            force,
            false,
        ) {
            Ok(value) => removed.push(serde_json::json!({
                "id": value.get("id").cloned().unwrap_or(serde_json::Value::Null),
                "agent_project_id": value.get("agent_project_id").cloned().unwrap_or(serde_json::Value::Null),
                "path": value.get("path").cloned().unwrap_or(serde_json::Value::Null),
            })),
            Err(result) => return result,
        }
    }
    for (source, source_git) in pruned_sources {
        let _ = run_hardened_git(
            &source,
            &source_git,
            &["worktree", "prune"],
            MANAGED_WORKTREE_GIT_TIMEOUT,
            &[],
        );
    }
    let count = removed.len();
    ok_cmd(
        start,
        serde_json::json!({
            "outcome": "managed_worktrees_pruned",
            "removed": removed,
            "pruned_count": count,
            "changed": count > 0,
        }),
    )
}

fn valid_git_identity(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && !value.contains('\0')
        && !value.chars().any(|ch| ch.is_control())
}

fn handle_integrate_managed_worktree_locked(
    start: Instant,
    policy: &RunnerPolicy,
    project_registry_dir: &Path,
    client_id: &str,
    payload: &serde_json::Map<String, serde_json::Value>,
) -> CommandResult {
    let Some(payload) = parse_lifecycle_payload::<IntegrateManagedWorktreePayload>(payload) else {
        return managed_worktree_error(start, "invalid_request", false, None, None, None);
    };
    let Some(expected_base_sha) = payload
        .expected_base_sha
        .as_deref()
        .filter(|value| valid_commit_sha(value))
        .map(str::to_ascii_lowercase)
    else {
        return managed_worktree_error(start, "invalid_request", false, None, None, None);
    };
    if payload.lease_state.as_deref() != Some("integrating") {
        return structured_project_error_cmd(
            start,
            "managed_worktree_lease_not_integrating",
            false,
            serde_json::json!({"expected_base_sha": expected_base_sha}),
        );
    }
    let expected_tree_snapshot_sha256 = match payload.expected_tree_snapshot_sha256 {
        None => None,
        Some(serde_json::Value::String(value))
            if value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit()) =>
        {
            Some(value.to_ascii_lowercase())
        }
        Some(_) => {
            return managed_worktree_error(start, "invalid_request", false, None, None, None)
        }
    };
    let projects = match load_project_files_for_path_resolution(project_registry_dir) {
        Ok(projects) => projects,
        Err(error) => return managed_worktree_error(start, error, false, None, None, None),
    };
    let project = match find_managed_project_for_payload(
        &projects,
        payload.project_id.as_deref(),
        payload.path.as_deref(),
        start,
    ) {
        Ok(project) => project,
        Err(result) => return result,
    };
    let validated = match validate_managed_record(policy, project, start) {
        Ok(validated) => validated,
        Err(result) => return result,
    };
    if let Err(error) = reject_suspicious_git_attributes(&validated.worktree) {
        return managed_worktree_error(
            start,
            error,
            false,
            Some(&validated.base_ref),
            Some(&validated.base_sha),
            None,
        );
    }
    if let Some(expected_tree_snapshot_sha256) = expected_tree_snapshot_sha256.as_deref() {
        let ignored_policy = payload
            .ignored_policy
            .unwrap_or(VerificationIgnoredPolicy::DEFAULT);
        let snapshot = match capture_verification_tree_snapshot(&validated.worktree, ignored_policy)
        {
            Ok(snapshot) => snapshot,
            Err(_) => {
                return managed_worktree_error(
                    start,
                    "verification_snapshot_incomplete",
                    false,
                    Some(&validated.base_ref),
                    Some(&validated.base_sha),
                    None,
                )
            }
        };
        if !snapshot.is_complete() || snapshot.tree_snapshot_sha256 != expected_tree_snapshot_sha256
        {
            return managed_worktree_error(
                start,
                "verification_snapshot_mismatch",
                false,
                Some(&validated.base_ref),
                Some(&validated.base_sha),
                None,
            );
        }
    }
    let author_name = match payload.author_name {
        None => "WebCodex".to_string(),
        Some(value) if valid_git_identity(&value) => value,
        Some(_) => {
            return managed_worktree_error(
                start,
                "invalid_request",
                false,
                Some(&validated.base_ref),
                Some(&validated.base_sha),
                None,
            )
        }
    };
    let author_email = match payload.author_email {
        None => "webcodex@localhost".to_string(),
        Some(value) if valid_git_identity(&value) && value.contains('@') => value,
        Some(_) => {
            return managed_worktree_error(
                start,
                "invalid_request",
                false,
                Some(&validated.base_ref),
                Some(&validated.base_sha),
                None,
            )
        }
    };
    let committer_name = match payload.committer_name {
        None => author_name.clone(),
        Some(value) if valid_git_identity(&value) => value,
        Some(_) => {
            return managed_worktree_error(
                start,
                "invalid_request",
                false,
                Some(&validated.base_ref),
                Some(&validated.base_sha),
                None,
            )
        }
    };
    let committer_email = match payload.committer_email {
        None => author_email.clone(),
        Some(value) if valid_git_identity(&value) && value.contains('@') => value,
        Some(_) => {
            return managed_worktree_error(
                start,
                "invalid_request",
                false,
                Some(&validated.base_ref),
                Some(&validated.base_sha),
                None,
            )
        }
    };
    let commit_message = match payload.commit_message {
        None => "Integrate managed worktree".to_string(),
        Some(value) if !value.trim().is_empty() && value.len() <= 4096 && !value.contains('\0') => {
            value
        }
        Some(_) => {
            return managed_worktree_error(
                start,
                "invalid_request",
                false,
                Some(&validated.base_ref),
                Some(&validated.base_sha),
                None,
            )
        }
    };
    let current_source_head = match hardened_git_text(
        &validated.source,
        &validated.source_git,
        &["rev-parse", "HEAD"],
    ) {
        Ok(head) => head,
        Err(_) => {
            return managed_worktree_error(
                start,
                "worktree_git_failed",
                false,
                Some(&validated.base_ref),
                Some(&validated.base_sha),
                None,
            )
        }
    };
    if current_source_head != expected_base_sha {
        return structured_project_error_cmd(
            start,
            "managed_worktree_base_drift",
            false,
            serde_json::json!({
                "expected_base_sha": expected_base_sha,
                "current_source_head": current_source_head,
                "base_ref": validated.base_ref,
                "base_sha": validated.base_sha,
            }),
        );
    }
    let source_dirty = match hardened_git_text(
        &validated.source,
        &validated.source_git,
        &["status", "--porcelain"],
    ) {
        Ok(status) => !status.is_empty(),
        Err(_) => {
            return managed_worktree_error(
                start,
                "source_git_status_failed",
                false,
                Some(&validated.base_ref),
                Some(&validated.base_sha),
                None,
            )
        }
    };
    if source_dirty {
        return managed_worktree_error(
            start,
            "managed_worktree_source_dirty",
            false,
            Some(&validated.base_ref),
            Some(&validated.base_sha),
            Some(true),
        );
    }
    let worktree_head = match hardened_git_text(
        &validated.worktree,
        &validated.worktree_git_dir,
        &["rev-parse", "HEAD"],
    ) {
        Ok(head) => head,
        Err(_) => {
            return managed_worktree_error(
                start,
                "worktree_git_failed",
                false,
                Some(&validated.base_ref),
                Some(&validated.base_sha),
                Some(false),
            )
        }
    };
    let ancestor = run_hardened_git(
        &validated.worktree,
        &validated.worktree_git_dir,
        &[
            "merge-base",
            "--is-ancestor",
            &validated.base_sha,
            &worktree_head,
        ],
        MANAGED_WORKTREE_GIT_TIMEOUT,
        &[],
    );
    if !matches!(ancestor, Ok(output) if output.status.success()) {
        return managed_worktree_error(
            start,
            "managed_worktree_recovery_conflict",
            false,
            Some(&validated.base_ref),
            Some(&validated.base_sha),
            Some(false),
        );
    }
    let worktree_status = match hardened_git_text(
        &validated.worktree,
        &validated.worktree_git_dir,
        &["status", "--porcelain"],
    ) {
        Ok(status) => status,
        Err(_) => {
            return managed_worktree_error(
                start,
                "worktree_git_failed",
                false,
                Some(&validated.base_ref),
                Some(&validated.base_sha),
                Some(false),
            )
        }
    };
    let commit_sha = if !worktree_status.is_empty() {
        let add_output = run_hardened_git(
            &validated.worktree,
            &validated.worktree_git_dir,
            &["add", "-A"],
            MANAGED_WORKTREE_GIT_TIMEOUT,
            &[],
        );
        if !matches!(add_output, Ok(output) if output.status.success()) {
            return managed_worktree_error(
                start,
                "managed_worktree_commit_failed",
                false,
                Some(&validated.base_ref),
                Some(&validated.base_sha),
                Some(false),
            );
        }
        let identity_env = vec![
            ("GIT_AUTHOR_NAME".to_string(), OsString::from(&author_name)),
            (
                "GIT_AUTHOR_EMAIL".to_string(),
                OsString::from(&author_email),
            ),
            (
                "GIT_COMMITTER_NAME".to_string(),
                OsString::from(&committer_name),
            ),
            (
                "GIT_COMMITTER_EMAIL".to_string(),
                OsString::from(&committer_email),
            ),
        ];
        let commit_output = run_hardened_git(
            &validated.worktree,
            &validated.worktree_git_dir,
            &["commit", "-m", &commit_message],
            MANAGED_WORKTREE_GIT_TIMEOUT,
            &identity_env,
        );
        if !matches!(commit_output, Ok(output) if output.status.success()) {
            return managed_worktree_error(
                start,
                "managed_worktree_commit_failed",
                false,
                Some(&validated.base_ref),
                Some(&validated.base_sha),
                Some(false),
            );
        }
        match hardened_git_text(
            &validated.worktree,
            &validated.worktree_git_dir,
            &["rev-parse", "HEAD"],
        ) {
            Ok(sha) => sha,
            Err(_) => {
                return managed_worktree_error(
                    start,
                    "managed_worktree_commit_failed",
                    false,
                    Some(&validated.base_ref),
                    Some(&validated.base_sha),
                    Some(false),
                )
            }
        }
    } else {
        worktree_head
    };
    if commit_sha == expected_base_sha {
        return managed_worktree_error(
            start,
            "managed_worktree_no_changes",
            false,
            Some(&validated.base_ref),
            Some(&validated.base_sha),
            Some(false),
        );
    }
    let merge_output = run_hardened_git(
        &validated.source,
        &validated.source_git,
        &["merge", "--ff-only", &commit_sha],
        MANAGED_WORKTREE_GIT_TIMEOUT,
        &[],
    );
    if !matches!(merge_output, Ok(output) if output.status.success()) {
        let current_source_head = hardened_git_text(
            &validated.source,
            &validated.source_git,
            &["rev-parse", "HEAD"],
        )
        .ok();
        if current_source_head.as_deref() != Some(expected_base_sha.as_str()) {
            return structured_project_error_cmd(
                start,
                "managed_worktree_base_drift",
                false,
                serde_json::json!({
                    "expected_base_sha": &expected_base_sha,
                    "current_source_head": current_source_head,
                    "base_ref": &validated.base_ref,
                    "base_sha": &validated.base_sha,
                }),
            );
        }
        let status_before_abort = hardened_git_text(
            &validated.source,
            &validated.source_git,
            &["status", "--porcelain"],
        )
        .ok();
        if status_before_abort
            .as_deref()
            .is_some_and(|status| !status.is_empty())
        {
            let _ = run_hardened_git(
                &validated.source,
                &validated.source_git,
                &["merge", "--abort"],
                MANAGED_WORKTREE_GIT_TIMEOUT,
                &[],
            );
        }
        let source_head_after = hardened_git_text(
            &validated.source,
            &validated.source_git,
            &["rev-parse", "HEAD"],
        )
        .ok();
        let status_after = hardened_git_text(
            &validated.source,
            &validated.source_git,
            &["status", "--porcelain"],
        )
        .ok();
        let rollback_ok = source_head_after.as_deref() == Some(expected_base_sha.as_str())
            && status_after.as_deref() == Some("");
        if !rollback_ok {
            return structured_project_error_cmd(
                start,
                "managed_worktree_merge_rollback_failed",
                true,
                serde_json::json!({
                    "expected_base_sha": &expected_base_sha,
                    "commit_sha": &commit_sha,
                    "source_head": source_head_after,
                }),
            );
        }
        return structured_project_error_cmd(
            start,
            "managed_worktree_merge_conflict",
            false,
            serde_json::json!({
                "expected_base_sha": &expected_base_sha,
                "commit_sha": &commit_sha,
            }),
        );
    }
    let source_head = match hardened_git_text(
        &validated.source,
        &validated.source_git,
        &["rev-parse", "HEAD"],
    ) {
        Ok(head) if head == commit_sha => head,
        _ => {
            return structured_project_error_cmd(
                start,
                "managed_worktree_integration_unverified",
                true,
                serde_json::json!({
                    "expected_base_sha": expected_base_sha,
                    "commit_sha": commit_sha,
                }),
            )
        }
    };
    let mut removed = match remove_validated_managed_worktree(
        start,
        project_registry_dir,
        client_id,
        &validated,
        false,
        false,
    ) {
        Ok(value) => value,
        Err(mut result) => {
            // The source branch has already advanced to `commit_sha`, so any
            // post-merge cleanup failure MUST report `state_changed: true`.
            if let Some(stdout) = result.stdout.as_deref() {
                if let Ok(mut parsed) = serde_json::from_str::<serde_json::Value>(stdout) {
                    if let Some(object) = parsed.as_object_mut() {
                        object.insert("state_changed".to_string(), serde_json::Value::Bool(true));
                        object.insert("integrated".to_string(), serde_json::Value::Bool(true));
                        object.insert(
                            "commit_sha".to_string(),
                            serde_json::Value::String(commit_sha.clone()),
                        );
                        object.insert(
                            "source_head".to_string(),
                            serde_json::Value::String(source_head.clone()),
                        );
                    }
                    if let Ok(encoded) = serde_json::to_string(&parsed) {
                        result.stdout = Some(encoded);
                    }
                }
            }
            return result;
        }
    };
    if let Some(object) = removed.as_object_mut() {
        object.insert(
            "outcome".to_string(),
            serde_json::Value::String("managed_worktree_integrated".to_string()),
        );
        object.insert(
            "commit_sha".to_string(),
            serde_json::Value::String(commit_sha.clone()),
        );
        object.insert(
            "source_head".to_string(),
            serde_json::Value::String(source_head),
        );
        object.insert("integrated".to_string(), serde_json::Value::Bool(true));
    }
    ok_cmd(start, removed)
}

/// Internal Server↔Runner operation that owns Git/ref/path semantics for managed
/// worktrees. It is intentionally not model-visible; successful output is fed
/// back through the ordinary registered runtime Project authority path.
pub(crate) fn handle_managed_worktree_lifecycle_operation(
    policy: &RunnerPolicy,
    project_registry_dir: &Path,
    client_id: &str,
    operation: &RunnerProjectOperation,
) -> CommandResult {
    let start = Instant::now();
    let _registry_guard = match project_registry_write_lock().lock() {
        Ok(guard) => guard,
        Err(_) => {
            return managed_worktree_error(start, "operation_failed", false, None, None, None)
        }
    };
    let payload = match serde_json::from_str::<serde_json::Value>(&operation.payload)
        .ok()
        .and_then(|payload| payload.as_object().cloned())
    {
        Some(payload) => payload,
        None => return managed_worktree_error(start, "invalid_request", false, None, None, None),
    };
    match operation.kind {
        RunnerProjectOperationKind::RemoveManagedWorktree => handle_remove_managed_worktree_locked(
            start,
            policy,
            project_registry_dir,
            client_id,
            &payload,
        ),
        RunnerProjectOperationKind::PruneManagedWorktrees => handle_prune_managed_worktrees_locked(
            start,
            policy,
            project_registry_dir,
            client_id,
            &payload,
        ),
        RunnerProjectOperationKind::IntegrateManagedWorktree => {
            handle_integrate_managed_worktree_locked(
                start,
                policy,
                project_registry_dir,
                client_id,
                &payload,
            )
        }
        _ => managed_worktree_error(start, "unsupported_runner_version", false, None, None, None),
    }
}

pub(crate) fn handle_prepare_managed_worktree_operation(
    policy: &RunnerPolicy,
    project_registry_dir: &Path,
    client_id: &str,
    operation: &RunnerProjectOperation,
) -> CommandResult {
    let start = Instant::now();
    let _registry_guard = match project_registry_write_lock().lock() {
        Ok(guard) => guard,
        Err(_) => {
            return managed_worktree_error(start, "operation_failed", false, None, None, None)
        }
    };
    let Some(payload) = serde_json::from_str::<serde_json::Value>(&operation.payload)
        .ok()
        .and_then(|payload| payload.as_object().cloned())
    else {
        return managed_worktree_error(start, "invalid_request", false, None, None, None);
    };
    // Optional project-share parent-root grant forwarded by the Server. It
    // authorizes the *source* the worktree derives from, judged on the
    // Runner's own canonical resolution before any side effect; the derived
    // sibling destination is a Runner-owned namespace and is not required to
    // live inside the grant. Ordinary credentials omit the field and keep the
    // exact previous payload. Malformed scopes fail closed.
    let granted_roots = match payload.get("project_root_scopes") {
        None => None,
        Some(serde_json::Value::Array(items)) => {
            if items.is_empty() {
                return managed_worktree_error(start, "invalid_request", false, None, None, None);
            }
            let mut roots = Vec::with_capacity(items.len());
            for item in items {
                let Some(root) = item.as_str().filter(|root| {
                    !root.is_empty() && !root.contains('\0') && Path::new(root).is_absolute()
                }) else {
                    return managed_worktree_error(
                        start,
                        "invalid_request",
                        false,
                        None,
                        None,
                        None,
                    );
                };
                roots.push(PathBuf::from(root));
            }
            Some(roots)
        }
        Some(_) => {
            return managed_worktree_error(start, "invalid_request", false, None, None, None)
        }
    };
    let has_branch_name = payload.contains_key("branch_name");
    let has_expected_source_identity = payload.contains_key("expected_source_project_id")
        || payload.contains_key("expected_source_root_fingerprint");
    let expected_len = 4
        + usize::from(granted_roots.is_some())
        + usize::from(has_branch_name)
        + 2 * usize::from(has_expected_source_identity);
    if payload.len() != expected_len {
        return managed_worktree_error(start, "invalid_request", false, None, None, None);
    }
    let Some(path) = payload
        .get("path")
        .and_then(serde_json::Value::as_str)
        .filter(|path| !path.is_empty() && !path.contains('\0') && Path::new(path).is_absolute())
    else {
        return managed_worktree_error(start, "invalid_project_path", false, None, None, None);
    };
    let requested_base_ref = match payload.get("base_ref") {
        Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(value))
            if !value.trim().is_empty() && value.len() <= 1024 && !value.contains('\0') =>
        {
            Some(value.clone())
        }
        _ => return managed_worktree_error(start, "invalid_base_ref", false, None, None, None),
    };
    let base_ref = requested_base_ref
        .clone()
        .unwrap_or_else(|| "HEAD".to_string());
    let resume_project_id = match payload.get("resume_project_id") {
        Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(value)) if !value.trim().is_empty() => Some(value.as_str()),
        _ => {
            return managed_worktree_error(
                start,
                "invalid_request",
                false,
                Some(&base_ref),
                None,
                None,
            )
        }
    };
    let Some(operation_id) = payload
        .get("operation_id")
        .and_then(serde_json::Value::as_str)
        .filter(|value| uuid::Uuid::parse_str(value).is_ok())
    else {
        return managed_worktree_error(
            start,
            "invalid_request",
            false,
            Some(&base_ref),
            None,
            None,
        );
    };
    let branch_name = match payload.get("branch_name") {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(value)) if safe_branch_name(value) => Some(value.clone()),
        Some(_) => {
            return managed_worktree_error(
                start,
                "invalid_branch_name",
                false,
                Some(&base_ref),
                None,
                None,
            )
        }
    };
    let expected_source_identity = match (
        payload.get("expected_source_project_id"),
        payload.get("expected_source_root_fingerprint"),
    ) {
        (None, None) => None,
        (
            Some(serde_json::Value::String(project_id)),
            Some(serde_json::Value::String(root_fingerprint)),
        ) if validate_project_op_id(project_id).is_ok()
            && valid_project_root_fingerprint(root_fingerprint) =>
        {
            Some((project_id.as_str(), root_fingerprint.as_str()))
        }
        _ => {
            return managed_worktree_error(
                start,
                "invalid_request",
                false,
                Some(&base_ref),
                None,
                None,
            )
        }
    };
    if validate_windows_project_root(Path::new(path)).is_err() {
        return managed_worktree_error(
            start,
            "invalid_project_path",
            false,
            Some(&base_ref),
            None,
            None,
        );
    }
    if let Err(error_kind) =
        validate_model_network_project_ingress_authority(policy, Path::new(path))
    {
        return managed_worktree_error(start, error_kind, false, Some(&base_ref), None, None);
    }
    let source = match canonicalize_existing(Path::new(path)) {
        Ok(source) if source.is_dir() && source.to_str().is_some() => source,
        _ => {
            return managed_worktree_error(
                start,
                "project_path_not_found",
                false,
                Some(&base_ref),
                None,
                None,
            )
        }
    };
    if validate_windows_project_root(&source).is_err()
        || validate_project_path_policy(policy, &source).is_err()
    {
        return managed_worktree_error(
            start,
            "path_outside_allowed_roots",
            false,
            Some(&base_ref),
            None,
            None,
        );
    }
    if let Some(granted_roots) = &granted_roots {
        // Share-grant admission is judged on the Runner's own canonical
        // resolution of the source before any git invocation or registry
        // write: a source that resolved inside the grant at Server-fence time
        // but elsewhere here fails closed. Roots are compared in canonical form
        // too, so unresolved text or a Windows verbatim prefix cannot decide it;
        // an unresolvable root stays denied. The derived worktree destination is
        // not part of this check; allowed_roots above still governs it.
        let admitted = granted_roots.iter().any(|root| {
            webcodex_runner_config::paths::canonicalize_project_candidate(root, &source)
                .is_some_and(|root| webcodex_runner_config::paths::path_is_within(&source, &root))
        });
        if !admitted {
            return managed_worktree_error(
                start,
                "project_path_outside_granted_roots",
                false,
                Some(&base_ref),
                None,
                None,
            );
        }
    }
    if let Ok(source_git) = non_reparse_directory(&source.join(".git")) {
        if let Err(error) = reject_suspicious_source_config(&source_git.join("config")) {
            return managed_worktree_error(start, error, false, Some(&base_ref), None, None);
        }
    }
    let source_root = match managed_worktree_git_text(&source, &["rev-parse", "--show-toplevel"])
        .ok()
        .and_then(|root| canonicalize_existing(Path::new(&root)).ok())
    {
        Some(root) if paths_equal(&root, &source) => root,
        _ => {
            return managed_worktree_error(
                start,
                "source_not_git_repository",
                false,
                Some(&base_ref),
                None,
                None,
            )
        }
    };
    if let Ok(source_git) = non_reparse_directory(&source_root.join(".git")) {
        if let Err(error) = reject_suspicious_source_config(&source_git.join("config")) {
            return managed_worktree_error(start, error, false, Some(&base_ref), None, None);
        }
    }
    if let Err(error) = reject_suspicious_git_attributes(&source_root) {
        return managed_worktree_error(start, error, false, Some(&base_ref), None, None);
    }
    let source_dirty = match managed_worktree_git_text(&source_root, &["status", "--porcelain"]) {
        Ok(status) => !status.is_empty(),
        Err(_) => {
            return managed_worktree_error(
                start,
                "source_git_status_failed",
                false,
                Some(&base_ref),
                None,
                None,
            )
        }
    };
    let source_projects = match load_project_files_for_path_resolution(project_registry_dir) {
        Ok(projects) => projects,
        Err(error) => {
            return managed_worktree_error(
                start,
                error,
                false,
                Some(&base_ref),
                None,
                Some(source_dirty),
            )
        }
    };
    let (source_project_id, source_root_fingerprint) =
        match resolve_managed_source_project(&source_projects, &source_root) {
            Ok(lineage) => lineage,
            Err(error) => {
                return managed_worktree_error(
                    start,
                    error,
                    false,
                    Some(&base_ref),
                    None,
                    Some(source_dirty),
                )
            }
        };
    // Validated before the resume short-circuit so a resume is anchored to the
    // registered source identity too, not only to the stored source path.
    if expected_source_identity.is_some_and(|(expected_project_id, expected_root_fingerprint)| {
        expected_project_id != source_project_id
            || expected_root_fingerprint != source_root_fingerprint
    }) {
        return structured_project_error_cmd(
            start,
            "managed_worktree_source_identity_changed",
            false,
            serde_json::json!({
                "base_ref": base_ref,
                "source_dirty": source_dirty,
                "source_project_id": source_project_id,
                "source_root_fingerprint": source_root_fingerprint,
            }),
        );
    }
    if let Some(resume_project_id) = resume_project_id {
        return resume_managed_worktree(
            start,
            policy,
            project_registry_dir,
            client_id,
            &source_root,
            source_dirty,
            requested_base_ref.as_deref(),
            resume_project_id,
        );
    }
    let base_sha = match exact_git_commit(&source_root, &base_ref) {
        Ok(sha) => sha,
        Err(error) => {
            return managed_worktree_error(
                start,
                error,
                false,
                Some(&base_ref),
                None,
                Some(source_dirty),
            )
        }
    };
    let managed_root = match ensure_managed_worktree_root(policy, &source_root) {
        Ok(root) => root,
        Err(error) => {
            return managed_worktree_error(
                start,
                error,
                false,
                Some(&base_ref),
                Some(&base_sha),
                Some(source_dirty),
            )
        }
    };
    let destination =
        match load_project_files_for_path_resolution(project_registry_dir).and_then(|projects| {
            choose_managed_destination(&managed_root, &source_root, operation_id, &projects)
        }) {
            Ok(path) => path,
            Err(error) => {
                return managed_worktree_error(
                    start,
                    error,
                    false,
                    Some(&base_ref),
                    Some(&base_sha),
                    Some(source_dirty),
                )
            }
        };
    let mut created_worktree = false;
    let canonical_worktree = if destination.exists() {
        let Ok(existing) = canonicalize_existing(&destination) else {
            return managed_worktree_error(
                start,
                "managed_worktree_recovery_conflict",
                true,
                Some(&base_ref),
                Some(&base_sha),
                Some(source_dirty),
            );
        };
        let head = match managed_worktree_git_text(&existing, &["rev-parse", "HEAD"]) {
            Ok(head) => head,
            Err(_) => {
                return managed_worktree_error(
                    start,
                    "operation_indeterminate",
                    true,
                    Some(&base_ref),
                    Some(&base_sha),
                    Some(source_dirty),
                )
            }
        };
        let listed = match source_mentions_worktree_path(&source_root, &existing) {
            Ok(listed) => listed,
            Err(_) => {
                return managed_worktree_error(
                    start,
                    "operation_indeterminate",
                    true,
                    Some(&base_ref),
                    Some(&base_sha),
                    Some(source_dirty),
                )
            }
        };
        if head != base_sha || !listed {
            return managed_worktree_error(
                start,
                "managed_worktree_recovery_conflict",
                true,
                Some(&base_ref),
                Some(&base_sha),
                Some(source_dirty),
            );
        }
        if let Err(error) = validate_hardened_worktree_git(&existing, &source_root) {
            return managed_worktree_error(
                start,
                error,
                true,
                Some(&base_ref),
                Some(&base_sha),
                Some(source_dirty),
            );
        }
        existing
    } else {
        match source_mentions_worktree_path(&source_root, &destination) {
            Ok(true) => {
                return managed_worktree_error(
                    start,
                    "managed_worktree_recovery_conflict",
                    true,
                    Some(&base_ref),
                    Some(&base_sha),
                    Some(source_dirty),
                )
            }
            Ok(false) => {}
            Err(_) => {
                return managed_worktree_error(
                    start,
                    "operation_indeterminate",
                    false,
                    Some(&base_ref),
                    Some(&base_sha),
                    Some(source_dirty),
                )
            }
        }
        let source_git = match non_reparse_directory(&source_root.join(".git")) {
            Ok(path) => path,
            Err(error) => {
                return managed_worktree_error(
                    start,
                    error,
                    false,
                    Some(&base_ref),
                    Some(&base_sha),
                    Some(source_dirty),
                )
            }
        };
        let destination_string = managed_worktree_git_cli_path(&destination);
        let add_result = if let Some(branch_name) = branch_name.as_deref() {
            run_hardened_git(
                &source_root,
                &source_git,
                &[
                    "worktree",
                    "add",
                    "-b",
                    branch_name,
                    destination_string.as_str(),
                    base_sha.as_str(),
                ],
                MANAGED_WORKTREE_GIT_TIMEOUT,
                &[],
            )
        } else {
            run_hardened_git(
                &source_root,
                &source_git,
                &[
                    "worktree",
                    "add",
                    "--detach",
                    destination_string.as_str(),
                    base_sha.as_str(),
                ],
                MANAGED_WORKTREE_GIT_TIMEOUT,
                &[],
            )
        };
        match &add_result {
            Ok(output) if output.status.success() => created_worktree = true,
            Ok(_) if !destination.exists() => {
                return match source_mentions_worktree_path(&source_root, &destination) {
                    Ok(false) => managed_worktree_error(
                        start,
                        "worktree_creation_failed",
                        false,
                        Some(&base_ref),
                        Some(&base_sha),
                        Some(source_dirty),
                    ),
                    Ok(true) => managed_worktree_error(
                        start,
                        "managed_worktree_recovery_conflict",
                        true,
                        Some(&base_ref),
                        Some(&base_sha),
                        Some(source_dirty),
                    ),
                    Err(_) => managed_worktree_error(
                        start,
                        "operation_indeterminate",
                        false,
                        Some(&base_ref),
                        Some(&base_sha),
                        Some(source_dirty),
                    ),
                };
            }
            Err(_) if !destination.exists() => {
                return match source_mentions_worktree_path(&source_root, &destination) {
                    Ok(true) => managed_worktree_error(
                        start,
                        "managed_worktree_recovery_conflict",
                        true,
                        Some(&base_ref),
                        Some(&base_sha),
                        Some(source_dirty),
                    ),
                    Ok(false) | Err(_) => managed_worktree_error(
                        start,
                        "operation_indeterminate",
                        false,
                        Some(&base_ref),
                        Some(&base_sha),
                        Some(source_dirty),
                    ),
                };
            }
            Ok(_) | Err(_) => {}
        }
        let worktree = match canonicalize_existing(&destination) {
            Ok(worktree) => worktree,
            Err(_) => {
                return managed_worktree_error(
                    start,
                    "operation_indeterminate",
                    true,
                    Some(&base_ref),
                    Some(&base_sha),
                    Some(source_dirty),
                )
            }
        };
        let head = match managed_worktree_git_text(&worktree, &["rev-parse", "HEAD"]) {
            Ok(head) => head,
            Err(_) => {
                return managed_worktree_error(
                    start,
                    "operation_indeterminate",
                    true,
                    Some(&base_ref),
                    Some(&base_sha),
                    Some(source_dirty),
                )
            }
        };
        let listed = match source_mentions_worktree_path(&source_root, &worktree) {
            Ok(listed) => listed,
            Err(_) => {
                return managed_worktree_error(
                    start,
                    "operation_indeterminate",
                    true,
                    Some(&base_ref),
                    Some(&base_sha),
                    Some(source_dirty),
                )
            }
        };
        if head != base_sha || !listed {
            return managed_worktree_error(
                start,
                "managed_worktree_recovery_conflict",
                true,
                Some(&base_ref),
                Some(&base_sha),
                Some(source_dirty),
            );
        }
        if let Err(error) = validate_hardened_worktree_git(&worktree, &source_root) {
            return managed_worktree_error(
                start,
                error,
                true,
                Some(&base_ref),
                Some(&base_sha),
                Some(source_dirty),
            );
        }
        worktree
    };
    if canonical_worktree
        .parent()
        .is_none_or(|parent| !paths_equal(parent, &managed_root))
        || validate_project_path_policy(policy, &canonical_worktree).is_err()
    {
        return managed_worktree_error(
            start,
            "managed_worktree_root_unsafe",
            true,
            Some(&base_ref),
            Some(&base_sha),
            Some(source_dirty),
        );
    }
    let projects = match load_project_files_for_path_resolution(project_registry_dir) {
        Ok(projects) => projects,
        Err(error) => {
            return managed_worktree_error(
                start,
                error,
                true,
                Some(&base_ref),
                Some(&base_sha),
                Some(source_dirty),
            )
        }
    };
    let matches = projects_matching_canonical_path(&projects, &canonical_worktree);
    if matches.len() > 1 {
        return managed_worktree_error(
            start,
            "ambiguous_project_path",
            true,
            Some(&base_ref),
            Some(&base_sha),
            Some(source_dirty),
        );
    }
    if let Some(project) = matches.into_iter().next() {
        let same_operation = project.managed_worktree
            && project.managed_operation_id.as_deref() == Some(operation_id)
            && project.managed_base_sha.as_deref() == Some(base_sha.as_str())
            && project.managed_source.as_deref() == source_root.to_str()
            && project.managed_source_project_id.as_deref() == Some(source_project_id.as_str())
            && project.managed_source_root_fingerprint.as_deref()
                == Some(source_root_fingerprint.as_str());
        if project.disabled || !same_operation {
            return managed_worktree_error(
                start,
                "managed_worktree_recovery_conflict",
                true,
                Some(&base_ref),
                Some(&base_sha),
                Some(source_dirty),
            );
        }
        return managed_worktree_success(
            start,
            client_id,
            &project,
            &canonical_worktree,
            &base_ref,
            &base_sha,
            source_dirty,
            "managed_worktree_recovered",
            false,
            false,
        );
    }
    let project_id =
        match choose_auto_project_id(project_registry_dir, &projects, &canonical_worktree) {
            Ok(id) => id,
            Err(error) => {
                return managed_worktree_error(
                    start,
                    error,
                    true,
                    Some(&base_ref),
                    Some(&base_sha),
                    Some(source_dirty),
                )
            }
        };
    let Some(worktree_string) = canonical_worktree.to_str() else {
        return managed_worktree_error(
            start,
            "invalid_project_path",
            true,
            Some(&base_ref),
            Some(&base_sha),
            Some(source_dirty),
        );
    };
    let source_string = source_root.to_str().expect("validated UTF-8 source path");
    let content = managed_worktree_project_toml(
        &project_id,
        &bounded_project_name(&canonical_worktree),
        worktree_string,
        source_string,
        &source_project_id,
        &source_root_fingerprint,
        &base_ref,
        &base_sha,
        operation_id,
    );
    match write_project_toml_atomic(project_registry_dir, &project_id, &content, false) {
        Ok(_) => {}
        Err(ProjectTomlWriteError::BeforeRename) => {
            return managed_worktree_error(
                start,
                "worktree_registration_failed",
                true,
                Some(&base_ref),
                Some(&base_sha),
                Some(source_dirty),
            )
        }
        Err(ProjectTomlWriteError::AfterRename) => {
            return managed_worktree_error(
                start,
                "operation_indeterminate",
                true,
                Some(&base_ref),
                Some(&base_sha),
                Some(source_dirty),
            )
        }
    }
    let project = match parse_runner_project_toml(&content) {
        Ok(project) => project,
        Err(_) => {
            return managed_worktree_error(
                start,
                "operation_indeterminate",
                true,
                Some(&base_ref),
                Some(&base_sha),
                Some(source_dirty),
            )
        }
    };
    managed_worktree_success(
        start,
        client_id,
        &project,
        &canonical_worktree,
        &base_ref,
        &base_sha,
        source_dirty,
        if created_worktree {
            "managed_worktree_created"
        } else {
            "managed_worktree_recovered"
        },
        true,
        true,
    )
}
#[cfg(test)]
mod tests {
    use super::*;

    fn temp_root(label: &str) -> PathBuf {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "wc-managed-worktree-{label}-{}-{stamp}",
            std::process::id()
        ));
        std::fs::create_dir_all(&root).unwrap();
        root
    }

    fn worktree_layout(root: &Path) -> (PathBuf, PathBuf, PathBuf) {
        let source = root.join("source");
        let source_git = source.join(".git");
        let gitdir = source_git.join("worktrees").join("w1");
        std::fs::create_dir_all(&gitdir).unwrap();
        let worktree = root.join("worktree");
        std::fs::create_dir_all(&worktree).unwrap();
        std::fs::write(
            worktree.join(".git"),
            format!("gitdir: {}\n", gitdir.display()),
        )
        .unwrap();
        std::fs::write(gitdir.join("commondir"), "../..\n").unwrap();
        (source, worktree, gitdir)
    }

    #[test]
    fn hardened_worktree_validation_accepts_exact_layout_and_rejects_tampering() {
        let root = temp_root("validate");
        let (_source, worktree, gitdir) = worktree_layout(&root);
        let (canonical_worktree, source_git, canonical_gitdir) =
            validate_hardened_worktree_git(&worktree, &root.join("source")).unwrap();
        assert_eq!(
            canonical_worktree,
            std::fs::canonicalize(&worktree).unwrap()
        );
        assert_eq!(
            source_git,
            std::fs::canonicalize(root.join("source").join(".git")).unwrap()
        );
        assert_eq!(canonical_gitdir, std::fs::canonicalize(&gitdir).unwrap());

        std::fs::write(gitdir.join("commondir"), "../..\r\n").unwrap();
        assert!(validate_hardened_worktree_git(&worktree, &root.join("source")).is_err());
        std::fs::write(gitdir.join("commondir"), "../..\n").unwrap();

        std::fs::write(worktree.join(".git"), "gitdir: ../elsewhere\n").unwrap();
        assert!(validate_hardened_worktree_git(&worktree, &root.join("source")).is_err());
        std::fs::write(
            worktree.join(".git"),
            format!("gitdir: {}\n", gitdir.display()),
        )
        .unwrap();

        std::fs::write(
            gitdir.join("config.worktree"),
            "[core]\n\thooksPath = evil\n",
        )
        .unwrap();
        assert_eq!(
            validate_hardened_worktree_git(&worktree, &root.join("source")),
            Err("unsafe_git_config")
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn config_worktree_allowlist_rejects_unsafe_sections_and_keys() {
        let root = temp_root("config");
        let path = root.join("config.worktree");
        std::fs::write(
            &path,
            "[core]\n\trepositoryformatversion = 1\n\tbare = false\n[extensions]\n\tworktreeConfig = true\n",
        )
        .unwrap();
        assert_eq!(reject_suspicious_config_worktree(&path), Ok(()));

        for body in [
            "[core]\n\thooksPath = .githooks\n",
            "[include]\n\tpath = other\n",
            "[core]\n\tsshCommand = evil\n",
            "[extensions]\n\tobjectFormat = sha256\n",
            "not a key value line\n",
        ] {
            std::fs::write(&path, body).unwrap();
            assert_eq!(
                reject_suspicious_config_worktree(&path),
                Err("unsafe_git_config"),
                "body: {body}"
            );
        }
        std::fs::remove_file(&path).unwrap();
        assert_eq!(reject_suspicious_config_worktree(&path), Ok(()));
        std::fs::remove_dir_all(&root).unwrap();
    }
}

#[cfg(test)]
mod rules_tests {
    use super::*;

    #[test]
    fn lifecycle_payload_branch_and_identity_rules_fail_closed() {
        let mut payload = serde_json::Map::new();
        payload.insert("project_id".into(), serde_json::json!("project"));
        assert!(parse_lifecycle_payload::<RemoveManagedWorktreePayload>(&payload).is_some());
        payload.insert("unexpected".into(), serde_json::json!(true));
        assert!(parse_lifecycle_payload::<RemoveManagedWorktreePayload>(&payload).is_none());

        for valid in ["feature/x", "release-1.2", "fix_bug"] {
            assert!(safe_branch_name(valid), "{valid}");
        }
        for invalid in [
            "",
            " has-space",
            "trailing-dot.",
            "two..dots",
            "line\nbreak",
            "colon:ref",
            "back\\slash",
            "@{-1}",
            "-leading-dash",
            "end.lock",
            "dot.",
        ] {
            assert!(!safe_branch_name(invalid), "{invalid}");
        }
        assert!(valid_commit_sha(&"a".repeat(40)));
        assert!(valid_commit_sha(&"0123456789abcdef".repeat(4)));
        assert!(!valid_commit_sha(&"a".repeat(39)));
        assert!(!valid_commit_sha(&"g".repeat(40)));
        assert!(valid_git_identity("Operator Name"));
        assert!(!valid_git_identity(""));
        assert!(!valid_git_identity("bad\nname"));
        assert!(!valid_git_identity(&"x".repeat(257)));
    }
}

#[cfg(test)]
mod hardening_tests {
    use super::*;

    fn temp_root(label: &str) -> PathBuf {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "wc-managed-hardening-{label}-{}-{stamp}",
            std::process::id()
        ));
        std::fs::create_dir_all(&root).unwrap();
        root
    }

    #[test]
    fn suspicious_source_config_keys_and_attributes_fail_closed() {
        let root = temp_root("config");
        let config = root.join("config");
        for body in [
            "[include]\n\tpath = evil\n",
            "[includeIf \"gitdir:/\"]\n\tpath = evil\n",
            "[core]\n\thooksPath = .githooks\n",
            "[core]\n\tfsmonitor = evil\n",
            "[core]\n\tsshCommand = evil\n",
            "[core]\n\teditor = evil\n",
            "[core]\n\tpager = evil\n",
            "[diff]\n\texternal = evil\n",
            "[credential]\n\thelper = store\n",
            "[filter \"lfs\"]\n\tclean = evil\n",
            "[filter \"lfs\"]\n\tsmudge = evil\n",
            "[merge \"custom\"]\n\tdriver = evil\n",
        ] {
            std::fs::write(&config, body).unwrap();
            assert_eq!(
                reject_suspicious_source_config(&config),
                Err("unsafe_git_config"),
                "body: {body}"
            );
        }
        std::fs::write(
            &config,
            "[core]\n\trepositoryformatversion = 0\n\tfilemode = false\n[remote \"origin\"]\n\turl = https://example.invalid/repo\n",
        )
        .unwrap();
        assert_eq!(reject_suspicious_source_config(&config), Ok(()));
        std::fs::remove_file(&config).unwrap();
        assert_eq!(reject_suspicious_source_config(&config), Ok(()));

        let worktree = root.join("worktree");
        std::fs::create_dir_all(&worktree).unwrap();
        let attributes = worktree.join(".gitattributes");
        for body in [
            "*.txt filter=evil\n",
            "*.txt diff=custom\n",
            "*.txt merge=custom\n",
            "*.txt filter\n",
        ] {
            std::fs::write(&attributes, body).unwrap();
            assert_eq!(
                reject_suspicious_git_attributes(&worktree),
                Err("unsafe_git_attributes"),
                "body: {body}"
            );
        }
        std::fs::write(&attributes, "*.txt text=auto\n*.png binary\n").unwrap();
        assert_eq!(reject_suspicious_git_attributes(&worktree), Ok(()));
        std::fs::remove_dir_all(&root).unwrap();
    }
}

#[cfg(test)]
mod lifecycle_integration_tests {
    use super::super::catalog::resolve_git_executable;
    use super::*;
    use webcodex_core::runner_operation::{RunnerProjectOperation, RunnerProjectOperationKind};

    struct GitFixture {
        _temp: tempfile::TempDir,
        root: PathBuf,
        source: PathBuf,
        registry: PathBuf,
        policy: RunnerPolicy,
    }

    fn test_git(cwd: &Path, args: &[&str]) -> String {
        let executable = resolve_git_executable().expect("trusted git executable");
        let mut command = std::process::Command::new(executable);
        command.args(args).current_dir(cwd).env_clear();
        for key in ["SystemRoot", "PATH", "TEMP", "TMP", "HOME"] {
            if let Some(value) = std::env::var_os(key) {
                command.env(key, value);
            }
        }
        let output = command.output().expect("run git");
        assert!(
            output.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).trim().to_string()
    }

    fn fixture() -> GitFixture {
        let temp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(temp.path()).unwrap();
        let source = root.join("source");
        std::fs::create_dir_all(&source).unwrap();
        test_git(&source, &["init", "-b", "main"]);
        test_git(&source, &["config", "user.email", "test@example.com"]);
        test_git(&source, &["config", "user.name", "Test Operator"]);
        std::fs::write(source.join("README.md"), "base\n").unwrap();
        test_git(&source, &["add", "-A"]);
        test_git(&source, &["commit", "-m", "initial"]);
        let registry = root.join("registry");
        std::fs::create_dir_all(&registry).unwrap();
        let source_toml = build_project_toml_with_registration_source(
            "source",
            "Source",
            source.to_str().unwrap(),
            None,
            &None,
            true,
        );
        std::fs::write(registry.join("source.toml"), source_toml).unwrap();
        let mut policy = RunnerPolicy::default();
        policy.allowed_roots = vec![root.clone()];
        policy.allow_cwd_anywhere = false;
        GitFixture {
            _temp: temp,
            root,
            source,
            registry,
            policy,
        }
    }

    fn prepare_payload(
        source: &Path,
        operation_id: &str,
        branch_name: Option<&str>,
        extra: Option<(&str, &str)>,
        grant: bool,
    ) -> serde_json::Value {
        let mut payload = serde_json::json!({
            "path": source.to_str().unwrap(),
            "base_ref": "HEAD",
            "operation_id": operation_id,
            "resume_project_id": serde_json::Value::Null,
        });
        if let Some(branch_name) = branch_name {
            payload["branch_name"] = serde_json::json!(branch_name);
        }
        if let Some((project_id, fingerprint)) = extra {
            payload["expected_source_project_id"] = serde_json::json!(project_id);
            payload["expected_source_root_fingerprint"] = serde_json::json!(fingerprint);
        }
        if grant {
            payload["project_root_scopes"] =
                serde_json::json!([source.parent().unwrap().to_string_lossy()]);
        }
        payload
    }

    fn call_prepare(
        fixture: &GitFixture,
        payload: serde_json::Value,
    ) -> (CommandResult, serde_json::Value) {
        let result = handle_prepare_managed_worktree_operation(
            &fixture.policy,
            &fixture.registry,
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

    fn prepare_ok(fixture: &GitFixture, operation_id: &str) -> serde_json::Value {
        let (result, value) = call_prepare(
            fixture,
            prepare_payload(&fixture.source, operation_id, None, None, false),
        );
        assert_eq!(result.exit_code, Some(0), "{result:?} {value:?}");
        value
    }

    fn call_lifecycle(
        fixture: &GitFixture,
        kind: RunnerProjectOperationKind,
        payload: serde_json::Value,
    ) -> (CommandResult, serde_json::Value) {
        let result = handle_managed_worktree_lifecycle_operation(
            &fixture.policy,
            &fixture.registry,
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

    fn project_identity(output: &serde_json::Value) -> (String, String) {
        (
            output["agent_project_id"].as_str().unwrap().to_string(),
            output["path"].as_str().unwrap().to_string(),
        )
    }

    fn create_managed_test_reparse(link: &Path, target: &Path) {
        #[cfg(windows)]
        {
            std::fs::create_dir_all(target).unwrap();
            let status = std::process::Command::new("cmd.exe")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    link.to_str().unwrap(),
                    target.to_str().unwrap(),
                ])
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .expect("run mklink /J");
            assert!(status.success(), "junction creation failed");
        }
        #[cfg(unix)]
        {
            std::fs::create_dir_all(target).unwrap();
            std::os::unix::fs::symlink(target, link).unwrap();
        }
    }

    fn remove_managed_test_reparse(link: &Path) {
        #[cfg(windows)]
        {
            let _ = std::fs::remove_dir(link);
        }
        #[cfg(unix)]
        {
            let _ = std::fs::remove_file(link);
        }
    }

    #[test]
    fn prepare_accepts_branch_and_old_four_five_six_seven_field_payloads() {
        let fixture = fixture();
        let fingerprint = project_root_fingerprint(&fixture.source);
        let operation_id = uuid::Uuid::new_v4().to_string();
        let (result, output) = call_prepare(
            &fixture,
            prepare_payload(
                &fixture.source,
                &operation_id,
                Some("feature/branch-name"),
                None,
                false,
            ),
        );
        assert_eq!(result.exit_code, Some(0), "{result:?} {output:?}");
        assert_eq!(output["outcome"], "managed_worktree_created");
        assert_eq!(output["base_ref"], "HEAD");
        let worktree = output["path"].as_str().unwrap();
        let branch = test_git(Path::new(worktree), &["rev-parse", "--abbrev-ref", "HEAD"]);
        assert_eq!(branch, "feature/branch-name");

        for (extra, grant) in [
            (None, false),
            (Some(("source", fingerprint.as_str())), false),
            (None, true),
            (Some(("source", fingerprint.as_str())), true),
        ] {
            let operation_id = uuid::Uuid::new_v4().to_string();
            let (result, output) = call_prepare(
                &fixture,
                prepare_payload(&fixture.source, &operation_id, None, extra, grant),
            );
            assert_eq!(result.exit_code, Some(0), "{result:?} {output:?}");
        }
        assert!(fixture.root.join(".webcodex-worktrees").is_dir());
    }

    #[test]
    fn integrate_advances_source_head_tree_and_rejects_drift_and_suspicious_inputs() {
        let fixture = fixture();
        let base_sha = test_git(&fixture.source, &["rev-parse", "HEAD"]);

        // Lease state not integrating is rejected before any Git mutation.
        let prepared = prepare_ok(&fixture, &uuid::Uuid::new_v4().to_string());
        let (project_id, worktree) = project_identity(&prepared);
        std::fs::write(Path::new(&worktree).join("feature.txt"), "integrated\n").unwrap();
        let (result, error) = call_lifecycle(
            &fixture,
            RunnerProjectOperationKind::IntegrateManagedWorktree,
            serde_json::json!({
                "project_id": project_id,
                "path": worktree,
                "expected_base_sha": base_sha,
                "lease_state": "active",
            }),
        );
        assert_ne!(result.exit_code, Some(0));
        assert_eq!(
            error["error_code"]
                .as_str()
                .or_else(|| error["error_kind"].as_str()),
            Some("managed_worktree_lease_not_integrating")
        );
        assert_eq!(test_git(&fixture.source, &["rev-parse", "HEAD"]), base_sha);

        // Malformed expected verification snapshot is rejected as invalid_request.
        let (result, error) = call_lifecycle(
            &fixture,
            RunnerProjectOperationKind::IntegrateManagedWorktree,
            serde_json::json!({
                "project_id": project_id,
                "path": worktree,
                "expected_base_sha": base_sha,
                "lease_state": "integrating",
                "expected_tree_snapshot_sha256": "not-a-64-hex-sha",
            }),
        );
        assert_ne!(result.exit_code, Some(0));
        assert_eq!(
            error["error_code"]
                .as_str()
                .or_else(|| error["error_kind"].as_str()),
            Some("invalid_request")
        );

        // Expected verification snapshot mismatch fails closed before any Git mutation.
        let (result, error) = call_lifecycle(
            &fixture,
            RunnerProjectOperationKind::IntegrateManagedWorktree,
            serde_json::json!({
                "project_id": project_id,
                "path": worktree,
                "expected_base_sha": base_sha,
                "lease_state": "integrating",
                "expected_tree_snapshot_sha256": "a".repeat(64),
            }),
        );
        assert_ne!(result.exit_code, Some(0));
        assert_eq!(
            error["error_code"]
                .as_str()
                .or_else(|| error["error_kind"].as_str()),
            Some("verification_snapshot_mismatch")
        );
        assert_eq!(test_git(&fixture.source, &["rev-parse", "HEAD"]), base_sha);

        // Suspicious worktree .gitattributes fails closed.
        std::fs::write(
            Path::new(&worktree).join(".gitattributes"),
            "*.txt filter=evil\n",
        )
        .unwrap();
        let (result, error) = call_lifecycle(
            &fixture,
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
            Some("unsafe_git_attributes")
        );
        std::fs::remove_file(Path::new(&worktree).join(".gitattributes")).unwrap();

        // Successful integration advances source HEAD and working tree.
        let (result, output) = call_lifecycle(
            &fixture,
            RunnerProjectOperationKind::IntegrateManagedWorktree,
            serde_json::json!({
                "project_id": project_id,
                "path": worktree,
                "expected_base_sha": base_sha,
                "lease_state": "integrating",
                "commit_message": "Integrate feature",
                "author_name": "Test Author",
                "author_email": "author@example.com",
            }),
        );
        assert_eq!(result.exit_code, Some(0), "{result:?} {output:?}");
        let commit_sha = output["commit_sha"].as_str().unwrap();
        assert_eq!(
            test_git(&fixture.source, &["rev-parse", "HEAD"]),
            commit_sha
        );
        assert_eq!(
            std::fs::read_to_string(fixture.source.join("feature.txt")).unwrap(),
            "integrated\n"
        );
        assert!(!Path::new(&worktree).exists());

        // Concurrent source commit returns base drift and preserves that commit.
        let prepared = prepare_ok(&fixture, &uuid::Uuid::new_v4().to_string());
        let (project_id, worktree) = project_identity(&prepared);
        let expected_base = prepared["base_sha"].as_str().unwrap().to_string();
        std::fs::write(Path::new(&worktree).join("drifting.txt"), "from worktree\n").unwrap();
        std::fs::write(fixture.source.join("concurrent.txt"), "concurrent\n").unwrap();
        test_git(&fixture.source, &["add", "concurrent.txt"]);
        test_git(
            &fixture.source,
            &["commit", "-m", "concurrent source commit"],
        );
        let concurrent_head = test_git(&fixture.source, &["rev-parse", "HEAD"]);
        let (result, error) = call_lifecycle(
            &fixture,
            RunnerProjectOperationKind::IntegrateManagedWorktree,
            serde_json::json!({
                "project_id": project_id,
                "path": worktree,
                "expected_base_sha": expected_base,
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
        assert_eq!(
            test_git(&fixture.source, &["rev-parse", "HEAD"]),
            concurrent_head
        );
        assert_eq!(
            std::fs::read_to_string(fixture.source.join("concurrent.txt")).unwrap(),
            "concurrent\n"
        );
        assert!(Path::new(&worktree).exists());
    }

    #[test]
    fn integrate_verifies_expected_tree_snapshot_match_mismatch_and_incomplete() {
        use webcodex_core::control_plane::VerificationIgnoredPolicy;

        let fixture = fixture();

        // Matching fresh snapshot integrates successfully.
        let prepared = prepare_ok(&fixture, &uuid::Uuid::new_v4().to_string());
        let (project_id, worktree) = project_identity(&prepared);
        let base_sha = prepared["base_sha"].as_str().unwrap().to_string();
        std::fs::write(Path::new(&worktree).join("verified.txt"), "verified\n").unwrap();
        let snapshot =
            crate::webcodex_runner::validation::tree_snapshot::capture_verification_tree_snapshot(
                Path::new(&worktree),
                VerificationIgnoredPolicy::ExcludeBuildCachesOnly,
            )
            .expect("fresh worktree snapshot");
        let (result, output) = call_lifecycle(
            &fixture,
            RunnerProjectOperationKind::IntegrateManagedWorktree,
            serde_json::json!({
                "project_id": project_id,
                "path": worktree,
                "expected_base_sha": base_sha,
                "lease_state": "integrating",
                "expected_tree_snapshot_sha256": snapshot.tree_snapshot_sha256,
            }),
        );
        assert_eq!(result.exit_code, Some(0), "{result:?} {output:?}");
        assert_eq!(output["outcome"], "managed_worktree_integrated");
        assert!(!Path::new(&worktree).exists());

        // Snapshot mismatch fails closed without mutating the source or worktree.
        let prepared = prepare_ok(&fixture, &uuid::Uuid::new_v4().to_string());
        let (project_id, worktree) = project_identity(&prepared);
        let base_sha = prepared["base_sha"].as_str().unwrap().to_string();
        std::fs::write(Path::new(&worktree).join("mismatch.txt"), "mismatch\n").unwrap();
        let head_before = test_git(&fixture.source, &["rev-parse", "HEAD"]);
        let (result, error) = call_lifecycle(
            &fixture,
            RunnerProjectOperationKind::IntegrateManagedWorktree,
            serde_json::json!({
                "project_id": project_id,
                "path": worktree,
                "expected_base_sha": base_sha,
                "lease_state": "integrating",
                "expected_tree_snapshot_sha256": "b".repeat(64),
            }),
        );
        assert_ne!(result.exit_code, Some(0));
        assert_eq!(
            error["error_code"]
                .as_str()
                .or_else(|| error["error_kind"].as_str()),
            Some("verification_snapshot_mismatch")
        );
        assert_eq!(
            test_git(&fixture.source, &["rev-parse", "HEAD"]),
            head_before
        );
        assert!(Path::new(&worktree).exists());

        // Incomplete snapshot (reparse point inside worktree) fails closed.
        let prepared = prepare_ok(&fixture, &uuid::Uuid::new_v4().to_string());
        let (project_id, worktree) = project_identity(&prepared);
        let base_sha = prepared["base_sha"].as_str().unwrap().to_string();
        std::fs::write(Path::new(&worktree).join("incomplete.txt"), "incomplete\n").unwrap();
        let outside = fixture.root.join("outside-reparse-target");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("secret.txt"), "secret\n").unwrap();
        let reparse = Path::new(&worktree).join("linked");
        create_managed_test_reparse(&reparse, &outside);
        let (result, error) = call_lifecycle(
            &fixture,
            RunnerProjectOperationKind::IntegrateManagedWorktree,
            serde_json::json!({
                "project_id": project_id,
                "path": worktree,
                "expected_base_sha": base_sha,
                "lease_state": "integrating",
                "expected_tree_snapshot_sha256": "c".repeat(64),
            }),
        );
        remove_managed_test_reparse(&reparse);
        assert_ne!(result.exit_code, Some(0));
        assert_eq!(
            error["error_code"]
                .as_str()
                .or_else(|| error["error_kind"].as_str()),
            Some("verification_snapshot_incomplete")
        );
        assert_eq!(
            test_git(&fixture.source, &["rev-parse", "HEAD"]),
            head_before
        );
        assert!(Path::new(&worktree).exists());
    }

    #[test]
    fn remove_and_prune_enforce_dirty_force_live_orphan_and_identity_contracts() {
        let fixture = fixture();
        // Clean removal succeeds.
        let prepared = prepare_ok(&fixture, &uuid::Uuid::new_v4().to_string());
        let (project_id, worktree) = project_identity(&prepared);
        let (result, output) = call_lifecycle(
            &fixture,
            RunnerProjectOperationKind::RemoveManagedWorktree,
            serde_json::json!({"project_id": project_id, "path": worktree}),
        );
        assert_eq!(result.exit_code, Some(0), "{result:?} {output:?}");
        assert_eq!(output["removed"], true);
        assert!(!Path::new(&worktree).exists());

        // Dirty removal requires force.
        let prepared = prepare_ok(&fixture, &uuid::Uuid::new_v4().to_string());
        let (project_id, worktree) = project_identity(&prepared);
        std::fs::write(Path::new(&worktree).join("dirty.txt"), "dirty\n").unwrap();
        let (result, error) = call_lifecycle(
            &fixture,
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
        assert!(Path::new(&worktree).exists());
        let (result, output) = call_lifecycle(
            &fixture,
            RunnerProjectOperationKind::RemoveManagedWorktree,
            serde_json::json!({
                "project_id": project_id,
                "path": worktree,
                "force_discard_cancelled": true,
            }),
        );
        assert_eq!(result.exit_code, Some(0), "{result:?} {output:?}");
        assert!(!Path::new(&worktree).exists());

        // Prune preserves live active worktree and removes missing-on-disk orphan with aligned IDs.
        let live = prepare_ok(&fixture, &uuid::Uuid::new_v4().to_string());
        let (_live_id, live_path) = project_identity(&live);
        let orphan = prepare_ok(&fixture, &uuid::Uuid::new_v4().to_string());
        let (orphan_id, orphan_path) = project_identity(&orphan);
        std::fs::remove_dir_all(&orphan_path).unwrap();
        let (result, output) = call_lifecycle(
            &fixture,
            RunnerProjectOperationKind::PruneManagedWorktrees,
            serde_json::json!({"source_path": fixture.source.to_string_lossy()}),
        );
        assert_eq!(result.exit_code, Some(0), "{result:?} {output:?}");
        let removed = output["removed"].as_array().unwrap();
        assert_eq!(removed.len(), 1, "{output:?}");
        assert_eq!(removed[0]["agent_project_id"], orphan_id);
        assert_eq!(removed[0]["id"], format!("agent:test-client:{orphan_id}"));
        assert!(!fixture.registry.join(format!("{orphan_id}.toml")).exists());
        assert!(Path::new(&live_path).exists());
        assert!(fixture
            .registry
            .join(format!(
                "{}.toml",
                live["agent_project_id"].as_str().unwrap()
            ))
            .exists());
    }

    #[test]
    fn suspicious_source_config_and_worktree_config_fail_closed() {
        let fixture = fixture();
        let prepared = prepare_ok(&fixture, &uuid::Uuid::new_v4().to_string());
        let (project_id, worktree) = project_identity(&prepared);
        let base_sha = prepared["base_sha"].as_str().unwrap().to_string();
        let gitdir = Path::new(&worktree).parent().unwrap().join(".unused");
        let _ = gitdir;
        let source_config = fixture.source.join(".git").join("config");
        let original = std::fs::read_to_string(&source_config).unwrap();
        std::fs::write(
            &source_config,
            format!("{original}\n[core]\n\thooksPath = evil\n"),
        )
        .unwrap();
        let (result, error) = call_lifecycle(
            &fixture,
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
            Some("unsafe_git_config")
        );
        std::fs::write(&source_config, original).unwrap();

        let worktree_gitdir = fixture.source.join(".git").join("worktrees");
        for entry in std::fs::read_dir(&worktree_gitdir).unwrap().flatten() {
            let config_worktree = entry.path().join("config.worktree");
            if entry.path().is_dir() {
                std::fs::write(&config_worktree, "[core]\n\tfsmonitor = evil\n").unwrap();
                let (result, error) = call_lifecycle(
                    &fixture,
                    RunnerProjectOperationKind::RemoveManagedWorktree,
                    serde_json::json!({"project_id": project_id, "path": worktree}),
                );
                assert_ne!(result.exit_code, Some(0));
                assert_eq!(
                    error["error_code"]
                        .as_str()
                        .or_else(|| error["error_kind"].as_str()),
                    Some("unsafe_git_config")
                );
                let _ = std::fs::remove_file(&config_worktree);
                break;
            }
        }
    }
}
