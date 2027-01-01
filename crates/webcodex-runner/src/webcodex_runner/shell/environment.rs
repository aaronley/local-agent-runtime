//! Current shell environment policy and sensitive-key filtering.

use super::*;

/// Resolve the effective shell dialect: an explicit config value wins, then a
/// known shell program basename, then the platform default. Profiles pass
/// `profile.dialect.or(shell.dialect)` as the explicit value so they inherit
/// the parent shell dialect unless designed otherwise.
pub(super) fn resolve_dialect(program: &str, explicit: Option<ShellDialect>) -> ShellDialect {
    explicit
        .or_else(|| dialect_for_program(program))
        .unwrap_or_else(platform_default_dialect)
}

/// Compare environment variable names with the host platform's semantics.
/// Windows names are case-insensitive; Unix names remain case-sensitive.
pub(crate) fn env_keys_equal(left: &str, right: &str) -> bool {
    if cfg!(windows) {
        left.eq_ignore_ascii_case(right)
    } else {
        left == right
    }
}

/// Sensitive environment keys must never reach child processes. Windows
/// environment names are case-insensitive, so mixed-case spellings such as
/// `WebCodex_Token` and `WebCodex_Pat` must be filtered too; Unix stays case-sensitive.
pub(crate) fn is_sensitive_env_key(key: &str) -> bool {
    webcodex_core::security_plane::is_webcodex_sensitive_env_key(key)
}

/// Ambient cloud/AI/VCS credentials that must never be inherited by child
/// processes unless an explicit `shell.inherit_env_allowlist` entry names
/// them. WebCodex internal secrets and `DESKTOP_MCP_ENV_*` are never
/// allowlistable. Uses the single canonical taxonomy from `webcodex-core`.
pub(crate) fn is_ambient_secret_env_key(key: &str) -> bool {
    webcodex_core::security_plane::is_ambient_secret_env_key(key)
}

pub(crate) fn is_desktop_mcp_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    upper.starts_with("DESKTOP_MCP_ENV_")
        || upper.starts_with(webcodex_runner_config::DESKTOP_MCP_ENV_PREFIX)
}

pub(crate) fn is_never_allowlistable_env_key(key: &str) -> bool {
    is_sensitive_env_key(key) || is_desktop_mcp_env_key(key)
}

pub(crate) fn key_in_allowlist(key: &str, allowlist: &[String]) -> bool {
    allowlist.iter().any(|allowed| env_keys_equal(allowed, key))
}

pub(super) fn should_inherit_env_key(key: &str) -> bool {
    should_inherit_env_key_with_allowlist(key, &[])
}

pub(super) fn should_inherit_env_key_with_allowlist(key: &str, allowlist: &[String]) -> bool {
    // Windows command processors may add drive-current-directory pseudo
    // entries such as `=E:=E:\\git\\webcodex` to the native environment
    // block. They are not ordinary environment variables and cannot be
    // reconstructed through `Command::env`; detached execution carries its
    // working directory explicitly, so dropping them preserves the intended
    // child environment without weakening launch-envelope validation.
    if cfg!(windows) && key.starts_with('=') {
        return false;
    }
    if is_never_allowlistable_env_key(key) {
        return false;
    }
    if is_ambient_secret_env_key(key) && !key_in_allowlist(key, allowlist) {
        return false;
    }
    true
}

/// Case-insensitive lookup on Windows (where environment names are
/// case-insensitive), exact match on Unix.
pub(super) fn env_lookup<'a>(env: &'a HashMap<String, String>, key: &str) -> Option<&'a String> {
    if cfg!(windows) {
        env.iter()
            .find(|(candidate, _)| env_keys_equal(candidate, key))
            .map(|(_, value)| value)
    } else {
        env.get(key)
    }
}

/// Insert `key=value`, replacing any existing entry that names the same
/// environment variable. On Windows the replacement is case-insensitive so a
/// snapshot never carries both `Path` and `PATH` (which would make the final
/// child environment depend on HashMap iteration order); on Unix it is exact.
pub(super) fn env_insert(env: &mut HashMap<String, String>, key: &str, value: String) {
    if cfg!(windows) {
        env.retain(|candidate, _| !env_keys_equal(candidate, key));
    }
    env.insert(key.to_string(), value);
}

/// Remove every sensitive environment key from `env`, case-insensitively on
/// Windows (a profile could configure `webcodetoken = ...`).
pub(crate) fn remove_sensitive_env(env: &mut HashMap<String, String>) {
    remove_blocked_env(env, &[]);
}

pub(super) fn remove_blocked_env(env: &mut HashMap<String, String>, allowlist: &[String]) {
    let blocked: Vec<String> = env
        .keys()
        .filter(|key| !should_inherit_env_key_with_allowlist(key, allowlist))
        .cloned()
        .collect();
    for key in blocked {
        env.remove(&key);
    }
}

pub(super) fn apply_shell_environment(
    cmd: &mut Command,
    shell: &ShellConfig,
) -> Result<(), String> {
    if shell.environment_mode == ShellEnvironmentMode::Isolated {
        let env = base_shell_env(shell, &ShellProfileConfig::default())?;
        apply_env_snapshot(cmd, &env);
        return Ok(());
    }
    // Rust's Windows env handling is case-insensitive (like the OS itself), so
    // enumerating host keys removes mixed-case variants such as `WebCodex_Token`
    // as well as ambient secret names (and DESKTOP_MCP_ENV_*) unless explicitly
    // allowlisted.
    for (key, _) in std::env::vars_os() {
        let Some(key) = key.to_str() else {
            continue;
        };
        if !should_inherit_env_key_with_allowlist(key, &shell.inherit_env_allowlist) {
            cmd.env_remove(key);
        }
    }
    if !shell.path_prepend.is_empty() {
        let mut paths = shell.path_prepend.clone();
        if let Some(current) = std::env::var_os("PATH") {
            paths.extend(std::env::split_paths(&current));
        }
        let joined = std::env::join_paths(paths)
            .map_err(|e| format!("failed to build shell PATH from shell.path_prepend: {}", e))?;
        cmd.env("PATH", joined);
    }
    for (key, value) in &shell.env {
        if should_inherit_env_key_with_allowlist(key, &shell.inherit_env_allowlist) {
            cmd.env(key, value);
        }
    }
    Ok(())
}

/// Reject ambiguous PATHEXT declarations before Windows collapses case aliases.
pub(super) fn validate_native_powershell_layers(
    program: &str,
    dialect: ShellDialect,
    shell: &ShellConfig,
    profile: Option<&ShellProfileConfig>,
) -> Result<(), String> {
    #[cfg(windows)]
    if dialect == ShellDialect::PowerShell && is_windows_powershell(OsStr::new(program)) {
        validate_pathext_layer(shell.env.keys(), "shell.env")?;
        if let Some(profile) = profile {
            validate_pathext_layer(profile.env.keys(), "profile.env")?;
        }
    }
    #[cfg(not(windows))]
    let _ = (program, dialect, shell, profile);
    Ok(())
}

#[cfg(windows)]
fn validate_pathext_layer<'a>(
    keys: impl Iterator<Item = &'a String>,
    layer: &str,
) -> Result<(), String> {
    if keys
        .filter(|key| key.eq_ignore_ascii_case("PATHEXT"))
        .count()
        > 1
    {
        return Err(format!(
            "shell_environment_invalid: duplicate PATHEXT keys in {layer}"
        ));
    }
    Ok(())
}

// Apply only to actual Windows PowerShell (5.1) shell launches, not native
// argv, explicit POSIX interpreters, pwsh or arbitrary custom programs.
// R7 reproduced a document-style launch when the isolated environment omitted
// PATHEXT. Do not inherit host extensions into an isolated environment.
pub(super) fn ensure_native_powershell_environment(
    cmd: &mut Command,
    dialect: ShellDialect,
    inherits: bool,
) -> Result<(), String> {
    #[cfg(windows)]
    {
        if dialect != ShellDialect::PowerShell || !is_windows_powershell(cmd.get_program()) {
            return Ok(());
        }
        // Command::get_envs contains overrides, not inherited variables.
        // Some(None) is an explicit removal; never recover the host value.
        let configured = cmd
            .get_envs()
            .find(|(key, _)| {
                key.to_str()
                    .is_some_and(|key| key.eq_ignore_ascii_case("PATHEXT"))
            })
            .map(|(_, value)| value.map(OsStr::to_os_string));
        let effective = match configured {
            Some(value) => value,
            None if inherits => std::env::var_os("PATHEXT"),
            None => None,
        };
        if let Some(default) = native_powershell_pathext(effective.as_deref())? {
            cmd.env("PATHEXT", default);
        } else if let Some(value) = effective {
            // Pin the validated value in this child, rather than re-reading
            // the inherited process environment at spawn time.
            cmd.env("PATHEXT", value);
        }
    }
    #[cfg(not(windows))]
    let _ = (cmd, dialect, inherits);
    Ok(())
}

#[cfg(windows)]
fn is_windows_powershell(program: &OsStr) -> bool {
    Path::new(program)
        .file_name()
        .and_then(OsStr::to_str)
        .is_some_and(|name| {
            name.eq_ignore_ascii_case("powershell") || name.eq_ignore_ascii_case("powershell.exe")
        })
}

#[cfg(windows)]
fn native_powershell_pathext(value: Option<&OsStr>) -> Result<Option<&'static str>, String> {
    const INVALID: &str = "shell_environment_invalid: Windows PowerShell PATHEXT must contain .EXE and valid semicolon-separated extensions";
    let Some(value) = value else {
        return Ok(Some(".COM;.EXE;.BAT;.CMD"));
    };
    let value = value.to_str().ok_or_else(|| INVALID.to_string())?;
    // Do not silently expand explicit empty/excludes-.EXE configuration or
    // trim entries which Windows PowerShell compares literally. Valid custom
    // extension lists are preserved byte-for-byte, including case and order.
    let mut has_exe = false;
    for extension in value.split(';').filter(|entry| !entry.is_empty()) {
        let Some(suffix) = extension.strip_prefix('.') else {
            return Err(INVALID.to_string());
        };
        if suffix.is_empty()
            || suffix.chars().any(|c| {
                c.is_control()
                    || c.is_whitespace()
                    || matches!(
                        c,
                        '.' | '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|'
                    )
            })
        {
            return Err(INVALID.to_string());
        }
        has_exe |= extension.eq_ignore_ascii_case(".EXE");
    }
    if !has_exe {
        return Err(INVALID.to_string());
    }
    Ok(None)
}

pub(super) fn apply_env_snapshot(cmd: &mut Command, env_snapshot: &HashMap<String, String>) {
    cmd.env_clear();
    for (key, value) in env_snapshot {
        if should_inherit_env_key(key) {
            cmd.env(key, value);
        }
    }
    webcodex_process::mark_command_environment_isolated(cmd);
}

/// On Windows, resolve a bare shell program name through the platform rules
/// so an extensionless POSIX shim shadowing the real executable is never
/// selected (CreateProcess would fail with error 193). Path-qualified values
/// are used verbatim; an unresolvable bare name falls back to the configured
/// value so the spawn surfaces the real error.
pub(super) fn resolved_shell_program(program: &str) -> String {
    #[cfg(windows)]
    {
        let path = Path::new(program);
        if path.components().count() <= 1 && !path.is_absolute() {
            if let Some(resolved) = crate::webcodex_runner::util::resolve_program_in_path(
                program,
                std::env::var_os("PATH")
                    .as_deref()
                    .unwrap_or(OsStr::new("")),
            ) {
                return resolved.path().to_string_lossy().into_owned();
            }
        }
    }
    #[cfg(not(windows))]
    let _ = program;
    program.to_string()
}

pub(crate) fn base_shell_env(
    shell: &ShellConfig,
    profile: &ShellProfileConfig,
) -> Result<HashMap<String, String>, String> {
    let mut env: HashMap<String, String> = match shell.environment_mode {
        ShellEnvironmentMode::Inherit => std::env::vars_os()
            .filter_map(|(key, value)| {
                let key = key.into_string().ok()?;
                if !should_inherit_env_key_with_allowlist(&key, &shell.inherit_env_allowlist) {
                    return None;
                }
                let value = value.into_string().ok()?;
                Some((key, value))
            })
            .collect(),
        ShellEnvironmentMode::Isolated => {
            let mut env = HashMap::new();
            #[cfg(not(windows))]
            env.insert("PATH".to_string(), "/usr/bin:/bin".to_string());
            #[cfg(windows)]
            if let Ok(root) = std::env::var("SystemRoot") {
                let path = Path::new(&root).join("System32");
                env.insert("PATH".to_string(), path.to_string_lossy().into_owned());
                env.insert("SystemRoot".to_string(), root);
            }
            env
        }
    };
    if !shell.path_prepend.is_empty() {
        let mut paths = shell.path_prepend.clone();
        // The inherited Windows PATH may be spelled `Path`; lookup must be
        // case-insensitive or the prepended entries would replace it instead
        // of extending it.
        if let Some(current) = env_lookup(&env, "PATH") {
            paths.extend(std::env::split_paths(current));
        }
        let joined = std::env::join_paths(paths)
            .map_err(|e| format!("failed to build shell PATH from shell.path_prepend: {}", e))?;
        env_insert(&mut env, "PATH", joined.to_string_lossy().to_string());
    }
    for (key, value) in &shell.env {
        if should_inherit_env_key_with_allowlist(key, &shell.inherit_env_allowlist) {
            env_insert(&mut env, key, value.clone());
        }
    }
    for (key, value) in &profile.env {
        if should_inherit_env_key_with_allowlist(key, &shell.inherit_env_allowlist) {
            env_insert(&mut env, key, value.clone());
        }
    }
    // A profile could configure a sensitive name in any case; Windows filters
    // case-insensitively.
    remove_blocked_env(&mut env, &shell.inherit_env_allowlist);
    Ok(env)
}

#[cfg(all(test, windows))]
mod r8_environment_tests {
    use super::*;
    use crate::webcodex_runner::shell::commands::{
        configured_prepared_shell_command, configured_prepared_shell_job_command,
        configured_shell_command, configured_shell_job_command,
    };

    fn pathext(cmd: &Command) -> Option<&OsStr> {
        cmd.get_envs()
            .find(|(key, _)| {
                key.to_str()
                    .is_some_and(|key| key.eq_ignore_ascii_case("PATHEXT"))
            })
            .and_then(|(_, value)| value)
    }

    #[test]
    fn r8_pathext_missing_and_valid_values() {
        assert_eq!(
            native_powershell_pathext(None).unwrap(),
            Some(".COM;.EXE;.BAT;.CMD")
        );
        for value in [".exe", ".CMD;.eXe;.CUSTOM", ".EXE;.自定义;", ".EXE;;.BAT"] {
            assert_eq!(
                native_powershell_pathext(Some(OsStr::new(value))).unwrap(),
                None
            );
        }
    }

    #[test]
    fn r8_pathext_invalid_values_fail_closed() {
        for value in [
            "",
            ";",
            ".CMD;.BAT",
            "EXE",
            ".EXE;. BAD",
            ".EXE;C:\\bad",
            ".EXE;.bad/path",
            ".EXE;.",
            ".EXE;.bad*",
        ] {
            assert!(native_powershell_pathext(Some(OsStr::new(value)))
                .unwrap_err()
                .starts_with("shell_environment_invalid:"));
        }
        use std::os::windows::ffi::OsStringExt;
        let malformed = OsString::from_wide(&[0xd800]);
        assert!(native_powershell_pathext(Some(&malformed)).is_err());
    }

    #[test]
    fn r8_pathext_command_boundary() {
        let mut cmd = Command::new("PoWeRsHeLl.ExE");
        cmd.env_clear();
        ensure_native_powershell_environment(&mut cmd, ShellDialect::PowerShell, false).unwrap();
        assert_eq!(pathext(&cmd), Some(OsStr::new(".COM;.EXE;.BAT;.CMD")));
        cmd.env("PathExt", ".eXe;.CUSTOM;");
        ensure_native_powershell_environment(&mut cmd, ShellDialect::PowerShell, false).unwrap();
        assert_eq!(pathext(&cmd), Some(OsStr::new(".eXe;.CUSTOM;")));
        cmd.env("PATHEXT", ".BAT");
        assert!(
            ensure_native_powershell_environment(&mut cmd, ShellDialect::PowerShell, false)
                .is_err()
        );
        assert_eq!(pathext(&cmd), Some(OsStr::new(".BAT")));
    }

    #[test]
    fn r8_pathext_non_target_unchanged() {
        for (program, dialect) in [
            ("pwsh.exe", ShellDialect::PowerShell),
            ("custom.exe", ShellDialect::PowerShell),
            ("powershell.exe", ShellDialect::Posix),
            ("bash.exe", ShellDialect::Posix),
        ] {
            let mut cmd = Command::new(program);
            cmd.env_clear().env("PATHEXT", ".BAT");
            ensure_native_powershell_environment(&mut cmd, dialect, false).unwrap();
            assert_eq!(pathext(&cmd), Some(OsStr::new(".BAT")));
        }
        let shell = ShellConfig {
            environment_mode: ShellEnvironmentMode::Isolated,
            ..ShellConfig::default()
        };
        let snapshot = base_shell_env(&shell, &ShellProfileConfig::default()).unwrap();
        assert!(
            env_lookup(&snapshot, "PATHEXT").is_none(),
            "shared direct argv snapshot unchanged"
        );
    }

    #[test]
    fn r8_pathext_isolated_shell_builders() {
        let mut shell = ShellConfig {
            program: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe".into(),
            dialect: Some(ShellDialect::PowerShell),
            environment_mode: ShellEnvironmentMode::Isolated,
            ..ShellConfig::default()
        };
        for build in [configured_shell_command, configured_shell_job_command] {
            assert_eq!(
                pathext(&build(&shell, "exit 37").unwrap()),
                Some(OsStr::new(".COM;.EXE;.BAT;.CMD"))
            );
            shell.env.insert("pAtHeXt".into(), ".EXE;.CUSTOM".into());
            assert_eq!(
                pathext(&build(&shell, "exit 37").unwrap()),
                Some(OsStr::new(".EXE;.CUSTOM"))
            );
            shell.env.insert("pAtHeXt".into(), ".BAT".into());
            assert!(build(&shell, "exit 37").is_err());
            shell.env.clear();
        }
    }

    #[test]
    fn native_powershell_pathext_layers_are_deterministic() {
        for mode in [
            ShellEnvironmentMode::Inherit,
            ShellEnvironmentMode::Isolated,
        ] {
            let mut shell = ShellConfig {
                program: "powershell.exe".into(),
                dialect: Some(ShellDialect::PowerShell),
                environment_mode: mode,
                ..ShellConfig::default()
            };
            for second in [".BAT", ".EXE"] {
                shell.env = HashMap::from([
                    ("PATHEXT".into(), ".EXE".into()),
                    ("pathext".into(), second.into()),
                ]);
                for build in [configured_shell_command, configured_shell_job_command] {
                    let error = build(&shell, "exit 0").unwrap_err();
                    assert_eq!(
                        error,
                        "shell_environment_invalid: duplicate PATHEXT keys in shell.env"
                    );
                }
            }
            shell.env = HashMap::from([("PATHEXT".into(), ".BAT".into())]);
            let mut profile = ShellProfileConfig::default();
            profile.env.insert("pAtHeXt".into(), ".eXe;.CUSTOM".into());
            validate_native_powershell_layers(
                "powershell.exe",
                ShellDialect::PowerShell,
                &shell,
                Some(&profile),
            )
            .unwrap();
            let snapshot = base_shell_env(&shell, &profile).unwrap();
            assert_eq!(
                env_lookup(&snapshot, "PATHEXT").map(String::as_str),
                Some(".eXe;.CUSTOM")
            );
            profile.env.insert("PATHEXT".into(), ".BAT".into());
            assert!(validate_native_powershell_layers(
                "powershell.exe",
                ShellDialect::PowerShell,
                &shell,
                Some(&profile)
            )
            .unwrap_err()
            .contains("profile.env"));
            validate_native_powershell_layers(
                "pwsh.exe",
                ShellDialect::PowerShell,
                &shell,
                Some(&profile),
            )
            .unwrap();
        }
    }

    #[test]
    fn r8_pathext_prepared_shell_builders() {
        let mut profile = PreparedShellProfile {
            profile_name: "r8".into(),
            program: "powershell.exe".into(),
            args: vec![],
            dialect: ShellDialect::PowerShell,
            env_snapshot: HashMap::new(),
        };
        for build in [
            configured_prepared_shell_command,
            configured_prepared_shell_job_command,
        ] {
            assert_eq!(
                pathext(&build(&profile, "exit 37").unwrap()),
                Some(OsStr::new(".COM;.EXE;.BAT;.CMD"))
            );
            profile
                .env_snapshot
                .insert("PathExt".into(), ".eXe;.CUSTOM".into());
            assert_eq!(
                pathext(&build(&profile, "exit 37").unwrap()),
                Some(OsStr::new(".eXe;.CUSTOM"))
            );
            profile.env_snapshot.insert("PathExt".into(), "".into());
            assert!(build(&profile, "exit 37").is_err());
            profile.env_snapshot.clear();
        }
    }
}
