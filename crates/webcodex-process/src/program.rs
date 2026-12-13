//! Cross-platform executable resolution shared by WebCodex process consumers.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

/// A program name resolved to a concrete file, with the launch mode made
/// explicit.
///
/// On Windows, `.cmd`/`.bat` batch scripts cannot be launched like native PE
/// executables: they require command-interpreter/script semantics. Callers
/// must preserve this distinction and choose an execution contract explicitly;
/// in particular, the native-argv `run_process` path accepts only
/// [`ResolvedProgram::Native`]. An extensionless POSIX shim (npm-style) must
/// never be selected in place of a valid native program or batch script.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvedProgram {
    /// Native executable (`.exe`, `.com`, or an extensionless PE image).
    Native(PathBuf),
    /// Batch script (`.cmd` / `.bat`), which requires shell/script semantics.
    /// Only Windows resolution can produce batch scripts.
    #[cfg(windows)]
    Batch(PathBuf),
}

impl ResolvedProgram {
    #[cfg(windows)]
    pub fn path(&self) -> &Path {
        match self {
            ResolvedProgram::Native(path) | ResolvedProgram::Batch(path) => path,
        }
    }

    #[cfg(all(test, windows))]
    pub(crate) fn is_batch(&self) -> bool {
        matches!(self, ResolvedProgram::Batch(_))
    }
}

/// Resolve `name` against a `PATH`-style `OsStr` into a concrete program
/// file, honoring Windows executable semantics.
///
/// - Unix: unchanged historical behavior — first PATH directory containing an
///   executable file named `name`.
/// - Windows: a bare name that already carries a supported extension
///   (`.exe`/`.com`/`.cmd`/`.bat`, case-insensitive) is matched *exactly* in
///   each PATH directory — `PATHEXT` is never appended a second time, so
///   `foo.cmd` finds `foo.cmd`, not `foo.cmd.exe`. A bare name without an
///   extension is searched through `PATHEXT` (in `PATHEXT` order,
///   case-insensitively), filtered to the four supported extensions — `.vbs`,
///   `.js`, and other script-interpreter extensions fail closed instead of
///   being misclassified as native PE programs; an extensionless file is
///   accepted only when it is a real PE image (MZ header), so npm-style POSIX
///   shims are never selected and later fail with `ERROR_BAD_EXE_FORMAT`.
///   `.cmd` / `.bat` resolve to [`ResolvedProgram::Batch`]; unsupported
///   extensions never resolve.
pub fn resolve_program_in_path(name: &str, path: &OsStr) -> Option<ResolvedProgram> {
    resolve_program_in_path_with_pathext(name, path, None)
}

/// Test seam over [`resolve_program_in_path`]: `pathext_override` supplies
/// the raw `PATHEXT` string instead of the process environment, so ordering
/// and filtering rules can be verified without mutating process-global state.
/// Production always passes `None`.
fn resolve_program_in_path_with_pathext(
    name: &str,
    path: &OsStr,
    pathext_override: Option<&str>,
) -> Option<ResolvedProgram> {
    #[cfg(windows)]
    {
        let candidate = Path::new(name);
        if candidate.components().count() > 1 || candidate.is_absolute() {
            // Path-qualified program: the user named this exact file. If it
            // exists it is used as-is (spawn surfaces real errors); PATHEXT
            // variants are not appended for explicit paths.
            return resolve_absolute_candidate(candidate);
        }
        if supported_extension(candidate) {
            // The caller already named a supported extension: find the exact
            // filename in PATH. PATHEXT is not consulted, so `foo.cmd` never
            // resolves through `foo.cmd.exe` or `foo.cmd.cmd`.
            for directory in std::env::split_paths(path) {
                if let Some(program) = classify_candidate(&directory.join(name)) {
                    return Some(program);
                }
            }
            return None;
        }
        if candidate.extension().is_some() {
            // A name that already carries an unsupported extension fails
            // closed: it is never re-searched through PATHEXT (which would
            // look for `foo.vbs.exe`), and its own extension is not a
            // launchable program.
            return None;
        }
        for directory in std::env::split_paths(path) {
            // PATHEXT candidates first: `foo.cmd` must win over an
            // extensionless `foo` shim in the same directory.
            for extension in pathext_extensions(pathext_override) {
                let candidate = directory.join(format!("{name}.{extension}"));
                if let Some(program) = classify_candidate(&candidate) {
                    return Some(program);
                }
            }
            // Extensionless file: valid only as a real PE image.
            let bare = directory.join(name);
            if is_executable_file(&bare) && is_pe_image(&bare) {
                return Some(ResolvedProgram::Native(bare));
            }
        }
        None
    }
    #[cfg(not(windows))]
    {
        let _ = pathext_override;
        find_executable_in_path(name, path).map(ResolvedProgram::Native)
    }
}

/// Search `path` (a `PATH`-style `OsStr`) for the first directory containing an
/// executable named `name`, and return its full path.
///
/// Unifies the LSP supervisor's `find_executable_in_path` (used for both env
/// `PATH` lookup and profile-path resolution) with the validation executor's
/// `which_in_path`. Callers that need the ambient `PATH` should read
/// `std::env::var_os("PATH")` and pass it here.
pub fn find_executable_in_path(name: &str, path: &OsStr) -> Option<PathBuf> {
    #[cfg(windows)]
    {
        resolve_program_in_path(name, path).map(|program| program.path().to_path_buf())
    }
    #[cfg(not(windows))]
    {
        for directory in std::env::split_paths(path) {
            let candidate = directory.join(name);
            if is_executable_file(&candidate) {
                return Some(candidate);
            }
        }
        None
    }
}

#[cfg(windows)]
fn resolve_absolute_candidate(name: &Path) -> Option<ResolvedProgram> {
    if is_executable_file(name) {
        classify_candidate(name)
    } else {
        None
    }
}

/// True when `name` ends in one of the extensions WebCodex can execute
/// directly (`.exe`/`.com` as native PE programs, `.cmd`/`.bat` as batch
/// scripts), compared case-insensitively.
#[cfg(windows)]
fn supported_extension(name: &Path) -> bool {
    matches!(
        name.extension().and_then(|extension| extension.to_str()),
        Some(extension)
            if matches!(extension.to_ascii_lowercase().as_str(), "exe" | "com" | "cmd" | "bat")
    )
}

/// Classify an existing file by its extension. `.cmd`/`.bat` (case-
/// insensitive) are batch scripts; `.exe`/`.com` and extensionless files are
/// native programs. Any other extension (`.vbs`, `.js`, ...) fails closed:
/// such files are not directly launchable PE programs and are never selected.
#[cfg(windows)]
fn classify_candidate(path: &Path) -> Option<ResolvedProgram> {
    if !is_executable_file(path) {
        return None;
    }
    let extension = path
        .extension()
        .and_then(|extension| extension.to_str())
        .map(str::to_ascii_lowercase);
    match extension.as_deref() {
        Some("cmd") | Some("bat") => Some(ResolvedProgram::Batch(path.to_path_buf())),
        Some("exe") | Some("com") | None => Some(ResolvedProgram::Native(path.to_path_buf())),
        Some(_) => None,
    }
}

/// The `PATHEXT` extension list, lowercased, without leading dots, in
/// declared order, filtered to the extensions WebCodex can actually execute:
/// `.com`, `.exe`, `.bat`, `.cmd`. Script-interpreter entries (`.vbs`,
/// `.js`, `.wsf`, ...) are not launchable native programs and are ignored
/// rather than misclassified. Missing, empty, or entirely-unsupported
/// `PATHEXT` falls back to the Windows default order (`com;exe;bat;cmd`).
///
/// `override_raw` is a test seam; production passes `None` and reads the
/// process environment.
#[cfg(windows)]
fn pathext_extensions(override_raw: Option<&str>) -> Vec<String> {
    const SUPPORTED: &[&str] = &["com", "exe", "bat", "cmd"];
    let raw = override_raw
        .map(str::to_owned)
        .unwrap_or_else(|| std::env::var("PATHEXT").unwrap_or_default());
    let mut extensions: Vec<String> = raw
        .split(';')
        .map(|entry| entry.trim().trim_start_matches('.').to_ascii_lowercase())
        .filter(|entry| SUPPORTED.contains(&entry.as_str()))
        .collect();
    if extensions.is_empty() {
        extensions = SUPPORTED.iter().map(|entry| entry.to_string()).collect();
    }
    extensions
}

/// True when the file starts with the `MZ` DOS header, i.e. it is a PE
/// image that `CreateProcess` can execute directly. Extensionless POSIX shims
/// (npm-style) fail this check and are skipped during resolution.
#[cfg(windows)]
fn is_pe_image(path: &Path) -> bool {
    use std::io::Read;
    let Ok(mut file) = std::fs::File::open(path) else {
        return false;
    };
    let mut magic = [0u8; 2];
    file.read_exact(&mut magic).is_ok() && magic == *b"MZ"
}

/// True when `path` is a regular file that is executable.
///
/// On Unix this requires any execute bit (`& 0o111`); on other platforms any
/// regular file counts as executable (matching the platform's `Command`
/// semantics). The LSP supervisor (executable resolution + rustup-proxy
/// detection) and the validation executor (`resolve_executable`) previously
/// each carried a private copy that differed only in `path.metadata()` vs
/// `std::fs::metadata()` — `Path::metadata` is a thin wrapper over
/// `fs::metadata`, so the two were observationally identical.
pub fn is_executable_file(path: &Path) -> bool {
    let Ok(metadata) = std::fs::metadata(path) else {
        return false;
    };
    if !metadata.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        metadata.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// Reject an application execution alias before it can activate a process
/// outside the caller's Job Object. Inspect the reparse point itself, not an
/// application launched through it. Ordinary symbolic links are followed only
/// for this check; the configured launch path is never changed.
#[cfg(windows)]
pub fn reject_windows_app_execution_alias(path: &Path) -> std::io::Result<()> {
    reject_windows_app_execution_alias_with(path, windows_reparse_tag, |path| {
        std::fs::read_link(path)
    })
}

// Filesystem observation is the only injected boundary. The production
// classifier and bounded symlink traversal are shared by native and test paths.
#[cfg(windows)]
fn reject_windows_app_execution_alias_with(
    path: &Path,
    mut tag: impl FnMut(&Path) -> std::io::Result<Option<u32>>,
    mut read_link: impl FnMut(&Path) -> std::io::Result<PathBuf>,
) -> std::io::Result<()> {
    use windows_sys::Win32::System::SystemServices::IO_REPARSE_TAG_SYMLINK;
    let mut current = path.to_path_buf();
    for _ in 0..16 {
        let Some(tag) = tag(&current)? else {
            return Ok(());
        };
        reject_app_execution_tag(tag)?;
        if tag != IO_REPARSE_TAG_SYMLINK {
            return Ok(());
        }
        let target = read_link(&current)?;
        current = if target.is_absolute() {
            target
        } else {
            current
                .parent()
                .unwrap_or_else(|| Path::new(""))
                .join(target)
        };
    }
    Err(std::io::Error::other(
        "executable symbolic link chain exceeds inspection limit",
    ))
}

#[cfg(windows)]
fn windows_reparse_tag(path: &Path) -> std::io::Result<Option<u32>> {
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::MetadataExt;
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::{
        FindClose, FindFirstFileW, FILE_ATTRIBUTE_REPARSE_POINT, WIN32_FIND_DATAW,
    };
    let metadata = std::fs::symlink_metadata(path)?;
    if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0 {
        return Ok(None);
    }
    let mut name: Vec<u16> = path.as_os_str().encode_wide().collect();
    if name.contains(&0) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid executable path",
        ));
    }
    name.push(0);
    let mut info = WIN32_FIND_DATAW::default();
    // SAFETY: name is NUL-terminated and info is an initialized output buffer.
    let find = unsafe { FindFirstFileW(name.as_ptr(), &mut info) };
    if find == INVALID_HANDLE_VALUE {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: the successful FindFirstFileW handle is closed exactly once.
    unsafe { FindClose(find) };
    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT == 0 {
        return Err(std::io::Error::other(
            "executable reparse identity changed during inspection",
        ));
    }
    Ok(Some(info.dwReserved0))
}
#[cfg(windows)]
fn reject_app_execution_tag(tag: u32) -> std::io::Result<()> {
    use windows_sys::Win32::System::SystemServices::IO_REPARSE_TAG_APPEXECLINK;
    if tag == IO_REPARSE_TAG_APPEXECLINK {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "Windows application execution aliases cannot guarantee managed process-tree ownership; configure a directly launchable executable",
        ));
    }
    Ok(())
}

/// Select the direct program using the Windows std Command search order.
/// The supplied PATH values are explicit child and parent PATH respectively.
/// A selected candidate is inspected before use, including reparse tags.
/// This is not an atomic binding against concurrent filesystem changes.
#[cfg(windows)]
pub fn resolve_windows_managed_program(
    program: &OsStr,
    child_path: Option<&OsStr>,
    parent_path: Option<&OsStr>,
) -> std::io::Result<PathBuf> {
    resolve_windows_managed_program_with(
        program,
        child_path,
        parent_path,
        inspect_windows_candidate,
        std::env::current_exe()
            .ok()
            .and_then(|exe| exe.parent().map(Path::to_path_buf)),
        windows_system_directory,
    )
}

#[cfg(windows)]
fn resolve_windows_managed_program_with(
    program: &OsStr,
    child_path: Option<&OsStr>,
    parent_path: Option<&OsStr>,
    mut inspect: impl FnMut(&Path) -> std::io::Result<Option<PathBuf>>,
    app_directory: Option<PathBuf>,
    mut system_directory: impl FnMut(bool) -> std::io::Result<PathBuf>,
) -> std::io::Result<PathBuf> {
    use std::io::{Error, ErrorKind};
    let bytes = program.as_encoded_bytes();
    if bytes.is_empty() || bytes.contains(&0) || matches!(bytes.last(), Some(b'/' | b'\\')) {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "invalid executable path",
        ));
    }
    let has_exe_suffix = bytes.len() >= 4 && bytes[bytes.len() - 4..].eq_ignore_ascii_case(b".exe");
    if bytes.iter().any(|b| matches!(b, b'/' | b'\\')) {
        let original = Path::new(program);
        if !has_exe_suffix {
            let mut appended = program.to_os_string();
            appended.push(".exe");
            if let Some(path) = inspect(Path::new(&appended))? {
                return Ok(path);
            }
        }
        return inspect(original)?
            .ok_or_else(|| Error::new(ErrorKind::NotFound, "managed executable not found"));
    }
    let mut name = program.to_os_string();
    if !bytes.contains(&b'.') {
        name.push(".exe");
    }
    fn search(
        paths: &OsStr,
        name: &OsStr,
        inspect: &mut impl FnMut(&Path) -> std::io::Result<Option<PathBuf>>,
    ) -> std::io::Result<Option<PathBuf>> {
        for directory in std::env::split_paths(paths).filter(|p| !p.as_os_str().is_empty()) {
            if let Some(path) = inspect(&directory.join(name))? {
                return Ok(Some(path));
            }
        }
        Ok(None)
    }
    if let Some(paths) = child_path {
        if let Some(path) = search(paths, &name, &mut inspect)? {
            return Ok(path);
        }
    }
    if let Some(parent) = app_directory {
        if let Some(path) = inspect(&parent.join(&name))? {
            return Ok(path);
        }
    }
    for windows_root in [false, true] {
        let directory = system_directory(windows_root)?;
        if let Some(path) = inspect(&directory.join(&name))? {
            return Ok(path);
        }
    }
    if let Some(paths) = parent_path {
        if let Some(path) = search(paths, &name, &mut inspect)? {
            return Ok(path);
        }
    }
    Err(Error::new(
        ErrorKind::NotFound,
        "managed executable not found",
    ))
}
#[cfg(windows)]
fn inspect_windows_candidate(path: &Path) -> std::io::Result<Option<PathBuf>> {
    use std::io::{Error, ErrorKind};
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileAttributesW, FILE_ATTRIBUTE_DIRECTORY, INVALID_FILE_ATTRIBUTES,
    };
    // Resolve relative paths against the launching process, not the child's
    // working directory. Do not canonicalize: that would follow reparse points.
    let path = std::path::absolute(path)?;
    let mut name: Vec<u16> = path.as_os_str().encode_wide().collect();
    if name.contains(&0) {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "invalid executable path",
        ));
    }
    // std's resolver calls GetFileAttributesW without following symlinks.
    // Its normalized long paths use a verbatim prefix; do the same here.
    let wide = |s: &str| s.encode_utf16().collect::<Vec<u16>>();
    if name.len() >= 247 && !name.starts_with(&wide(r"\\?\")) && !name.starts_with(&wide(r"\??\")) {
        if name.starts_with(&wide(r"\\.\")) {
            let mut prefixed = wide(r"\\?\");
            prefixed.extend_from_slice(&name[4..]);
            name = prefixed;
        } else if name.starts_with(&wide(r"\\")) {
            let mut prefixed = wide(r"\\?\UNC\");
            prefixed.extend_from_slice(&name[2..]);
            name = prefixed;
        } else {
            let mut prefixed = wide(r"\\?\");
            prefixed.extend_from_slice(&name);
            name = prefixed;
        }
    }
    name.push(0);
    // SAFETY: name is NUL-terminated and valid for the duration of the call.
    let attrs = unsafe { GetFileAttributesW(name.as_ptr()) };
    if attrs == INVALID_FILE_ATTRIBUTES {
        let error = Error::last_os_error();
        return if error.kind() == ErrorKind::NotFound {
            Ok(None)
        } else {
            // Conservatively refuse inaccessible/ambiguous candidates.
            Err(error)
        };
    }
    // An existing directory is selected by std's attribute lookup too.
    // Do not advance past it to a different executable.
    if attrs & FILE_ATTRIBUTE_DIRECTORY != 0 {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "managed executable candidate is a directory",
        ));
    }
    // Failure to inspect an existing target is NOT a missing candidate.
    reject_windows_app_execution_alias(&path)?;
    Ok(Some(path))
}

/// Windows system directory from the native API, independent of PATH.
#[cfg(windows)]
pub fn windows_system_directory(windows_root: bool) -> std::io::Result<PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::System::SystemInformation::{
        GetSystemDirectoryW, GetWindowsDirectoryW,
    };
    let mut buffer = vec![0u16; 32768];
    // SAFETY: buffer is writable for the stated number of UTF-16 units.
    let len = unsafe {
        if windows_root {
            GetWindowsDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32)
        } else {
            GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32)
        }
    } as usize;
    if len == 0 || len >= buffer.len() {
        return Err(std::io::Error::other(
            "cannot inspect Windows executable search directory",
        ));
    }
    Ok(PathBuf::from(std::ffi::OsString::from_wide(&buffer[..len])))
}

/// Preflight the exact direct target without rewriting Command or its argv.
/// Explicit child PATH precedes the application/system paths; removing PATH
/// or clearing the child environment does not suppress std's parent fallback.
#[cfg(windows)]
pub(crate) fn reject_command_app_execution_alias(
    command: &std::process::Command,
) -> std::io::Result<()> {
    let child_path = command.get_envs().find_map(|(key, value)| {
        key.to_str()
            .filter(|key| key.eq_ignore_ascii_case("PATH"))
            .and(value)
    });
    resolve_windows_managed_program(
        command.get_program(),
        child_path,
        std::env::var_os("PATH").as_deref(),
    )?;
    Ok(())
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    // A subprocess fixture identifies the actual image selected by std. The
    // outer test never changes process-global PATH or cwd.
    #[test]
    fn r2_resolver_image_fixture() {
        if let Some(expected) = std::env::var_os("WEBCODEX_R2_EXPECTED_IMAGE") {
            assert_eq!(
                std::fs::canonicalize(std::env::current_exe().unwrap()).unwrap(),
                std::fs::canonicalize(PathBuf::from(expected)).unwrap(),
            );
        }
    }

    #[test]
    fn r2_resolver_matrix() {
        use std::process::Command;
        const MODE: &str = "WEBCODEX_R2_MATRIX";
        let exe = std::env::current_exe().unwrap();
        if std::env::var_os(MODE).is_none() {
            let root = tempfile::tempdir().unwrap();
            let parent_paths = std::env::join_paths([
                Path::new(""),
                root.path().join("bin").as_path(),
                Path::new(""),
            ])
            .unwrap();
            let output = Command::new(&exe)
                .args([
                    "--exact",
                    "program::tests::r2_resolver_matrix",
                    "--nocapture",
                ])
                .env(MODE, "1")
                .env("PATH", parent_paths)
                .current_dir(root.path())
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "matrix child failed: {:?}\n{}\n{}",
                output.status,
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(String::from_utf8_lossy(&output.stdout).contains("R2_MATRIX_PASS"));
            return;
        }
        let cwd = std::env::current_dir().unwrap();
        let bin = cwd.join("bin");
        let other = cwd.join("child-cwd");
        std::fs::create_dir(&bin).unwrap();
        std::fs::create_dir(&other).unwrap();
        let copy = |p: &Path| {
            std::fs::copy(&exe, p).unwrap();
        };
        let check = |program: &OsStr, paths: Option<&OsStr>, expected: &Path, child_cwd: &Path| {
            let selected = resolve_windows_managed_program(program, paths, None).unwrap();
            assert_eq!(
                std::fs::canonicalize(&selected).unwrap(),
                std::fs::canonicalize(expected).unwrap()
            );
            let mut command = Command::new(program);
            if let Some(path) = paths {
                command.env("PATH", path);
            }
            command
                .current_dir(child_cwd)
                .env("WEBCODEX_R2_EXPECTED_IMAGE", expected)
                .args([
                    "--exact",
                    "program::tests::r2_resolver_image_fixture",
                    "--nocapture",
                ]);
            reject_command_app_execution_alias(&command).unwrap();
            let out = command.output().unwrap();
            assert!(
                out.status.success(),
                "std selection disagreed for {:?}: {:?}\n{}\n{}",
                program,
                out.status,
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(String::from_utf8_lossy(&out.stdout).contains("1 passed"));
        };
        let dotted = cwd.join("r2-probe.special");
        let dotted_exe = cwd.join("r2-probe.special.exe");
        copy(&dotted);
        copy(&dotted_exe);
        check(dotted.as_os_str(), None, &dotted_exe, &other);
        check(OsStr::new(r".\r2-probe.special"), None, &dotted_exe, &other);
        std::fs::remove_file(&dotted_exe).unwrap();
        check(dotted.as_os_str(), None, &dotted, &other);

        let noext = cwd.join("r2-plain");
        let noext_exe = cwd.join("r2-plain.exe");
        copy(&noext);
        copy(&noext_exe);
        check(noext.as_os_str(), None, &noext_exe, &other);

        // A current-directory decoy must never win an empty PATH entry.
        let decoy = cwd.join("r2-unique-path-probe.exe");
        let valid = bin.join("r2-unique-path-probe.exe");
        copy(&decoy);
        copy(&valid);
        for paths in [
            std::env::join_paths([Path::new(""), bin.as_path()]).unwrap(),
            std::env::join_paths([cwd.join("missing").as_path(), Path::new(""), bin.as_path()])
                .unwrap(),
            std::env::join_paths([bin.as_path(), Path::new("")]).unwrap(),
        ] {
            check(
                OsStr::new("r2-unique-path-probe"),
                Some(&paths),
                &valid,
                &other,
            );
        }
        let parent_paths = std::env::var_os("PATH").unwrap();
        let selected = resolve_windows_managed_program(
            OsStr::new("r2-unique-path-probe"),
            None,
            Some(&parent_paths),
        )
        .unwrap();
        assert_eq!(
            std::fs::canonicalize(selected).unwrap(),
            std::fs::canonicalize(&valid).unwrap()
        );
        for mode in ["inherit", "remove", "clear"] {
            let mut command = Command::new("r2-unique-path-probe");
            if mode == "remove" {
                command.env_remove("PATH");
            }
            if mode == "clear" {
                command.env_clear();
                // The test image uses system DLLs. Preserve SystemRoot but
                // deliberately do not restore PATH.
                if let Some(root) = std::env::var_os("SystemRoot") {
                    command.env("SystemRoot", root);
                }
            }
            command
                .current_dir(&other)
                .env("WEBCODEX_R2_EXPECTED_IMAGE", &valid)
                .args([
                    "--exact",
                    "program::tests::r2_resolver_image_fixture",
                    "--nocapture",
                ]);
            reject_command_app_execution_alias(&command).unwrap();
            let out = command.output().unwrap();
            assert!(
                out.status.success(),
                "parent PATH {mode}: {:?}\n{}\n{}",
                out.status,
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(String::from_utf8_lossy(&out.stdout).contains("1 passed"));
        }
        let hidden = bin.join(".r2-probe");
        copy(&hidden);
        let paths = std::env::join_paths([bin.as_path()]).unwrap();
        check(OsStr::new(".r2-probe"), Some(&paths), &hidden, &other);
        // The same search must select the first existing directory, then
        // reject it rather than continuing to a valid later executable.
        let dir = cwd.join("directory-first");
        std::fs::create_dir(&dir).unwrap();
        std::fs::create_dir(dir.join("r2-unique-path-probe.exe")).unwrap();
        let dirs = std::env::join_paths([dir.as_path(), bin.as_path()]).unwrap();
        assert_eq!(
            resolve_windows_managed_program(OsStr::new("r2-unique-path-probe"), Some(&dirs), None)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidInput
        );
        assert_eq!(
            resolve_windows_managed_program(
                OsStr::new("r2-certainly-missing-238c1e9"),
                None,
                Some(&paths)
            )
            .unwrap_err()
            .kind(),
            std::io::ErrorKind::NotFound
        );
        println!("R2_MATRIX_PASS");
    }

    #[test]
    fn closeout_injected_reparse_selection_and_errors() {
        use std::io::{Error, ErrorKind};
        use windows_sys::Win32::System::SystemServices::IO_REPARSE_TAG_APPEXECLINK;
        #[derive(Clone, Copy)]
        enum Entry {
            Native,
            Alias,
            Denied,
            Missing,
        }
        let root = Path::new(r"C:\closeout-fixture");
        for name in ["probe", "probe.special"] {
            let original = root.join(name);
            let appended = root.join(format!("{name}.exe"));
            for (first, second, expected, visits) in [
                (Entry::Alias, Entry::Native, Err(ErrorKind::Unsupported), 1),
                (Entry::Native, Entry::Alias, Ok(appended.clone()), 1),
                (Entry::Missing, Entry::Alias, Err(ErrorKind::Unsupported), 2),
                (Entry::Missing, Entry::Native, Ok(original.clone()), 2),
                (
                    Entry::Denied,
                    Entry::Native,
                    Err(ErrorKind::PermissionDenied),
                    1,
                ),
                (Entry::Missing, Entry::Missing, Err(ErrorKind::NotFound), 2),
            ] {
                let mut seen = Vec::new();
                let actual = resolve_windows_managed_program_with(
                    original.as_os_str(),
                    None,
                    None,
                    |path| {
                        seen.push(path.to_owned());
                        let entry = if path == appended {
                            first
                        } else {
                            assert_eq!(path, original);
                            second
                        };
                        match entry {
                            Entry::Native => Ok(Some(path.to_owned())),
                            Entry::Alias => {
                                reject_app_execution_tag(IO_REPARSE_TAG_APPEXECLINK)?;
                                unreachable!()
                            }
                            Entry::Denied => {
                                Err(Error::new(ErrorKind::PermissionDenied, "fixture"))
                            }
                            Entry::Missing => Ok(None),
                        }
                    },
                    None,
                    |_| panic!("qualified path must not search directories"),
                )
                .map_err(|e| e.kind());
                assert_eq!(actual, expected);
                assert_eq!(seen.len(), visits);
                assert_eq!(seen[0], appended);
                if visits == 2 {
                    assert_eq!(seen[1], original);
                }
            }
        }
    }

    #[test]
    fn closeout_search_precedence_and_fail_closed() {
        use std::io::{Error, ErrorKind};
        use windows_sys::Win32::System::SystemServices::IO_REPARSE_TAG_APPEXECLINK;
        let root = Path::new(r"C:\closeout-fixture");
        let child = root.join("child");
        let app = root.join("app");
        let sys = root.join("system");
        let win = root.join("windows");
        let parent = root.join("parent");
        let child_paths = std::env::join_paths([Path::new(""), child.as_path()]).unwrap();
        let parent_paths = std::env::join_paths([Path::new(""), parent.as_path()]).unwrap();
        let candidates = [&child, &app, &sys, &win, &parent].map(|p| p.join("pwsh.exe"));
        for (index, chosen) in candidates.iter().enumerate() {
            for reject in [false, true] {
                let mut seen = Vec::new();
                let actual = resolve_windows_managed_program_with(
                    OsStr::new("pwsh.exe"),
                    Some(&child_paths),
                    Some(&parent_paths),
                    |path| {
                        seen.push(path.to_owned());
                        if path == chosen {
                            if reject {
                                reject_app_execution_tag(IO_REPARSE_TAG_APPEXECLINK)?;
                            }
                            return Ok(Some(path.to_owned()));
                        }
                        Ok(None)
                    },
                    Some(app.clone()),
                    |root| Ok(if root { win.clone() } else { sys.clone() }),
                )
                .map_err(|e| e.kind());
                assert_eq!(
                    actual,
                    if reject {
                        Err(ErrorKind::Unsupported)
                    } else {
                        Ok(chosen.clone())
                    }
                );
                assert_eq!(seen, candidates[..=index]);
            }
        }
        let mut seen = Vec::new();
        let denied = resolve_windows_managed_program_with(
            OsStr::new("pwsh.exe"),
            Some(&child_paths),
            Some(&parent_paths),
            |path| {
                seen.push(path.to_owned());
                Err(Error::new(ErrorKind::PermissionDenied, "fixture"))
            },
            Some(app),
            |_| panic!("must stop on an inaccessible candidate"),
        )
        .unwrap_err();
        assert_eq!(denied.kind(), ErrorKind::PermissionDenied);
        assert_eq!(seen, vec![candidates[0].clone()]);
    }

    #[test]
    fn closeout_reparse_chain_uses_production_traversal_without_privilege() {
        use std::io::{Error, ErrorKind};
        use windows_sys::Win32::System::SystemServices::{
            IO_REPARSE_TAG_APPEXECLINK, IO_REPARSE_TAG_SYMLINK,
        };
        let root = Path::new(r"C:\closeout-fixture");
        let first = root.join("first.exe");
        let second = root.join("second.exe");
        let last = root.join("last.exe");
        for alias in [false, true] {
            let mut seen = Vec::new();
            let result = reject_windows_app_execution_alias_with(
                &first,
                |path| {
                    seen.push(path.to_owned());
                    if path == first || path == second {
                        Ok(Some(IO_REPARSE_TAG_SYMLINK))
                    } else {
                        assert_eq!(path, last);
                        Ok(alias.then_some(IO_REPARSE_TAG_APPEXECLINK))
                    }
                },
                |path| {
                    if path == first {
                        Ok(PathBuf::from("second.exe"))
                    } else {
                        assert_eq!(path, second);
                        Ok(last.clone())
                    }
                },
            )
            .map_err(|e| e.kind());
            assert_eq!(
                result,
                if alias {
                    Err(ErrorKind::Unsupported)
                } else {
                    Ok(())
                }
            );
            assert_eq!(seen, vec![first.clone(), second.clone(), last.clone()]);
        }
        let denied = reject_windows_app_execution_alias_with(
            &first,
            |_| Ok(Some(IO_REPARSE_TAG_SYMLINK)),
            |_| Err(Error::new(ErrorKind::PermissionDenied, "fixture")),
        )
        .unwrap_err();
        assert_eq!(denied.kind(), ErrorKind::PermissionDenied);
        let mut count = 0;
        let cycle = reject_windows_app_execution_alias_with(
            &first,
            |_| {
                count += 1;
                Ok(Some(IO_REPARSE_TAG_SYMLINK))
            },
            |_| Ok(first.clone()),
        )
        .unwrap_err();
        assert_eq!(count, 16);
        assert_eq!(cycle.kind(), ErrorKind::Other);
    }

    fn temp_dir_with(name: &str, contents: &[u8]) -> (tempfile::TempDir, PathBuf) {
        let temp = tempfile::tempdir().unwrap();
        let file = temp.path().join(name);
        if !contents.is_empty() {
            std::fs::write(&file, contents).unwrap();
        }
        (temp, file)
    }

    fn pe_bytes() -> &'static [u8] {
        b"MZ\x90\x00fake"
    }

    #[test]
    fn managed_launch_rejects_app_execution_tag_and_accepts_regular_executable() {
        use windows_sys::Win32::System::SystemServices::IO_REPARSE_TAG_APPEXECLINK;
        assert_eq!(
            reject_app_execution_tag(IO_REPARSE_TAG_APPEXECLINK)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::Unsupported
        );
        let (_temp, executable) = temp_dir_with("probe.exe", pe_bytes());
        assert!(reject_windows_app_execution_alias(&executable).is_ok());
        let command = std::process::Command::new(&executable);
        assert!(reject_command_app_execution_alias(&command).is_ok());
    }

    #[test]
    fn resolves_pe_native_executable() {
        let (temp, executable) = temp_dir_with("foo.exe", pe_bytes());
        let path = std::env::join_paths([temp.path()]).unwrap();
        assert_eq!(
            resolve_program_in_path("foo", &path),
            Some(ResolvedProgram::Native(executable))
        );
    }

    #[test]
    fn resolves_batch_script_as_batch() {
        let (temp, script) = temp_dir_with("foo.cmd", b"@echo off\r\n");
        let path = std::env::join_paths([temp.path()]).unwrap();
        let resolved = resolve_program_in_path("foo", &path).unwrap();
        assert_eq!(resolved.path(), script);
        assert!(resolved.is_batch());
    }

    #[test]
    fn cmd_wins_over_extensionless_shim_in_same_directory() {
        let temp = tempfile::tempdir().unwrap();
        // npm-style extensionless POSIX shim next to the real .cmd shim.
        std::fs::write(temp.path().join("foo"), b"#!/bin/sh\nexec foo.cmd \"$@\"\n").unwrap();
        std::fs::write(temp.path().join("foo.cmd"), b"@echo off\r\n").unwrap();
        let path = std::env::join_paths([temp.path()]).unwrap();
        let resolved = resolve_program_in_path("foo", &path).unwrap();
        assert_eq!(
            resolved.path(),
            temp.path().join("foo.cmd"),
            "the .cmd shim must win over the extensionless shim"
        );
        assert!(resolved.is_batch());
    }

    #[test]
    fn extensionless_shim_alone_is_never_selected() {
        let (temp, shim) = temp_dir_with("foo", b"#!/bin/sh\nexit 0\n");
        let path = std::env::join_paths([temp.path()]).unwrap();
        assert_eq!(
            resolve_program_in_path("foo", &path),
            None,
            "a non-PE extensionless file must not resolve (it would fail with os error 193)"
        );
        let _ = shim;
    }

    #[test]
    fn extensionless_pe_file_is_accepted() {
        let (temp, program) = temp_dir_with("tool", pe_bytes());
        let path = std::env::join_paths([temp.path()]).unwrap();
        assert_eq!(
            resolve_program_in_path("tool", &path),
            Some(ResolvedProgram::Native(program))
        );
    }

    #[test]
    fn pathext_case_variations_are_insensitive() {
        let (temp, _script) = temp_dir_with("foo.CMD", b"@echo off\r\n");
        let path = std::env::join_paths([temp.path()]).unwrap();
        let resolved = resolve_program_in_path("foo", &path).unwrap();
        // The candidate name is built from the lowercased PATHEXT entry; on a
        // case-insensitive filesystem it resolves to the same `foo.CMD` file.
        assert_eq!(
            resolved.path().to_string_lossy().to_lowercase(),
            temp.path().join("foo.cmd").to_string_lossy().to_lowercase()
        );
        assert!(resolved.is_batch());
    }

    #[test]
    fn com_executable_is_native() {
        let (temp, program) = temp_dir_with("foo.com", pe_bytes());
        let path = std::env::join_paths([temp.path()]).unwrap();
        assert_eq!(
            resolve_program_in_path("foo", &path),
            Some(ResolvedProgram::Native(program))
        );
    }

    #[test]
    fn path_entries_with_spaces_work() {
        let temp = tempfile::tempdir().unwrap();
        let spaced = temp.path().join("dir with spaces");
        std::fs::create_dir(&spaced).unwrap();
        let executable = spaced.join("foo.exe");
        std::fs::write(&executable, pe_bytes()).unwrap();
        let path = std::env::join_paths([&spaced]).unwrap();
        assert_eq!(
            resolve_program_in_path("foo", &path),
            Some(ResolvedProgram::Native(executable))
        );
    }

    #[test]
    fn missing_program_resolves_to_none() {
        let temp = tempfile::tempdir().unwrap();
        let path = std::env::join_paths([temp.path()]).unwrap();
        assert_eq!(resolve_program_in_path("no-such-tool", &path), None);
    }

    #[test]
    fn absolute_path_with_spaces_resolves_directly() {
        let temp = tempfile::tempdir().unwrap();
        let spaced = temp.path().join("tool dir");
        std::fs::create_dir(&spaced).unwrap();
        let executable = spaced.join("probe.exe");
        std::fs::write(&executable, pe_bytes()).unwrap();
        assert_eq!(
            resolve_program_in_path(&executable.to_string_lossy(), OsStr::new("")),
            Some(ResolvedProgram::Native(executable))
        );
    }

    #[test]
    fn absolute_batch_path_resolves_as_batch() {
        let temp = tempfile::tempdir().unwrap();
        let script = temp.path().join("run.cmd");
        std::fs::write(&script, b"@echo off\r\n").unwrap();
        assert_eq!(
            resolve_program_in_path(&script.to_string_lossy(), OsStr::new("")),
            Some(ResolvedProgram::Batch(script))
        );
    }

    #[test]
    fn executable_lookup_matches_windows_exe_suffix_resolution() {
        let (temp, executable) = temp_dir_with("webcodex-path-probe.exe", pe_bytes());
        let path = std::env::join_paths([temp.path()]).unwrap();
        assert_eq!(
            find_executable_in_path("webcodex-path-probe", &path),
            Some(executable)
        );
    }

    #[test]
    fn explicit_cmd_bare_name_matches_exactly_without_pathext_appending() {
        let temp = tempfile::tempdir().unwrap();
        // A `foo.cmd.exe` sibling must not shadow the exact `foo.cmd`.
        std::fs::write(temp.path().join("foo.cmd"), b"@echo off\r\n").unwrap();
        std::fs::write(temp.path().join("foo.cmd.exe"), pe_bytes()).unwrap();
        let path = std::env::join_paths([temp.path()]).unwrap();
        let resolved = resolve_program_in_path("foo.cmd", &path).unwrap();
        assert_eq!(resolved.path(), temp.path().join("foo.cmd"));
        assert!(resolved.is_batch());
    }

    #[test]
    fn explicit_bat_bare_name_matches_exactly() {
        let (temp, script) = temp_dir_with("foo.bat", b"@echo off\r\n");
        let path = std::env::join_paths([temp.path()]).unwrap();
        let resolved = resolve_program_in_path("foo.bat", &path).unwrap();
        assert_eq!(resolved.path(), script);
        assert!(resolved.is_batch());
    }

    #[test]
    fn explicit_exe_bare_name_matches_exactly() {
        let (temp, executable) = temp_dir_with("foo.exe", pe_bytes());
        let path = std::env::join_paths([temp.path()]).unwrap();
        assert_eq!(
            resolve_program_in_path("foo.exe", &path),
            Some(ResolvedProgram::Native(executable))
        );
    }

    #[test]
    fn explicit_uppercase_extension_matches_case_insensitively() {
        let (temp, script) = temp_dir_with("foo.CMD", b"@echo off\r\n");
        let path = std::env::join_paths([temp.path()]).unwrap();
        let resolved = resolve_program_in_path("foo.CMD", &path).unwrap();
        assert_eq!(resolved.path(), script);
        assert!(resolved.is_batch());
    }

    #[test]
    fn explicit_supported_extension_never_appends_pathext() {
        let temp = tempfile::tempdir().unwrap();
        // Only `foo.cmd.cmd` and `foo.cmd.exe` exist, never the exact name:
        // explicit-extension resolution must not fall back to PATHEXT
        // appending.
        std::fs::write(temp.path().join("foo.cmd.cmd"), b"@echo off\r\n").unwrap();
        std::fs::write(temp.path().join("foo.cmd.exe"), pe_bytes()).unwrap();
        let path = std::env::join_paths([temp.path()]).unwrap();
        assert_eq!(resolve_program_in_path("foo.cmd", &path), None);
    }

    #[test]
    fn unknown_extension_bare_name_fails_closed() {
        let temp = tempfile::tempdir().unwrap();
        // A real file with a non-executable extension must never resolve,
        // even though it exists and is a valid PE image.
        std::fs::write(temp.path().join("foo.vbs"), pe_bytes()).unwrap();
        std::fs::write(temp.path().join("foo.xyz"), pe_bytes()).unwrap();
        let path = std::env::join_paths([temp.path()]).unwrap();
        assert_eq!(resolve_program_in_path("foo.vbs", &path), None);
        assert_eq!(resolve_program_in_path("foo.xyz", &path), None);
    }

    #[test]
    fn pathext_ordering_decides_between_cmd_and_exe() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::write(temp.path().join("foo.cmd"), b"@echo off\r\n").unwrap();
        std::fs::write(temp.path().join("foo.exe"), pe_bytes()).unwrap();
        let path = std::env::join_paths([temp.path()]).unwrap();

        // bat;cmd → the .cmd shim wins.
        let resolved =
            resolve_program_in_path_with_pathext("foo", &path, Some(".BAT;.CMD")).unwrap();
        assert_eq!(resolved.path(), temp.path().join("foo.cmd"));
        assert!(resolved.is_batch());

        // exe;cmd → the native program wins.
        let resolved =
            resolve_program_in_path_with_pathext("foo", &path, Some(".EXE;.CMD")).unwrap();
        assert_eq!(resolved.path(), temp.path().join("foo.exe"));
        assert!(!resolved.is_batch());
    }

    #[test]
    fn unsupported_pathext_entries_are_ignored() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::write(temp.path().join("foo.cmd"), b"@echo off\r\n").unwrap();
        std::fs::write(temp.path().join("foo.vbs"), pe_bytes()).unwrap();
        std::fs::write(temp.path().join("foo.js"), pe_bytes()).unwrap();
        let path = std::env::join_paths([temp.path()]).unwrap();

        // .vbs/.js appear before .cmd in PATHEXT but must never be selected.
        let resolved =
            resolve_program_in_path_with_pathext("foo", &path, Some(".VBS;.JS;.CMD")).unwrap();
        assert_eq!(resolved.path(), temp.path().join("foo.cmd"));
        assert!(resolved.is_batch());

        // A PATHEXT of only unsupported entries falls back to the default
        // order, which still finds the .cmd shim.
        let resolved =
            resolve_program_in_path_with_pathext("foo", &path, Some(".VBS;.JS;.WSF")).unwrap();
        assert_eq!(resolved.path(), temp.path().join("foo.cmd"));
    }

    #[test]
    fn npm_style_shim_regression_bare_and_explicit_names() {
        let temp = tempfile::tempdir().unwrap();
        // npm-style extensionless POSIX shim next to the real .cmd shim.
        std::fs::write(temp.path().join("foo"), b"#!/bin/sh\nexec foo.cmd \"$@\"\n").unwrap();
        std::fs::write(temp.path().join("foo.cmd"), b"@echo off\r\n").unwrap();
        let path = std::env::join_paths([temp.path()]).unwrap();

        // Bare `foo`: the .cmd shim wins over the extensionless shim.
        let resolved = resolve_program_in_path("foo", &path).unwrap();
        assert_eq!(resolved.path(), temp.path().join("foo.cmd"));
        assert!(resolved.is_batch());

        // Explicit `foo.cmd`: exact match, still the .cmd shim.
        let resolved = resolve_program_in_path("foo.cmd", &path).unwrap();
        assert_eq!(resolved.path(), temp.path().join("foo.cmd"));
        assert!(resolved.is_batch());
    }

    #[test]
    fn absolute_cmd_still_resolves_directly() {
        let temp = tempfile::tempdir().unwrap();
        let script = temp.path().join("tools dir").join("run.cmd");
        std::fs::create_dir_all(script.parent().unwrap()).unwrap();
        std::fs::write(&script, b"@echo off\r\n").unwrap();
        assert_eq!(
            resolve_program_in_path(&script.to_string_lossy(), OsStr::new("")),
            Some(ResolvedProgram::Batch(script))
        );
    }
}
