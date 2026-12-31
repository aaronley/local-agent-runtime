//! Literal-argument, allowlisted navigation. No cmd/sh/PowerShell interpolation.
use crate::error::{DesktopError, DesktopResult};
use std::path::Path;

fn unavailable() -> DesktopError {
    DesktopError::new(
        "diagnostic_location_unavailable",
        "The selected location could not be opened",
        "Open the corresponding Runtime or app-data location with your system file manager.",
    )
}

pub fn directory(path: &Path) -> DesktopResult<()> {
    let path = path.canonicalize().map_err(|_| unavailable())?;
    if !path.is_dir() {
        return Err(unavailable());
    }
    open_literal(path.as_os_str())
}

pub(crate) const GEMINI_APPS: &str = "https://gemini.google.com/apps";

fn is_allowed_url(url: &str) -> bool {
    let Ok(parsed) = url::Url::parse(url) else {
        return false;
    };
    let local = matches!(
        parsed.host_str(),
        Some("localhost" | "127.0.0.1" | "[::1]" | "::1")
    );
    let github = parsed.scheme() == "https"
        && parsed.host_str() == Some("github.com")
        && parsed.port().is_none()
        && ["aaronley/local-agent-runtime", "yyjeqhc/webcodex"]
            .iter()
            .any(|repository| {
                let root = format!("/{repository}");
                parsed.path() == root || parsed.path().starts_with(&format!("{root}/"))
            });
    if (!local && !github && url != GEMINI_APPS)
        || !matches!(parsed.scheme(), "http" | "https")
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return false;
    }
    if local && parsed.path() != "/runtime" && parsed.path() != "/runtime/" {
        return false;
    }
    true
}

pub fn url(url: &str) -> DesktopResult<()> {
    if !is_allowed_url(url) {
        return Err(unavailable());
    }
    open_literal(std::ffi::OsStr::new(url))
}

fn open_literal(target: &std::ffi::OsStr) -> DesktopResult<()> {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::UI::Shell::ShellExecuteW;
        let file: Vec<u16> = target.encode_wide().chain(Some(0)).collect();
        let verb: Vec<u16> = "open".encode_utf16().chain(Some(0)).collect();
        let result = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                verb.as_ptr(),
                file.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                1,
            )
        };
        if (result as isize) <= 32 {
            return Err(unavailable());
        }
        Ok(())
    }
    #[cfg(not(target_os = "windows"))]
    {
        use std::process::{Command, Stdio};
        let mut command = Command::new(if cfg!(target_os = "macos") {
            "/usr/bin/open"
        } else {
            "xdg-open"
        });
        command
            .arg(target)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        // Only start the OS launcher; do not manage/terminate the user's browser
        // or file manager as if it were a Desktop-owned Runtime process.
        let mut child = command.spawn().map_err(|_| unavailable())?;
        std::thread::spawn(move || {
            let _ = child.wait();
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_fork_upstream_gemini_and_local_runtime_urls() {
        for url in [
            "https://github.com/aaronley/local-agent-runtime",
            "https://github.com/aaronley/local-agent-runtime/",
            "https://github.com/aaronley/local-agent-runtime/releases/tag/v0.5.3",
            "https://github.com/yyjeqhc/webcodex",
            "https://github.com/yyjeqhc/webcodex/blob/main/docs/DESKTOP_RUNTIME_COMPATIBILITY.md",
            "https://github.com/yyjeqhc/webcodex/issues/new",
            GEMINI_APPS,
            "http://localhost:1420/runtime",
            "http://127.0.0.1:1420/runtime/",
            "http://[::1]:1420/runtime",
        ] {
            assert!(is_allowed_url(url), "{url}");
        }
    }

    #[test]
    fn rejects_other_repositories_and_unsafe_url_shapes() {
        for url in [
            "https://github.com/other/repo",
            "https://github.com/aaronley/local-agent-runtime-other",
            "https://github.com/aaronley/local-agent-runtime/releases?q=1",
            "https://github.com/aaronley/local-agent-runtime#frag",
            "http://github.com/aaronley/local-agent-runtime",
            "https://github.com:444/aaronley/local-agent-runtime",
            "https://user:pass@github.com/aaronley/local-agent-runtime",
            "https://user@github.com/aaronley/local-agent-runtime",
            "https://evil.example/aaronley/local-agent-runtime",
            "https://gemini.google.com/apps?x=1",
            "http://localhost:1420/wrong",
            "http://localhost:1420/runtime?x=1",
            "not a url",
        ] {
            assert!(!is_allowed_url(url), "{url}");
        }
    }
}
