//! macOS Seatbelt wrap via pinned `/usr/bin/sandbox-exec -p <profile>`.
//!
//! Deny-default SBPL: system runtime read, session RW, private package RO.

use std::ffi::OsString;
use std::path::Path;

use crate::error::{Error, Result};
use crate::sandbox::WrappedCommand;

/// Pinned path so PATH cannot inject a fake `sandbox-exec`.
pub const MACOS_PATH_TO_SEATBELT_EXECUTABLE: &str = "/usr/bin/sandbox-exec";

#[must_use]
pub fn seatbelt_available() -> bool {
    Path::new(MACOS_PATH_TO_SEATBELT_EXECUTABLE).is_file()
}

/// Deny-default profile: system runtime read + session RW + package RO (L3).
pub fn profile_for_workdir(workdir: &Path) -> Result<String> {
    profile_for_session(workdir, workdir, false)
}

/// Session root may hold AcpStream socket (RW); private package tree is read-only.
pub fn profile_for_session(
    session_root: &Path,
    package_root: &Path,
    workspace_ro: bool,
) -> Result<String> {
    let session = session_root
        .canonicalize()
        .unwrap_or_else(|_| session_root.to_path_buf());
    let package = package_root
        .canonicalize()
        .unwrap_or_else(|_| package_root.to_path_buf());
    let session = session
        .to_str()
        .ok_or_else(|| Error::fail_closed("session path is not valid UTF-8 for Seatbelt"))?;
    let package = package
        .to_str()
        .ok_or_else(|| Error::fail_closed("package path is not valid UTF-8 for Seatbelt"))?;
    let mut p = base_profile();
    for name in ["tools.sock", "host.sock"] {
        let endpoint = std::path::Path::new(session).join(name);
        p.push_str(&format!(
            "(allow network-outbound (remote unix-socket (path-literal {})))\n",
            sbpl_literal(
                endpoint
                    .to_str()
                    .ok_or_else(|| Error::fail_closed("socket path is not UTF-8"))?
            )
        ));
    }
    // Session RW for bridge socket; package RO (deny write after broader allow).
    p.push_str(&format!(
        "(allow file-read* file-write* (subpath {}))\n",
        sbpl_literal(session)
    ));
    p.push_str(&format!(
        "(allow file-read* (subpath {}))\n(deny file-write* (subpath {}))\n",
        sbpl_literal(package),
        sbpl_literal(package)
    ));
    // H5: Seatbelt keys off the final vnode — grant/deny the real workspace path.
    let ws = session_root.join("workspace");
    if let Ok(real) = ws.canonicalize() {
        if let Some(s) = real.to_str() {
            if workspace_ro {
                p.push_str(&format!(
                    "(allow file-read* (subpath {}))\n(deny file-write* (subpath {}))\n",
                    sbpl_literal(s),
                    sbpl_literal(s)
                ));
            } else {
                p.push_str(&format!(
                    "(allow file-read* file-write* (subpath {}))\n",
                    sbpl_literal(s)
                ));
            }
        }
    }
    Ok(p)
}

pub(crate) fn base_profile() -> String {
    let mut profile = String::from(
        r#"(version 1)
(deny default)
(allow process-exec process-fork)
(allow signal (target self))
(allow sysctl-read file-read-metadata file-map-executable mach-bootstrap)
(allow system-socket (socket-domain AF_UNIX))
(allow network-bind (local unix-socket))
(allow file-read*
  (literal "/") (literal "/private") (literal "/private/preboot")
  (literal "/private/preboot/Cryptexes")
  (subpath "/System") (subpath "/usr") (subpath "/bin") (subpath "/sbin")
  (subpath "/Library/Apple") (subpath "/private/etc")
  (subpath "/private/preboot/Cryptexes/OS")
  (subpath "/Library/Caches/com.apple.dyld")
  (literal "/dev/null") (literal "/dev/zero") (literal "/dev/dtracehelper")
  (literal "/dev/random") (literal "/dev/urandom"))
(allow file-write* (literal "/dev/null") (literal "/dev/zero") (literal "/dev/dtracehelper"))
(allow mach-lookup
  (global-name "com.apple.system.logger")
  (global-name "com.apple.system.notification_center")
  (global-name "com.apple.system.DirectoryService.legacy")
  (global-name "com.apple.system.opendirectoryd.proxy")
  (global-name "com.apple.TrustEvaluationAgent"))
"#,
    );
    // Newer macOS loaders require Apple's bootstrap rules; older systems omit them.
    if Path::new("/System/Library/Sandbox/Profiles/dyld-support.sb").is_file() {
        profile.push_str("(import \"dyld-support.sb\")\n");
    }
    profile
}

pub(crate) fn allow_tool_socket(profile: &mut String, endpoint: Option<&str>) -> Result<()> {
    if let Some(endpoint) = endpoint {
        if !Path::new(endpoint).is_absolute() || endpoint.contains('\0') {
            return Err(Error::fail_closed("invalid tools endpoint"));
        }
        let endpoint = sbpl_literal(endpoint);
        profile.push_str(&format!("(allow network-outbound (remote unix-socket (path-literal {endpoint})))\n(allow file-read* (literal {endpoint}))\n"));
    }
    Ok(())
}

pub(crate) fn sbpl_literal(value: &str) -> String {
    let mut text = String::from("\"");
    for character in value.chars() {
        match character {
            '\\' => text.push_str("\\\\"),
            '"' => text.push_str("\\\""),
            c if c.is_control() => {
                use std::fmt::Write as _;
                let _ = write!(text, "\\x{:02x}", c as u32);
            }
            c => text.push(c),
        }
    }
    text.push('"');
    text
}

/// Wrap `program + args` as `sandbox-exec -p <profile> -- program args…`.
pub fn wrap_seatbelt(workdir: &Path, program: &Path, args: &[OsString]) -> Result<WrappedCommand> {
    wrap_seatbelt_session(workdir, workdir, program, args, false)
}

/// Session + private package (L3 RO) Seatbelt wrap; cwd is the package tree.
pub fn wrap_seatbelt_session(
    session_root: &Path,
    package_root: &Path,
    program: &Path,
    args: &[OsString],
    workspace_ro: bool,
) -> Result<WrappedCommand> {
    if !seatbelt_available() {
        return Err(Error::fail_closed(
            "sandbox-exec missing at /usr/bin/sandbox-exec",
        ));
    }
    let profile = profile_for_session(session_root, package_root, workspace_ro)?;
    let mut wrapped_args = vec![
        OsString::from("-p"),
        OsString::from(profile),
        OsString::from("--"),
        program.as_os_str().to_os_string(),
    ];
    wrapped_args.extend(args.iter().cloned());
    Ok(WrappedCommand {
        program: OsString::from(MACOS_PATH_TO_SEATBELT_EXECUTABLE),
        args: wrapped_args,
        env: Vec::new(),
        cwd: package_root.to_path_buf(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_escapes_quotes_in_path() {
        let p = profile_for_workdir(Path::new("/tmp/weird\"path")).unwrap();
        assert!(p.contains(r#"(subpath "/tmp/weird\"path")"#));
        assert!(p.contains("(deny default)"));
        assert!(p.contains("(allow process-exec process-fork)"));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn wrap_uses_pinned_sandbox_exec() {
        if !seatbelt_available() {
            return;
        }
        let w = wrap_seatbelt(Path::new("/tmp"), Path::new("/bin/echo"), &[]).unwrap();
        assert_eq!(w.program, OsString::from(MACOS_PATH_TO_SEATBELT_EXECUTABLE));
        assert_eq!(w.args[0], OsString::from("-p"));
        assert_eq!(w.args[2], OsString::from("--"));
        assert_eq!(w.args[3], OsString::from("/bin/echo"));
    }

    #[cfg(unix)]
    #[test]
    fn profile_denies_write_on_readonly_workspace_symlink() {
        let root = std::env::temp_dir().join(format!(
            "krun-sb-ws-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let pkg = root.join("pkg");
        let ws = root.join("real-ws");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&pkg).unwrap();
        std::fs::create_dir_all(&ws).unwrap();
        std::os::unix::fs::symlink(&ws, root.join("workspace")).unwrap();
        let profile = profile_for_session(&root, &pkg, true).unwrap();
        let real = ws.canonicalize().unwrap();
        let needle = real.to_str().unwrap();
        assert!(
            profile.contains(&format!("(deny file-write* (subpath \"{needle}\"))")),
            "missing RO deny for {needle}: {profile}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}
