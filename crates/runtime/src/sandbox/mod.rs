//! Sandbox preparation — prepare / revalidate / wrap seams for backends.
//!
//! Hard wrap: macOS Seatbelt via pinned `sandbox-exec -p` (see [`seatbelt`]).

pub mod seatbelt;

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use crate::access::DegradationMode;
use crate::error::{Error, Result};
use crate::launch::Launch;

pub use seatbelt::{
    MACOS_PATH_TO_SEATBELT_EXECUTABLE, profile_for_session, profile_for_workdir,
    seatbelt_available, wrap_seatbelt, wrap_seatbelt_session,
};

/// Opaque, process-local prepared policy.
pub trait PreparedSandbox: Send {
    fn seal_version(&self) -> &str;
    fn seal_sha256(&self) -> &str;
}

/// How a backend wraps an argv after policy prepare.
#[derive(Debug, Clone)]
pub struct WrappedCommand {
    pub program: OsString,
    pub args: Vec<OsString>,
    pub env: Vec<(OsString, OsString)>,
    pub cwd: PathBuf,
}

/// Platform/backend sandbox provider.
pub trait SandboxProvider: Send + Sync {
    fn available(&self) -> Result<()>;
    fn prepare(&self, launch: &Launch) -> Result<Box<dyn PreparedSandbox>>;
    fn revalidate(&self, launch: &Launch, prepared: &dyn PreparedSandbox) -> Result<()>;
    /// Transform launch argv into a wrapped OS command.
    fn wrap(&self, launch: &Launch, prepared: &dyn PreparedSandbox) -> Result<WrappedCommand>;
}

/// No-op prepared handle for unrestricted / soft backends.
#[derive(Debug, Clone)]
pub struct NullPrepared {
    pub version: String,
    pub sha256: String,
}

impl Default for NullPrepared {
    fn default() -> Self {
        Self {
            version: "null-0".into(),
            sha256: "0".repeat(64),
        }
    }
}

impl PreparedSandbox for NullPrepared {
    fn seal_version(&self) -> &str {
        &self.version
    }
    fn seal_sha256(&self) -> &str {
        &self.sha256
    }
}

/// Identity wrap for **explicit** `DegradationMode::ProcessHost|UnrestrictedHost` only.
/// Never used on FailClosed / ACP activate paths.
#[derive(Debug, Default)]
pub struct SoftSandboxProvider;

impl SandboxProvider for SoftSandboxProvider {
    fn available(&self) -> Result<()> {
        Ok(())
    }

    fn prepare(&self, _launch: &Launch) -> Result<Box<dyn PreparedSandbox>> {
        Ok(Box::new(NullPrepared::default()))
    }

    fn revalidate(&self, _launch: &Launch, _prepared: &dyn PreparedSandbox) -> Result<()> {
        Ok(())
    }

    fn wrap(&self, launch: &Launch, _prepared: &dyn PreparedSandbox) -> Result<WrappedCommand> {
        if launch.argv.is_empty() {
            return Err(Error::msg("argv empty"));
        }
        let program = OsString::from(&launch.argv[0]);
        let args = launch.argv[1..].iter().map(OsString::from).collect();
        let env = launch
            .env
            .iter()
            .map(|(k, v)| (OsString::from(k), OsString::from(v)))
            .collect();
        Ok(WrappedCommand {
            program,
            args,
            env,
            cwd: launch.cwd.clone(),
        })
    }
}

/// OS sandbox provider: macOS Seatbelt; Linux requires `bwrap` on PATH.
#[derive(Debug, Default)]
pub struct OsSandboxProvider;

impl SandboxProvider for OsSandboxProvider {
    fn available(&self) -> Result<()> {
        match std::env::consts::OS {
            "macos" => {
                if seatbelt::seatbelt_available() {
                    Ok(())
                } else {
                    Err(Error::fail_closed(
                        "sandbox-exec missing at /usr/bin/sandbox-exec",
                    ))
                }
            }
            "linux" => {
                if which_bwrap().is_some() {
                    Ok(())
                } else {
                    Err(Error::fail_closed("bwrap not on PATH"))
                }
            }
            // Prefer native libkrun WHP microVM on Windows. Restricted Token wrap not linked.
            "windows" => Err(Error::fail_closed(
                "os_sandbox Restricted Token wrap not linked; use krun microVM",
            )),
            other => Err(Error::fail_closed(format!(
                "os_sandbox hard wrap not implemented on {other}"
            ))),
        }
    }

    fn prepare(&self, launch: &Launch) -> Result<Box<dyn PreparedSandbox>> {
        self.available()?;
        let seal = os_sandbox_seal_hex(launch)?;
        Ok(Box::new(NullPrepared {
            version: "os-sandbox-1".into(),
            sha256: seal,
        }))
    }

    fn revalidate(&self, launch: &Launch, prepared: &dyn PreparedSandbox) -> Result<()> {
        self.available()?;
        let expected = os_sandbox_seal_hex(launch)?;
        if prepared.seal_sha256() != expected {
            return Err(Error::fail_closed(
                "os_sandbox seal mismatch; profile/argv changed since prepare",
            ));
        }
        Ok(())
    }

    fn wrap(&self, launch: &Launch, prepared: &dyn PreparedSandbox) -> Result<WrappedCommand> {
        self.revalidate(launch, prepared)?;
        if launch.argv.is_empty() {
            return Err(Error::msg("argv empty"));
        }
        let program = Path::new(&launch.argv[0]);
        let args: Vec<OsString> = launch.argv[1..].iter().map(OsString::from).collect();
        match std::env::consts::OS {
            "macos" => {
                let mut w = seatbelt::wrap_seatbelt_session(
                    &launch.workspace_root,
                    &launch.cwd,
                    program,
                    &args,
                    matches!(launch.filesystem, crate::access::FilesystemMode::Inspect),
                )?;
                let mut profile = w.args[1].to_string_lossy().into_owned();
                seatbelt::allow_tool_socket(
                    &mut profile,
                    launch.env.get("KRUN_TOOLS_SOCK").map(String::as_str),
                )?;
                w.args[1] = profile.into();
                w.env = launch
                    .env
                    .iter()
                    .map(|(k, v)| (OsString::from(k), OsString::from(v)))
                    .collect();
                Ok(w)
            }
            "linux" => {
                let mut wrapped = wrap_bwrap_session(
                    &launch.workspace_root,
                    &launch.cwd,
                    program,
                    &args,
                    &launch.env,
                    matches!(launch.filesystem, crate::access::FilesystemMode::Inspect),
                )?;
                if let Some(endpoint) = launch.env.get("KRUN_TOOLS_SOCK") {
                    let index = wrapped
                        .args
                        .iter()
                        .position(|arg| arg == "--chdir")
                        .expect("bwrap chdir");
                    wrapped.args.splice(
                        index..index,
                        [
                            OsString::from("--ro-bind"),
                            endpoint.into(),
                            endpoint.into(),
                        ],
                    );
                }
                Ok(wrapped)
            }
            other => Err(Error::fail_closed(format!(
                "os_sandbox wrap unsupported on {other}"
            ))),
        }
    }
}

/// SHA-256 hex of seatbelt/bwrap material (profile or argv plan) for prepare/revalidate.
fn os_sandbox_seal_hex(launch: &Launch) -> Result<String> {
    use sha2::{Digest, Sha256};
    if launch.argv.is_empty() {
        return Err(Error::msg("argv empty"));
    }
    let workspace_ro = matches!(launch.filesystem, crate::access::FilesystemMode::Inspect);
    let mut hasher = Sha256::new();
    hasher.update(b"os-sandbox-1\0");
    match std::env::consts::OS {
        "macos" => {
            let mut profile =
                seatbelt::profile_for_session(&launch.workspace_root, &launch.cwd, workspace_ro)?;
            seatbelt::allow_tool_socket(
                &mut profile,
                launch.env.get("KRUN_TOOLS_SOCK").map(String::as_str),
            )?;
            hasher.update(profile.as_bytes());
        }
        "linux" => {
            hasher.update(b"bwrap\0");
            hasher.update(launch.workspace_root.to_string_lossy().as_bytes());
            hasher.update(b"\0");
            hasher.update(launch.cwd.to_string_lossy().as_bytes());
            hasher.update(b"\0");
            hasher.update([u8::from(workspace_ro)]);
            if let Some(endpoint) = launch.env.get("KRUN_TOOLS_SOCK") {
                hasher.update(endpoint.as_bytes());
            }
        }
        other => {
            return Err(Error::fail_closed(format!(
                "os_sandbox seal unsupported on {other}"
            )));
        }
    }
    for a in &launch.argv {
        hasher.update(a.as_bytes());
        hasher.update(b"\0");
    }
    Ok(format!("{:x}", hasher.finalize()))
}

fn which_bwrap() -> Option<PathBuf> {
    std::env::var_os("PATH").and_then(|paths| {
        for dir in std::env::split_paths(&paths) {
            let candidate = dir.join("bwrap");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
        None
    })
}

/// Minimal bwrap wrap: session RW + package RO, system RO, no network by default.
pub(crate) fn wrap_bwrap_session(
    session_root: &Path,
    package_root: &Path,
    program: &Path,
    args: &[OsString],
    env: &std::collections::BTreeMap<String, String>,
    workspace_ro: bool,
) -> Result<WrappedCommand> {
    let bwrap = which_bwrap().ok_or_else(|| Error::fail_closed("bwrap not on PATH"))?;
    let session = session_root
        .canonicalize()
        .unwrap_or_else(|_| session_root.to_path_buf());
    let package = package_root
        .canonicalize()
        .unwrap_or_else(|_| package_root.to_path_buf());
    let mut wrapped_args = vec![
        OsString::from("--die-with-parent"),
        OsString::from("--unshare-pid"),
        // Default deny network for workspace sessions.
        OsString::from("--unshare-net"),
        OsString::from("--ro-bind"),
        OsString::from("/usr"),
        OsString::from("/usr"),
        OsString::from("--ro-bind"),
        OsString::from("/bin"),
        OsString::from("/bin"),
        OsString::from("--ro-bind"),
        OsString::from("/lib"),
        OsString::from("/lib"),
        OsString::from("--ro-bind-try"),
        OsString::from("/lib64"),
        OsString::from("/lib64"),
        OsString::from("--ro-bind-try"),
        OsString::from("/etc"),
        OsString::from("/etc"),
        OsString::from("--dev"),
        OsString::from("/dev"),
        OsString::from("--proc"),
        OsString::from("/proc"),
        OsString::from("--tmpfs"),
        OsString::from("/tmp"),
        OsString::from("--bind"),
        OsString::from(session.as_os_str()),
        OsString::from(session.as_os_str()),
        OsString::from("--ro-bind"),
        OsString::from(package.as_os_str()),
        OsString::from(package.as_os_str()),
    ];
    let ws = session_root.join("workspace");
    if let Ok(real) = ws.canonicalize() {
        wrapped_args.extend([
            OsString::from(if workspace_ro { "--ro-bind" } else { "--bind" }),
            OsString::from(real.as_os_str()),
            OsString::from(real.as_os_str()),
        ]);
    }
    wrapped_args.extend([
        OsString::from("--chdir"),
        OsString::from(package.as_os_str()),
        program.as_os_str().to_os_string(),
    ]);
    wrapped_args.extend(args.iter().cloned());
    Ok(WrappedCommand {
        program: bwrap.into_os_string(),
        args: wrapped_args,
        env: env
            .iter()
            .map(|(k, v)| (OsString::from(k), OsString::from(v)))
            .collect(),
        cwd: package,
    })
}

/// Fail-closed gate: if inner `available` fails, refuse unless launch opted into degradation.
pub struct FailClosedSandbox<P: SandboxProvider> {
    pub inner: P,
}

impl<P: SandboxProvider> FailClosedSandbox<P> {
    pub fn new(inner: P) -> Self {
        Self { inner }
    }

    pub fn ensure_or_degrade(&self, launch: &Launch) -> Result<()> {
        match self.inner.available() {
            Ok(()) => Ok(()),
            Err(e) => match launch.degradation {
                DegradationMode::FailClosed => Err(Error::PolicyDenied(format!(
                    "sandbox unavailable (fail-closed): {e}"
                ))),
                DegradationMode::ProcessHost | DegradationMode::UnrestrictedHost => Ok(()),
            },
        }
    }
}

impl<P: SandboxProvider> SandboxProvider for FailClosedSandbox<P> {
    fn available(&self) -> Result<()> {
        self.inner.available()
    }

    fn prepare(&self, launch: &Launch) -> Result<Box<dyn PreparedSandbox>> {
        self.ensure_or_degrade(launch)?;
        if self.inner.available().is_ok() {
            self.inner.prepare(launch)
        } else {
            Ok(Box::new(NullPrepared {
                version: "degraded-0".into(),
                sha256: "d".repeat(64),
            }))
        }
    }

    fn revalidate(&self, launch: &Launch, prepared: &dyn PreparedSandbox) -> Result<()> {
        self.ensure_or_degrade(launch)?;
        if self.inner.available().is_ok() {
            self.inner.revalidate(launch, prepared)
        } else {
            Ok(())
        }
    }

    fn wrap(&self, launch: &Launch, prepared: &dyn PreparedSandbox) -> Result<WrappedCommand> {
        self.ensure_or_degrade(launch)?;
        if self.inner.available().is_ok() {
            return self.inner.wrap(launch, prepared);
        }
        // Explicit Launch degrade only — never silent soft success on FailClosed (P3.5).
        match launch.degradation {
            DegradationMode::ProcessHost | DegradationMode::UnrestrictedHost => {
                SoftSandboxProvider.wrap(launch, prepared)
            }
            DegradationMode::FailClosed => Err(Error::PolicyDenied(
                "sandbox unavailable (fail-closed); no soft wrap".into(),
            )),
        }
    }
}

#[cfg(test)]
mod seal_tests {
    use super::*;
    use crate::access::{Access, DegradationMode, FilesystemMode, NetworkMode};
    use crate::backend::Resources;
    use crate::launch::Launch;
    use std::collections::BTreeMap;
    use std::time::Duration;

    fn sample_launch(cwd: &Path) -> Launch {
        Launch {
            argv: vec!["/bin/echo".into(), "hi".into()],
            cwd: cwd.to_path_buf(),
            env: BTreeMap::default(),
            access: Access::Workspace,
            filesystem: FilesystemMode::WorkspaceWrite,
            network: NetworkMode::None,
            degradation: DegradationMode::FailClosed,
            process_tree: true,
            timeout: Duration::from_secs(5),
            preferred_backend: None,
            workspace_root: cwd.to_path_buf(),
            image: None,
            resources: Resources::default(),
        }
    }

    #[test]
    fn os_sandbox_seal_changes_with_argv() {
        if OsSandboxProvider.available().is_err() {
            return;
        }
        let cwd = std::env::temp_dir().join(format!("krun-seal-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&cwd);
        let mut a = sample_launch(&cwd);
        let mut b = sample_launch(&cwd);
        b.argv.push("extra".into());
        let sa = os_sandbox_seal_hex(&a).unwrap();
        let sb = os_sandbox_seal_hex(&b).unwrap();
        assert_ne!(sa, sb);
        assert_eq!(sa.len(), 64);
        let p = OsSandboxProvider;
        let prepared = p.prepare(&a).unwrap();
        assert_eq!(prepared.seal_sha256(), sa);
        assert!(p.revalidate(&a, prepared.as_ref()).is_ok());
        a.argv.push("x".into());
        assert!(p.revalidate(&a, prepared.as_ref()).is_err());
        let _ = std::fs::remove_dir_all(&cwd);
    }

    #[test]
    fn fail_closed_refuses_soft_wrap_without_degrade() {
        // Inner that is never available.
        struct Never;
        impl SandboxProvider for Never {
            fn available(&self) -> Result<()> {
                Err(Error::fail_closed("synthetic unavailable"))
            }
            fn prepare(&self, _launch: &Launch) -> Result<Box<dyn PreparedSandbox>> {
                unreachable!()
            }
            fn revalidate(&self, _launch: &Launch, _: &dyn PreparedSandbox) -> Result<()> {
                unreachable!()
            }
            fn wrap(&self, _launch: &Launch, _: &dyn PreparedSandbox) -> Result<WrappedCommand> {
                unreachable!()
            }
        }
        let cwd = std::env::temp_dir();
        let mut launch = sample_launch(&cwd);
        launch.degradation = DegradationMode::FailClosed;
        let gate = FailClosedSandbox::new(Never);
        let err = gate.wrap(&launch, &NullPrepared::default()).unwrap_err();
        assert!(
            err.to_string().contains("fail-closed") || err.to_string().contains("unavailable"),
            "{err}"
        );

        launch.degradation = DegradationMode::ProcessHost;
        let wrapped = gate.wrap(&launch, &NullPrepared::default()).unwrap();
        assert_eq!(wrapped.program, std::ffi::OsString::from("/bin/echo"));
    }
}
