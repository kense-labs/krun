//! A host tools command gets its own filesystem and network restrictions.

use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug)]
pub(crate) struct SandboxedToolCommands {
    pub session_root: PathBuf,
    pub package_root: PathBuf,
}

impl tools::CommandBuilder for SandboxedToolCommands {
    fn build(&self, spec: &tools::CommandSpec) -> io::Result<Command> {
        let program = spec
            .argv
            .first()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "empty argv"))?;
        let executable =
            which::which_in(program, spec.env.get("PATH"), &spec.cwd).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    "executable unavailable in the granted environment",
                )
            })?;
        let (executable, toolchain) = resolve_platform_tool(executable)?;
        let scratch = self.session_root.join("tool-scratch");
        std::fs::create_dir_all(&scratch)?;
        let mut command = match std::env::consts::OS {
            "macos" => {
                let mut profile = tool_profile(
                    &spec.workspace_root,
                    &scratch,
                    &self.package_root,
                    spec.read_only,
                )?;
                if let Some(path) = &toolchain {
                    profile.push_str(&format!(
                        "(allow file-read* (subpath {}))\n",
                        crate::sandbox::seatbelt::sbpl_literal(
                            path.to_str()
                                .ok_or_else(|| io::Error::other("invalid toolchain path"))?
                        )
                    ));
                }
                let mut command = Command::new(crate::sandbox::MACOS_PATH_TO_SEATBELT_EXECUTABLE);
                command
                    .args(["-p", &profile, "--"])
                    .arg(&executable)
                    .args(&spec.argv[1..]);
                command
            }
            "linux" => {
                let args: Vec<_> = spec.argv[1..]
                    .iter()
                    .map(std::ffi::OsString::from)
                    .collect();
                let mut wrapped = crate::sandbox::wrap_bwrap_session(
                    &self.session_root,
                    &self.package_root,
                    &executable,
                    &args,
                    &spec.env,
                    spec.read_only,
                )
                .map_err(|e| io::Error::other(e.to_string()))?;
                if let Some(index) = wrapped.args.iter().position(|arg| arg == "--chdir") {
                    wrapped.args[index + 1] = spec.cwd.clone().into_os_string();
                    let root = spec.workspace_root.canonicalize()?;
                    let mut mounts = vec![
                        std::ffi::OsString::from(if spec.read_only {
                            "--ro-bind"
                        } else {
                            "--bind"
                        }),
                        root.as_os_str().to_owned(),
                        root.as_os_str().to_owned(),
                    ];
                    for protected in tools::PROTECTED_ROOTS {
                        let path = root.join(protected);
                        if path.exists() {
                            mounts.extend([
                                std::ffi::OsString::from("--ro-bind"),
                                path.as_os_str().to_owned(),
                                path.into_os_string(),
                            ]);
                        }
                    }
                    wrapped.args.splice(index..index, mounts);
                }
                let mut command = Command::new(wrapped.program);
                command.args(wrapped.args);
                command
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "native tool sandbox unavailable; select the guest backend",
                ));
            }
        };
        command
            .current_dir(&spec.cwd)
            .env_clear()
            .envs(&spec.env)
            .env("TMPDIR", &scratch)
            .env("TMP", &scratch)
            .env("TEMP", &scratch);
        Ok(command)
    }
}

/// Reuse one private worker setup for explicit host grants and Rust capability leases.
pub(crate) fn spawn_sandboxed_worker(
    sandbox: tools::PathSandbox,
    admitted: Vec<String>,
    mut options: tools::ServiceWorkerOptions,
    package: Option<PathBuf>,
) -> io::Result<tools::ServiceWorker> {
    let output = tools::OutputStore::temporary(256 * 1024 * 1024)?;
    let private = output.root().to_path_buf();
    let package = if let Some(package) = package {
        package
    } else {
        let package = private.join("package");
        std::fs::create_dir(&package)?;
        package
    };
    options.commands.builder = std::sync::Arc::new(SandboxedToolCommands {
        session_root: private.clone(),
        package_root: package,
    });
    options.commands.output = Some(output);
    tools::spawn_worker_in_sandbox(
        tools::ServiceWorkerConfig {
            socket_path: tools::local_endpoint(&private, "tools"),
            workspace_root: sandbox.root().to_path_buf(),
            read_only: sandbox.read_only(),
            admitted,
        },
        options,
        sandbox,
    )
    .map_err(io::Error::other)
}

fn resolve_platform_tool(executable: PathBuf) -> io::Result<(PathBuf, Option<PathBuf>)> {
    #[cfg(target_os = "macos")]
    if executable == Path::new("/usr/bin/git") {
        // Apple's /usr/bin/git is a launcher; use the same trusted CLT policy as Core.
        let git = PathBuf::from("/Library/Developer/CommandLineTools/usr/bin/git");
        validate_trusted_toolchain_file(&git)?;
        return Ok((
            git,
            Some(PathBuf::from("/Library/Developer/CommandLineTools/usr")),
        ));
    }
    Ok((executable, None))
}

#[cfg(target_os = "macos")]
fn validate_trusted_toolchain_file(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    for (index, part) in path.ancestors().enumerate() {
        let metadata = std::fs::symlink_metadata(part)?;
        if metadata.file_type().is_symlink()
            || metadata.uid() != 0
            || metadata.mode() & 0o022 != 0
            || (index == 0 && (!metadata.is_file() || metadata.mode() & 0o111 == 0))
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "untrusted toolchain executable identity",
            ));
        }
    }
    Ok(())
}

fn tool_profile(
    root: &Path,
    scratch: &Path,
    package: &Path,
    read_only: bool,
) -> io::Result<String> {
    use crate::sandbox::seatbelt::sbpl_literal;
    let literal = |path: &Path| -> io::Result<String> {
        let path = path.canonicalize()?;
        let path = path.to_str().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "sandbox path is not UTF-8")
        })?;
        Ok(sbpl_literal(path))
    };
    let root_path = root.canonicalize()?;
    let root = literal(root)?;
    let scratch = literal(scratch)?;
    let package = literal(package)?;
    let mut profile = crate::sandbox::seatbelt::base_profile();
    profile.push_str(&format!(
        "(allow file-read* (subpath {root}))\n(allow file-read* file-write* (subpath {scratch}))\n"
    ));
    if read_only {
        profile.push_str(&format!("(deny file-write* (subpath {root}))\n"));
    } else {
        profile.push_str(&format!("(allow file-write* (subpath {root}))\n"));
    }
    profile.push_str(&format!("(deny file-write* (subpath {package}))\n"));
    for protected in tools::PROTECTED_ROOTS {
        let path = root_path.join(protected);
        let path = path.to_str().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "sandbox path is not UTF-8")
        })?;
        profile.push_str(&format!(
            "(deny file-write* (subpath {}))\n",
            sbpl_literal(path)
        ));
    }
    Ok(profile)
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::time::Duration;

    #[test]
    fn trusted_toolchain_resolution_rejects_user_files_and_links() {
        let root = tools::OutputStore::temporary(1024).unwrap();
        let fake = root.root().join("git");
        std::fs::write(&fake, "#!/bin/sh\nexit 0\n").unwrap();
        assert!(validate_trusted_toolchain_file(&fake).is_err());
        let linked = root.root().join("linked-git");
        std::os::unix::fs::symlink("/usr/bin/git", &linked).unwrap();
        assert!(validate_trusted_toolchain_file(&linked).is_err());
    }

    #[test]
    fn native_tool_commands_keep_project_permissions_without_host_file_access() {
        let root = std::env::temp_dir().join(format!("krun-tool-sandbox-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let session = root.join("session");
        let package = session.join("pkg");
        let project = root.join("project");
        std::fs::create_dir_all(&package).unwrap();
        std::fs::create_dir_all(&project).unwrap();
        std::fs::write(project.join("public.txt"), "project-data").unwrap();
        std::fs::write(root.join("private.txt"), "private-host-data").unwrap();
        let scratch = session.join("tool-scratch");
        std::fs::create_dir_all(&scratch).unwrap();
        let policy = tools::CommandPolicy {
            builder: Arc::new(SandboxedToolCommands {
                session_root: session,
                package_root: package,
            }),
            output: None,
        };
        let mut spec = tools::CommandSpec {
            argv: vec!["/bin/cat".into(), "public.txt".into()],
            cwd: project.clone(),
            workspace_root: project.clone(),
            read_only: false,
            env: std::collections::BTreeMap::from([("PATH".into(), "/usr/bin:/bin".into())]),
            timeout: Duration::from_secs(3),
        };
        let allowed = policy.run(&spec, None).unwrap();
        assert_eq!(allowed["exit_code"], 0, "{allowed}");
        assert_eq!(allowed["stdout"], "project-data");
        spec.argv[1] = root.join("private.txt").to_string_lossy().into_owned();
        let denied = policy.run(&spec, None).unwrap();
        assert_ne!(denied["exit_code"], 0, "{denied}");
        assert_eq!(denied["stdout"], "");
        spec.argv = vec!["/usr/bin/touch".into(), "allowed.txt".into()];
        let written = policy.run(&spec, None).unwrap();
        assert_eq!(written["exit_code"], 0, "{written}");
        assert!(project.join("allowed.txt").is_file());
        spec.read_only = true;
        spec.argv[1] = "denied.txt".into();
        let denied = policy.run(&spec, None).unwrap();
        assert_ne!(denied["exit_code"], 0, "{denied}");
        assert!(!project.join("denied.txt").exists());
        std::fs::remove_dir_all(root).unwrap();
    }
}
