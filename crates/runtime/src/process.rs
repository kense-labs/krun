//! Process supervision — process group/Job + host process-adapter seam.
//!
//! Unix session children start in their own PGID (`setpgid(0,0)`); seal uses
//! SIGTERM → grace → SIGKILL on the group (resilience §1).
//!
//! Tool/`Engine::run` paths should call [`supervise_with_provider`] (not raw
//! `Command::output`) so timeouts seal the process group.

use std::process::{Child, Command};
use std::time::{Duration, Instant};

use crate::backend::BackendId;
use crate::convert::cleanup_capability_for;
use crate::error::Result;
use crate::launch::{Launch, RunOptions};
use crate::outcome::{CleanupCapability, CleanupFacts, Completion, Outcome};
use crate::sandbox::{PreparedSandbox, SandboxProvider, WrappedCommand};

/// Default seal grace after SIGTERM.
pub const SEAL_SIGTERM_GRACE: Duration = Duration::from_secs(5);

/// Runs one wrapped command to a known terminal state (or Unknown).
pub trait ProcessSupervisor: Send + Sync {
    fn run(
        &self,
        launch: &Launch,
        prepared: &dyn PreparedSandbox,
        wrapped: WrappedCommand,
        options: &RunOptions,
    ) -> Result<Completion>;
}

/// Default supervisor for tool/`Engine::run` paths (not ACP long sessions).
#[derive(Debug, Default)]
pub struct DefaultProcessSupervisor;

impl ProcessSupervisor for DefaultProcessSupervisor {
    fn run(
        &self,
        launch: &Launch,
        _prepared: &dyn PreparedSandbox,
        wrapped: WrappedCommand,
        options: &RunOptions,
    ) -> Result<Completion> {
        use crate::backend::{BackendId, ExecResult};
        use crate::convert::completion_from_exec;
        use crate::outcome::{Capture, Outcome};
        use std::process::{Command, Stdio};
        use std::sync::mpsc;
        use std::thread;

        let start = Instant::now();
        let mut cmd = Command::new(&wrapped.program);
        cmd.args(&wrapped.args)
            .current_dir(&wrapped.cwd)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (k, v) in &wrapped.env {
            cmd.env(k, v);
        }
        apply_session_process_group(&mut cmd);
        let child = cmd.spawn()?;
        let pid = child.id();
        let grace = if launch.timeout.is_zero() {
            SEAL_SIGTERM_GRACE
        } else {
            launch.timeout
        };
        let (tx, rx) = mpsc::channel();
        let wait_thread = thread::spawn(move || {
            let out = child.wait_with_output();
            let _ = tx.send(out);
        });
        match rx.recv_timeout(grace) {
            Ok(Ok(out)) => {
                let _ = wait_thread.join();
                let exec = ExecResult {
                    exit_code: out.status.code().unwrap_or(1),
                    stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
                    stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
                    duration: start.elapsed(),
                    backend: BackendId::Krun,
                };
                Ok(completion_from_exec(exec, options, BackendId::Krun))
            }
            Ok(Err(e)) => {
                let _ = wait_thread.join();
                Err(e.into())
            }
            Err(_) => {
                signal_term_group(pid);
                let sealed = match rx.recv_timeout(SEAL_SIGTERM_GRACE) {
                    Ok(Ok(out)) => {
                        let _ = wait_thread.join();
                        Some(out)
                    }
                    Ok(Err(_)) | Err(_) => {
                        kill_group(pid);
                        let _ = rx.recv_timeout(Duration::from_secs(2));
                        let _ = wait_thread.join();
                        None
                    }
                };
                Ok(Completion {
                    outcome: Outcome::TimedOut,
                    stdout: sealed
                        .as_ref()
                        .map(|o| Capture::from_bytes(&o.stdout, options.max_output_bytes))
                        .unwrap_or_default(),
                    stderr: sealed
                        .as_ref()
                        .map(|o| Capture::from_bytes(&o.stderr, options.max_output_bytes))
                        .unwrap_or_default(),
                    elapsed_ms: start.elapsed().as_millis() as u64,
                    cleanup: CleanupFacts {
                        process_reaped: sealed.is_some(),
                        authority_released: true,
                        capability: CleanupCapability {
                            leader_reaped: sealed.is_some(),
                            tree_guaranteed: false,
                            authority_released: true,
                            notes: vec!["DefaultProcessSupervisor seal after timeout".into()],
                        },
                    },
                    backend: BackendId::Krun.as_str().to_string(),
                })
            }
        }
    }
}

/// Prepare + wrap + supervise one Launch for tool/`Engine::run` backends.
pub fn supervise_with_provider(
    provider: &dyn SandboxProvider,
    launch: &Launch,
    options: &RunOptions,
    backend: BackendId,
) -> Result<Completion> {
    let prepared = provider.prepare(launch)?;
    let wrapped = provider.wrap(launch, prepared.as_ref())?;
    let mut completion =
        DefaultProcessSupervisor.run(launch, prepared.as_ref(), wrapped, options)?;
    completion.backend = backend.as_str().to_string();
    if matches!(completion.outcome, Outcome::Exited(_)) {
        completion.cleanup = CleanupFacts::claimed(cleanup_capability_for(backend));
    }
    Ok(completion)
}

/// Map a supervised [`Completion`] back to [`crate::backend::ExecResult`] for Session::exec.
pub fn exec_result_from_completion(
    completion: Completion,
    backend: BackendId,
) -> Result<crate::backend::ExecResult> {
    use crate::backend::ExecResult;
    let duration = Duration::from_millis(completion.elapsed_ms);
    let exit_code = match completion.outcome {
        Outcome::Exited(code) => code,
        Outcome::TimedOut => 124,
        Outcome::Signal(sig) => 128 + sig,
        Outcome::Cancelled => 130,
        Outcome::Unknown(msg) => return Err(crate::error::Error::msg(msg)),
    };
    Ok(ExecResult {
        exit_code,
        stdout: completion.stdout.text,
        stderr: completion.stderr.text,
        duration,
        backend,
    })
}

/// Put the child in its own process group so seal can `killpg`.
pub fn apply_session_process_group(cmd: &mut Command) {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        unsafe {
            cmd.pre_exec(|| {
                if libc::setpgid(0, 0) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                #[cfg(target_os = "linux")]
                {
                    let _ = libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM);
                }
                Ok(())
            });
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // CREATE_NEW_PROCESS_GROUP
        cmd.creation_flags(0x0000_0200);
    }
}

/// Close-write already done by caller. SIGTERM group → grace → SIGKILL group.
pub fn reap_child_with_grace(mut child: Child, grace: Duration) -> CleanupFacts {
    let pid = child.id();
    // Honesty matrix (B4): killpg is best-effort; children that left the group may survive.
    let mut facts = CleanupFacts {
        process_reaped: false,
        authority_released: true,
        capability: CleanupCapability {
            leader_reaped: false,
            tree_guaranteed: false,
            authority_released: true,
            notes: if cfg!(unix) {
                vec![
                    "unix: SIGTERM/SIGKILL via process group (setpgid); tree not guaranteed".into(),
                ]
            } else {
                vec![
                    "windows: CREATE_NEW_PROCESS_GROUP + TerminateProcess leader; JobObject not linked"
                        .into(),
                ]
            },
        },
    };

    signal_term_group(pid);
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => {
                facts.process_reaped = true;
                facts.capability.leader_reaped = true;
                return facts;
            }
            Ok(None) if start.elapsed() < grace => {
                std::thread::sleep(Duration::from_millis(50));
            }
            Ok(None) | Err(_) => {
                let _ = kill_group(pid);
                let _ = child.kill();
                let _ = child.wait();
                facts.process_reaped = true;
                facts.capability.leader_reaped = true;
                return facts;
            }
        }
    }
}

fn signal_term_group(pid: u32) {
    #[cfg(unix)]
    {
        let pid = pid as libc::pid_t;
        let group = unsafe { libc::getpgid(pid) };
        if group > 0 {
            let _ = unsafe { libc::killpg(group, libc::SIGTERM) };
        } else {
            let _ = unsafe { libc::kill(pid, libc::SIGTERM) };
        }
    }
    #[cfg(windows)]
    {
        let _ = pid;
        // Leader kill happens after grace via Child::kill.
    }
}

fn kill_group(pid: u32) {
    #[cfg(unix)]
    {
        let pid = pid as libc::pid_t;
        let group = unsafe { libc::getpgid(pid) };
        if group > 0 {
            let _ = unsafe { libc::killpg(group, libc::SIGKILL) };
        }
    }
    #[cfg(windows)]
    {
        let _ = pid;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::access::{Access, DegradationMode, FilesystemMode, NetworkMode};
    use crate::backend::Resources;
    use crate::launch::Launch;
    use crate::sandbox::SoftSandboxProvider;
    use std::collections::BTreeMap;
    use std::time::Duration;

    fn echo_launch(timeout: Duration) -> Launch {
        #[cfg(unix)]
        let argv = vec!["/bin/echo".into(), "krun-supervisor".into()];
        #[cfg(windows)]
        let argv = vec![
            "cmd.exe".into(),
            "/d".into(),
            "/c".into(),
            "echo krun-supervisor".into(),
        ];
        Launch {
            argv,
            cwd: std::env::temp_dir(),
            env: BTreeMap::new(),
            access: Access::Workspace,
            filesystem: FilesystemMode::WorkspaceWrite,
            network: NetworkMode::None,
            degradation: DegradationMode::FailClosed,
            process_tree: true,
            timeout,
            preferred_backend: None,
            workspace_root: std::env::temp_dir(),
            image: None,
            resources: Resources::default(),
        }
    }

    #[test]
    fn supervise_echo_exits_cleanly() {
        let launch = echo_launch(Duration::from_secs(5));
        let completion = supervise_with_provider(
            &SoftSandboxProvider,
            &launch,
            &RunOptions::default(),
            BackendId::Krun,
        )
        .unwrap();
        assert_eq!(completion.outcome, Outcome::Exited(0));
        assert!(completion.stdout.text.contains("krun-supervisor"));
        assert_eq!(completion.backend, "krun");
        assert!(completion.cleanup.process_reaped);
    }

    #[cfg(unix)]
    #[test]
    fn supervise_timeout_seals_sleep() {
        let mut launch = echo_launch(Duration::from_millis(200));
        launch.argv = vec!["/bin/sleep".into(), "5".into()];
        let completion = supervise_with_provider(
            &SoftSandboxProvider,
            &launch,
            &RunOptions::default(),
            BackendId::Krun,
        )
        .unwrap();
        assert_eq!(completion.outcome, Outcome::TimedOut);
        assert!(
            completion.elapsed_ms < 4_000,
            "sealed promptly: {}",
            completion.elapsed_ms
        );
    }
}
