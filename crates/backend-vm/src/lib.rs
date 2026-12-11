use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Process-wide cache: successful `krun-vm --help` for a given driver path.
/// Avoids re-exec on every activate select_backend. Doctor can still force a fresh
/// Backend::available via a new process; within one `krun serve` this is safe.
static DRIVER_HELP_OK: Mutex<Option<(PathBuf, bool)>> = Mutex::new(None);

use runtime::backend::{
    Backend, BackendId, Capability, ExecRequest, ExecResult, Session, Spec, Strength,
};
use runtime::detect::HostFacts;
use runtime::launch::{Launch, RunOptions};
use runtime::outcome::Completion;
use runtime::runtime::execute_via_session;
use runtime::vm_machine::{
    MachineCreate, VolumeMount, machine_create, machine_start, machine_stop_delete, resolve_image,
};
use runtime::{Error, Result};

/// Shells out to the krun microVM driver (`KRUN_VM_BIN` or `krun-vm` on PATH).
///
/// Long-session path (tool + ACP): shared [`runtime::vm_machine`] —
/// `machine create` → `start` → `exec`. Ephemeral `machine run` is not used.
pub struct KrunBackend {
    facts: HostFacts,
    bin: Option<PathBuf>,
}

impl KrunBackend {
    pub fn new(facts: HostFacts) -> Self {
        let bin = facts.vm_bin.clone();
        Self { facts, bin }
    }
}

impl Backend for KrunBackend {
    fn id(&self) -> BackendId {
        BackendId::Krun
    }

    fn available(&self) -> Result<Capability> {
        let mut cap = Capability {
            strength: Strength::Vm,
            ..Default::default()
        };
        let Some(bin) = &self.bin else {
            cap.missing
                .push("krun-vm driver not on PATH (set KRUN_VM_BIN)".into());
            return Ok(cap);
        };
        if self.facts.os == "windows" {
            // A runnable CLI does not imply WHP or the sealed Windows bundle is present.
            match Command::new(bin).arg("native-probe").output() {
                Ok(out) if out.status.success() => {
                    cap.available = true;
                    cap.notes.push(format!("native libkrun/WHP driver={}", bin.display()));
                }
                Ok(out) => cap.missing.push(String::from_utf8_lossy(&out.stderr).trim().to_owned()),
                Err(error) => cap.missing.push(format!("native driver probe could not run: {error}")),
            }
            return Ok(cap);
        }
        match self.facts.os.as_str() {
            "linux" if !self.facts.has_kvm_dev => {
                cap.missing.push("/dev/kvm".into());
                return Ok(cap);
            }
            "macos" if !self.facts.has_hv_hint => {
                cap.missing.push("hypervisor".into());
                return Ok(cap);
            }
            "windows" if !self.facts.has_whp_hint => {
                cap.notes
                    .push("WHP not confirmed; driver may still work if already enabled".into());
            }
            _ => {}
        }
        if let Ok(guard) = DRIVER_HELP_OK.lock() {
            if let Some((cached_bin, ok)) = guard.as_ref() {
                if cached_bin == bin {
                    if *ok {
                        cap.available = true;
                        cap.notes.push(format!("driver={} (cached)", bin.display()));
                        return Ok(cap);
                    }
                    cap.missing.push("driver --help exited non-zero (cached)".into());
                    return Ok(cap);
                }
            }
        }
        let help_ok = match Command::new(bin)
            .arg("--help")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
        {
            Ok(st) if st.success() => true,
            Ok(_) => {
                cap.missing.push("driver --help exited non-zero".into());
                false
            }
            Err(e) => {
                cap.missing.push(format!("driver not runnable: {e}"));
                false
            }
        };
        if help_ok {
            cap.available = true;
            cap.notes.push(format!("driver={}", bin.display()));
        }
        if let Ok(mut guard) = DRIVER_HELP_OK.lock() {
            *guard = Some((bin.clone(), help_ok));
        }
        Ok(cap)
    }

    fn open(&self, spec: Spec) -> Result<Box<dyn Session>> {
        let cap = self.available()?;
        if !cap.available {
            return Err(Error::msg(format!(
                "krun vm unavailable: {}",
                cap.missing.join("; ")
            )));
        }
        let bin = self
            .bin
            .clone()
            .ok_or_else(|| Error::msg("missing krun-vm bin"))?;
        let image = resolve_image(&spec.image).map_err(|e| Error::msg(e.to_string()))?;
        let name = format!(
            "krun-tool-{}-{}",
            std::process::id(),
            Instant::now().elapsed().as_nanos() % 1_000_000
        );
        let mut volumes = Vec::new();
        if !spec.work_dir.is_empty() {
            volumes.push(VolumeMount {
                host: PathBuf::from(&spec.work_dir),
                guest: "/workspace".into(),
                read_only: true,
            });
        }
        let create_req = MachineCreate {
            name: name.clone(),
            image,
            volumes,
            network: spec.policy.network.enabled,
            block_private: spec.policy.network.block_private,
            host_tools_endpoint: None,
        };
        machine_create(&bin, &create_req).map_err(|e| Error::msg(e.to_string()))?;
        if let Err(e) = machine_start(&bin, &name) {
            let _ = machine_stop_delete(&bin, &name);
            return Err(Error::msg(e.to_string()));
        }
        Ok(Box::new(KrunSession {
            bin,
            name,
            network: spec.policy.network.enabled,
        }))
    }

    fn execute(&self, launch: Launch, options: RunOptions) -> Result<Completion> {
        execute_via_session(self, launch, options)
    }
}

struct KrunSession {
    bin: PathBuf,
    name: String,
    network: bool,
}

impl Session for KrunSession {
    fn backend(&self) -> BackendId {
        BackendId::Krun
    }

    fn exec(&mut self, req: ExecRequest) -> Result<ExecResult> {
        if req.argv.is_empty() {
            return Err(Error::msg("empty argv"));
        }
        let start = Instant::now();
        let mut args = vec![
            "machine".into(),
            "exec".into(),
            "--name".into(),
            self.name.clone(),
            "--".into(),
        ];
        args.extend(req.argv.iter().cloned());
        let timeout = req.timeout.unwrap_or(Duration::from_secs(600));
        let _ = self.network;
        let mut child = Command::new(&self.bin)
            .args(&args)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()?;
        let mut stdout_pipe = child.stdout.take();
        let mut stderr_pipe = child.stderr.take();
        let stdout_h = std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(ref mut r) = stdout_pipe {
                let _ = std::io::Read::read_to_end(r, &mut buf);
            }
            buf
        });
        let stderr_h = std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(ref mut r) = stderr_pipe {
                let _ = std::io::Read::read_to_end(r, &mut buf);
            }
            buf
        });
        let deadline = Instant::now() + timeout;
        let status = loop {
            match child.try_wait()? {
                Some(st) => break st,
                None if Instant::now() >= deadline => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(Error::msg(format!(
                        "krun-vm exec timed out after {timeout:?}"
                    )));
                }
                None => std::thread::sleep(Duration::from_millis(50)),
            }
        };
        let stdout = stdout_h.join().unwrap_or_default();
        let stderr = stderr_h.join().unwrap_or_default();
        Ok(ExecResult {
            exit_code: status.code().unwrap_or(1),
            stdout: String::from_utf8_lossy(&stdout).into_owned(),
            stderr: String::from_utf8_lossy(&stderr).into_owned(),
            duration: start.elapsed(),
            backend: BackendId::Krun,
        })
    }

    fn shutdown(self: Box<Self>) -> Result<()> {
        machine_stop_delete(&self.bin, &self.name)
    }
}
