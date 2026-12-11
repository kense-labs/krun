use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use krun_client::{BrokerClient, ExecOptions};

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
    MachineCreate, VolumeMount, machine_create, machine_stop_delete, resolve_image,
};
use runtime::{Error, Result};

/// Shells out to the krun microVM driver (`KRUN_VM_BIN` or `krun-vm` on PATH)
/// and executes commands over the persistent warm broker (`krun-client`).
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
        let broker = match BrokerClient::connect(&bin, &name, true) {
            Ok(client) => client,
            Err(e) => {
                let _ = machine_stop_delete(&bin, &name);
                return Err(Error::msg(e.to_string()));
            }
        };
        Ok(Box::new(KrunSession {
            bin,
            name,
            network: spec.policy.network.enabled,
            broker: Some(broker),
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
    broker: Option<BrokerClient>,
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
        let broker = self
            .broker
            .as_mut()
            .ok_or_else(|| Error::msg("broker session already closed"))?;
        let mut env: BTreeMap<String, String> = req.env.into_iter().collect();
        env.entry("PATH".into())
            .or_insert_with(|| "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into());
        let timeout_ms = req
            .timeout
            .unwrap_or(Duration::from_secs(600))
            .as_millis()
            .try_into()
            .unwrap_or(u64::MAX);
        let out = broker
            .exec(&ExecOptions {
                argv: req.argv,
                cwd: req.work_dir,
                env,
                network: Some(if self.network { "online" } else { "offline" }.into()),
                timeout_ms: Some(timeout_ms),
                ..Default::default()
            })
            .map_err(|e| Error::msg(e.to_string()))?;
        if out.timed_out {
            return Err(Error::msg(format!("krun-vm broker_exec timed out after {timeout_ms}ms")));
        }
        Ok(ExecResult {
            exit_code: out.exit_code,
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
            duration: start.elapsed(),
            backend: BackendId::Krun,
        })
    }

    fn shutdown(mut self: Box<Self>) -> Result<()> {
        if let Some(broker) = self.broker.take() {
            let _ = broker.shutdown();
        }
        machine_stop_delete(&self.bin, &self.name)
    }
}
