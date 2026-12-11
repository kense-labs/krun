use std::collections::BTreeMap;
use std::env;
use std::sync::Arc;

use crate::access::DegradationMode;
use crate::backend::{Backend, BackendId, Capability, Session, Spec};
use crate::detect::HostFacts;
use crate::error::{Error, Result};
use crate::launch::{Launch, RunOptions};
use crate::outcome::{Capture, CleanupFacts, Completion, Outcome};

pub struct Manager {
    pub facts: HostFacts,
    backends: BTreeMap<BackendId, Arc<dyn Backend>>,
}

impl Manager {
    pub fn new(backends: Vec<Arc<dyn Backend>>) -> Self {
        let facts = HostFacts::probe();
        let mut map = BTreeMap::new();
        for b in backends {
            map.insert(b.id(), b);
        }
        Self {
            facts,
            backends: map,
        }
    }

    pub fn backends(&self) -> &BTreeMap<BackendId, Arc<dyn Backend>> {
        &self.backends
    }

    pub fn doctor(&self) -> DoctorReport {
        let mut rep = DoctorReport {
            os: self.facts.os.clone(),
            arch: self.facts.arch.clone(),
            notes: self.facts.notes.clone(),
            backends: Vec::new(),
        };
        if let Some(p) = &self.facts.vm_bin {
            rep.notes.push(format!("krun-vm={}", p.display()));
        }
        for id in [BackendId::Krun] {
            let Some(b) = self.backends.get(&id) else {
                continue;
            };
            match b.available() {
                Ok(cap) => rep.backends.push(BackendStatus {
                    id,
                    available: cap.available,
                    strength: format!("{:?}", cap.strength),
                    notes: cap.notes,
                    missing: cap.missing,
                }),
                Err(e) => rep.backends.push(BackendStatus {
                    id,
                    available: false,
                    strength: String::new(),
                    notes: Vec::new(),
                    missing: vec![e.to_string()],
                }),
            }
        }
        rep
    }

    pub fn open(&self, spec: Spec) -> Result<(Box<dyn Session>, BackendId)> {
        let (b, _cap) = select_backend(&self.backends, &spec)?;
        let id = b.id();
        let sess = b.open(spec)?;
        Ok((sess, id))
    }
}

#[derive(Debug, Clone)]
pub struct DoctorReport {
    pub os: String,
    pub arch: String,
    pub notes: Vec<String>,
    pub backends: Vec<BackendStatus>,
}

#[derive(Debug, Clone)]
pub struct BackendStatus {
    pub id: BackendId,
    pub available: bool,
    pub strength: String,
    pub notes: Vec<String>,
    pub missing: Vec<String>,
}

pub fn select_backend(
    registry: &BTreeMap<BackendId, Arc<dyn Backend>>,
    spec: &Spec,
) -> Result<(Arc<dyn Backend>, Capability)> {
    let order = prefer_order(spec);
    let mut rejected = Vec::new();
    for id in order {
        if !spec.compatible.is_empty() && !spec.compatible.contains(&id) {
            rejected.push(format!(
                "{id}: skipped (not compatible with package target / session backends)"
            ));
            continue;
        }
        let Some(b) = registry.get(&id) else {
            rejected.push(format!("{id}: not registered"));
            continue;
        };
        match b.available() {
            Ok(cap) if cap.available => return Ok((Arc::clone(b), cap)),
            Ok(cap) => {
                let msg = if cap.missing.is_empty() {
                    "unavailable".into()
                } else {
                    cap.missing.join(", ")
                };
                rejected.push(format!("{id}: {msg}"));
            }
            Err(e) => rejected.push(format!("{id}: {e}")),
        }
    }
    Err(Error::NoBackend(rejected.join(" | ")))
}

fn prefer_order(spec: &Spec) -> Vec<BackendId> {
    if let Ok(v) = env::var("KRUN_PREFERRED") {
        let v = v.trim();
        if !v.is_empty() && !v.eq_ignore_ascii_case("auto") {
            if let Some(id) = BackendId::parse(v) {
                return vec![id];
            }
        }
    }
    // Explicit prefer is caller intent (tests / debug); auto path never picks host/fake.
    if !spec.prefer.is_empty() {
        return spec.prefer.clone();
    }
    host_default_order()
}

/// Architecture §14: host/fake never auto; os_sandbox only when explicitly allowed.
/// Serializes tests that mutate process-wide `KRUN_*` env vars.
#[cfg(test)]
pub static TEST_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub fn host_default_order() -> Vec<BackendId> {
    vec![BackendId::Krun]
}

fn network_enabled(mode: &crate::access::NetworkMode) -> bool {
    mode.is_enabled()
}

/// Shared helper for backends: Launch → open session → exec → Completion.
pub fn execute_via_session(
    backend: &dyn Backend,
    launch: Launch,
    options: RunOptions,
) -> Result<Completion> {
    use crate::backend::{ExecRequest, Spec};
    use crate::convert::completion_from_exec;

    let cwd = launch.resolve_cwd()?;
    let allow_host = launch.access == crate::access::Access::Unrestricted
        || matches!(
            launch.degradation,
            DegradationMode::ProcessHost | DegradationMode::UnrestrictedHost
        );
    let mut allow_hosts = Vec::new();
    if let crate::access::NetworkMode::Mediated { allow } = &launch.network {
        allow_hosts = allow.iter().map(|g| g.host.clone()).collect();
    }
    let spec = Spec {
        harness_name: "launch".into(),
        image: launch.image.clone().unwrap_or_default(),
        work_dir: launch.workspace_root.to_string_lossy().into_owned(),
        env: launch.env.clone(),
        resources: launch.resources.clone(),
        access: launch.access,
        filesystem: launch.filesystem,
        network: launch.network.clone(),
        process_tree: launch.process_tree,
        degradation: launch.degradation,
        policy: crate::backend::Policy {
            network: crate::backend::NetworkPolicy {
                enabled: network_enabled(&launch.network),
                block_private: true,
                allow_hosts,
                ..Default::default()
            },
            allow_host_backend: allow_host,
            ..Default::default()
        },
        ..Default::default()
    };
    let mut sess = backend.open(spec)?;
    let res = sess.exec(ExecRequest {
        argv: launch.argv.clone(),
        env: launch.env.clone(),
        work_dir: Some(cwd.to_string_lossy().into_owned()),
        timeout: Some(launch.timeout),
    });
    let _ = sess.shutdown();
    match res {
        Ok(exec) => Ok(completion_from_exec(exec, &options, backend.id())),
        Err(e) => Ok(Completion {
            outcome: Outcome::Unknown(e.to_string()),
            stdout: Capture::default(),
            stderr: Capture::default(),
            elapsed_ms: 0,
            cleanup: CleanupFacts {
                process_reaped: false,
                authority_released: false,
                ..Default::default()
            },
            backend: backend.id().as_str().to_string(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::{ExecRequest, ExecResult, Strength};
    use std::time::Duration;

    struct AlwaysKrun;
    impl Backend for AlwaysKrun {
        fn id(&self) -> BackendId {
            BackendId::Krun
        }
        fn available(&self) -> Result<Capability> {
            Ok(Capability {
                available: true,
                strength: Strength::Vm,
                ..Default::default()
            })
        }
        fn open(&self, _spec: Spec) -> Result<Box<dyn Session>> {
            struct S;
            impl Session for S {
                fn backend(&self) -> BackendId {
                    BackendId::Krun
                }
                fn exec(&mut self, _req: ExecRequest) -> Result<ExecResult> {
                    Ok(ExecResult {
                        exit_code: 0,
                        stdout: String::new(),
                        stderr: String::new(),
                        duration: Duration::ZERO,
                        backend: BackendId::Krun,
                    })
                }
                fn shutdown(self: Box<Self>) -> Result<()> {
                    Ok(())
                }
            }
            Ok(Box::new(S))
        }
        fn execute(&self, launch: Launch, options: RunOptions) -> Result<Completion> {
            execute_via_session(self, launch, options)
        }
    }

    #[test]
    fn selects_krun_when_registered() {
        let _guard = TEST_ENV_LOCK.lock().unwrap();
        let mut reg = BTreeMap::new();
        reg.insert(BackendId::Krun, Arc::new(AlwaysKrun) as Arc<dyn Backend>);
        let spec = Spec {
            prefer: vec![BackendId::Krun],
            compatible: vec![BackendId::Krun],
            ..Default::default()
        };
        let (b, _) = select_backend(&reg, &spec).unwrap();
        assert_eq!(b.id(), BackendId::Krun);
    }

    #[test]
    fn missing_krun_reports_not_registered() {
        let _guard = TEST_ENV_LOCK.lock().unwrap();
        let reg: BTreeMap<BackendId, Arc<dyn Backend>> = BTreeMap::new();
        let spec = Spec {
            prefer: vec![BackendId::Krun],
            compatible: vec![BackendId::Krun],
            ..Default::default()
        };
        let err = select_backend(&reg, &spec).err().expect("expected NoBackend when registry empty");
        assert!(err.to_string().contains("krun"), "{err}");
    }

    #[test]
    fn host_default_order_is_krun_only() {
        assert_eq!(host_default_order(), vec![BackendId::Krun]);
    }
}
