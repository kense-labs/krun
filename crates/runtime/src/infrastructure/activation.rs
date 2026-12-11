//! Session ledger + host_tools bridge state for the control serve path.
//!
//! Zip/CAS harness activation (`local_zip`) exited — see `docs/harness-packages.md`.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Child;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Instant;

use crate::application::{ActivateCommand, ActivateResult, HarnessActivationPort};
use crate::backend::{Backend, BackendId, Spec};
use crate::detect::HostFacts;
use crate::domain::{Generation, HarnessRef};
use crate::error::{Error, Result};
use crate::infrastructure::audit::AuditLog;
use crate::infrastructure::generation_ledger::GenerationLedger;
use crate::infrastructure::local_zip_exited::local_zip_fail_closed;
use crate::infrastructure::stream::AcpBridge;
use crate::infrastructure::vm_warm_pool::{IdleVm, WarmPool, WarmPoolConfig};

struct ActiveLocal {
    generation: Generation,
    harness: HarnessRef,
    workdir: PathBuf,
    child: Option<Child>,
    bridge: Option<AcpBridge>,
    backend: String,
    vm_name: Option<String>,
    warm_slot: Option<PathBuf>,
    workspace_key: String,
    acp_version: String,
    tools_worker: Option<tools::ServiceWorker>,
    tools_grant: Option<tools::SessionGrant>,
    host_tools: Option<tools::ServiceWorker>,
}

/// Read-only view of an active local session (doctor / handoff).
#[derive(Debug, Clone)]
pub struct SessionInfo {
    pub task_id: String,
    pub generation: Generation,
    pub harness: HarnessRef,
    pub backend: String,
    pub stream_handle: String,
    pub workdir: PathBuf,
    pub acp_version: String,
}

/// Session map + generation ledger for serve / host_tools (zip activate exited).
pub struct LocalHarnessActivator {
    sessions_root: PathBuf,
    #[allow(dead_code)]
    backends: BTreeMap<BackendId, Arc<dyn Backend>>,
    ledger: Arc<GenerationLedger>,
    by_task: Arc<Mutex<HashMap<String, ActiveLocal>>>,
    handles: Arc<Mutex<HashMap<String, String>>>,
    audit: Option<Arc<AuditLog>>,
    last_cleanup: Arc<Mutex<Option<crate::outcome::CleanupFacts>>>,
    warm_pool: Arc<WarmPool>,
}

impl LocalHarnessActivator {
    pub fn new(
        sessions_root: impl Into<PathBuf>,
        backends: BTreeMap<BackendId, Arc<dyn Backend>>,
    ) -> Result<Self> {
        Self::with_audit(sessions_root, backends, None)
    }

    pub fn with_audit(
        sessions_root: impl Into<PathBuf>,
        backends: BTreeMap<BackendId, Arc<dyn Backend>>,
        audit: Option<Arc<AuditLog>>,
    ) -> Result<Self> {
        let sessions_root = sessions_root.into();
        fs::create_dir_all(&sessions_root)?;
        let ledger = Arc::new(GenerationLedger::open(&sessions_root)?);
        let warm_pool = Arc::new(WarmPool::new(WarmPoolConfig::from_env(&sessions_root))?);
        Ok(Self {
            sessions_root,
            backends,
            ledger,
            by_task: Arc::new(Mutex::new(HashMap::new())),
            handles: Arc::new(Mutex::new(HashMap::new())),
            audit,
            last_cleanup: Arc::new(Mutex::new(None)),
            warm_pool,
        })
    }

    #[must_use]
    pub fn last_cleanup_facts(&self) -> Option<crate::outcome::CleanupFacts> {
        self.last_cleanup.lock().expect("cleanup lock").clone()
    }

    #[must_use]
    pub fn task_for_handle(&self, handle: &str) -> Option<String> {
        self.handles
            .lock()
            .expect("handle lock")
            .get(handle)
            .cloned()
    }

    #[must_use]
    pub fn stream_alive(&self, handle: &str) -> bool {
        let Some(task_id) = self.task_for_handle(handle) else {
            return false;
        };
        let mut map = self.by_task.lock().expect("activation lock");
        let Some(active) = map.get_mut(&task_id) else {
            return false;
        };
        session_backend_alive(active)
    }

    #[must_use]
    pub fn sealed_snapshot(&self) -> std::collections::BTreeMap<String, Vec<u64>> {
        self.ledger.sealed_snapshot()
    }

    pub fn activate_local_zip(
        &self,
        _cmd: &ActivateCommand,
        _zip_path: Option<&Path>,
    ) -> Result<ActivateResult> {
        Err(local_zip_fail_closed())
    }

    #[must_use]
    pub fn sessions_root(&self) -> &Path {
        &self.sessions_root
    }

    #[must_use]
    pub fn generation_ledger(&self) -> &GenerationLedger {
        &self.ledger
    }

    pub fn host_endpoint(&self, task_id: &str, generation: u64) -> Result<serde_json::Value> {
        let map = self.by_task.lock().expect("activation lock");
        let active = map
            .get(task_id)
            .ok_or_else(|| Error::fail_closed("no active session for host tools"))?;
        if active.generation.get() != generation {
            return Err(Error::fail_closed("host tools generation mismatch"));
        }
        let worker = active
            .host_tools
            .as_ref()
            .ok_or_else(|| Error::fail_closed("host tools unavailable"))?;
        let grant = worker.grant();
        let session = grant
            .identity()
            .ok_or_else(|| Error::fail_closed("host tools session unbound"))?;
        let authorization = grant
            .token()
            .ok_or_else(|| Error::fail_closed("host tools authorization missing"))?;
        Ok(serde_json::json!({
            "endpoint": worker.socket_path,
            "session": session,
            "authorization": authorization,
        }))
    }

    #[cfg(all(test, unix))]
    pub(crate) fn install_control_test_session(&self, root: &Path) {
        let worker = tools::spawn_worker_with_options(
            tools::ServiceWorkerConfig {
                socket_path: root.join("tools.sock"),
                workspace_root: root.to_path_buf(),
                read_only: false,
                admitted: vec!["Bash".into()],
            },
            tools::ServiceWorkerOptions {
                grant: tools::SessionGrant::new(
                    tools::SessionIdentity {
                        task_id: "cancel-test".into(),
                        runtime_generation: "test".into(),
                        generation: 1,
                        workspace_binding: "test".into(),
                    },
                    None,
                )
                .unwrap(),
                ..Default::default()
            },
        )
        .unwrap();
        self.by_task.lock().unwrap().insert(
            "cancel-test".into(),
            ActiveLocal {
                generation: Generation::new(1),
                harness: HarnessRef::local_zip(
                    "test",
                    crate::domain::ContentDigest::sha256_bytes(b"test"),
                )
                .unwrap(),
                workdir: root.to_path_buf(),
                child: Some({
                    use std::os::unix::process::CommandExt;
                    std::process::Command::new("sleep")
                        .arg("30")
                        .process_group(0)
                        .spawn()
                        .unwrap()
                }),
                bridge: None,
                backend: "test".into(),
                vm_name: None,
                warm_slot: None,
                workspace_key: String::new(),
                acp_version: String::new(),
                tools_worker: None,
                tools_grant: None,
                host_tools: Some(worker),
            },
        );
    }

    pub fn host_call(
        &self,
        command: &crate::application::HostCallCommand,
        cancel: bool,
    ) -> Result<serde_json::Value> {
        let mut map = self.by_task.lock().expect("activation lock");
        let active = map
            .get_mut(&command.task_id)
            .ok_or_else(|| Error::fail_closed("no active session for host tools"))?;
        if active.generation.get() != command.generation {
            return Err(Error::fail_closed("host tools generation mismatch"));
        }
        if !session_backend_alive(active) {
            return Err(Error::fail_closed(
                "session backend dead; old generation writes rejected",
            ));
        }
        let worker = active
            .host_tools
            .as_ref()
            .ok_or_else(|| Error::fail_closed("host tools unavailable"))?;
        let grant = worker.grant();
        let service = worker.service();
        let (id, method, params) = if cancel {
            (
                format!("cancel:{}", command.call_id),
                "tools/cancel",
                serde_json::json!({ "id": command.call_id }),
            )
        } else {
            (
                command.call_id.clone(),
                "tools/call",
                serde_json::json!({
                    "name": command.name,
                    "arguments": command.arguments,
                }),
            )
        };
        self.ledger
            .ensure_writable(&command.task_id, command.generation)?;
        let grant = grant.clone();
        drop(map);
        let response = service.request(tools::ToolsRequest {
            v: tools::TOOLS_SCHEMA_V1.into(),
            id,
            method: method.into(),
            session: grant.identity().cloned(),
            authorization: grant.token().map(str::to_owned),
            params,
        });
        let mut map = self.by_task.lock().expect("activation lock");
        let active = map
            .get_mut(&command.task_id)
            .ok_or_else(|| Error::fail_closed("host tools session ended during call"))?;
        if active.generation.get() != command.generation
            || !session_backend_alive(active)
            || !grant.is_active()
        {
            return Err(Error::fail_closed(
                "host tools generation ended during call",
            ));
        }
        self.ledger
            .ensure_writable(&command.task_id, command.generation)?;
        if let Some(error) = response.error {
            return Err(Error::fail_closed(format!(
                "host tools {}: {}",
                error.code, error.message
            )));
        }
        response
            .result
            .ok_or_else(|| Error::fail_closed("host tools result missing"))
    }

    pub fn session(&self, task_id: &str) -> Option<SessionInfo> {
        let map = self.by_task.lock().expect("activation lock");
        let a = map.get(task_id)?;
        let handle = self
            .handles
            .lock()
            .expect("handle lock")
            .iter()
            .find(|(_, t)| t.as_str() == task_id)
            .map(|(h, _)| h.clone())
            .unwrap_or_default();
        Some(SessionInfo {
            task_id: task_id.into(),
            generation: a.generation,
            harness: a.harness.clone(),
            backend: a.backend.clone(),
            stream_handle: handle,
            workdir: a.workdir.clone(),
            acp_version: a.acp_version.clone(),
        })
    }

    pub fn list_sessions(&self) -> Vec<SessionInfo> {
        let map = self.by_task.lock().expect("activation lock");
        let handles = self.handles.lock().expect("handle lock");
        map.iter()
            .map(|(tid, a)| {
                let handle = handles
                    .iter()
                    .find(|(_, t)| *t == tid)
                    .map(|(h, _)| h.clone())
                    .unwrap_or_default();
                SessionInfo {
                    task_id: tid.clone(),
                    generation: a.generation,
                    harness: a.harness.clone(),
                    backend: a.backend.clone(),
                    stream_handle: handle,
                    workdir: a.workdir.clone(),
                    acp_version: a.acp_version.clone(),
                }
            })
            .collect()
    }

    #[must_use]
    pub fn pin_ref_count(&self, pin: &str) -> usize {
        let map = self.by_task.lock().expect("activation lock");
        map.values().filter(|a| a.harness.pin == pin).count()
    }

    pub fn seal_writable(&self, task_id: &str, generation: Generation) -> Result<()> {
        self.deactivate(task_id, generation)
    }

    pub fn reclaim_orphans(&self) -> Result<Vec<String>> {
        let live: std::collections::HashSet<String> = self
            .by_task
            .lock()
            .expect("activation lock")
            .keys()
            .cloned()
            .collect();
        let mut reclaimed = Vec::new();
        if !self.sessions_root.exists() {
            return Ok(reclaimed);
        }
        for ent in fs::read_dir(&self.sessions_root)? {
            let ent = ent?;
            let name = ent.file_name().to_string_lossy().into_owned();
            if name == "generation_ledger.json" || !ent.path().is_dir() {
                continue;
            }
            if live.contains(&name) {
                continue;
            }
            seal_generations_under(&self.ledger, &name, &ent.path())?;
            reclaim_vm_under(&ent.path())?;
            let _ = fs::remove_dir_all(ent.path());
            reclaimed.push(name);
        }
        Ok(reclaimed)
    }
}

impl HarnessActivationPort for LocalHarnessActivator {
    fn activate(&self, cmd: ActivateCommand) -> Result<ActivateResult> {
        self.activate_local_zip(&cmd, None)
    }

    fn deactivate(&self, task_id: &str, generation: Generation) -> Result<()> {
        let mut map = self.by_task.lock().expect("activation lock");
        let Some(mut active) = map.remove(task_id) else {
            return Ok(());
        };
        if active.generation != generation {
            map.insert(task_id.to_owned(), active);
            return Err(Error::control(
                crate::domain::ControlErrorCode::HandoffConflict,
                "generation mismatch on deactivate",
            ));
        }
        let sealed_generation = active.generation.get();
        let workdir = active.workdir.clone();
        let pin = active.harness.pin.clone();
        let workspace_key = active.workspace_key.clone();
        let warm_slot = active.warm_slot.clone();
        let (facts, pending_vm) = reap_active_session(&mut active, self.warm_pool.enabled());
        let cleanup_complete = facts.complete();
        *self.last_cleanup.lock().expect("cleanup lock") = Some(facts);
        if let Err(err) = self.ledger.mark_sealed(task_id, sealed_generation) {
            if let Some(name) = pending_vm {
                active.vm_name = Some(name);
            }
            map.insert(task_id.to_owned(), active);
            return Err(err);
        }
        if let Some(log) = &self.audit {
            let _ = log.emit(crate::domain::AuditEvent {
                kind: crate::domain::AuditKind::GenerationDiscarded,
                ts_unix_ms: 0,
                request_id: None,
                task_id: Some(task_id.to_owned()),
                generation: Some(sealed_generation),
                pin: None,
                backend: None,
                detail: Some("generation sealed; write forbidden after restart".into()),
            });
        }
        let mut handles = self.handles.lock().expect("handle lock");
        handles.retain(|_, t| t != task_id);
        if !cleanup_complete {
            if let Some(name) = pending_vm {
                active.vm_name = Some(name);
            }
            map.insert(task_id.to_owned(), active);
            return Err(Error::fail_closed("session cleanup was not confirmed"));
        }
        if let Some(name) = pending_vm {
            let _ = fs::remove_file(workdir.join("vm.name"));
            if self.warm_pool.enabled() {
                if let Some(slot_root) = warm_slot {
                    let _ = self.warm_pool.release(IdleVm {
                        name,
                        pin,
                        workspace_key,
                        slot_root,
                        idle_since: Instant::now(),
                    });
                } else {
                    queue_krun_vm_delete(name);
                }
            } else {
                queue_krun_vm_delete(name);
            }
        }
        Ok(())
    }
}

fn seal_generations_under(ledger: &GenerationLedger, task_id: &str, task_dir: &Path) -> Result<()> {
    let rd = fs::read_dir(task_dir)?;
    for ent in rd {
        let ent = ent?;
        let name = ent.file_name().to_string_lossy().into_owned();
        let Some(rest) = name.strip_prefix('g') else {
            continue;
        };
        if let Ok(n) = rest.parse::<u64>() {
            ledger.mark_sealed(task_id, n)?;
        }
    }
    Ok(())
}

fn reap_active_session(
    active: &mut ActiveLocal,
    retain_running_vm: bool,
) -> (crate::outcome::CleanupFacts, Option<String>) {
    if let Some(grant) = &active.tools_grant {
        grant.revoke();
    }
    let bridge = active.bridge.take();
    if let Some(bridge) = &bridge {
        bridge.request_stop();
    }
    let mut facts = if let Some(child) = active.child.take() {
        crate::process::reap_child_with_grace(child, crate::process::SEAL_SIGTERM_GRACE)
    } else {
        crate::outcome::CleanupFacts {
            process_reaped: true,
            authority_released: true,
            ..Default::default()
        }
    };
    let mut pending_vm = None;
    if let Some(name) = active.vm_name.take() {
        if retain_running_vm && active.warm_slot.is_some() {
            pending_vm = Some(name);
            facts.capability.notes.push(
                "sealed_warm_retain: vm running; returned to same-pin pool after seal".into(),
            );
        } else {
            match krun_vm_stop(&name) {
                Ok(()) => {
                    pending_vm = Some(name);
                    active.warm_slot = None;
                    facts.capability.notes.push(
                        "sealed_pending_reclaim: vm stopped; disk delete queued after seal".into(),
                    );
                }
                Err(_) => {
                    active.vm_name = Some(name);
                    facts.authority_released = false;
                    facts.capability.authority_released = false;
                    facts
                        .capability
                        .notes
                        .push("VM stop was not confirmed".into());
                }
            }
        }
    }
    if let Some(bridge) = bridge {
        bridge.shutdown();
    }
    if let Some(w) = active.tools_worker.take() {
        w.stop();
    }
    if let Some(w) = active.host_tools.take() {
        w.stop();
    }
    (facts, pending_vm)
}

fn session_backend_alive(active: &mut ActiveLocal) -> bool {
    if let Some(child) = active.child.as_mut() {
        match child.try_wait() {
            Ok(None) => {}
            Err(_) => {
                if let Some(b) = &active.bridge {
                    b.request_stop();
                }
                return false;
            }
            Ok(Some(_)) => {
                if let Some(b) = &active.bridge {
                    b.request_stop();
                }
                return false;
            }
        }
    }
    match &active.bridge {
        Some(b) => b.is_alive(),
        None => active.child.is_some(),
    }
}

fn krun_vm_stop(name: &str) -> Result<()> {
    let facts = HostFacts::probe();
    let Some(bin) = facts.vm_bin else {
        return Err(Error::fail_closed("VM driver unavailable during cleanup"));
    };
    crate::vm_machine::machine_stop(&bin, name)
}

fn queue_krun_vm_delete(name: String) {
    thread::spawn(move || {
        let facts = HostFacts::probe();
        let Some(bin) = facts.vm_bin else {
            return;
        };
        let _ = crate::vm_machine::machine_delete(&bin, &name);
    });
}

fn reclaim_vm_under(root: &Path) -> Result<()> {
    if let Ok(name) = fs::read_to_string(root.join("vm.name")) {
        let name = name.trim();
        if !name.is_empty() {
            let facts = HostFacts::probe();
            if let Some(bin) = facts.vm_bin {
                let _ = crate::vm_machine::machine_stop_delete(&bin, name);
            }
        }
    }
    if let Ok(rd) = fs::read_dir(root) {
        for ent in rd.flatten() {
            if ent.path().is_dir() {
                reclaim_vm_under(&ent.path())?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::{Backend, BackendId, Capability, Session, Spec, Strength};
    use crate::domain::HarnessRef;
    use crate::launch::{Launch, RunOptions};
    use crate::outcome::Completion;
    use crate::runtime::{Manager, execute_via_session};

    struct DeadKrun;
    impl Backend for DeadKrun {
        fn id(&self) -> BackendId {
            BackendId::Krun
        }
        fn available(&self) -> Result<Capability> {
            Ok(Capability {
                available: false,
                strength: Strength::Vm,
                missing: vec!["no driver".into()],
                ..Default::default()
            })
        }
        fn open(&self, _spec: Spec) -> Result<Box<dyn Session>> {
            Err(Error::msg("unavailable"))
        }
        fn execute(&self, launch: Launch, options: RunOptions) -> Result<Completion> {
            execute_via_session(self, launch, options)
        }
    }

    fn backends_krun_dead_only() -> BTreeMap<BackendId, Arc<dyn Backend>> {
        let mut m = BTreeMap::new();
        m.insert(BackendId::Krun, Arc::new(DeadKrun) as Arc<dyn Backend>);
        m
    }

    #[cfg(unix)]
    #[test]
    fn host_call_rejects_sealed_generation_and_exited_backend() {
        let root =
            std::env::temp_dir().join(format!("krun-host-generation-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        let act =
            LocalHarnessActivator::new(&root.join("sessions"), backends_krun_dead_only()).unwrap();
        act.install_control_test_session(&root);
        let command = crate::application::HostCallCommand {
            task_id: "cancel-test".into(),
            generation: 1,
            call_id: "test".into(),
            name: "Bash".into(),
            arguments: serde_json::json!({"argv":["/usr/bin/true"]}),
        };
        {
            let mut map = act.by_task.lock().unwrap();
            let active = map.get_mut("cancel-test").unwrap();
            let child = active.child.as_mut().unwrap();
            child.kill().unwrap();
            child.wait().unwrap();
        }
        assert!(act.host_call(&command, false).is_err());
        act.deactivate("cancel-test", Generation::new(1)).unwrap();
        assert!(act.host_call(&command, false).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn activate_local_zip_fail_closed() {
        let root = std::env::temp_dir().join(format!("krun-act-exit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let act =
            LocalHarnessActivator::new(&root.join("sessions"), backends_krun_dead_only()).unwrap();
        let digest = crate::domain::ContentDigest::sha256_bytes(b"noop");
        let err = act
            .activate_local_zip(
                &ActivateCommand {
                    harness: HarnessRef::local_zip("demo", digest).unwrap(),
                    task_id: Some("t".into()),
                    request_id: "r".into(),
                    workspace_bind: None,
                    tools_admitted: None,
                    workspace_binding: None,
                    runtime_generation: None,
                    host_capabilities: None,
                    host_tools_endpoint: None,
                    host_tools_reserved_generation: None,
                },
                None,
            )
            .unwrap_err();
        assert!(err.to_string().contains("local_zip"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn reclaim_orphans_seals_generation_dirs() {
        let root = std::env::temp_dir().join(format!("krun-act-orphan-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let sessions = root.join("sessions");
        fs::create_dir_all(sessions.join("dead-task/g3")).unwrap();
        fs::create_dir_all(sessions.join("dead-task/g4")).unwrap();
        let act = LocalHarnessActivator::new(&sessions, backends_krun_dead_only()).unwrap();
        let reclaimed = act.reclaim_orphans().unwrap();
        assert!(reclaimed.iter().any(|n| n == "dead-task"));
        let sealed = act.sealed_snapshot();
        assert!(sealed.get("dead-task").is_some_and(|g| g.contains(&3)));
        assert!(sealed.get("dead-task").is_some_and(|g| g.contains(&4)));
        assert!(!sessions.join("dead-task").exists());
        let _ = fs::remove_dir_all(&root);
    }
}
