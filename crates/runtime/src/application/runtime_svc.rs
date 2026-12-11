//! Application facade: registry + activate + handoff + doctor + audit.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde_json::json;

use crate::application::{
    ActivateCommand, ActivateResult, DoctorPort, HarnessActivationPort, PackageValidationPort,
    ValidatePackageCommand,
};
use crate::domain::{
    ContentDigest, ControlErrorCode, Generation, HandoffAbortCmd, HandoffCommitCmd,
    HandoffPrepareCmd, HandoffReceipt,
};
use crate::error::{Error, Result};
use crate::infrastructure::activation::LocalHarnessActivator;
use crate::infrastructure::audit::AuditLog;
use crate::infrastructure::default_harness_dir::default_harness_dir;
use crate::infrastructure::doctor::build_doctor_report;
use crate::infrastructure::handoff::{ActiveSnapshot, HandoffCoordinator};
use crate::infrastructure::local_zip_exited::{LOCAL_ZIP_EXITED, local_zip_fail_closed};
use crate::infrastructure::recovery_owner::{self, RecoveryOwner};
use crate::runtime::Manager;

/// Process-wide runtime (one control server owns one instance).
pub struct RuntimeSvc {
    capabilities: crate::infrastructure::capabilities::CapabilitySessions,
    host_tools: crate::infrastructure::HostToolsGrants,
    activator: LocalHarnessActivator,
    /// request_id → in-flight or completed activate (P3 atomic idempotency).
    idempotent: Mutex<HashMap<String, IdempotentActivate>>,
    manager: Manager,
    handoff: HandoffCoordinator,
    audit: Arc<AuditLog>,
    paths: RuntimePaths,
    /// Actual control socket path when `serve` is listening (doctor probe).
    control_sock: Mutex<Option<PathBuf>>,
    /// Desired VM resources + events ring (`krun.vm-resources.v1`).
    vm_resources: crate::vm_resources::VmResourcesStore,
    /// Named Core service implementation (`krun.core-impl.v1`).
    core_impl: crate::core_impl::CoreImplStore,
    /// Session lifecycle event ring (`krun.lifecycle-events.v1`).
    life_events: crate::lifecycle_events::LifecycleEventBus,
    /// Sole reclaim/recovery owner for `paths.sessions` (serve path).
    recovery_owner: Mutex<Option<RecoveryOwner>>,
}

pub struct RuntimePaths {
    pub cas: PathBuf,
    pub sessions: PathBuf,
    pub harness_dir: PathBuf,
    pub audit: PathBuf,
}

#[derive(Debug, Clone)]
enum IdempotentActivate {
    InFlight,
    Done(ActivateResult),
}

impl RuntimePaths {
    pub fn from_env() -> Result<Self> {
        let data = data_root()?;
        Ok(Self {
            cas: std::env::var("KRUN_CAS_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(|_| data.join("cas")),
            sessions: std::env::var("KRUN_SESSIONS_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(|_| data.join("sessions")),
            harness_dir: default_harness_dir()?,
            audit: std::env::var("KRUN_AUDIT_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(|_| data.join("audit")),
        })
    }
}

fn data_root() -> Result<PathBuf> {
    if let Ok(p) = std::env::var("KRUN_DATA_DIR") {
        if !p.is_empty() {
            return Ok(PathBuf::from(p));
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        if !home.is_empty() {
            return Ok(PathBuf::from(home).join(".local/share/krun"));
        }
    }
    Err(Error::fail_closed(
        "KRUN_DATA_DIR or HOME required; refusing temp_dir fallback",
    ))
}

impl RuntimeSvc {
    pub fn host_endpoint(&self, task_id: &str, generation: u64) -> Result<serde_json::Value> {
        self.activator.host_endpoint(task_id, generation)
    }

    pub fn prepare_host_tools(
        &self,
        request: crate::infrastructure::HostToolsPrepare,
    ) -> Result<crate::infrastructure::HostToolsGrant> {
        let grant = self
            .host_tools
            .prepare(self.activator.generation_ledger(), request)?;
        // Observational only — never emit authorization / token.
        self.life_events.emit(
            crate::lifecycle_events::types::HOST_TOOLS_PREPARED,
            Some(grant.scope.task_id.as_str()),
            Some(grant.generation),
            None,
            None,
            None,
            serde_json::json!({
                "generation": grant.generation,
                "workspace_binding": grant.scope.workspace_binding,
            }),
        );
        Ok(grant)
    }

    /// Drop a pending prepare grant without control `activate`.
    /// Used by krun-vm paths where the host caller already holds the token
    /// for `krun.host-tools.v1` and will not consume the grant via activate.
    pub fn discard_host_tools(&self, task_id: &str) -> Result<serde_json::Value> {
        let task = task_id.trim();
        if task.is_empty() || task.len() > 256 || task.chars().any(char::is_control) {
            return Err(Error::fail_closed("task_id required for host_tools/discard"));
        }
        self.host_tools.discard(task);
        Ok(serde_json::json!({ "discarded": true, "task_id": task }))
    }

    fn krun_vm_bin() -> Result<PathBuf> {
        crate::detect::HostFacts::probe()
            .vm_bin
            .ok_or_else(|| {
                Error::fail_closed("krun-vm driver not on PATH (set KRUN_VM_BIN)")
            })
    }

    /// Narrow dock: `guest_shares/add` → tree-internal share under `/guest-shares`.
    pub fn guest_shares_add(&self, name: &str, share_id: &str) -> Result<serde_json::Value> {
        let out = crate::vm_machine::machine_share_add(&Self::krun_vm_bin()?, name, share_id)?;
        // Observational: share_id only — never absolute host_path.
        self.life_events.emit(
            crate::lifecycle_events::types::GUEST_SHARES_ADDED,
            None,
            None,
            None,
            None,
            None,
            serde_json::json!({ "share_id": share_id, "machine": name }),
        );
        Ok(out)
    }

    /// Narrow dock: `guest_shares/remove`.
    pub fn guest_shares_remove(&self, name: &str, share_id: &str) -> Result<serde_json::Value> {
        let out = crate::vm_machine::machine_share_remove(&Self::krun_vm_bin()?, name, share_id)?;
        self.life_events.emit(
            crate::lifecycle_events::types::GUEST_SHARES_REMOVED,
            None,
            None,
            None,
            None,
            None,
            serde_json::json!({ "share_id": share_id, "machine": name }),
        );
        Ok(out)
    }

    /// Narrow dock: `guest_shares/list`.
    pub fn guest_shares_list(&self, name: &str) -> Result<serde_json::Value> {
        crate::vm_machine::machine_share_list(&Self::krun_vm_bin()?, name)
    }

    fn machine_running_opt(&self, name: Option<&str>) -> Result<bool> {
        let Some(name) = name.map(str::trim).filter(|s| !s.is_empty()) else {
            return Ok(false);
        };
        match Self::krun_vm_bin() {
            Ok(bin) => crate::vm_resources::machine_is_running(&bin, name),
            Err(_) => Ok(false),
        }
    }

    /// Narrow dock: `vm_resources/probe`.
    pub fn vm_resources_probe(&self) -> Result<serde_json::Value> {
        let p = self.vm_resources.probe();
        Ok(json!({
            "cpu_logical": p.cpu_logical,
            "mem_total_mib": p.mem_total_mib,
            "mem_available_mib": p.mem_available_mib,
            "disk_free_mib": p.disk_free_mib,
            "disk_root": p.disk_root,
            "partial": p.partial,
        }))
    }

    /// Narrow dock: `vm_resources/defaults` (no persist).
    pub fn vm_resources_defaults(&self) -> Result<serde_json::Value> {
        let d = self.vm_resources.defaults();
        Ok(json!({
            "cpus": d.cpus,
            "memory_mib": d.memory_mib,
            "disk_mib": d.disk_mib,
            "profile": d.profile,
        }))
    }

    pub fn vm_resources_get(&self) -> Result<serde_json::Value> {
        self.vm_resources.get()
    }

    pub fn vm_resources_set(
        &self,
        cpus: u32,
        memory_mib: u32,
        disk_mib: u32,
        profile: crate::vm_resources::Profile,
        name: Option<&str>,
    ) -> Result<serde_json::Value> {
        let running = self.machine_running_opt(name)?;
        self.vm_resources
            .set(cpus, memory_mib, disk_mib, profile, name, running)
    }

    pub fn vm_resources_adjust(
        &self,
        cpus: Option<u32>,
        memory_mib: Option<u32>,
        disk_mib: Option<u32>,
        name: Option<&str>,
    ) -> Result<serde_json::Value> {
        let running = self.machine_running_opt(name)?;
        self.vm_resources
            .adjust(cpus, memory_mib, disk_mib, name, running)
    }

    pub fn vm_resources_status(&self, name: Option<&str>) -> Result<serde_json::Value> {
        let running = match name {
            Some(n) if !n.trim().is_empty() => Some(self.machine_running_opt(Some(n))?),
            _ => None,
        };
        self.vm_resources.status(running)
    }

    pub fn vm_resources_events(&self, since_seq: u64) -> Result<serde_json::Value> {
        self.vm_resources.events(since_seq)
    }

    /// Narrow dock: `core_impl/list`.
    pub fn core_impl_list(&self) -> Result<serde_json::Value> {
        Ok(self.core_impl.list())
    }

    pub fn core_impl_get(&self) -> Result<serde_json::Value> {
        Ok(self.core_impl.get())
    }

    pub fn core_impl_set(
        &self,
        impl_id: Option<&str>,
        name: Option<&str>,
    ) -> Result<serde_json::Value> {
        let running = self.machine_running_opt(name)?;
        self.core_impl.set(impl_id, running)
    }

    pub fn core_impl_status(&self, name: Option<&str>) -> Result<serde_json::Value> {
        let running = match name {
            Some(n) if !n.trim().is_empty() => Some(self.machine_running_opt(Some(n))?),
            _ => None,
        };
        Ok(self.core_impl.status(running))
    }

    /// Explicit stop→start with desired resources. FailClosed on concurrent/missing driver.
    pub fn vm_resources_recreate(&self, name: &str) -> Result<serde_json::Value> {
        let name = name.trim();
        if name.is_empty() {
            return Err(Error::fail_closed("vm_resources/recreate requires name"));
        }
        let bin = Self::krun_vm_bin()?;
        let _desired = self.vm_resources.begin_recreate(name)?;
        // Stop (ok if already stopped), then start with env injection via machine_start.
        let stop_res = crate::vm_machine::machine_stop(&bin, name);
        if let Err(e) = stop_res {
            // Unknown / already stopped: continue if status says not running.
            let running = crate::vm_resources::machine_is_running(&bin, name).unwrap_or(false);
            if running {
                let _ = self.vm_resources.finish_recreate(false);
                return Err(e);
            }
        }
        match crate::vm_machine::machine_start(&bin, name) {
            Ok(()) => {
                let desired = self.vm_resources.desired_snapshot();
                let (cpus, memory_mib, _) =
                    crate::vm_resources::resolve_create_resources(&desired);
                let _ = self
                    .vm_resources
                    .mark_applied_from_env_or_desired(cpus, memory_mib);
                self.vm_resources.finish_recreate(true)
            }
            Err(e) => {
                let _ = self.vm_resources.finish_recreate(false);
                Err(e)
            }
        }
    }

    pub fn open_capabilities(
        &self,
        request: crate::infrastructure::capabilities::OpenCapabilities,
    ) -> std::result::Result<
        crate::infrastructure::capabilities::OpenCapabilitiesResult,
        tools::capability::CapabilityError,
    > {
        self.capabilities.open(request)
    }

    pub fn close_capabilities(
        &self,
        lease: &crate::infrastructure::capabilities::CapabilityLease,
    ) -> std::result::Result<(), tools::capability::CapabilityError> {
        self.capabilities.close(lease)
    }

    pub fn execute_capability(
        &self,
        request: &crate::infrastructure::capabilities::ExecuteCapability,
        provider: impl FnOnce(
            &tools::capability::Capability,
            &tools::capability::CapabilityCall,
        ) -> std::result::Result<
            serde_json::Value,
            tools::capability::CapabilityError,
        >,
    ) -> std::result::Result<serde_json::Value, tools::capability::CapabilityError> {
        self.capabilities.get(&request.lease)?.executor.execute(
            &request.lease.session,
            &request.lease.authorization,
            &request.call,
            provider,
        )
    }

    pub fn execute_rust_capability(
        &self,
        request: &crate::infrastructure::capabilities::ExecuteCapability,
    ) -> std::result::Result<serde_json::Value, tools::capability::CapabilityError> {
        self.capabilities.execute_rust(request)
    }

    pub fn cancel_rust_capability(
        &self,
        request: &crate::infrastructure::capabilities::ExecuteCapability,
    ) -> std::result::Result<serde_json::Value, tools::capability::CapabilityError> {
        self.capabilities.cancel_rust(request)
    }

    pub fn grant_directory(
        &self,
        request: &crate::infrastructure::directories::GrantDirectory,
    ) -> std::result::Result<
        crate::infrastructure::directories::DirectorySnapshot,
        tools::capability::CapabilityError,
    > {
        self.capabilities
            .get(&request.lease)?
            .directory_set()?
            .grant(request)
    }

    pub fn update_directory(
        &self,
        request: &crate::infrastructure::directories::UpdateDirectory,
    ) -> std::result::Result<
        crate::infrastructure::directories::DirectorySnapshot,
        tools::capability::CapabilityError,
    > {
        self.capabilities
            .get(&request.lease)?
            .directory_set()?
            .update(request)
    }

    pub fn revoke_directory(
        &self,
        request: &crate::infrastructure::directories::RevokeDirectory,
    ) -> std::result::Result<
        crate::infrastructure::directories::DirectorySnapshot,
        tools::capability::CapabilityError,
    > {
        self.capabilities
            .get(&request.lease)?
            .directory_set()?
            .revoke(&request.directory)
    }

    pub fn list_directories(
        &self,
        lease: &crate::infrastructure::capabilities::CapabilityLease,
    ) -> std::result::Result<
        crate::infrastructure::directories::DirectoryList,
        tools::capability::CapabilityError,
    > {
        Ok(self.capabilities.get(lease)?.directory_set()?.list())
    }

    #[cfg(all(test, unix))]
    pub(crate) fn install_control_test_session(&self, root: &Path) {
        self.activator.install_control_test_session(root);
    }

    pub fn host_call(
        &self,
        command: &crate::application::HostCallCommand,
        cancel: bool,
    ) -> Result<serde_json::Value> {
        self.activator.host_call(command, cancel)
    }

    pub fn open(paths: RuntimePaths, manager: Manager) -> Result<Self> {
        let audit = Arc::new(AuditLog::open(&paths.audit)?);
        let activator = LocalHarnessActivator::with_audit(
            &paths.sessions,
            manager.backends().clone(),
            Some(Arc::clone(&audit)),
        )?;
        let data_dir = paths
            .cas
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| paths.cas.clone());
        let vm_resources = crate::vm_resources::VmResourcesStore::open(&data_dir)?;
        let core_impl = crate::core_impl::CoreImplStore::open(&data_dir)?;
        Ok(Self {
            capabilities: crate::infrastructure::capabilities::CapabilitySessions::default(),
            host_tools: crate::infrastructure::HostToolsGrants::default(),
            activator,
            idempotent: Mutex::new(HashMap::new()),
            manager,
            handoff: HandoffCoordinator::new(),
            audit,
            paths,
            control_sock: Mutex::new(None),
            vm_resources,
            core_impl,
            life_events: crate::lifecycle_events::LifecycleEventBus::new(),
            recovery_owner: Mutex::new(None),
        })
    }

    /// Open for `krun serve`: take recovery ownership **before** registry/activator init.
    ///
    /// Competing serves against the same sessions root FailClosed without constructing a
    /// second RuntimeSvc. On OS without a lock backend, serve may continue without
    /// ownership and **must not** auto-reclaim (source-level; not a Windows host Pass).
    pub fn open_for_serve(paths: RuntimePaths, manager: Manager) -> Result<Self> {
        let owner = if recovery_owner::lock_platform_supported() {
            Some(recovery_owner::try_acquire(&paths.sessions)?)
        } else {
            eprintln!(
                "krun: recovery ownership lock unsupported on this OS; serving without auto-reclaim"
            );
            None
        };
        let this = Self::open(paths, manager)?;
        if let Some(owner) = owner {
            *this.recovery_owner.lock().expect("recovery_owner lock") = Some(owner);
        }
        Ok(this)
    }

    /// Sessions root used for recovery ownership (aliases canonicalize inside acquire).
    pub fn sessions_root(&self) -> &Path {
        &self.paths.sessions
    }

    /// Whether this process currently holds exclusive recovery ownership.
    pub fn has_recovery_ownership(&self) -> bool {
        self.recovery_owner
            .lock()
            .expect("recovery_owner lock")
            .is_some()
    }

    /// Become the sole recovery owner for this runtime's sessions root.
    ///
    /// Prefer [`Self::open_for_serve`] on the control-serve path so exclusivity covers
    /// authoritative state init. Competing processes FailClosed.
    pub fn acquire_recovery_ownership(&self) -> Result<()> {
        let mut slot = self.recovery_owner.lock().expect("recovery_owner lock");
        if slot.is_some() {
            return Ok(());
        }
        let owner = recovery_owner::try_acquire(&self.paths.sessions)?;
        *slot = Some(owner);
        Ok(())
    }

    /// Narrow dock: `lifecycle/events` → observational ring (`krun.lifecycle-events.v1`).
    pub fn lifecycle_events_poll(&self, since_seq: u64) -> Result<serde_json::Value> {
        self.life_events.events(since_seq)
    }

    /// Record the socket `serve_control` bound (so doctor probes the real path).
    pub fn set_control_sock(&self, path: impl Into<PathBuf>) {
        *self.control_sock.lock().expect("control_sock lock") = Some(path.into());
    }

    pub fn list(&self) -> Result<serde_json::Value> {
        Err(local_zip_fail_closed())
    }

    pub fn validate_path(
        &self,
        _path: &Path,
        _expect: Option<&ContentDigest>,
    ) -> Result<()> {
        Err(local_zip_fail_closed())
    }

    #[must_use]
    pub fn audit_path(&self) -> std::path::PathBuf {
        self.audit.path().to_path_buf()
    }

    pub fn activate(&self, cmd: ActivateCommand) -> Result<ActivateResult> {
        if cmd.request_id.is_empty() {
            return Err(Error::control(
                ControlErrorCode::FailClosed,
                "request_id required",
            ));
        }
        let task_key = cmd
            .task_id
            .clone()
            .unwrap_or_else(|| format!("anon-{}", cmd.request_id));
        if self.handoff.is_locked(&task_key)
            && !self
                .handoff
                .allows_commit_open_to(&task_key, &cmd.request_id)
        {
            return Err(Error::control(
                ControlErrorCode::HandoffConflict,
                format!("task `{task_key}` is locked for handoff"),
            ));
        }

        // Atomic claim: same request_id cannot open a second writable stream (P3).
        {
            let mut map = self.idempotent.lock().expect("idempotent lock");
            match map.get(&cmd.request_id).cloned() {
                Some(IdempotentActivate::Done(prev)) => {
                    if self.activator.stream_alive(&prev.stream_handle) {
                        return Ok(prev);
                    }
                    // Dead handle — drop cache and re-activate.
                    map.remove(&cmd.request_id);
                    map.insert(cmd.request_id.clone(), IdempotentActivate::InFlight);
                }
                Some(IdempotentActivate::InFlight) => {
                    return Err(Error::control(
                        ControlErrorCode::HandoffConflict,
                        format!("request_id `{}` activate already in flight", cmd.request_id),
                    ));
                }
                None => {
                    map.insert(cmd.request_id.clone(), IdempotentActivate::InFlight);
                }
            }
        }

        let mut cmd = cmd;
        if cmd.host_tools_endpoint.is_some() {
            let task = cmd.task_id.as_deref().ok_or_else(|| {
                Error::fail_closed("host_tools_endpoint requires an explicit task_id")
            })?;
            let grant = self.host_tools.take(task).map_err(|error| {
                let mut map = self.idempotent.lock().expect("idempotent lock");
                map.remove(&cmd.request_id);
                error
            })?;
            if cmd.runtime_generation.is_none() {
                cmd.runtime_generation = Some(grant.scope.runtime_generation.clone());
            }
            if cmd.workspace_binding.is_none() {
                cmd.workspace_binding = Some(grant.scope.workspace_binding.clone());
            }
            cmd.host_tools_reserved_generation = Some(grant.generation);
        } else {
            self.host_tools.discard(&task_key);
        }

        let result = match cmd.harness.source {
            crate::domain::HarnessSource::LocalZip => {
                self.activator.activate_local_zip(&cmd, None)
            }
            crate::domain::HarnessSource::CloudAcp => Err(Error::fail_closed(
                "cloud_acp activation deferred (R5); local_zip harness packaging exited",
            )),
        };
        let result = match result {
            Ok(r) => r,
            Err(e) => {
                let mut map = self.idempotent.lock().expect("idempotent lock");
                map.remove(&cmd.request_id);
                let _ = self.audit.activate_rejected(
                    &cmd.request_id,
                    cmd.task_id.as_deref(),
                    &e.to_string(),
                );
                self.life_events.emit(
                    crate::lifecycle_events::types::SESSION_ACTIVATE_FAILED,
                    cmd.task_id.as_deref(),
                    None,
                    Some(&cmd.request_id),
                    Some(&cmd.harness.pin),
                    None,
                    serde_json::json!({}),
                );
                return Err(e);
            }
        };

        let _ = self.audit.activate(
            &cmd.request_id,
            &task_key,
            result.generation.get(),
            &result.harness.pin,
            &result.backend,
        );
        self.life_events.emit(
            crate::lifecycle_events::types::SESSION_ACTIVATED,
            Some(&task_key),
            Some(result.generation.get()),
            Some(&cmd.request_id),
            Some(&result.harness.pin),
            Some(&result.backend),
            serde_json::json!({ "warm_hit": result.warm_hit, "acp_version": result.acp_version }),
        );
        if result.warm_hit {
            self.life_events.emit(
                crate::lifecycle_events::types::SESSION_WARM_HIT,
                Some(&task_key),
                Some(result.generation.get()),
                Some(&cmd.request_id),
                Some(&result.harness.pin),
                Some(&result.backend),
                serde_json::json!({}),
            );
        }

        let mut map = self.idempotent.lock().expect("idempotent lock");
        map.insert(
            cmd.request_id.clone(),
            IdempotentActivate::Done(result.clone()),
        );
        Ok(result)
    }

    pub fn deactivate(&self, task_id: &str, generation: Generation) -> Result<()> {
        if self.handoff.is_locked(task_id) {
            return Err(Error::control(
                ControlErrorCode::HandoffConflict,
                format!("task `{task_id}` is locked for handoff; abort or commit first"),
            ));
        }
        self.activator.deactivate(task_id, generation)?;
        let _ = self
            .audit
            .deactivate(task_id, generation.get(), "authority_released");
        let _ = self.audit.emit(crate::domain::AuditEvent {
            kind: crate::domain::AuditKind::AuthorityReleased,
            ts_unix_ms: 0,
            request_id: None,
            task_id: Some(task_id.to_owned()),
            generation: Some(generation.get()),
            pin: None,
            backend: None,
            detail: Some("deactivate complete".into()),
        });
        self.life_events.emit(
            crate::lifecycle_events::types::GENERATION_SEALED,
            Some(task_id),
            Some(generation.get()),
            None,
            None,
            None,
            serde_json::json!({}),
        );
        self.life_events.emit(
            crate::lifecycle_events::types::AUTHORITY_RELEASED,
            Some(task_id),
            Some(generation.get()),
            None,
            None,
            None,
            serde_json::json!({}),
        );
        self.life_events.emit(
            crate::lifecycle_events::types::SESSION_DEACTIVATED,
            Some(task_id),
            Some(generation.get()),
            None,
            None,
            None,
            serde_json::json!({ "note": "channel closed; remote may still be alive → unknown" }),
        );
        let mut map = self.idempotent.lock().expect("idempotent lock");
        map.retain(|_, v| match v {
            IdempotentActivate::Done(r) => {
                self.activator.task_for_handle(&r.stream_handle).as_deref() != Some(task_id)
            }
            IdempotentActivate::InFlight => true,
        });
        Ok(())
    }

    pub fn handoff_prepare(&self, cmd: HandoffPrepareCmd) -> Result<HandoffReceipt> {
        let active = self.activator.session(&cmd.task_id).ok_or_else(|| {
            Error::control(
                ControlErrorCode::HandoffConflict,
                format!("task `{}` has no active session", cmd.task_id),
            )
        })?;
        let snap = ActiveSnapshot {
            generation: active.generation.get(),
            harness: active.harness.clone(),
            backend: active.backend.clone(),
            stream_handle: active.stream_handle.clone(),
        };
        let receipt = self.handoff.prepare(cmd.clone(), &snap)?;
        let _ = self
            .audit
            .handoff(&cmd.task_id, &cmd.request_id, "prepare:sealing");
        self.life_events.emit(
            crate::lifecycle_events::types::HANDOFF_PREPARED,
            Some(&cmd.task_id),
            Some(snap.generation),
            Some(&cmd.request_id),
            Some(&snap.harness.pin),
            Some(&snap.backend),
            serde_json::json!({}),
        );
        Ok(receipt)
    }

    pub fn handoff_commit(&self, cmd: HandoffCommitCmd) -> Result<HandoffReceipt> {
        let view = self.handoff.take_for_commit(&cmd)?;
        // Seal old writable before open(to) — H2.
        if !view.sealed {
            self.activator
                .seal_writable(&cmd.task_id, Generation::new(view.from_generation))?;
            self.handoff.mark_sealed(&cmd.task_id, &cmd.request_id)?;
        }
        let _ = self
            .audit
            .handoff(&cmd.task_id, &cmd.request_id, "commit:sealed");

        // Clear idempotent entries for this task so activate can proceed.
        {
            let mut map = self.idempotent.lock().expect("idempotent lock");
            map.retain(|_, v| match v {
                IdempotentActivate::Done(r) => {
                    self.activator.task_for_handle(&r.stream_handle).as_deref()
                        != Some(cmd.task_id.as_str())
                }
                IdempotentActivate::InFlight => true,
            });
        }

        // Re-validate bind at open(to) (H5) — harden may fail if path vanished.
        if let Err(detail) = view.workspace_bind.validate_for_handoff() {
            let _ = self.handoff.abort(
                HandoffAbortCmd {
                    task_id: cmd.task_id.clone(),
                    request_id: cmd.request_id.clone(),
                },
                false,
            );
            return Err(Error::control(ControlErrorCode::HandoffFailed, detail));
        }

        let activate = ActivateCommand {
            harness: view.to.clone(),
            task_id: Some(cmd.task_id.clone()),
            request_id: format!("{}:to", cmd.request_id),
            workspace_bind: Some(view.workspace_bind.clone()),
            tools_admitted: view.tools_admitted.clone(),
            workspace_binding: None,
            runtime_generation: None,
            host_capabilities: view.host_capabilities.clone(),
            host_tools_endpoint: None,
            host_tools_reserved_generation: None,
        };
        // Resilience §1: open(to) ≤ 30s (wall clock around activate).
        let open_deadline = std::time::Duration::from_secs(30);
        let started = std::time::Instant::now();
        let result = self.activate(activate);
        if started.elapsed() > open_deadline {
            // H9: if open raced past the deadline, seal the new writable immediately.
            if let Ok(ref res) = result {
                let _ = self.activator.deactivate(&cmd.task_id, res.generation);
            }
            let _ = self.handoff.abort(
                HandoffAbortCmd {
                    task_id: cmd.task_id.clone(),
                    request_id: cmd.request_id.clone(),
                },
                false,
            );
            let _ = self.audit.handoff(
                &cmd.task_id,
                &cmd.request_id,
                "commit:failed:h9:idle:open_timeout",
            );
            return Err(Error::control(
                ControlErrorCode::HandoffFailed,
                "open(to) exceeded 30s; H9 idle",
            ));
        }
        match result {
            Ok(res) => {
                let receipt = self.handoff.finish_commit(
                    &cmd.task_id,
                    &cmd.request_id,
                    res.generation.get(),
                )?;
                let _ = self.audit.handoff(
                    &cmd.task_id,
                    &cmd.request_id,
                    &format!("commit:active:{}", res.generation.get()),
                );
                self.life_events.emit(
                    crate::lifecycle_events::types::HANDOFF_COMMITTED,
                    Some(&cmd.task_id),
                    Some(res.generation.get()),
                    Some(&cmd.request_id),
                    Some(&res.harness.pin),
                    Some(&res.backend),
                    serde_json::json!({}),
                );
                Ok(receipt)
            }
            Err(e) => {
                // H9: old already sealed → idle; never open a third peer.
                let _ = self.handoff.abort(
                    HandoffAbortCmd {
                        task_id: cmd.task_id.clone(),
                        request_id: cmd.request_id.clone(),
                    },
                    false,
                );
                let _ = self.audit.handoff(
                    &cmd.task_id,
                    &cmd.request_id,
                    &format!("commit:failed:h9:idle:{e}"),
                );
                Err(Error::control(
                    ControlErrorCode::HandoffFailed,
                    format!("open(to) failed after seal; H9 idle: {e}"),
                ))
            }
        }
    }

    pub fn handoff_abort(&self, cmd: HandoffAbortCmd) -> Result<HandoffReceipt> {
        let still_alive = self.activator.session(&cmd.task_id).is_some();
        let receipt = self.handoff.abort(cmd.clone(), still_alive)?;
        let _ = self.audit.handoff(
            &cmd.task_id,
            &cmd.request_id,
            &format!("abort:h9:{}", receipt.h9.as_deref().unwrap_or("?")),
        );
        self.life_events.emit(
            crate::lifecycle_events::types::HANDOFF_ABORTED,
            Some(&cmd.task_id),
            None,
            Some(&cmd.request_id),
            None,
            None,
            serde_json::json!({ "h9": receipt.h9 }),
        );
        Ok(receipt)
    }

    pub fn reclaim_orphans(&self) -> Result<Vec<String>> {
        if !self.has_recovery_ownership() {
            return Err(Error::fail_closed(
                "reclaim_orphans requires recovery ownership (control serve owner only; doctor never reclaims)",
            ));
        }
        let reclaimed = self.activator.reclaim_orphans()?;
        for name in &reclaimed {
            let _ = self.audit.orphan_reclaim(name);
            // Observational only; machine name ≠ host_path / credentials.
            // Wave3 A4: thicken observe fields; never claim full auto crash reclaim.
            self.life_events.emit(
                crate::lifecycle_events::types::ORPHAN_OBSERVED,
                None,
                None,
                None,
                None,
                None,
                serde_json::json!({
                    "machine": name,
                    "observed_at": crate::lifecycle_events::observed_at_now(),
                    "full_auto_crash_reclaim_claimed": false,
                }),
            );
        }
        Ok(reclaimed)
    }

    /// Legacy CAS pin reclaim (exited with `local_zip`).
    pub fn reclaim_pin(&self, _pin: &ContentDigest) -> Result<serde_json::Value> {
        Err(local_zip_fail_closed())
    }

    /// A08: explicit uninstall entry (same gates as [`Self::reclaim_pin`]).
    ///
    /// Active/referenced pins are refused. Not a product installer UX.
    pub fn uninstall_pin(&self, pin: &ContentDigest) -> Result<serde_json::Value> {
        let mut body = self.reclaim_pin(pin)?;
        if let Some(obj) = body.as_object_mut() {
            obj.insert("uninstalled".into(), json!(true));
            obj.insert("via".into(), json!("uninstall_pin"));
        }
        let _ = self.audit.orphan_reclaim(&format!("uninstall_pin:{}", pin.as_str()));
        Ok(body)
    }

  /// Legacy CAS GC (exited with `local_zip`).
    pub fn gc_pins(
        &self,
        _need_bytes: Option<u64>,
        _keep_unreferenced: Option<u64>,
    ) -> Result<serde_json::Value> {
        Err(local_zip_fail_closed())
    }

    pub fn doctor_json(&self) -> Result<serde_json::Value> {
        let sock = self
            .control_sock
            .lock()
            .expect("control_sock lock")
            .clone()
            .or_else(|| crate::infrastructure::control::default_control_path().ok());
        let listening = sock
            .as_ref()
            .is_some_and(|p| crate::infrastructure::control::control_socket_listening(p));
        let mut report = build_doctor_report(
            &self.manager,
            &self.activator,
            &self.handoff,
            self.audit.as_ref(),
            listening,
        );
        if let Some(obj) = report.as_object_mut() {
            obj.insert(
                "data_dirs".into(),
                json!({
                    "cas": self.paths.cas,
                    "sessions": self.paths.sessions,
                    "harness_dir": self.paths.harness_dir,
                    "audit": self.paths.audit,
                    "local_zip": LOCAL_ZIP_EXITED,
                }),
            );
            obj.insert("control_listening".into(), json!(listening));
            if let Some(p) = sock {
                obj.insert("control_sock".into(), json!(p.display().to_string()));
            }
            // Read-only capability signal for operators (terminal/doctor JSON only).
            // Never exposed to untrusted UI surfaces; no sock paths here beyond control_sock above.
            let vm_bin = crate::detect::HostFacts::probe().vm_bin;
            let available = vm_bin.is_some();
            obj.insert(
                "guest_shares".into(),
                json!({
                    "status": if available { "available" } else { "unavailable" },
                    "available": available,
                    "methods": [
                        "guest_shares/add",
                        "guest_shares/remove",
                        "guest_shares/list"
                    ],
                    "requires": ["KRUN_VM_BIN", "KRUN_VM_STATE_DIR match create", "writable /guest-shares"],
                    "note": "tree-internal only; no host_path; see krun.vm-identity.v1",
                    "vm_bin_set": available,
                }),
            );
            obj.insert(
                "vm_resources".into(),
                self.vm_resources.doctor_summary(),
            );
            obj.insert("core_impl".into(), self.core_impl.doctor_summary());
            // Wave4 A3: honest egress admit status (default deny; ≠ product Pass).
            obj.insert("egress".into(), crate::egress_admit::egress_status_json());
        }
        Ok(report)
    }
}

impl PackageValidationPort for RuntimeSvc {
    fn validate(&self, _cmd: ValidatePackageCommand) -> Result<ContentDigest> {
        Err(local_zip_fail_closed())
    }
}

impl HarnessActivationPort for RuntimeSvc {
    fn activate(&self, cmd: ActivateCommand) -> Result<ActivateResult> {
        RuntimeSvc::activate(self, cmd)
    }

    fn deactivate(&self, task_id: &str, generation: Generation) -> Result<()> {
        RuntimeSvc::deactivate(self, task_id, generation)
    }
}

impl DoctorPort for RuntimeSvc {
    fn doctor_json(&self) -> Result<serde_json::Value> {
        RuntimeSvc::doctor_json(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::{Backend, BackendId, Capability, Session, Spec, Strength};
    use crate::launch::{Launch, RunOptions};
    use crate::outcome::Completion;
    use crate::runtime::{Manager, execute_via_session};

    struct AllowOs;
    impl Backend for AllowOs {
        fn id(&self) -> BackendId {
            BackendId::Krun
        }
        fn available(&self) -> Result<Capability> {
            Ok(Capability {
                available: true,
                strength: Strength::Os,
                ..Default::default()
            })
        }
        fn open(&self, _spec: Spec) -> Result<Box<dyn Session>> {
            Err(Error::msg("not used"))
        }
        fn execute(&self, launch: Launch, options: RunOptions) -> Result<Completion> {
            execute_via_session(self, launch, options)
        }
    }

    #[test]
    fn reclaim_orphans_requires_recovery_ownership() {
        let root = std::env::temp_dir().join(format!(
            "krun-svc-reclaim-own-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let paths = RuntimePaths {
            cas: root.join("cas"),
            sessions: root.join("sessions"),
            harness_dir: root.join("harness"),
            audit: root.join("audit"),
        };
        std::fs::create_dir_all(&paths.harness_dir).unwrap();
        std::fs::create_dir_all(paths.sessions.join("dead-task/g1")).unwrap();
        let mgr = Manager::new(vec![Arc::new(AllowOs) as Arc<dyn Backend>]);
        let rt = RuntimeSvc::open(paths, mgr).unwrap();
        assert!(!rt.has_recovery_ownership());
        let err = rt.reclaim_orphans().expect_err("doctor-style reclaim must FailClosed");
        assert!(
            err.to_string().contains("recovery ownership"),
            "unexpected err: {err}"
        );
        assert!(root.join("sessions/dead-task/g1").is_dir());
        rt.acquire_recovery_ownership().unwrap();
        let reclaimed = rt.reclaim_orphans().unwrap();
        assert!(reclaimed.iter().any(|n| n == "dead-task"));
        assert!(!root.join("sessions/dead-task").exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn open_for_serve_takes_ownership_before_second_init() {
        if !recovery_owner::lock_platform_supported() {
            return;
        }
        let root = std::env::temp_dir().join(format!(
            "krun-svc-serve-own-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let paths = RuntimePaths {
            cas: root.join("cas"),
            sessions: root.join("sessions"),
            harness_dir: root.join("harness"),
            audit: root.join("audit"),
        };
        std::fs::create_dir_all(&paths.harness_dir).unwrap();
        let mgr = Manager::new(vec![Arc::new(AllowOs) as Arc<dyn Backend>]);
        let first = RuntimeSvc::open_for_serve(
            RuntimePaths {
                cas: paths.cas.clone(),
                sessions: paths.sessions.clone(),
                harness_dir: paths.harness_dir.clone(),
                audit: paths.audit.clone(),
            },
            Manager::new(vec![Arc::new(AllowOs) as Arc<dyn Backend>]),
        )
        .expect("first serve open");
        assert!(first.has_recovery_ownership());
        let second = RuntimeSvc::open_for_serve(paths, mgr);
        assert!(
            second.is_err(),
            "second open_for_serve must FailClosed before init"
        );
        drop(first);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn validate_path_fail_closed() {
        let root = std::env::temp_dir().join(format!("krun-svc-val-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let paths = RuntimePaths {
            cas: root.join("cas"),
            sessions: root.join("sessions"),
            harness_dir: root.join("harness"),
            audit: root.join("audit"),
        };
        std::fs::create_dir_all(&paths.harness_dir).unwrap();
        let mgr = Manager::new(vec![Arc::new(AllowOs) as Arc<dyn Backend>]);
        let rt = RuntimeSvc::open(paths, mgr).unwrap();
        let err = rt
            .validate_path(Path::new("/tmp/nope.zip"), None)
            .expect_err("validate must fail");
        assert!(err.to_string().contains("local_zip"));
        let _ = std::fs::remove_dir_all(&root);
    }
}
