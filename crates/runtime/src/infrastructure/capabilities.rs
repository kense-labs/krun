//! Per-Turn capability leases. These own execution resources, never Core task state.

use std::collections::HashMap;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering},
};
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};
use tools::capability::{
    Capability, CapabilityCall, CapabilityError, CapabilityExecutor, CapabilityProvider,
    CapabilityRegistry,
};
use tools::{SessionGrant, SessionIdentity};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenCapabilities {
    pub task_id: String,
    pub runtime_generation: String,
    pub workspace_binding: String,
    pub capabilities: Vec<Capability>,
    pub admitted: Vec<String>,
    #[serde(default)]
    pub execution: Option<ExecutionScope>,
}

/// Initial execution binding. Dynamic directory grants replace this single-root
/// compatibility binding in the next migration stage.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionScope {
    pub workspace: std::path::PathBuf,
    pub read_only: bool,
}

pub struct CapabilitySession {
    pub executor: CapabilityExecutor,
    worker: Mutex<Option<tools::ServiceWorker>>,
    directories: Option<super::directories::DirectorySet>,
}

impl CapabilitySession {
    pub fn directory_set(&self) -> Result<&super::directories::DirectorySet, CapabilityError> {
        self.directories.as_ref().ok_or_else(|| {
            CapabilityError::new(
                "incompatible_scope",
                "versioned directories cannot be combined with a legacy static workspace",
            )
        })
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityLease {
    pub session: SessionIdentity,
    pub authorization: String,
}

#[derive(Serialize)]
pub struct OpenCapabilitiesResult {
    #[serde(flatten)]
    pub lease: CapabilityLease,
    pub capabilities: Vec<Capability>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecuteCapability {
    pub lease: CapabilityLease,
    pub call: CapabilityCall,
    #[serde(default)]
    pub directory: Option<super::directories::DirectoryReference>,
}

#[derive(Default)]
pub struct CapabilitySessions {
    leases: Mutex<HashMap<String, Arc<CapabilitySession>>>,
    generation: AtomicU64,
}

impl CapabilitySessions {
    pub fn open(
        &self,
        request: OpenCapabilities,
    ) -> Result<OpenCapabilitiesResult, CapabilityError> {
        if [
            &request.task_id,
            &request.runtime_generation,
            &request.workspace_binding,
        ]
        .iter()
        .any(|id| id.is_empty() || id.len() > 256 || id.chars().any(char::is_control))
        {
            return Err(CapabilityError::new(
                "invalid_params",
                "frozen task, runtime generation and workspace binding required",
            ));
        }
        let mut leases = self.leases.lock().expect("capability leases");
        leases.retain(|_, executor| executor.executor.grant().is_active());
        if leases.contains_key(&request.task_id) {
            return Err(CapabilityError::new(
                "conflict",
                "capability lease already exists for this Turn",
            ));
        }
        if leases.len() >= 128 {
            return Err(CapabilityError::new(
                "resource_exhausted",
                "active capability lease limit reached",
            ));
        }
        let grant = SessionGrant::new(
            SessionIdentity {
                runtime_generation: request.runtime_generation.clone(),
                task_id: request.task_id.clone(),
                generation: self.generation.fetch_add(1, Ordering::Relaxed) + 1,
                workspace_binding: request.workspace_binding,
            },
            Some(SystemTime::now() + Duration::from_secs(3600)),
        )
        .map_err(|error| CapabilityError::new("fail_closed", error))?;
        let lease = CapabilityLease {
            session: grant.identity().expect("bound lease").clone(),
            authorization: grant.token().expect("bound lease").into(),
        };
        let registry = CapabilityRegistry::new(request.capabilities)?;
        let admitted_operations: Vec<_> = registry
            .list()
            .iter()
            .filter(|capability| request.admitted.contains(&capability.id))
            .filter_map(|capability| {
                capability.provider.as_ref().map(|provider| match provider {
                    CapabilityProvider::Builtin { operation } => operation.clone(),
                })
            })
            .collect();
        let executor = CapabilityExecutor::new(registry, request.admitted, grant.clone())?;
        let capabilities = executor.list();
        let directories = request.execution.is_none().then(|| {
            super::directories::DirectorySet::new(grant.clone(), admitted_operations.clone())
        });
        let worker = if let Some(scope) = request.execution {
            if !scope.workspace.is_absolute() {
                return Err(CapabilityError::new(
                    "invalid_params",
                    "absolute authorized workspace required",
                ));
            }
            crate::path_harden::harden_workspace_root(&scope.workspace)
                .map_err(|_| CapabilityError::new("fail_closed", "workspace identity rejected"))?;
            let options = tools::ServiceWorkerOptions {
                grant,
                ..tools::ServiceWorkerOptions::default()
            };
            Some(
                crate::infrastructure::tool_commands::spawn_sandboxed_worker(
                    tools::PathSandbox::new(scope.workspace, scope.read_only).map_err(|_| {
                        CapabilityError::new("fail_closed", "workspace unavailable")
                    })?,
                    admitted_operations,
                    options,
                    None,
                )
                .map_err(|_| {
                    CapabilityError::new("fail_closed", "Rust execution provider unavailable")
                })?,
            )
        } else {
            None
        };
        leases.insert(
            request.task_id,
            Arc::new(CapabilitySession {
                executor,
                worker: Mutex::new(worker),
                directories,
            }),
        );
        drop(leases);
        Ok(OpenCapabilitiesResult {
            lease,
            capabilities,
        })
    }

    pub fn get(&self, lease: &CapabilityLease) -> Result<Arc<CapabilitySession>, CapabilityError> {
        let executor = self
            .leases
            .lock()
            .expect("capability leases")
            .get(&lease.session.task_id)
            .cloned()
            .ok_or_else(|| CapabilityError::new("session_revoked", "capability lease is closed"))?;
        executor
            .executor
            .grant()
            .authorize(Some(&lease.session), Some(&lease.authorization))
            .map_err(|code| CapabilityError::new(code, "capability lease rejected"))?;
        Ok(executor)
    }

    pub fn execute_rust(
        &self,
        request: &ExecuteCapability,
    ) -> Result<serde_json::Value, CapabilityError> {
        let session = self.get(&request.lease)?;
        session.executor.execute(&request.lease.session, &request.lease.authorization, &request.call, |capability, call| {
            let Some(CapabilityProvider::Builtin { operation }) = &capability.provider else {
                return Err(CapabilityError::new("provider_missing", "no Rust provider is installed for this capability"));
            };
            let (service, grant) = if let Some(reference) = &request.directory {
                if matches!(operation.as_str(), "Bash" | "run_command" | "Git") {
                    return Err(CapabilityError::new("dynamic_fs_unavailable", "dynamic directory commands require the guest filesystem provider"));
                }
                session.directory_set()?.get(reference)?.service()?
            } else {
                let service = session.worker.lock().expect("execution worker").as_ref().map(tools::ServiceWorker::service)
                    .ok_or_else(|| CapabilityError::new("provider_missing", "Rust execution scope is not installed"))?;
                (service, session.executor.grant().clone())
            };
            let response = service.request(tools::ToolsRequest {
                v: tools::TOOLS_SCHEMA_V1.into(), id: call.id.clone(), method: "tools/call".into(),
                session: grant.identity().cloned(), authorization: grant.token().map(str::to_owned),
                params: serde_json::json!({"name":operation,"arguments":call.arguments}),
            });
            if let Some(error) = response.error {
                let code = match error.code.as_str() { "cancelled" => "cancelled", "not_admitted" => "not_admitted", "invalid_params" => "invalid_params", "busy" => "busy", _ => "execution_failed" };
                return Err(CapabilityError::new(code, error.message));
            }
            let content = response.result.ok_or_else(|| CapabilityError::new("protocol_violation", "Rust provider result missing"))?;
            let is_error = content.get("exit_code").is_some_and(|code| code.as_i64() != Some(0));
            grant.authorize(grant.identity(), grant.token()).map_err(|_| CapabilityError::new("directory_revoked", "directory authority ended during execution; reconcile effects"))?;
            Ok(serde_json::json!({"call_id":call.id,"capability":capability.id,"session":request.lease.session,"directory":request.directory,"content":content,"is_error":is_error,"error_code":if is_error {"PROCESS_FAILED"} else {""}}))
        })
    }

    pub fn cancel_rust(
        &self,
        request: &ExecuteCapability,
    ) -> Result<serde_json::Value, CapabilityError> {
        let session = self.get(&request.lease)?;
        let (service, grant) = if let Some(reference) = &request.directory {
            session.directory_set()?.get(reference)?.service()?
        } else {
            let service = session
                .worker
                .lock()
                .expect("execution worker")
                .as_ref()
                .map(tools::ServiceWorker::service)
                .ok_or_else(|| {
                    CapabilityError::new(
                        "provider_missing",
                        "Rust execution scope is not installed",
                    )
                })?;
            (service, session.executor.grant().clone())
        };
        let response = service.request(tools::ToolsRequest {
            v: tools::TOOLS_SCHEMA_V1.into(),
            id: format!("cancel:{}", request.call.id),
            method: "tools/cancel".into(),
            session: grant.identity().cloned(),
            authorization: grant.token().map(str::to_owned),
            params: serde_json::json!({"id":request.call.id}),
        });
        response
            .result
            .ok_or_else(|| CapabilityError::new("fail_closed", "Rust cancellation rejected"))
    }

    pub fn close(&self, lease: &CapabilityLease) -> Result<(), CapabilityError> {
        let executor = self.get(lease)?;
        executor.executor.grant().revoke();
        if let Some(directories) = &executor.directories {
            directories.close();
        }
        let worker = executor.worker.lock().expect("execution worker").take();
        if let Some(worker) = worker {
            worker.stop();
        }
        let mut leases = self.leases.lock().expect("capability leases");
        if leases
            .get(&lease.session.task_id)
            .is_some_and(|current| Arc::ptr_eq(current, &executor))
        {
            leases.remove(&lease.session.task_id);
        }
        drop(leases);
        Ok(())
    }
}

impl Drop for CapabilitySessions {
    fn drop(&mut self) {
        for executor in self.leases.get_mut().expect("capability leases").values() {
            executor.executor.grant().revoke();
        }
    }
}
