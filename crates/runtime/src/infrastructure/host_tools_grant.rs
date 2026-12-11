//! Runtime-issued identity for the host tool bridge (`krun.host-tools.v1`).
//!
//! Main opens the ToolService with this scope/token, then passes the endpoint
//! into activate. Generation is reserved here so activate cannot mint a second
//! writable peer for the same task.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::infrastructure::generation_ledger::GenerationLedger;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostToolsPrepare {
    pub task_id: String,
    pub runtime_generation: String,
    pub workspace_binding: String,
    #[serde(default)]
    pub expires_at_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostToolsScope {
    pub task_id: String,
    pub runtime_generation: String,
    pub instance_id: String,
    pub instance_generation: String,
    pub workspace_binding: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostToolsGrant {
    pub scope: HostToolsScope,
    pub authorization: String,
    pub generation: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<u64>,
}

#[derive(Clone)]
struct PendingGrant {
    grant: HostToolsGrant,
    expires_at: Option<SystemTime>,
}

#[derive(Default)]
pub struct HostToolsGrants {
    pending: Mutex<HashMap<String, PendingGrant>>,
}

impl HostToolsGrants {
    pub fn prepare(
        &self,
        ledger: &GenerationLedger,
        request: HostToolsPrepare,
    ) -> Result<HostToolsGrant> {
        for value in [
            request.task_id.as_str(),
            request.runtime_generation.as_str(),
            request.workspace_binding.as_str(),
        ] {
            if value.trim().is_empty() || value.len() > 256 || value.chars().any(char::is_control) {
                return Err(Error::fail_closed(
                    "task_id, runtime_generation and workspace_binding are required",
                ));
            }
        }
        let expires_at = match request.expires_at_ms {
            Some(ms) => Some(
                SystemTime::UNIX_EPOCH
                    .checked_add(Duration::from_millis(ms))
                    .ok_or_else(|| Error::fail_closed("invalid host tools expiry"))?,
            ),
            None => Some(SystemTime::now() + Duration::from_secs(3600)),
        };
        if expires_at.is_some_and(|time| time <= SystemTime::now()) {
            return Err(Error::fail_closed("host tools expiry is in the past"));
        }
        let generation = ledger.allocate_writable(&request.task_id)?;
        ledger.ensure_writable(&request.task_id, generation)?;
        // Reuse tools session entropy; Node bridge stores its own service_epoch/lease_id.
        let mint = tools::SessionGrant::new(
            tools::SessionIdentity {
                task_id: request.task_id.clone(),
                runtime_generation: request.runtime_generation.clone(),
                generation,
                workspace_binding: request.workspace_binding.clone(),
            },
            expires_at,
        )
        .map_err(Error::fail_closed)?;
        let authorization = mint
            .token()
            .ok_or_else(|| Error::fail_closed("host tools authorization missing"))?
            .to_owned();
        let grant = HostToolsGrant {
            scope: HostToolsScope {
                task_id: request.task_id.clone(),
                runtime_generation: request.runtime_generation,
                instance_id: request.task_id.clone(),
                instance_generation: generation.to_string(),
                workspace_binding: request.workspace_binding,
            },
            authorization,
            generation,
            expires_at_ms: expires_at.map(|time| {
                time.duration_since(SystemTime::UNIX_EPOCH)
                    .expect("expiry after epoch")
                    .as_millis() as u64
            }),
        };
        let mut pending = self.pending.lock().expect("host tools grants");
        pending.retain(|_, item| item.expires_at.is_none_or(|time| time > SystemTime::now()));
        if pending.contains_key(&request.task_id) {
            return Err(Error::control(
                crate::domain::ControlErrorCode::HandoffConflict,
                format!(
                    "task `{}` already has a prepared host-tools grant",
                    request.task_id
                ),
            ));
        }
        if pending.len() >= 128 {
            return Err(Error::fail_closed("host tools grant limit reached"));
        }
        pending.insert(
            request.task_id,
            PendingGrant {
                grant: grant.clone(),
                expires_at,
            },
        );
        Ok(grant)
    }

    /// Consume a prepared grant at activate; the reserved generation becomes the session generation.
    pub fn take(&self, task_id: &str) -> Result<HostToolsGrant> {
        let mut pending = self.pending.lock().expect("host tools grants");
        let item = pending.remove(task_id).ok_or_else(|| {
            Error::fail_closed("host tools grant missing; call host_tools/prepare first")
        })?;
        if item
            .expires_at
            .is_some_and(|time| time <= SystemTime::now())
        {
            return Err(Error::fail_closed("host tools grant expired"));
        }
        Ok(item.grant)
    }

    pub fn discard(&self, task_id: &str) {
        self.pending
            .lock()
            .expect("host tools grants")
            .remove(task_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn prepare_reserves_generation_and_token() {
        let root = std::env::temp_dir().join(format!("krun-htg-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let ledger = GenerationLedger::open(&root).unwrap();
        let grants = HostToolsGrants::default();
        let grant = grants
            .prepare(
                &ledger,
                HostToolsPrepare {
                    task_id: "t1".into(),
                    runtime_generation: "core-1".into(),
                    workspace_binding: "ws".into(),
                    expires_at_ms: None,
                },
            )
            .unwrap();
        assert_eq!(
            grant.scope.instance_generation,
            grant.generation.to_string()
        );
        assert_eq!(grant.authorization.len(), 64);
        assert_eq!(grants.take("t1").unwrap().generation, grant.generation);
        assert!(grants.take("t1").is_err());
        let _ = fs::remove_dir_all(&root);
    }
}
