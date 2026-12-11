//! Unified tool/plugin registry and executor. Core supplies frozen authority and providers.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{SessionGrant, SessionIdentity};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityBackend {
    Builtin,
    Mcp,
    Skill,
    Dsh,
    /// Transitional Go catalog wrapper. Never implies an installed Rust provider.
    LegacyCore,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum CapabilityProvider {
    Builtin { operation: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Capability {
    pub id: String,
    pub version: String,
    pub input_schema: Value,
    pub backend: CapabilityBackend,
    #[serde(default)]
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<CapabilityProvider>,
}

#[derive(Debug, Clone, Default)]
pub struct CapabilityRegistry {
    by_id: BTreeMap<String, Capability>,
}

impl CapabilityRegistry {
    pub fn new(capabilities: Vec<Capability>) -> Result<Self, CapabilityError> {
        if capabilities.len() > 4096 {
            return Err(CapabilityError::new(
                "resource_exhausted",
                "capability catalog exceeds 4096 entries",
            ));
        }
        let mut by_id = BTreeMap::new();
        for capability in capabilities {
            if !valid_id(&capability.id)
                || capability.version.is_empty()
                || capability.version.len() > 64
                || !capability.input_schema.is_object()
                || capability.description.len() > 32 * 1024
            {
                return Err(CapabilityError::new(
                    "invalid_params",
                    "invalid capability descriptor",
                ));
            }
            if let Some(CapabilityProvider::Builtin { operation }) = &capability.provider {
                if capability.backend != CapabilityBackend::Builtin
                    || !crate::ALL_BUILTIN_NAMES.contains(&operation.as_str())
                {
                    return Err(CapabilityError::new(
                        "invalid_params",
                        "provider does not match the registered capability source",
                    ));
                }
            }
            if by_id.insert(capability.id.clone(), capability).is_some() {
                return Err(CapabilityError::new(
                    "invalid_params",
                    "duplicate capability id",
                ));
            }
        }
        Ok(Self { by_id })
    }

    pub fn get(&self, id: &str) -> Option<&Capability> {
        self.by_id.get(id)
    }
    pub fn list(&self) -> Vec<Capability> {
        self.by_id.values().cloned().collect()
    }

    pub fn from_dsh_exports(exports: Vec<DshToolExport>) -> Result<Self, CapabilityError> {
        Self::new(
            exports
                .into_iter()
                .map(|tool| Capability {
                    id: tool.name,
                    version: tool.version,
                    description: tool.description,
                    input_schema: tool.input_schema,
                    backend: CapabilityBackend::Dsh,
                    provider: None,
                })
                .collect(),
        )
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DshToolExport {
    pub name: String,
    #[serde(default = "default_version")]
    pub version: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "empty_schema")]
    pub input_schema: Value,
}
fn default_version() -> String {
    "1".into()
}
fn empty_schema() -> Value {
    serde_json::json!({})
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityCall {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub arguments: Value,
}

#[derive(Debug, Clone, thiserror::Error)]
#[error("{code}: {message}")]
pub struct CapabilityError {
    pub code: &'static str,
    pub message: String,
}
impl CapabilityError {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

/// Immutable, per-Turn admission. No global mutable handler or allow-list is shared between Turns.
pub struct CapabilityExecutor {
    registry: CapabilityRegistry,
    admitted: BTreeSet<String>,
    grant: SessionGrant,
    claimed: Mutex<HashSet<String>>,
}
impl CapabilityExecutor {
    pub fn new(
        registry: CapabilityRegistry,
        admitted: Vec<String>,
        grant: SessionGrant,
    ) -> Result<Self, CapabilityError> {
        let admitted: BTreeSet<_> = admitted.into_iter().collect();
        if admitted.iter().any(|id| registry.get(id).is_none()) {
            return Err(CapabilityError::new(
                "invalid_params",
                "admitted capability is not registered",
            ));
        }
        if grant.identity().is_none() {
            return Err(CapabilityError::new(
                "invalid_params",
                "bound capability grant required",
            ));
        }
        Ok(Self {
            registry,
            admitted,
            grant,
            claimed: Mutex::new(HashSet::new()),
        })
    }

    pub const fn grant(&self) -> &SessionGrant {
        &self.grant
    }
    pub fn list(&self) -> Vec<Capability> {
        self.registry
            .list()
            .into_iter()
            .filter(|cap| self.admitted.contains(&cap.id))
            .collect()
    }

    pub fn execute(
        &self,
        session: &SessionIdentity,
        authorization: &str,
        call: &CapabilityCall,
        provider: impl FnOnce(&Capability, &CapabilityCall) -> Result<Value, CapabilityError>,
    ) -> Result<Value, CapabilityError> {
        self.grant
            .authorize(Some(session), Some(authorization))
            .map_err(|code| CapabilityError::new(code, "capability session authority rejected"))?;
        if !valid_id(&call.id) || !self.admitted.contains(&call.name) {
            return Err(CapabilityError::new(
                "not_admitted",
                "capability is not admitted",
            ));
        }
        let capability = self
            .registry
            .get(&call.name)
            .ok_or_else(|| CapabilityError::new("unknown_tool", "capability is not registered"))?;
        {
            let mut claimed = self.claimed.lock().expect("capability call claims");
            if claimed.len() >= 4096 {
                return Err(CapabilityError::new(
                    "resource_exhausted",
                    "capability call budget exhausted; close the Turn lease",
                ));
            }
            if !claimed.insert(call.id.clone()) {
                return Err(CapabilityError::new(
                    "duplicate_id",
                    "capability invocation must not be replayed",
                ));
            }
        }
        let result = provider(capability, call)?;
        self.grant
            .authorize(Some(session), Some(authorization))
            .map_err(|code| {
                CapabilityError::new(
                    code,
                    "capability authority ended during provider execution; reconcile effects",
                )
            })?;
        Ok(result)
    }
}

fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 256 && !id.chars().any(char::is_control)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn executor(admitted: Vec<String>) -> CapabilityExecutor {
        let exports: Vec<DshToolExport> =
            serde_json::from_str(include_str!("../../../contracts/dsh-tools.json")).unwrap();
        let registry = CapabilityRegistry::from_dsh_exports(exports).unwrap();
        let grant = SessionGrant::new(
            SessionIdentity {
                runtime_generation: "test-runtime".into(),
                task_id: "turn".into(),
                generation: 3,
                workspace_binding: "project-v2".into(),
            },
            None,
        )
        .unwrap();
        CapabilityExecutor::new(registry, admitted, grant).unwrap()
    }

    #[test]
    fn dsh_registry_and_executor_preserve_admission_and_route_without_echo_fallback() {
        let executor = executor(vec!["fixture.echo".into()]);
        let call = CapabilityCall {
            id: "call-1".into(),
            name: "fixture.echo".into(),
            arguments: json!({"x":1}),
        };
        let invoke = |capability: &Capability, call: &CapabilityCall| {
            assert_eq!(capability.backend, CapabilityBackend::Dsh);
            Ok(json!({"echo":call.arguments}))
        };
        let grant = executor.grant();
        assert_eq!(
            executor
                .execute(
                    grant.identity().unwrap(),
                    grant.token().unwrap(),
                    &call,
                    invoke
                )
                .unwrap(),
            json!({"echo":{"x":1}})
        );
        assert_eq!(
            executor
                .execute(
                    grant.identity().unwrap(),
                    grant.token().unwrap(),
                    &call,
                    invoke
                )
                .unwrap_err()
                .code,
            "duplicate_id"
        );
        let denied = CapabilityCall {
            id: "call-2".into(),
            name: "fixture.ping".into(),
            arguments: json!({}),
        };
        assert_eq!(
            executor
                .execute(
                    grant.identity().unwrap(),
                    grant.token().unwrap(),
                    &denied,
                    |_, _| panic!("denied provider executed")
                )
                .unwrap_err()
                .code,
            "not_admitted"
        );
    }

    #[test]
    fn empty_admission_and_stale_or_revoked_authority_fail_closed() {
        let empty = executor(vec![]);
        let grant = empty.grant();
        let call = CapabilityCall {
            id: "call".into(),
            name: "fixture.echo".into(),
            arguments: json!({}),
        };
        assert_eq!(
            empty
                .execute(
                    grant.identity().unwrap(),
                    grant.token().unwrap(),
                    &call,
                    |_, _| panic!("empty admission executed")
                )
                .unwrap_err()
                .code,
            "not_admitted"
        );
        let executor = executor(vec!["fixture.echo".into()]);
        let grant = executor.grant();
        let mut stale = grant.identity().unwrap().clone();
        stale.generation -= 1;
        assert_eq!(
            executor
                .execute(&stale, grant.token().unwrap(), &call, |_, _| panic!(
                    "stale provider executed"
                ))
                .unwrap_err()
                .code,
            "session_mismatch"
        );
        grant.revoke();
        assert_eq!(
            executor
                .execute(
                    grant.identity().unwrap(),
                    grant.token().unwrap(),
                    &call,
                    |_, _| panic!("revoked provider executed")
                )
                .unwrap_err()
                .code,
            "session_revoked"
        );
    }

    #[test]
    fn a_builtin_provider_cannot_disguise_a_plugin_or_legacy_source() {
        for backend in [
            CapabilityBackend::Mcp,
            CapabilityBackend::Skill,
            CapabilityBackend::Dsh,
            CapabilityBackend::LegacyCore,
        ] {
            assert_eq!(
                CapabilityRegistry::new(vec![Capability {
                    id: "opaque-provider-id".into(),
                    version: "1".into(),
                    input_schema: json!({}),
                    backend,
                    description: String::new(),
                    provider: Some(CapabilityProvider::Builtin {
                        operation: "Read".into()
                    }),
                }])
                .unwrap_err()
                .code,
                "invalid_params"
            );
        }
    }

    #[test]
    fn every_backend_uses_the_registered_descriptor_and_missing_provider_is_an_error() {
        for backend in [
            CapabilityBackend::Builtin,
            CapabilityBackend::Mcp,
            CapabilityBackend::Skill,
            CapabilityBackend::Dsh,
        ] {
            let registry = CapabilityRegistry::new(vec![Capability {
                id: "tool".into(),
                version: "1".into(),
                backend,
                input_schema: json!({}),
                description: String::new(),
                provider: None,
            }])
            .unwrap();
            let grant = SessionGrant::new(
                SessionIdentity {
                    runtime_generation: "test-runtime".into(),
                    task_id: "turn".into(),
                    generation: 1,
                    workspace_binding: "project".into(),
                },
                None,
            )
            .unwrap();
            let executor =
                CapabilityExecutor::new(registry, vec!["tool".into()], grant.clone()).unwrap();
            let error = executor
                .execute(
                    grant.identity().unwrap(),
                    grant.token().unwrap(),
                    &CapabilityCall {
                        id: "once".into(),
                        name: "tool".into(),
                        arguments: json!({}),
                    },
                    |cap, _| {
                        assert_eq!(cap.backend, backend);
                        Err(CapabilityError::new(
                            "provider_missing",
                            "provider not installed",
                        ))
                    },
                )
                .unwrap_err();
            assert_eq!(error.code, "provider_missing");
        }
    }
}
