use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::backend::{BackendId, Policy, Resources, Spec};
use crate::error::{Error, Result};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Harness {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub image: String,
    #[serde(default)]
    pub prefer: Vec<BackendId>,
    #[serde(default)]
    pub compatible: Vec<BackendId>,
    #[serde(default)]
    pub network: bool,
    #[serde(default)]
    pub block_private: bool,
    #[serde(default)]
    pub read_only_workspace: bool,
    #[serde(default)]
    pub allow_host: bool,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub resources: Resources,
    #[serde(default)]
    pub entrypoint: Vec<String>,
}

impl Harness {
    pub fn load_json(path: impl AsRef<Path>) -> Result<Self> {
        let raw = fs::read_to_string(path)?;
        let h: Self = serde_json::from_str(&raw)?;
        if h.name.is_empty() {
            return Err(Error::msg("harness name required"));
        }
        Ok(h)
    }

    pub fn builtin(name: &str) -> Result<Self> {
        match name {
            "echo" => Ok(Self {
                name: "echo".into(),
                description: "smoke harness".into(),
                image: "alpine".into(),
                prefer: vec![
                    BackendId::Krun,
                ],
                compatible: vec![
                    BackendId::Krun,
                ],
                entrypoint: vec!["echo".into()],
                ..Default::default()
            }),
            "python" => Ok(Self {
                name: "python".into(),
                description: "long-lived python worker shape".into(),
                image: "python:3.12-alpine".into(),
                prefer: vec![
                    BackendId::Krun,
                ],
                compatible: vec![
                    BackendId::Krun,
                ],
                block_private: true,
                resources: Resources {
                    cpus: 2.0,
                    memory_mib: 2048,
                    ..Default::default()
                },
                env: BTreeMap::from([("IS_SANDBOX".into(), "1".into())]),
                ..Default::default()
            }),
            "coding-agent" => Ok(Self {
                name: "coding-agent".into(),
                description: "coding agent guest (YOLO inside krun vm)".into(),
                image: "node:22-bookworm-slim".into(),
                prefer: vec![
                    BackendId::Krun,
                ],
                compatible: vec![
                    BackendId::Krun,
                ],
                network: true,
                block_private: true,
                resources: Resources {
                    cpus: 2.0,
                    memory_mib: 4096,
                    ..Default::default()
                },
                env: BTreeMap::from([("IS_SANDBOX".into(), "1".into())]),
                ..Default::default()
            }),
            other => Err(Error::msg(format!("unknown builtin harness `{other}`"))),
        }
    }

    pub fn to_spec(&self, work_dir: impl Into<String>) -> Spec {
        use crate::access::{Access, FilesystemMode, NetworkMode};
        Spec {
            harness_name: self.name.clone(),
            image: self.image.clone(),
            work_dir: work_dir.into(),
            env: self.env.clone(),
            resources: self.resources.clone(),
            prefer: self.prefer.clone(),
            compatible: self.compatible.clone(),
            access: Access::Workspace,
            filesystem: if self.read_only_workspace {
                FilesystemMode::Inspect
            } else {
                FilesystemMode::WorkspaceWrite
            },
            network: if self.network {
                NetworkMode::Full
            } else {
                NetworkMode::None
            },
            process_tree: true,
            degradation: crate::access::DegradationMode::FailClosed,
            policy: Policy {
                network: crate::backend::NetworkPolicy {
                    enabled: self.network,
                    block_private: self.block_private,
                    ..Default::default()
                },
                allow_host_backend: self.allow_host,
                ..Default::default()
            },
            ..Default::default()
        }
    }
}

impl Default for Harness {
    fn default() -> Self {
        Self {
            name: String::new(),
            description: String::new(),
            image: String::new(),
            prefer: Vec::new(),
            compatible: Vec::new(),
            network: false,
            block_private: false,
            read_only_workspace: false,
            allow_host: false,
            env: BTreeMap::new(),
            resources: Resources::default(),
            entrypoint: Vec::new(),
        }
    }
}
