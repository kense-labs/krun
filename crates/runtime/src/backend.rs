use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::access::{Access, DegradationMode, FilesystemMode, NetworkMode};
use crate::error::Result;
use crate::launch::{Launch, RunOptions};
use crate::outcome::Completion;

/// Identifies a pluggable execution backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackendId {
    /// Strong isolation via native libkrun microVM guest.
    Krun,
}

impl BackendId {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Krun => "krun",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "krun" | "libkrun" | "kvm" | "microvm" => Some(Self::Krun),
            _ => None,
        }
    }
}

impl fmt::Display for BackendId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Coarse isolation ranking (higher is stronger).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum Strength {
    #[default]
    None = 0,
    Wasm = 1,
    Os = 2,
    Vm = 4,
}

#[derive(Debug, Clone, Default)]
pub struct Capability {
    pub available: bool,
    pub strength: Strength,
    pub notes: Vec<String>,
    pub missing: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Mount {
    pub host: String,
    pub guest: String,
    #[serde(default)]
    pub read_only: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Resources {
    #[serde(default)]
    pub cpus: f64,
    #[serde(default)]
    pub memory_mib: u32,
    #[serde(default)]
    pub disk_mib: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NetworkPolicy {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub block_private: bool,
    #[serde(default)]
    pub allow_cidrs: Vec<String>,
    #[serde(default)]
    pub allow_hosts: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FsPolicy {
    #[serde(default)]
    pub writable_roots: Vec<String>,
    #[serde(default)]
    pub readable_roots: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Policy {
    #[serde(default)]
    pub network: NetworkPolicy,
    #[serde(default)]
    pub fs: FsPolicy,
    #[serde(default)]
    pub allow_host_backend: bool,
}

#[derive(Debug, Clone, Default)]
pub struct Spec {
    pub harness_name: String,
    pub image: String,
    pub work_dir: String,
    pub mounts: Vec<Mount>,
    pub env: BTreeMap<String, String>,
    pub resources: Resources,
    pub policy: Policy,
    pub prefer: Vec<BackendId>,
    pub compatible: Vec<BackendId>,
    pub access: Access,
    pub filesystem: FilesystemMode,
    pub network: NetworkMode,
    pub process_tree: bool,
    pub degradation: DegradationMode,
}

#[derive(Debug, Clone)]
pub struct ExecRequest {
    pub argv: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub work_dir: Option<String>,
    pub timeout: Option<Duration>,
}

#[derive(Debug, Clone)]
pub struct ExecResult {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub duration: Duration,
    pub backend: BackendId,
}

/// Live execution context on one backend (long-lived sessions / worker pools).
pub trait Session: Send {
    fn backend(&self) -> BackendId;
    fn exec(&mut self, req: ExecRequest) -> Result<ExecResult>;
    fn shutdown(self: Box<Self>) -> Result<()>;
}

/// Pluggable execution plane backend.
pub trait Backend: Send + Sync {
    fn id(&self) -> BackendId;
    fn available(&self) -> Result<Capability>;
    fn open(&self, spec: Spec) -> Result<Box<dyn Session>>;

    /// One-shot harness command (preferred API for host process-adapter parity).
    fn execute(&self, launch: Launch, options: RunOptions) -> Result<Completion>;
}

/// Legacy constant; runtime selection uses OS-aware `host_default_order` instead.
/// Kept for harness JSON that still lists prefer arrays.
pub const DEFAULT_PREFER: &[BackendId] = &[BackendId::Krun];
