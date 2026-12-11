//! Launch request — host command-run request shape for the execution plane.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::access::{Access, DegradationMode, FilesystemMode, NetworkMode};
use crate::backend::{BackendId, Resources};
use crate::error::{Error, Result};
use crate::path_harden::{ensure_under_workspace, harden_workspace_root};

/// One approved harness command.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Launch {
    pub argv: Vec<String>,
    pub cwd: PathBuf,
    pub env: BTreeMap<String, String>,
    pub access: Access,
    pub filesystem: FilesystemMode,
    pub network: NetworkMode,
    pub degradation: DegradationMode,
    /// Prefer process-tree kill (Job / PGID) when the backend supports it.
    pub process_tree: bool,
    pub timeout: Duration,
    pub preferred_backend: Option<BackendId>,
    /// Absolute workspace root; hardened before run.
    pub workspace_root: PathBuf,
    pub image: Option<String>,
    pub resources: Resources,
}

impl Launch {
    pub fn validate(&self) -> Result<()> {
        if self.argv.is_empty() {
            return Err(Error::msg("argv empty"));
        }
        if self.argv[0].is_empty() {
            return Err(Error::msg("argv[0] empty"));
        }
        if self.timeout.is_zero() {
            return Err(Error::msg("timeout must be > 0"));
        }
        let root = harden_workspace_root(&self.workspace_root)?;
        ensure_under_workspace(&root, &self.cwd)?;
        if let NetworkMode::Mediated { allow } = &self.network {
            if allow.is_empty() {
                return Err(Error::msg("mediated network requires at least one grant"));
            }
            for g in allow {
                if g.host.is_empty() || g.host.contains(['/', '\\', ' ', '*', '?']) {
                    return Err(Error::msg(format!("invalid mediated host: {:?}", g.host)));
                }
            }
        }
        Ok(())
    }

    /// Resolve and harden cwd under workspace_root.
    pub fn resolve_cwd(&self) -> Result<PathBuf> {
        let root = harden_workspace_root(&self.workspace_root)?;
        ensure_under_workspace(&root, &self.cwd)
    }
}

/// Capture / cancellation knobs for one Engine::run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunOptions {
    pub max_output_bytes: usize,
    pub cancel_requested: bool,
}

impl Default for RunOptions {
    fn default() -> Self {
        Self {
            max_output_bytes: 256 * 1024,
            cancel_requested: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct LaunchBuilder {
    argv: Vec<String>,
    cwd: Option<PathBuf>,
    env: BTreeMap<String, String>,
    access: Access,
    filesystem: FilesystemMode,
    network: NetworkMode,
    degradation: DegradationMode,
    process_tree: bool,
    timeout: Duration,
    preferred_backend: Option<BackendId>,
    workspace_root: Option<PathBuf>,
    image: Option<String>,
    resources: Resources,
}

impl LaunchBuilder {
    pub fn new(argv: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self {
            argv: argv.into_iter().map(Into::into).collect(),
            cwd: None,
            env: BTreeMap::new(),
            access: Access::Workspace,
            filesystem: FilesystemMode::Inspect,
            network: NetworkMode::None,
            degradation: DegradationMode::FailClosed,
            process_tree: true,
            timeout: Duration::from_secs(120),
            preferred_backend: None,
            workspace_root: None,
            image: None,
            resources: Resources::default(),
        }
    }

    pub fn cwd(mut self, cwd: impl Into<PathBuf>) -> Self {
        self.cwd = Some(cwd.into());
        self
    }

    pub fn workspace_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.workspace_root = Some(root.into());
        self
    }

    pub fn env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.env.insert(key.into(), value.into());
        self
    }

    pub fn access(mut self, access: Access) -> Self {
        self.access = access;
        self
    }

    pub fn filesystem(mut self, mode: FilesystemMode) -> Self {
        self.filesystem = mode;
        self
    }

    pub fn network(mut self, mode: NetworkMode) -> Self {
        self.network = mode;
        self
    }

    pub fn degradation(mut self, mode: DegradationMode) -> Self {
        self.degradation = mode;
        self
    }

    pub fn process_tree(mut self, on: bool) -> Self {
        self.process_tree = on;
        self
    }

    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn preferred_backend(mut self, id: BackendId) -> Self {
        self.preferred_backend = Some(id);
        self
    }

    pub fn image(mut self, image: impl Into<String>) -> Self {
        self.image = Some(image.into());
        self
    }

    pub fn resources(mut self, resources: Resources) -> Self {
        self.resources = resources;
        self
    }

    pub fn build(self) -> Result<Launch> {
        let cwd = self
            .cwd
            .clone()
            .or_else(|| std::env::current_dir().ok())
            .ok_or_else(|| Error::msg("cwd missing"))?;
        let workspace_root = self.workspace_root.unwrap_or_else(|| cwd.clone());
        let launch = Launch {
            argv: self.argv,
            cwd,
            env: self.env,
            access: self.access,
            filesystem: self.filesystem,
            network: self.network,
            degradation: self.degradation,
            process_tree: self.process_tree,
            timeout: self.timeout,
            preferred_backend: self.preferred_backend,
            workspace_root,
            image: self.image,
            resources: self.resources,
        };
        launch.validate()?;
        Ok(launch)
    }
}

/// Convenience: cwd defaults to workspace root path.
pub fn launch_in_workspace(
    workspace: impl AsRef<Path>,
    argv: impl IntoIterator<Item = impl Into<String>>,
) -> Result<Launch> {
    let root = workspace.as_ref().to_path_buf();
    LaunchBuilder::new(argv)
        .workspace_root(root.clone())
        .cwd(root)
        .build()
}
