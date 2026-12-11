//! Harness execution engine — select backend, honor degradation, run, cleanup.

use crate::access::{Access, DegradationMode};
use crate::backend::{DEFAULT_PREFER, NetworkPolicy, Policy, Spec};
use crate::error::Result;
use crate::launch::{Launch, RunOptions};
use crate::outcome::Completion;
use crate::runtime::{Manager, select_backend};

/// High-level API for host Core: approved Launch → Completion.
pub struct Engine {
    manager: Manager,
}

impl Engine {
    pub fn new(manager: Manager) -> Self {
        Self { manager }
    }

    pub fn manager(&self) -> &Manager {
        &self.manager
    }

    /// Run a one-shot harness command through the selected backend.
    pub fn run(&self, launch: Launch, options: RunOptions) -> Result<Completion> {
        launch.validate()?;
        let _cwd = launch.resolve_cwd()?;
        let spec = launch_to_spec(&launch);
        let selected = select_backend(self.manager.backends(), &spec);
        let (backend, _cap) = selected?;
        backend.execute(launch, options)
    }
}

fn network_policy(launch: &Launch) -> NetworkPolicy {
    match &launch.network {
        crate::access::NetworkMode::None => NetworkPolicy {
            enabled: false,
            block_private: true,
            ..Default::default()
        },
        crate::access::NetworkMode::Full => NetworkPolicy {
            enabled: true,
            block_private: true,
            ..Default::default()
        },
        crate::access::NetworkMode::Mediated { allow } => NetworkPolicy {
            enabled: true,
            block_private: true,
            allow_hosts: allow.iter().map(|g| g.host.clone()).collect(),
            ..Default::default()
        },
    }
}

fn launch_to_spec(launch: &Launch) -> Spec {
    let prefer = if let Some(id) = launch.preferred_backend {
        vec![id]
    } else {
        DEFAULT_PREFER.to_vec()
    };
    Spec {
        harness_name: "launch".into(),
        image: launch.image.clone().unwrap_or_default(),
        work_dir: launch.workspace_root.to_string_lossy().into_owned(),
        resources: launch.resources.clone(),
        prefer,
        compatible: Vec::new(),
        policy: Policy {
            network: network_policy(launch),
            allow_host_backend: launch.access == Access::Unrestricted
                || matches!(
                    launch.degradation,
                    DegradationMode::ProcessHost | DegradationMode::UnrestrictedHost
                ),
            ..Default::default()
        },
        access: launch.access,
        filesystem: launch.filesystem,
        network: launch.network.clone(),
        process_tree: launch.process_tree,
        degradation: launch.degradation,
        ..Default::default()
    }
}
