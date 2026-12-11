//! Shared `krun-vm` driver CLI helpers for ACP sessions and tool `Backend::open`.
//!
//! Lifecycle: `machine create` → `start` → `exec` → `stop`/`delete`.
//! Image pin rules stay in [`crate::vm_image`].

use std::path::{Path, PathBuf};
use std::process::Command;

use crate::error::{Error, Result};
use crate::vm_image::require_pinned_vm_image;

/// Host→guest volume for `machine create -v`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VolumeMount {
    pub host: PathBuf,
    pub guest: String,
    pub read_only: bool,
}

impl VolumeMount {
    #[must_use]
    pub fn flag(&self) -> String {
        let mode = if self.read_only { "ro" } else { "rw" };
        format!("{}:{}:{mode}", self.host.display(), self.guest)
    }
}

/// Arguments for `krun-vm machine create`.
#[derive(Debug, Clone)]
pub struct MachineCreate {
    pub name: String,
    pub image: String,
    pub volumes: Vec<VolumeMount>,
    pub network: bool,
    pub block_private: bool,
    pub host_tools_endpoint: Option<PathBuf>,
}

/// Resolve a pinned image: non-empty `requested` wins; else `KRUN_VM_IMAGE`.
pub fn resolve_image(requested: &str) -> Result<String> {
    require_pinned_vm_image(requested)
}

/// Pure argv for `machine create` (testable without a driver binary).
#[must_use]
pub fn create_argv(req: &MachineCreate) -> Vec<String> {
    let mut args = vec![
        "machine".into(),
        "create".into(),
        "--name".into(),
        req.name.clone(),
        "--image".into(),
        req.image.clone(),
    ];
    for vol in &req.volumes {
        args.push("-v".into());
        args.push(vol.flag());
    }
    if req.network {
        args.push("--net".into());
        if req.block_private {
            args.push("--block-private".into());
        }
    }
    if let Some(endpoint) = &req.host_tools_endpoint {
        args.extend([
            "--host-tools-endpoint".into(),
            endpoint.to_string_lossy().into_owned(),
        ]);
    }
    args
}

fn with_resource_env(mut cmd: Command) -> Command {
    let desired = crate::vm_resources::data_dir_from_env()
        .map(|d| crate::vm_resources::load_desired_from_data_dir(&d))
        .unwrap_or_else(|| {
            crate::vm_resources::compute_defaults(&crate::vm_resources::probe_host())
        });
    crate::vm_resources::apply_resources_to_command(&mut cmd, &desired);
    cmd
}

/// `krun-vm machine create …`
pub fn machine_create(bin: &Path, req: &MachineCreate) -> Result<()> {
    let args = create_argv(req);
    let out = with_resource_env(Command::new(bin))
        .args(&args)
        .output()
        .map_err(|e| Error::fail_closed(format!("krun-vm create: {e}")))?;
    if !out.status.success() {
        return Err(Error::fail_closed(format!(
            "krun-vm create failed: {}",
            String::from_utf8_lossy(&out.stderr)
        )));
    }
    Ok(())
}

/// `krun-vm machine start --name …`
pub fn machine_start(bin: &Path, name: &str) -> Result<()> {
    let out = with_resource_env(Command::new(bin))
        .args(["machine", "start", "--name", name])
        .output()
        .map_err(|e| Error::fail_closed(format!("krun-vm start: {e}")))?;
    if !out.status.success() {
        return Err(Error::fail_closed(format!(
            "krun-vm start failed: {}",
            String::from_utf8_lossy(&out.stderr)
        )));
    }
    Ok(())
}

/// `krun-vm machine stop --name …` (best-effort errors still FailClosed on hard fail).
pub fn machine_stop(bin: &Path, name: &str) -> Result<()> {
    let out = Command::new(bin)
        .args(["machine", "stop", "--name", name])
        .output()
        .map_err(|e| Error::fail_closed(format!("krun-vm stop: {e}")))?;
    if !out.status.success() {
        return Err(Error::fail_closed(format!(
            "krun-vm stop failed: {}",
            String::from_utf8_lossy(&out.stderr)
        )));
    }
    Ok(())
}

/// `krun-vm machine delete --name … --force` (disk reclaim; process must already be stopped).
pub fn machine_delete(bin: &Path, name: &str) -> Result<()> {
    let deleted = Command::new(bin)
        .args(["machine", "delete", "--name", name, "--force"])
        .output()
        .map_err(|_| Error::fail_closed("VM deletion could not be confirmed"))?;
    if !deleted.status.success() {
        return Err(Error::fail_closed("VM deletion could not be confirmed"));
    }
    Ok(())
}

/// Best-effort `stop`, then require confirmed `delete --force`.
pub fn machine_stop_delete(bin: &Path, name: &str) -> Result<()> {
    let _ = Command::new(bin)
        .args(["machine", "stop", "--name", name])
        .output();
    machine_delete(bin, name)
}

/// Build `machine exec -i` for ACP stdio (does not spawn).
#[must_use]
pub fn machine_exec_interactive(bin: &Path, name: &str, guest_argv: &[String]) -> Command {
    let mut cmd = Command::new(bin);
    cmd.args(["machine", "exec", "--name", name, "-i", "--"]);
    cmd.args(guest_argv);
    cmd
}

fn share_driver_error(action: &str, out: &std::process::Output) -> Error {
    let stderr = String::from_utf8_lossy(&out.stderr);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let detail = stderr.trim();
    let detail = if detail.is_empty() {
        stdout.trim()
    } else {
        detail
    };
    // Normalize driver wording so control clients can match stably.
    let detail = if detail.contains("unknown machine") {
        detail
    } else if detail.contains("No such file") || detail.starts_with("load ") {
        "unknown machine (check KRUN_VM_STATE_DIR matches create)"
    } else {
        detail
    };
    Error::fail_closed(format!("guest_shares/{action} failed: {detail}"))
}

/// Product-facing DTO: `share_id` + guest path only (no absolute host_path).
fn share_product_dto(raw: serde_json::Value) -> Result<serde_json::Value> {
    let share_id = raw
        .get("share_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| Error::fail_closed("share response missing share_id"))?;
    let guest = raw
        .get("guest")
        .and_then(|v| v.as_str())
        .ok_or_else(|| Error::fail_closed("share response missing guest"))?;
    let mut out = serde_json::json!({
        "share_id": share_id,
        "guest": guest,
    });
    if let Some(removed) = raw.get("removed") {
        out["removed"] = removed.clone();
    }
    if let Some(reclaimed) = raw.get("reclaimed") {
        out["reclaimed"] = reclaimed.clone();
    }
    Ok(out)
}

/// `krun-vm machine share add` — tree-internal only (no host_path product API).
pub fn machine_share_add(bin: &Path, name: &str, share_id: &str) -> Result<serde_json::Value> {
    let out = Command::new(bin)
        .args([
            "machine",
            "share",
            "add",
            "--name",
            name,
            "--share-id",
            share_id,
        ])
        .output()
        .map_err(|e| Error::fail_closed(format!("krun-vm share add: {e}")))?;
    if !out.status.success() {
        return Err(share_driver_error("add", &out));
    }
    let raw: serde_json::Value = serde_json::from_slice(&out.stdout)
        .map_err(|e| Error::fail_closed(format!("share add json: {e}")))?;
    share_product_dto(raw)
}

/// `krun-vm machine share remove`.
pub fn machine_share_remove(bin: &Path, name: &str, share_id: &str) -> Result<serde_json::Value> {
    let out = Command::new(bin)
        .args([
            "machine",
            "share",
            "remove",
            "--name",
            name,
            "--share-id",
            share_id,
        ])
        .output()
        .map_err(|e| Error::fail_closed(format!("krun-vm share remove: {e}")))?;
    if !out.status.success() {
        return Err(share_driver_error("remove", &out));
    }
    let raw: serde_json::Value = serde_json::from_slice(&out.stdout)
        .map_err(|e| Error::fail_closed(format!("share remove json: {e}")))?;
    share_product_dto(raw)
}

/// `krun-vm machine share list` — product DTO strips host paths.
pub fn machine_share_list(bin: &Path, name: &str) -> Result<serde_json::Value> {
    let out = Command::new(bin)
        .args(["machine", "share", "list", "--name", name])
        .output()
        .map_err(|e| Error::fail_closed(format!("krun-vm share list: {e}")))?;
    if !out.status.success() {
        return Err(share_driver_error("list", &out));
    }
    let raw: serde_json::Value = serde_json::from_slice(&out.stdout)
        .map_err(|e| Error::fail_closed(format!("share list json: {e}")))?;
    let items = raw
        .as_array()
        .ok_or_else(|| Error::fail_closed("share list must be a JSON array"))?;
    let mut shares = Vec::with_capacity(items.len());
    for item in items {
        shares.push(share_product_dto(item.clone())?);
    }
    Ok(serde_json::Value::Array(shares))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::TEST_ENV_LOCK;

    #[cfg(unix)]
    #[test]
    fn machine_delete_failure_is_not_reported_as_cleanup_success() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("krun-delete-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for code in [0, 9] {
            let bin = dir.join(format!("driver-{code}"));
            std::fs::write(&bin, format!(
                "#!/bin/sh\nprintf '%s\\n' \"$2\" >> \"$0.calls\"\ncase \"$2\" in stop) exit 1;; delete) exit {code};; esac\n"
            )).unwrap();
            std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o700)).unwrap();
            assert_eq!(machine_stop_delete(&bin, "fixture").is_ok(), code == 0);
            assert_eq!(
                std::fs::read_to_string(format!("{}.calls", bin.display())).unwrap(),
                "stop\ndelete\n"
            );
        }
        assert!(machine_stop_delete(&dir.join("missing"), "fixture").is_err());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn create_argv_includes_image_and_mounts() {
        let req = MachineCreate {
            name: "krun-t".into(),
            image: "sha256:abc".into(),
            volumes: vec![
                VolumeMount {
                    host: PathBuf::from("/tmp/pkg"),
                    guest: "/workspace".into(),
                    read_only: true,
                },
                VolumeMount {
                    host: PathBuf::from("/tmp/ws"),
                    guest: "/task".into(),
                    read_only: false,
                },
            ],
            network: true,
            block_private: true,
            host_tools_endpoint: None,
        };
        let args = create_argv(&req);
        assert!(args.windows(2).any(|w| w == ["--image", "sha256:abc"]));
        assert!(args.iter().any(|a| a == "/tmp/pkg:/workspace:ro"));
        assert!(args.iter().any(|a| a == "/tmp/ws:/task:rw"));
        assert!(args.iter().any(|a| a == "--net"));
        assert!(args.iter().any(|a| a == "--block-private"));
    }

    #[test]
    fn resolve_image_requested_overrides_env() {
        let _guard = TEST_ENV_LOCK.lock().unwrap();
        unsafe {
            std::env::set_var("KRUN_VM_IMAGE", "sha256:from-env");
        }
        let got = resolve_image("sha256:explicit").unwrap();
        assert_eq!(got, "sha256:explicit");
        unsafe {
            std::env::remove_var("KRUN_VM_IMAGE");
        }
    }

    #[test]
    fn resolve_image_empty_without_env_fails() {
        let _guard = TEST_ENV_LOCK.lock().unwrap();
        unsafe {
            std::env::remove_var("KRUN_VM_IMAGE");
            std::env::remove_var("KRUN_ALLOW_FLOATING_VM_IMAGE");
        }
        let err = resolve_image("").unwrap_err();
        assert!(err.to_string().contains("image required"), "{err}");
    }
}
