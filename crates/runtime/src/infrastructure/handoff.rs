//! Handoff coordinator: seal/open collaboration (architecture §13). Ledger stays in Core.

use std::collections::HashMap;
use std::sync::Mutex;

use crate::domain::{
    HandoffAbortCmd, HandoffCommitCmd, HandoffPrepareCmd, HandoffReceipt, HarnessRef,
    TaskPhaseKind, WorkspaceBind,
};
use crate::error::{Error, Result};

#[derive(Debug, Clone)]
pub struct ActiveSnapshot {
    pub generation: u64,
    pub harness: HarnessRef,
    pub backend: String,
    pub stream_handle: String,
}

#[derive(Debug, Clone)]
struct InFlight {
    request_id: String,
    from: HarnessRef,
    to: HarnessRef,
    reason: String,
    workspace_bind: WorkspaceBind,
    from_generation: u64,
    /// Opaque passthrough (H10); not interpreted.
    conversation: serde_json::Value,
    resume: serde_json::Value,
    tools_admitted: Option<Vec<String>>,
    host_capabilities: Option<crate::domain::HostCapabilities>,
    phase: TaskPhaseKind,
    /// After seal: old writable is gone.
    sealed: bool,
}

/// Per-task handoff lock + phase (H1). Does not own child processes.
pub struct HandoffCoordinator {
    by_task: Mutex<HashMap<String, InFlight>>,
}

impl HandoffCoordinator {
    #[must_use]
    pub fn new() -> Self {
        Self {
            by_task: Mutex::new(HashMap::new()),
        }
    }

    pub fn prepare(
        &self,
        cmd: HandoffPrepareCmd,
        active: &ActiveSnapshot,
    ) -> Result<HandoffReceipt> {
        if cmd.task_id.is_empty() || cmd.request_id.is_empty() {
            return Err(Error::control(
                crate::domain::ControlErrorCode::FailClosed,
                "task_id and request_id required",
            ));
        }
        if active.generation == 0 {
            return Err(Error::control(
                crate::domain::ControlErrorCode::HandoffConflict,
                "no active generation to seal",
            ));
        }
        if active.harness.pin != cmd.from.pin || active.harness.id != cmd.from.id {
            return Err(Error::control(
                crate::domain::ControlErrorCode::HandoffConflict,
                "from HarnessRef does not match active session",
            ));
        }
        if let Err(detail) = cmd.workspace_bind.validate_for_handoff() {
            return Err(Error::control(
                crate::domain::ControlErrorCode::HandoffFailed,
                detail,
            ));
        }

        let mut map = self.by_task.lock().expect("handoff lock");
        if let Some(existing) = map.get(&cmd.task_id) {
            if existing.request_id == cmd.request_id {
                return Ok(receipt_from(existing, &cmd.task_id, None, None));
            }
            return Err(Error::control(
                crate::domain::ControlErrorCode::HandoffConflict,
                format!("task `{}` already in {:?}", cmd.task_id, existing.phase),
            ));
        }

        let flight = InFlight {
            request_id: cmd.request_id.clone(),
            from: cmd.from.clone(),
            to: cmd.to.clone(),
            reason: cmd.reason.clone(),
            workspace_bind: cmd.workspace_bind.clone(),
            from_generation: active.generation,
            conversation: cmd.conversation,
            resume: cmd.resume,
            tools_admitted: cmd.tools_admitted.clone(),
            host_capabilities: cmd.host_capabilities.clone(),
            phase: TaskPhaseKind::Sealing,
            sealed: false,
        };
        let receipt = receipt_from(&flight, &cmd.task_id, None, None);
        map.insert(cmd.task_id, flight);
        Ok(receipt)
    }

    /// Mark seal completed (write-end closed + process reaped). H2 gate before open.
    pub fn mark_sealed(&self, task_id: &str, request_id: &str) -> Result<()> {
        let mut map = self.by_task.lock().expect("handoff lock");
        let Some(flight) = map.get_mut(task_id) else {
            return Err(Error::control(
                crate::domain::ControlErrorCode::HandoffConflict,
                "no handoff in progress",
            ));
        };
        if flight.request_id != request_id {
            return Err(Error::control(
                crate::domain::ControlErrorCode::HandoffConflict,
                "request_id mismatch",
            ));
        }
        if flight.phase != TaskPhaseKind::Sealing && flight.phase != TaskPhaseKind::Opening {
            return Err(Error::control(
                crate::domain::ControlErrorCode::HandoffFailed,
                format!("cannot seal in phase {:?}", flight.phase),
            ));
        }
        flight.sealed = true;
        flight.phase = TaskPhaseKind::Opening;
        Ok(())
    }

    pub fn take_for_commit(&self, cmd: &HandoffCommitCmd) -> Result<InFlightView> {
        let map = self.by_task.lock().expect("handoff lock");
        let Some(flight) = map.get(&cmd.task_id) else {
            return Err(Error::control(
                crate::domain::ControlErrorCode::HandoffConflict,
                "no handoff in progress",
            ));
        };
        if flight.request_id != cmd.request_id {
            return Err(Error::control(
                crate::domain::ControlErrorCode::HandoffConflict,
                "request_id mismatch",
            ));
        }
        Ok(InFlightView {
            to: flight.to.clone(),
            from: flight.from.clone(),
            reason: flight.reason.clone(),
            workspace_bind: flight.workspace_bind.clone(),
            from_generation: flight.from_generation,
            sealed: flight.sealed,
            phase: flight.phase,
            conversation: flight.conversation.clone(),
            resume: flight.resume.clone(),
            tools_admitted: flight.tools_admitted.clone(),
            host_capabilities: flight.host_capabilities.clone(),
        })
    }

    pub fn finish_commit(
        &self,
        task_id: &str,
        request_id: &str,
        to_generation: u64,
    ) -> Result<HandoffReceipt> {
        let mut map = self.by_task.lock().expect("handoff lock");
        let Some(flight) = map.remove(task_id) else {
            return Err(Error::control(
                crate::domain::ControlErrorCode::HandoffConflict,
                "no handoff in progress",
            ));
        };
        if flight.request_id != request_id {
            map.insert(task_id.to_owned(), flight);
            return Err(Error::control(
                crate::domain::ControlErrorCode::HandoffConflict,
                "request_id mismatch",
            ));
        }
        // H2: never finish while old writable may still be open.
        if !flight.sealed {
            map.insert(task_id.to_owned(), flight);
            return Err(Error::control(
                crate::domain::ControlErrorCode::HandoffFailed,
                "cannot finish_commit before seal (H2)",
            ));
        }
        Ok(HandoffReceipt {
            task_id: task_id.into(),
            request_id: request_id.into(),
            from: flight.from,
            to: flight.to,
            reason: flight.reason,
            workspace_bind: flight.workspace_bind,
            from_generation: flight.from_generation,
            to_generation: Some(to_generation),
            phase: TaskPhaseKind::Active,
            h9: None,
        })
    }

    /// H9: restore Active if not sealed; else Idle. Never opens a third peer.
    pub fn abort(&self, cmd: HandoffAbortCmd, old_still_alive: bool) -> Result<HandoffReceipt> {
        let mut map = self.by_task.lock().expect("handoff lock");
        let Some(flight) = map.remove(&cmd.task_id) else {
            return Err(Error::control(
                crate::domain::ControlErrorCode::HandoffConflict,
                "no handoff in progress",
            ));
        };
        if flight.request_id != cmd.request_id {
            map.insert(cmd.task_id.clone(), flight);
            return Err(Error::control(
                crate::domain::ControlErrorCode::HandoffConflict,
                "request_id mismatch",
            ));
        }
        let (phase, h9) = if !flight.sealed && old_still_alive {
            (TaskPhaseKind::Active, Some("active".into()))
        } else {
            (TaskPhaseKind::Idle, Some("idle".into()))
        };
        Ok(HandoffReceipt {
            task_id: cmd.task_id,
            request_id: cmd.request_id,
            from: flight.from,
            to: flight.to,
            reason: flight.reason,
            workspace_bind: flight.workspace_bind,
            from_generation: flight.from_generation,
            to_generation: None,
            phase,
            h9,
        })
    }

    pub fn snapshot(&self) -> Vec<(String, HandoffReceipt)> {
        let map = self.by_task.lock().expect("handoff lock");
        map.iter()
            .map(|(tid, f)| (tid.clone(), receipt_from(f, tid, None, None)))
            .collect()
    }

    pub fn is_locked(&self, task_id: &str) -> bool {
        self.by_task
            .lock()
            .expect("handoff lock")
            .contains_key(task_id)
    }

    /// Whether `activate` may open(to) while the task is still in the handoff map.
    ///
    /// `handoff_commit` seals the old generation then calls `activate` with
    /// `request_id = "{handoff_request_id}:to"`. The flight must remain mapped
    /// until `finish_commit` / abort (H2), so the normal lock would otherwise
    /// deadlock commit. Only that sealed Opening open(to) is allowed through.
    pub fn allows_commit_open_to(&self, task_id: &str, activate_request_id: &str) -> bool {
        let map = self.by_task.lock().expect("handoff lock");
        let Some(flight) = map.get(task_id) else {
            return false;
        };
        if !flight.sealed || flight.phase != TaskPhaseKind::Opening {
            return false;
        }
        let expected = format!("{}:to", flight.request_id);
        activate_request_id == expected
    }
}

impl Default for HandoffCoordinator {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone)]
pub struct InFlightView {
    pub to: HarnessRef,
    pub from: HarnessRef,
    pub reason: String,
    pub workspace_bind: WorkspaceBind,
    pub tools_admitted: Option<Vec<String>>,
    pub host_capabilities: Option<crate::domain::HostCapabilities>,
    pub from_generation: u64,
    pub sealed: bool,
    pub phase: TaskPhaseKind,
    pub conversation: serde_json::Value,
    pub resume: serde_json::Value,
}

fn receipt_from(
    flight: &InFlight,
    task_id: &str,
    to_generation: Option<u64>,
    h9: Option<String>,
) -> HandoffReceipt {
    HandoffReceipt {
        task_id: task_id.into(),
        request_id: flight.request_id.clone(),
        from: flight.from.clone(),
        to: flight.to.clone(),
        reason: flight.reason.clone(),
        workspace_bind: flight.workspace_bind.clone(),
        from_generation: flight.from_generation,
        to_generation,
        phase: flight.phase,
        h9,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{HarnessSource, WorkspaceBindMode};

    fn href(id: &str, pin: &str) -> HarnessRef {
        HarnessRef {
            id: id.into(),
            version: Some("0.1.0".into()),
            source: HarnessSource::LocalZip,
            pin: pin.into(),
        }
    }

    fn local_bind() -> WorkspaceBind {
        let dir = std::env::temp_dir().join(format!("krun-handoff-ws-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        WorkspaceBind {
            mode: WorkspaceBindMode::LocalMount,
            path: Some(dir.to_string_lossy().into_owned()),
        }
    }

    #[test]
    fn prepare_commit_happy_path_phases() {
        let c = HandoffCoordinator::new();
        let from = href("a", "sha256:aa");
        let to = href("b", "sha256:bb");
        let active = ActiveSnapshot {
            generation: 3,
            harness: from.clone(),
            backend: "os_sandbox".into(),
            stream_handle: "/tmp/x".into(),
        };
        let prep = c
            .prepare(
                HandoffPrepareCmd {
                    task_id: "t1".into(),
                    request_id: "r1".into(),
                    from,
                    to,
                    reason: "upgrade".into(),
                    workspace_bind: local_bind(),
                    conversation: serde_json::Value::Null,
                    resume: serde_json::Value::Null,
                    tools_admitted: None,
                    host_capabilities: None,
                },
                &active,
            )
            .unwrap();
        assert_eq!(prep.phase, TaskPhaseKind::Sealing);
        c.mark_sealed("t1", "r1").unwrap();
        let view = c
            .take_for_commit(&HandoffCommitCmd {
                task_id: "t1".into(),
                request_id: "r1".into(),
            })
            .unwrap();
        assert!(view.sealed);
        let done = c.finish_commit("t1", "r1", 4).unwrap();
        assert_eq!(done.phase, TaskPhaseKind::Active);
        assert_eq!(done.to_generation, Some(4));
    }

    #[test]
    fn finish_commit_rejects_unsealed() {
        let c = HandoffCoordinator::new();
        let from = href("a", "sha256:aa");
        let active = ActiveSnapshot {
            generation: 1,
            harness: from.clone(),
            backend: "os_sandbox".into(),
            stream_handle: "/tmp/x".into(),
        };
        c.prepare(
            HandoffPrepareCmd {
                task_id: "t1".into(),
                request_id: "r1".into(),
                from,
                to: href("b", "sha256:bb"),
                reason: "x".into(),
                workspace_bind: local_bind(),
                conversation: serde_json::Value::Null,
                resume: serde_json::Value::Null,
                tools_admitted: None,
                host_capabilities: None,
            },
            &active,
        )
        .unwrap();
        let err = c.finish_commit("t1", "r1", 2).unwrap_err();
        assert_eq!(
            err.control_code(),
            Some(crate::domain::ControlErrorCode::HandoffFailed)
        );
    }

    #[test]
    fn local_mount_without_path_fails() {
        let c = HandoffCoordinator::new();
        let from = href("a", "sha256:aa");
        let active = ActiveSnapshot {
            generation: 1,
            harness: from.clone(),
            backend: "os_sandbox".into(),
            stream_handle: "/tmp/x".into(),
        };
        let err = c
            .prepare(
                HandoffPrepareCmd {
                    task_id: "t1".into(),
                    request_id: "r1".into(),
                    from,
                    to: href("b", "sha256:bb"),
                    reason: "x".into(),
                    workspace_bind: WorkspaceBind {
                        mode: WorkspaceBindMode::LocalMount,
                        path: None,
                    },
                    conversation: serde_json::Value::Null,
                    resume: serde_json::Value::Null,
                    tools_admitted: None,
                    host_capabilities: None,
                },
                &active,
            )
            .unwrap_err();
        assert_eq!(
            err.control_code(),
            Some(crate::domain::ControlErrorCode::HandoffFailed)
        );
    }

    #[test]
    fn abort_h9_restores_active_when_not_sealed() {
        let c = HandoffCoordinator::new();
        let from = href("a", "sha256:aa");
        let active = ActiveSnapshot {
            generation: 1,
            harness: from.clone(),
            backend: "os_sandbox".into(),
            stream_handle: "/tmp/x".into(),
        };
        c.prepare(
            HandoffPrepareCmd {
                task_id: "t1".into(),
                request_id: "r1".into(),
                from,
                to: href("b", "sha256:bb"),
                reason: "x".into(),
                workspace_bind: WorkspaceBind {
                    mode: WorkspaceBindMode::ReadOnly,
                    path: None,
                },
                conversation: serde_json::Value::Null,
                resume: serde_json::Value::Null,
                tools_admitted: None,
                host_capabilities: None,
            },
            &active,
        )
        .unwrap();
        let r = c
            .abort(
                HandoffAbortCmd {
                    task_id: "t1".into(),
                    request_id: "r1".into(),
                },
                true,
            )
            .unwrap();
        assert_eq!(r.phase, TaskPhaseKind::Active);
        assert_eq!(r.h9.as_deref(), Some("active"));
    }
}
