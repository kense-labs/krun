//! Doctor report builder: B7 selection explanation + architecture §16 shape.

use serde_json::{Value, json};

use crate::backend::{Backend, BackendId};
use crate::domain::ACP_SCHEMA_ID;
use crate::infrastructure::control::CONTROL_SCHEMA;
use crate::infrastructure::handoff::HandoffCoordinator;
use crate::infrastructure::local_zip_exited::LOCAL_ZIP_EXITED;
use crate::infrastructure::{LocalHarnessActivator, audit::AuditLog};
use crate::runtime::{Manager, host_default_order};
use std::collections::BTreeMap;
use std::sync::Arc;

pub fn build_doctor_report(
    manager: &Manager,
    activator: &LocalHarnessActivator,
    handoff: &HandoffCoordinator,
    audit: &AuditLog,
    control_listening: bool,
) -> Value {
    let prefer = host_default_order();
    let session_prefer: Vec<BackendId> = prefer
        .iter()
        .copied()
        .filter(|id| {
            matches!(id, BackendId::Krun)
        })
        .collect();

    let backends = explain_backends(manager.backends(), &prefer, &session_prefer);
    let packages: Vec<Value> = Vec::new();
    let gaps: Vec<Value> = vec![json!(LOCAL_ZIP_EXITED)];

    let generations: Vec<Value> = activator
        .list_sessions()
        .into_iter()
        .map(|s| {
            json!({
                "task_id": s.task_id,
                "generation": s.generation.get(),
                "backend": s.backend,
                "pin": s.harness.pin,
                "stream_handle": s.stream_handle,
                "alive": activator.stream_alive(&s.stream_handle),
                "acp_version": s.acp_version,
            })
        })
        .collect();

    let sealed: Vec<Value> = activator
        .sealed_snapshot()
        .into_iter()
        .map(|(task_id, gens)| {
            json!({
                "task_id": task_id,
                "sealed_generations": gens,
            })
        })
        .collect();

    let handoffs: Vec<Value> = handoff
        .snapshot()
        .into_iter()
        .map(|(tid, r)| {
            json!({
                "task_id": tid,
                "request_id": r.request_id,
                "phase": r.phase,
                "from_generation": r.from_generation,
                "from_pin": r.from.pin,
                "to_pin": r.to.pin,
            })
        })
        .collect();

    let mut notes = manager.doctor().notes;
    if !control_listening {
        notes.push("control socket not confirmed listening in this process view".into());
    }
    if session_prefer.is_empty() {
        notes.push(
            "no ACP-session-capable backend in prefer order; set KRUN_ALLOW_OS_SANDBOX=1 or link microVM session"
                .into(),
        );
    }

    json!({
        "backends": backends,
        "packages": packages,
        "gaps": gaps,
        "cloud": [],
        "generations": generations,
        "sealed": sealed,
        "handoffs": handoffs,
        "cleanup": {
            "sessions_root": activator.sessions_root().display().to_string(),
            "audit_log": audit.path().display().to_string(),
            "last": activator.last_cleanup_facts(),
        },
        "selection": {
            "os_prefer": prefer.iter().map(|id| id.as_str()).collect::<Vec<_>>(),
            "session_prefer": session_prefer.iter().map(|id| id.as_str()).collect::<Vec<_>>(),
        },
        "acp_schema": ACP_SCHEMA_ID,
        "control_schema": CONTROL_SCHEMA,
        "notes": notes,
        "os": manager.doctor().os,
        "arch": manager.doctor().arch,
    })
}

fn explain_backends(
    registry: &BTreeMap<BackendId, Arc<dyn Backend>>,
    os_prefer: &[BackendId],
    session_prefer: &[BackendId],
) -> Vec<Value> {
    let mut out = Vec::new();
    for id in [BackendId::Krun] {
        let Some(b) = registry.get(&id) else {
            continue;
        };
        let (available, notes, missing, strength) = match b.available() {
            Ok(cap) => (
                cap.available,
                cap.notes,
                cap.missing,
                format!("{:?}", cap.strength),
            ),
            Err(e) => (false, vec![], vec![e.to_string()], String::new()),
        };
        let in_os = os_prefer.contains(&id);
        let in_session = session_prefer.contains(&id);
        let reason = if available && in_session {
            "ok".to_owned()
        } else if available && in_os && !in_session {
            "available but not ACP-session-capable yet".to_owned()
        } else if available && !in_os {
            "available but excluded from auto prefer (host/fake never auto)".to_owned()
        } else if !in_os {
            "skipped: not in OS prefer order".to_owned()
        } else if missing.is_empty() {
            "unavailable".to_owned()
        } else {
            missing.join("; ")
        };
        let base_digest = crate::backend_base::backend_base_digest(id).ok().flatten();
        out.push(json!({
            "id": id.as_str(),
            "available": available,
            "reason": reason,
            "strength": strength,
            "notes": notes,
            "missing": missing,
            "in_os_prefer": in_os,
            "in_session_prefer": in_session,
            "base_digest": base_digest,
        }));
    }
    out
}
