//! Helpers bridging Session exec results and Completion.

use crate::backend::{BackendId, ExecResult};
use crate::launch::RunOptions;
use crate::outcome::{Capture, CleanupCapability, CleanupFacts, Completion, Outcome};

pub fn completion_from_exec(
    res: ExecResult,
    options: &RunOptions,
    backend: BackendId,
) -> Completion {
    let capability = cleanup_capability_for(backend);
    Completion {
        outcome: Outcome::Exited(res.exit_code),
        stdout: Capture::from_bytes(res.stdout.as_bytes(), options.max_output_bytes),
        stderr: Capture::from_bytes(res.stderr.as_bytes(), options.max_output_bytes),
        elapsed_ms: res.duration.as_millis() as u64,
        cleanup: CleanupFacts::claimed(capability),
        backend: backend.as_str().to_string(),
    }
}

pub fn cleanup_capability_for(backend: BackendId) -> CleanupCapability {
    match backend {
        BackendId::Krun => CleanupCapability {
            leader_reaped: true,
            tree_guaranteed: true,
            authority_released: true,
            notes: vec!["guest shutdown reaps all processes".into()],
        },
    }
}
