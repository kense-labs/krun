//! Session lifecycle event ring for `krun.control.v1` `lifecycle/events`.
//!
//! CloudEvents-inspired envelope; ring capacity matches vm_resources (64).
//! Events are observational — they never grant write authority (seal/ledger wins).

use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::error::Result;

pub const EVENT_RING: usize = 64;
pub const SOURCE: &str = "krun.runtime";

/// Stable taxonomy types (see `krun.lifecycle-events.v1`).
pub mod types {
    pub const PACKAGE_VALIDATED: &str = "krun.lifecycle.package.validated";
    pub const PACKAGE_VALIDATE_FAILED: &str = "krun.lifecycle.package.validate_failed";
    pub const SESSION_ACTIVATED: &str = "krun.lifecycle.session.activated";
    pub const SESSION_ACTIVATE_FAILED: &str = "krun.lifecycle.session.activate_failed";
    pub const SESSION_WARM_HIT: &str = "krun.lifecycle.session.warm_hit";
    pub const SESSION_DEACTIVATED: &str = "krun.lifecycle.session.deactivated";
    pub const GENERATION_SEALED: &str = "krun.lifecycle.generation.sealed";
    pub const AUTHORITY_RELEASED: &str = "krun.lifecycle.authority.released";
    pub const HANDOFF_PREPARED: &str = "krun.lifecycle.handoff.prepared";
    pub const HANDOFF_COMMITTED: &str = "krun.lifecycle.handoff.committed";
    pub const HANDOFF_ABORTED: &str = "krun.lifecycle.handoff.aborted";
    pub const FAIL_CLOSED: &str = "krun.lifecycle.fail_closed";
    pub const ORPHAN_OBSERVED: &str = "krun.lifecycle.orphan.observed";
    pub const GUEST_SHARES_ADDED: &str = "krun.lifecycle.guest_shares.added";
    pub const GUEST_SHARES_REMOVED: &str = "krun.lifecycle.guest_shares.removed";
    pub const HOST_TOOLS_PREPARED: &str = "krun.lifecycle.host_tools.prepared";
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LifecycleEvent {
    /// Monotonic sequence (0-based); clients poll with `since_seq`.
    pub seq: u64,
    /// CloudEvents-like id (stable string form of seq + time).
    pub id: String,
    pub source: String,
    #[serde(rename = "type")]
    pub type_: String,
    /// RFC3339-ish unix ms as string for wire stability.
    pub time: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pin: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend: Option<String>,
    #[serde(default)]
    pub data: Value,
}

struct Ring {
    events: Vec<LifecycleEvent>,
    next_seq: u64,
}

impl Ring {
    fn new() -> Self {
        // seq starts at 1 so `since_seq: 0` returns the first event (seq > 0).
        Self {
            events: Vec::new(),
            next_seq: 1,
        }
    }

    fn push(&mut self, mut event: LifecycleEvent) {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        event.seq = seq;
        if event.id.is_empty() {
            event.id = format!("krun-life-{seq}");
        }
        if event.source.is_empty() {
            event.source = SOURCE.into();
        }
        if event.time.is_empty() {
            event.time = now_rfc_ms();
        }
        self.events.push(event);
        if self.events.len() > EVENT_RING {
            let drop_n = self.events.len() - EVENT_RING;
            self.events.drain(0..drop_n);
        }
    }
}

/// Process-owned lifecycle event bus (one control server).
pub struct LifecycleEventBus {
    inner: Mutex<Ring>,
}

impl LifecycleEventBus {
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(Ring::new()),
        }
    }

    pub fn emit(
        &self,
        type_: &str,
        task_id: Option<&str>,
        generation: Option<u64>,
        request_id: Option<&str>,
        pin: Option<&str>,
        backend: Option<&str>,
        data: Value,
    ) {
        let subject = match (task_id, generation) {
            (Some(t), Some(g)) => Some(format!("task/{t}/g{g}")),
            (Some(t), None) => Some(format!("task/{t}")),
            _ => None,
        };
        let event = LifecycleEvent {
            seq: 0,
            id: String::new(),
            source: SOURCE.into(),
            type_: type_.into(),
            time: String::new(),
            subject,
            task_id: task_id.map(str::to_owned),
            generation,
            request_id: request_id.map(str::to_owned),
            pin: pin.map(str::to_owned),
            backend: backend.map(str::to_owned),
            data,
        };
        if let Ok(mut g) = self.inner.lock() {
            g.push(event);
        }
    }

    pub fn events(&self, since_seq: u64) -> Result<Value> {
        let g = self.inner.lock().expect("lifecycle events lock");
        let events: Vec<_> = g
            .events
            .iter()
            .filter(|e| e.seq > since_seq)
            .cloned()
            .collect();
        Ok(json!({
            "events": events,
            "next_seq": g.next_seq,
            "ring_capacity": EVENT_RING,
            "source": SOURCE,
        }))
    }
}

impl Default for LifecycleEventBus {
    fn default() -> Self {
        Self::new()
    }
}

fn now_rfc_ms() -> String {
    observed_at_now()
}

/// Epoch-ms timestamp for orphan (and similar) observe payloads. No chrono dep.
#[must_use]
pub fn observed_at_now() -> String {
    let ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    format!("{ms}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_since_seq_and_capacity() {
        let bus = LifecycleEventBus::new();
        for i in 0..70 {
            bus.emit(
                types::SESSION_ACTIVATED,
                Some("t"),
                Some(i),
                None,
                None,
                Some("krun"),
                json!({ "i": i }),
            );
        }
        let all = bus.events(0).unwrap();
        let events = all["events"].as_array().unwrap();
        assert_eq!(events.len(), EVENT_RING);
        assert_eq!(all["next_seq"], 71);
        assert_eq!(events[0]["seq"], 71 - EVENT_RING);
        let since = events.first().unwrap()["seq"].as_u64().unwrap();
        let page = bus.events(since).unwrap();
        assert!(page["events"].as_array().unwrap().len() < EVENT_RING);
    }
}
