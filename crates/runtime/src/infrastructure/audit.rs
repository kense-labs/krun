//! Append-only local audit log (architecture O1–O4).

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::domain::{AuditEvent, AuditKind};
use crate::error::{Error, Result};

pub struct AuditLog {
    path: PathBuf,
    lock: Mutex<()>,
}

impl AuditLog {
    pub fn open(dir: impl AsRef<Path>) -> Result<Self> {
        let dir = dir.as_ref();
        std::fs::create_dir_all(dir)?;
        let path = dir.join("events.jsonl");
        if !path.exists() {
            File::create(&path)?;
        }
        Ok(Self {
            path,
            lock: Mutex::new(()),
        })
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn emit(&self, mut event: AuditEvent) -> Result<()> {
        if event.ts_unix_ms == 0 {
            event.ts_unix_ms = now_ms();
        }
        // O3: scrub obvious secret-shaped substrings before persist.
        if let Some(detail) = event.detail.take() {
            event.detail = Some(redact_secrets(&detail));
        }
        let line = serde_json::to_string(&event).map_err(|e| Error::msg(e.to_string()))?;
        let redacted = redact_secrets(&line);
        let _g = self.lock.lock().expect("audit lock");
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        writeln!(f, "{redacted}")?;
        Ok(())
    }

    pub fn activate(
        &self,
        request_id: &str,
        task_id: &str,
        generation: u64,
        pin: &str,
        backend: &str,
    ) -> Result<()> {
        self.emit(AuditEvent {
            kind: AuditKind::Activate,
            ts_unix_ms: 0,
            request_id: Some(request_id.into()),
            task_id: Some(task_id.into()),
            generation: Some(generation),
            pin: Some(pin.into()),
            backend: Some(backend.into()),
            detail: None,
        })
    }

    pub fn activate_rejected(
        &self,
        request_id: &str,
        task_id: Option<&str>,
        detail: &str,
    ) -> Result<()> {
        self.emit(AuditEvent {
            kind: AuditKind::ActivateRejected,
            ts_unix_ms: 0,
            request_id: Some(request_id.into()),
            task_id: task_id.map(str::to_owned),
            generation: None,
            pin: None,
            backend: None,
            detail: Some(detail.into()),
        })
    }

    pub fn deactivate(&self, task_id: &str, generation: u64, detail: &str) -> Result<()> {
        self.emit(AuditEvent {
            kind: AuditKind::Deactivate,
            ts_unix_ms: 0,
            request_id: None,
            task_id: Some(task_id.into()),
            generation: Some(generation),
            pin: None,
            backend: None,
            detail: Some(detail.into()),
        })
    }

    pub fn handoff(&self, task_id: &str, request_id: &str, detail: &str) -> Result<()> {
        self.emit(AuditEvent {
            kind: AuditKind::Handoff,
            ts_unix_ms: 0,
            request_id: Some(request_id.into()),
            task_id: Some(task_id.into()),
            generation: None,
            pin: None,
            backend: None,
            detail: Some(detail.into()),
        })
    }

    pub fn orphan_reclaim(&self, detail: &str) -> Result<()> {
        self.emit(AuditEvent {
            kind: AuditKind::OrphanReclaim,
            ts_unix_ms: 0,
            request_id: None,
            task_id: None,
            generation: None,
            pin: None,
            backend: None,
            detail: Some(detail.into()),
        })
    }

    pub fn package_validate(&self, pin: &str, detail: &str) -> Result<()> {
        self.emit(AuditEvent {
            kind: AuditKind::PackageValidate,
            ts_unix_ms: 0,
            request_id: None,
            task_id: None,
            generation: None,
            pin: Some(pin.into()),
            backend: None,
            detail: Some(detail.into()),
        })
    }

    pub fn package_validate_failed(&self, detail: &str) -> Result<()> {
        self.emit(AuditEvent {
            kind: AuditKind::PackageValidateFailed,
            ts_unix_ms: 0,
            request_id: None,
            task_id: None,
            generation: None,
            pin: None,
            backend: None,
            detail: Some(detail.into()),
        })
    }

    /// O2 — idle timeout / oversized frame / batch / bad JSON.
    pub fn protocol_violation(
        &self,
        task_id: Option<&str>,
        generation: Option<u64>,
        detail: &str,
    ) -> Result<()> {
        self.emit(AuditEvent {
            kind: AuditKind::ProtocolViolation,
            ts_unix_ms: 0,
            request_id: None,
            task_id: task_id.map(str::to_owned),
            generation,
            pin: None,
            backend: None,
            detail: Some(detail.into()),
        })
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Best-effort O3 scrub for common bearer/token/key shapes.
fn redact_secrets(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while !rest.is_empty() {
        if let Some((skip, repl)) = match_secret_prefix(rest) {
            out.push_str(repl);
            rest = &rest[skip..];
            continue;
        }
        let mut chars = rest.chars();
        out.push(chars.next().expect("non-empty"));
        rest = chars.as_str();
    }
    out
}

fn match_secret_prefix(s: &str) -> Option<(usize, &'static str)> {
    const PATTERNS: &[(&str, &str)] = &[
        ("sk-", "[REDACTED]"),
        ("Bearer ", "Bearer [REDACTED]"),
        ("bearer ", "bearer [REDACTED]"),
        ("api_key=", "api_key=[REDACTED]"),
        ("api-key=", "api-key=[REDACTED]"),
        ("token=", "token=[REDACTED]"),
        ("password=", "password=[REDACTED]"),
        ("-----BEGIN ", "[REDACTED PEM]"),
    ];
    for (pat, repl) in PATTERNS {
        if s.get(..pat.len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(pat))
        {
            // Consume until whitespace / quote / end for token-like values,
            // advancing only on UTF-8 character boundaries.
            let mut end = pat.len();
            while end < s.len() {
                let c = s[end..].chars().next().expect("character boundary");
                if c.is_whitespace() || matches!(c, '"' | '\'' | ',' | '}') {
                    break;
                }
                end += c.len_utf8();
            }
            return Some((end, repl));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_bearer_and_sk() {
        let s = redact_secrets("auth Bearer abcdef secret sk-xyz123 end");
        assert!(s.contains("[REDACTED]"));
        assert!(!s.contains("abcdef"));
        assert!(!s.contains("sk-xyz123"));
    }

    #[test]
    fn redaction_preserves_utf8_boundaries() {
        let s = redact_secrets("§ token=密 后");
        assert_eq!(s, "§ token=[REDACTED] 后");
    }
}
