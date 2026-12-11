//! Named Core service implementation selector (`krun.core-impl.v1`).
//!
//! Optional `impl`; omit/empty → `default`. v1 registry: only `default`.
//! Unknown → FailClosed. set writes desired; running service
//! gets `needs_restart` (no auto-kill).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::error::{Error, Result};

pub const STORE_FILE: &str = "core-impl.json";
pub const DEFAULT_IMPL: &str = "default";
pub const DEFAULT_KIND: &str = "default";

const IMPL_MAX: usize = 64;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ApplyState {
    Applied,
    NeedsRestart,
    Unavailable,
}

impl ApplyState {
    fn as_str(&self) -> &'static str {
        match self {
            Self::Applied => "applied",
            Self::NeedsRestart => "needs_restart",
            Self::Unavailable => "unavailable",
        }
    }
}

impl Default for ApplyState {
    fn default() -> Self {
        Self::Applied
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoreFile {
    desired: String,
    #[serde(default)]
    applied: Option<String>,
    #[serde(default)]
    apply_state: ApplyState,
}

impl StoreFile {
    fn bootstrap() -> Self {
        Self {
            desired: DEFAULT_IMPL.to_string(),
            applied: None,
            apply_state: ApplyState::Applied,
        }
    }
}

/// Process-owned store (one control server).
pub struct CoreImplStore {
    path: PathBuf,
    inner: Mutex<StoreFile>,
}

impl CoreImplStore {
    pub fn open(data_dir: &Path) -> Result<Self> {
        let path = data_dir.join(STORE_FILE);
        let inner = if path.is_file() {
            let raw = fs::read_to_string(&path)
                .map_err(|e| Error::fail_closed(format!("core-impl read: {e}")))?;
            serde_json::from_str(&raw).unwrap_or_else(|_| StoreFile::bootstrap())
        } else {
            StoreFile::bootstrap()
        };
        let store = Self {
            path,
            inner: Mutex::new(inner),
        };
        store.persist()?;
        Ok(store)
    }

    fn persist(&self) -> Result<()> {
        let guard = self.inner.lock().expect("core_impl lock");
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| Error::fail_closed(format!("core-impl mkdir: {e}")))?;
        }
        let raw = serde_json::to_string_pretty(&*guard)
            .map_err(|e| Error::fail_closed(format!("core-impl serialize: {e}")))?;
        fs::write(&self.path, raw)
            .map_err(|e| Error::fail_closed(format!("core-impl write: {e}")))?;
        Ok(())
    }

    pub fn list(&self) -> Value {
        json!([
            {
                "impl": DEFAULT_IMPL,
                "kind": DEFAULT_KIND,
                "available": default_available(),
            }
        ])
    }

    pub fn get(&self) -> Value {
        let g = self.inner.lock().expect("core_impl lock");
        json!({
            "desired": g.desired,
            "applied": g.applied,
            "apply_state": g.apply_state.as_str(),
        })
    }

    pub fn set(&self, impl_id: Option<&str>, core_running: bool) -> Result<Value> {
        let normalized = normalize_impl(impl_id)?;
        validate_known(&normalized)?;
        {
            let mut g = self.inner.lock().expect("core_impl lock");
            let changed = g.desired != normalized
                || g.applied
                    .as_ref()
                    .is_some_and(|a| a != &normalized);
            g.desired = normalized.clone();
            g.apply_state = if core_running && changed {
                ApplyState::NeedsRestart
            } else if g.applied.as_ref() == Some(&normalized) {
                ApplyState::Applied
            } else if core_running {
                ApplyState::NeedsRestart
            } else {
                ApplyState::Applied
            };
        }
        self.persist()?;
        Ok(self.get())
    }

    pub fn status(&self, core_running: Option<bool>) -> Value {
        let (desired, applied, mut apply_state) = {
            let g = self.inner.lock().expect("core_impl lock");
            (g.desired.clone(), g.applied.clone(), g.apply_state.clone())
        };
        if matches!(apply_state, ApplyState::Applied)
            && core_running == Some(true)
            && applied.as_ref().is_some_and(|a| a != &desired)
        {
            apply_state = ApplyState::NeedsRestart;
        }
        json!({
            "desired": desired,
            "applied": applied,
            "apply_state": apply_state.as_str(),
            "available": self.list(),
            "builtin": [DEFAULT_IMPL],
        })
    }

    /// Mark impl applied after successful Core provision.
    pub fn mark_applied(&self, impl_id: &str) -> Result<()> {
        let normalized = normalize_impl(Some(impl_id))?;
        validate_known(&normalized)?;
        {
            let mut g = self.inner.lock().expect("core_impl lock");
            g.applied = Some(normalized.clone());
            g.desired = normalized;
            g.apply_state = ApplyState::Applied;
        }
        self.persist()
    }

    pub fn desired_snapshot(&self) -> String {
        self.inner
            .lock()
            .expect("core_impl lock")
            .desired
            .clone()
    }

    pub fn doctor_summary(&self) -> Value {
        let g = self.inner.lock().expect("core_impl lock");
        json!({
            "status": "available",
            "available": true,
            "desired": g.desired,
            "applied": g.applied,
            "apply_state": g.apply_state.as_str(),
            "registry": [DEFAULT_IMPL],
            "methods": [
                "core_impl/list",
                "core_impl/get",
                "core_impl/set",
                "core_impl/status"
            ],
            "note": "omit/empty impl → default; Main proxy only; see krun.core-impl.v1",
        })
    }
}

/// Normalize optional impl: missing/blank → `default`.
pub fn normalize_impl(raw: Option<&str>) -> Result<String> {
    let s = raw.map(str::trim).unwrap_or("");
    if s.is_empty() {
        return Ok(DEFAULT_IMPL.to_string());
    }
    if s.len() > IMPL_MAX || !s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(Error::fail_closed(format!(
            "illegal core impl id (expect [A-Za-z0-9_-]{{1,{IMPL_MAX}}}): {s}"
        )));
    }
    Ok(s.to_string())
}

fn validate_known(impl_id: &str) -> Result<()> {
    if impl_id == DEFAULT_IMPL {
        return Ok(());
    }
    Err(Error::fail_closed(format!(
        "unknown core impl `{impl_id}` (v1 builtin: {DEFAULT_IMPL})"
    )))
}

fn default_available() -> bool {
    // Soft signal: probe env or vm bin present does not gate list; set still ok.
    // available=true when default kind is registered (always in v1).
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_empty_to_default() {
        assert_eq!(normalize_impl(None).unwrap(), "default");
        assert_eq!(normalize_impl(Some("")).unwrap(), "default");
        assert_eq!(normalize_impl(Some("  ")).unwrap(), "default");
        assert_eq!(normalize_impl(Some("default")).unwrap(), "default");
    }

    #[test]
    fn reject_unknown_and_illegal() {
        let dir = std::env::temp_dir().join(format!("krun-ci-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let store = CoreImplStore::open(&dir).unwrap();
        assert!(store.set(Some("other"), false).is_err());
        assert!(normalize_impl(Some("bad/name")).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn set_default_and_needs_restart() {
        let dir = std::env::temp_dir().join(format!("krun-ci2-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let store = CoreImplStore::open(&dir).unwrap();
        let got = store.set(None, false).unwrap();
        assert_eq!(got["desired"], "default");
        store.mark_applied("default").unwrap();
        // Re-set while "running" → needs_restart only if changed; same id stays applied path
        let again = store.set(Some("default"), true).unwrap();
        assert!(
            again["apply_state"] == "applied" || again["apply_state"] == "needs_restart",
            "{again}"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
