//! Durable generation counter + sealed set (architecture S5 / P6.6 / invariant 7).
//!
//! Survives krun restart: sealed generations are never reopened for write.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct LedgerFile {
    next: u64,
    /// task_id → sealed generation numbers (write-forbidden).
    sealed: BTreeMap<String, BTreeSet<u64>>,
}

pub struct GenerationLedger {
    path: PathBuf,
    inner: Mutex<LedgerFile>,
}

impl GenerationLedger {
    pub fn open(sessions_root: impl AsRef<Path>) -> Result<Self> {
        let path = sessions_root.as_ref().join("generation_ledger.json");
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let inner = if path.is_file() {
            let mut raw = String::new();
            File::open(&path)?.read_to_string(&mut raw)?;
            // Invariant 7: never FailOpen into an empty sealed set on corrupt ledger.
            serde_json::from_str(&raw).map_err(|e| {
                Error::fail_closed(format!(
                    "generation_ledger corrupt at {}: {e}",
                    path.display()
                ))
            })?
        } else {
            LedgerFile {
                next: 1,
                sealed: BTreeMap::new(),
            }
        };
        Ok(Self {
            path,
            inner: Mutex::new(inner),
        })
    }

    pub fn allocate(&self) -> Result<u64> {
        let mut g = self.inner.lock().expect("ledger lock");
        let n = g.next.max(1);
        g.next = n.saturating_add(1);
        self.persist(&g)?;
        Ok(n)
    }

    /// Allocate a generation that is writable for `task_id` (invariant 7 / S5).
    pub fn allocate_writable(&self, task_id: &str) -> Result<u64> {
        for _ in 0..64 {
            let n = self.allocate()?;
            if !self.is_sealed(task_id, n) {
                return Ok(n);
            }
        }
        Err(Error::fail_closed(
            "exhausted generation space while skipping sealed numbers",
        ))
    }

    /// Refuse write/reopen of a sealed generation.
    pub fn ensure_writable(&self, task_id: &str, generation: u64) -> Result<()> {
        if self.is_sealed(task_id, generation) {
            return Err(Error::control(
                crate::domain::ControlErrorCode::FailClosed,
                format!(
                    "generation {generation} sealed for `{task_id}`; write forbidden (invariant 7)"
                ),
            ));
        }
        Ok(())
    }

    pub fn mark_sealed(&self, task_id: &str, generation: u64) -> Result<()> {
        let mut g = self.inner.lock().expect("ledger lock");
        g.sealed
            .entry(task_id.to_owned())
            .or_default()
            .insert(generation);
        self.persist(&g)
    }

    #[must_use]
    pub fn is_sealed(&self, task_id: &str, generation: u64) -> bool {
        let g = self.inner.lock().expect("ledger lock");
        g.sealed
            .get(task_id)
            .is_some_and(|set| set.contains(&generation))
    }

    /// Doctor / diagnostics: task_id → sealed generation numbers.
    #[must_use]
    pub fn sealed_snapshot(&self) -> BTreeMap<String, Vec<u64>> {
        let g = self.inner.lock().expect("ledger lock");
        g.sealed
            .iter()
            .map(|(tid, set)| (tid.clone(), set.iter().copied().collect()))
            .collect()
    }

    fn persist(&self, state: &LedgerFile) -> Result<()> {
        let tmp = self.path.with_extension("json.tmp");
        {
            let mut f = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&tmp)?;
            let body = serde_json::to_vec_pretty(state).map_err(|e| Error::msg(e.to_string()))?;
            f.write_all(&body)?;
            f.sync_all()?;
        }
        fs::rename(&tmp, &self.path).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            Error::Io(e)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allocate_and_seal_survive_reopen() {
        let root = std::env::temp_dir().join(format!("krun-ledger-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        {
            let led = GenerationLedger::open(&root).unwrap();
            assert_eq!(led.allocate().unwrap(), 1);
            assert_eq!(led.allocate().unwrap(), 2);
            led.mark_sealed("t1", 1).unwrap();
            assert!(led.is_sealed("t1", 1));
            assert!(!led.is_sealed("t1", 2));
        }
        let led2 = GenerationLedger::open(&root).unwrap();
        assert!(led2.is_sealed("t1", 1));
        assert_eq!(led2.allocate().unwrap(), 3);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ensure_writable_rejects_sealed() {
        let root = std::env::temp_dir().join(format!("krun-ledger-ew-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let led = GenerationLedger::open(&root).unwrap();
        led.mark_sealed("t1", 5).unwrap();
        assert!(led.ensure_writable("t1", 5).is_err());
        assert!(led.ensure_writable("t1", 6).is_ok());
        led.mark_sealed("t1", 1).unwrap();
        // next allocate is 1 — skip sealed and return 2
        assert_eq!(led.allocate_writable("t1").unwrap(), 2);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn corrupt_ledger_fail_closed() {
        let root = std::env::temp_dir().join(format!("krun-ledger-bad-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("generation_ledger.json"), b"{not-json").unwrap();
        match GenerationLedger::open(&root) {
            Ok(_) => panic!("corrupt ledger must FailClosed"),
            Err(err) => assert_eq!(
                err.control_code(),
                Some(crate::domain::ControlErrorCode::FailClosed)
            ),
        }
        let _ = fs::remove_dir_all(&root);
    }
}
