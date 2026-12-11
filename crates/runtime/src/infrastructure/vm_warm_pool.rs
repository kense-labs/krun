//! Same-pin warm VM pool (lab): keep libkrun VMM running across deactivate/activate.
//!
//! Enabled only when `KRUN_VM_WARM_POOL=1`. Cross-pin reuse is rejected (FailClosed).
//! Metrics must stay in the `warm` evidence bucket — never overwrite cold columns.

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::error::{Error, Result};
use crate::vm_machine::{machine_delete, machine_stop};

/// Idle VM held after seal; ready for same-pin re-exec without create/start.
#[derive(Debug)]
pub struct IdleVm {
    pub name: String,
    pub pin: String,
    /// Canonical workspace host path, or empty when none.
    pub workspace_key: String,
    pub slot_root: PathBuf,
    pub idle_since: Instant,
}

#[derive(Debug)]
pub struct WarmPoolConfig {
    pub enabled: bool,
    pub max_idle: usize,
    pub ttl: Duration,
    pub root: PathBuf,
}

impl WarmPoolConfig {
    /// Lab gate: `KRUN_VM_WARM_POOL=1`. Defaults: max_idle=2, ttl=300s.
    pub fn from_env(sessions_root: &Path) -> Self {
        let enabled = std::env::var("KRUN_VM_WARM_POOL")
            .map(|v| matches!(v.trim(), "1" | "true" | "yes"))
            .unwrap_or(false);
        let max_idle = std::env::var("KRUN_VM_WARM_POOL_MAX")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(2)
            .max(1);
        let ttl_ms = std::env::var("KRUN_VM_WARM_POOL_TTL_MS")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(300_000u64);
        Self {
            enabled,
            max_idle,
            ttl: Duration::from_millis(ttl_ms),
            root: sessions_root.join("warm-pool"),
        }
    }
}

pub struct WarmPool {
    cfg: WarmPoolConfig,
    /// pin → idle VMs (same pin only).
    by_pin: Mutex<HashMap<String, VecDeque<IdleVm>>>,
}

impl WarmPool {
    pub fn new(cfg: WarmPoolConfig) -> Result<Self> {
        if cfg.enabled {
            fs::create_dir_all(&cfg.root)?;
        }
        Ok(Self {
            cfg,
            by_pin: Mutex::new(HashMap::new()),
        })
    }

    #[must_use]
    pub fn enabled(&self) -> bool {
        self.cfg.enabled
    }

    #[must_use]
    pub fn root(&self) -> &Path {
        &self.cfg.root
    }

    #[must_use]
    pub fn max_idle(&self) -> usize {
        self.cfg.max_idle
    }

    /// Workspace key for pool matching (canonical when possible).
    pub fn workspace_key(workspace: Option<&Path>) -> String {
        match workspace {
            None => String::new(),
            Some(p) => p
                .canonicalize()
                .unwrap_or_else(|_| p.to_path_buf())
                .to_string_lossy()
                .into_owned(),
        }
    }

    /// Allocate a new slot directory for a machine name.
    pub fn alloc_slot(&self, name: &str) -> Result<PathBuf> {
        let slot = self.cfg.root.join(name);
        if slot.exists() {
            let _ = fs::remove_dir_all(&slot);
        }
        fs::create_dir_all(slot.join("pkg"))?;
        fs::create_dir_all(slot.join("session"))?;
        Ok(slot)
    }

    /// Sync host trees into the live virtiofs slot (guest sees updates without remount).
    pub fn sync_slot(slot: &Path, pkg: &Path, session: &Path) -> Result<()> {
        sync_dir(pkg, &slot.join("pkg"))?;
        sync_dir(session, &slot.join("session"))?;
        Ok(())
    }

    /// Pop an idle VM for exact pin + workspace. Expired entries are reaped.
    pub fn acquire(&self, pin: &str, workspace_key: &str) -> Result<Option<IdleVm>> {
        if !self.cfg.enabled {
            return Ok(None);
        }
        self.reap_expired()?;
        let mut map = self.by_pin.lock().expect("warm pool lock");
        let Some(q) = map.get_mut(pin) else {
            return Ok(None);
        };
        let mut skipped = VecDeque::new();
        let mut hit = None;
        while let Some(idle) = q.pop_front() {
            if idle.pin != pin {
                // Defensive: never cross pins.
                let _ = discard_idle(&idle);
                continue;
            }
            if idle.workspace_key != workspace_key {
                skipped.push_back(idle);
                continue;
            }
            hit = Some(idle);
            break;
        }
        while let Some(s) = skipped.pop_front() {
            q.push_back(s);
        }
        if q.is_empty() {
            map.remove(pin);
        }
        Ok(hit)
    }

    /// Return a sealed, child-reaped VM to the pool (or discard if full).
    pub fn release(&self, idle: IdleVm) -> Result<()> {
        if !self.cfg.enabled {
            return discard_idle(&idle);
        }
        if idle.pin.is_empty() {
            return discard_idle(&idle);
        }
        self.reap_expired()?;
        let mut map = self.by_pin.lock().expect("warm pool lock");
        let q = map.entry(idle.pin.clone()).or_default();
        while q.len() >= self.cfg.max_idle {
            if let Some(old) = q.pop_front() {
                let _ = discard_idle(&old);
            }
        }
        q.push_back(idle);
        Ok(())
    }

    /// FailClosed helper: refuse to treat a mismatched pin as a hit.
    pub fn ensure_same_pin(idle: &IdleVm, pin: &str) -> Result<()> {
        if idle.pin != pin {
            return Err(Error::fail_closed(format!(
                "warm pool cross-pin forbidden: idle={} request={}",
                idle.pin, pin
            )));
        }
        Ok(())
    }

    fn reap_expired(&self) -> Result<()> {
        let mut map = self.by_pin.lock().expect("warm pool lock");
        let ttl = self.cfg.ttl;
        let mut empty_keys = Vec::new();
        for (pin, q) in map.iter_mut() {
            let mut keep = VecDeque::new();
            while let Some(idle) = q.pop_front() {
                if idle.idle_since.elapsed() > ttl {
                    let _ = discard_idle(&idle);
                } else {
                    keep.push_back(idle);
                }
            }
            *q = keep;
            if q.is_empty() {
                empty_keys.push(pin.clone());
            }
        }
        for k in empty_keys {
            map.remove(&k);
        }
        Ok(())
    }
}

fn discard_idle(idle: &IdleVm) -> Result<()> {
    let facts = crate::detect::HostFacts::probe();
    if let Some(bin) = facts.vm_bin {
        let _ = machine_stop(&bin, &idle.name);
        let _ = machine_delete(&bin, &idle.name);
    }
    let _ = fs::remove_dir_all(&idle.slot_root);
    Ok(())
}

fn sync_dir(src: &Path, dst: &Path) -> Result<()> {
    if dst.exists() {
        // Keep the directory inode (virtiofs mount point); replace contents.
        for ent in fs::read_dir(dst)? {
            let ent = ent?;
            let p = ent.path();
            if p.is_dir() {
                fs::remove_dir_all(&p)?;
            } else {
                fs::remove_file(&p)?;
            }
        }
    } else {
        fs::create_dir_all(dst)?;
    }
    copy_recursive(src, dst)?;
    Ok(())
}

fn copy_recursive(src: &Path, dst: &Path) -> Result<()> {
    if !src.exists() {
        return Ok(());
    }
    if src.is_file() {
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::copy(src, dst)?;
        return Ok(());
    }
    fs::create_dir_all(dst)?;
    for ent in fs::read_dir(src)? {
        let ent = ent?;
        let from = ent.path();
        let to = dst.join(ent.file_name());
        if from.is_dir() {
            copy_recursive(&from, &to)?;
        } else if from.is_symlink() {
            // Materialize as regular copy when possible.
            if from.exists() {
                fs::copy(&from, &to)?;
            }
        } else {
            fs::copy(&from, &to)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn acquire_rejects_cross_workspace_keeps_pin_isolation() {
        let root = std::env::temp_dir().join(format!("krun-warm-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let pool = WarmPool::new(WarmPoolConfig {
            enabled: true,
            max_idle: 2,
            ttl: Duration::from_secs(60),
            root: root.clone(),
        })
        .unwrap();
        let slot = pool.alloc_slot("vm-a").unwrap();
        pool.release(IdleVm {
            name: "vm-a".into(),
            pin: "sha256:aaa".into(),
            workspace_key: "/tmp/ws-a".into(),
            slot_root: slot,
            idle_since: Instant::now(),
        })
        .unwrap();
        assert!(pool
            .acquire("sha256:aaa", "/tmp/ws-b")
            .unwrap()
            .is_none());
        let hit = pool.acquire("sha256:aaa", "/tmp/ws-a").unwrap();
        assert!(hit.is_some());
        assert!(pool.acquire("sha256:bbb", "/tmp/ws-a").unwrap().is_none());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ensure_same_pin_fail_closed() {
        let idle = IdleVm {
            name: "x".into(),
            pin: "sha256:a".into(),
            workspace_key: String::new(),
            slot_root: PathBuf::from("/tmp"),
            idle_since: Instant::now(),
        };
        assert!(WarmPool::ensure_same_pin(&idle, "sha256:a").is_ok());
        assert!(WarmPool::ensure_same_pin(&idle, "sha256:b").is_err());
    }
}
