//! Host probe + default VM resource policy + desired/events store.
//!
//! Contract: `krun.vm-resources.v1`. No hot resize — set/adjust write desired;
//! running machines get `apply_state=needs_restart`; `recreate` is explicit.
//! Explicit `KRUN_VM_SMP` / `KRUN_VM_MEMORY_MIB` override auto at create/start.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::error::{Error, Result};

pub const STORE_FILE: &str = "vm-resources.json";
pub const EVENT_RING: usize = 64;

const CPUS_MIN: u32 = 1;
const CPUS_MAX: u32 = 32;
const CPUS_AUTO_MAX: u32 = 8;
const MEM_MIN: u32 = 128;
const MEM_MAX: u32 = 32768;
const MEM_AUTO_MIN: u32 = 512;
const MEM_AUTO_MAX: u32 = 8192;
const DISK_MIN: u32 = 256;
const DISK_MAX: u32 = 131072;
const DISK_AUTO_MIN: u32 = 1024;
const DISK_AUTO_MAX: u32 = 65536;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Profile {
    Auto,
    Manual,
}

impl Default for Profile {
    fn default() -> Self {
        Self::Auto
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ApplyState {
    Applied,
    NeedsRestart,
    Recreating,
    Unavailable,
}

impl ApplyState {
    fn as_str(&self) -> &'static str {
        match self {
            Self::Applied => "applied",
            Self::NeedsRestart => "needs_restart",
            Self::Recreating => "recreating",
            Self::Unavailable => "unavailable",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Desired {
    pub cpus: u32,
    pub memory_mib: u32,
    pub disk_mib: u32,
    pub profile: Profile,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Applied {
    pub cpus: u32,
    pub memory_mib: u32,
    #[serde(default)]
    pub disk_mib: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostProbe {
    pub cpu_logical: Option<u32>,
    pub mem_total_mib: Option<u32>,
    pub mem_available_mib: Option<u32>,
    pub disk_free_mib: Option<u64>,
    /// Opaque label only: state | home | other — never absolute path in product DTO.
    pub disk_root: String,
    pub partial: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourceEvent {
    pub seq: u64,
    #[serde(rename = "type")]
    pub kind: String,
    pub ts: u64,
    #[serde(default)]
    pub detail: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoreFile {
    desired: Desired,
    #[serde(default)]
    applied: Option<Applied>,
    #[serde(default)]
    apply_state: ApplyStateStored,
    #[serde(default)]
    events: Vec<ResourceEvent>,
    #[serde(default)]
    next_seq: u64,
    #[serde(default)]
    tracked_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum ApplyStateStored {
    Applied,
    NeedsRestart,
    Recreating,
    Unavailable,
}

impl Default for ApplyStateStored {
    fn default() -> Self {
        Self::Applied
    }
}

impl From<ApplyStateStored> for ApplyState {
    fn from(s: ApplyStateStored) -> Self {
        match s {
            ApplyStateStored::Applied => Self::Applied,
            ApplyStateStored::NeedsRestart => Self::NeedsRestart,
            ApplyStateStored::Recreating => Self::Recreating,
            ApplyStateStored::Unavailable => Self::Unavailable,
        }
    }
}

impl From<ApplyState> for ApplyStateStored {
    fn from(s: ApplyState) -> Self {
        match s {
            ApplyState::Applied => Self::Applied,
            ApplyState::NeedsRestart => Self::NeedsRestart,
            ApplyState::Recreating => Self::Recreating,
            ApplyState::Unavailable => Self::Unavailable,
        }
    }
}

/// Process-owned store (one control server).
pub struct VmResourcesStore {
    path: PathBuf,
    inner: Mutex<StoreFile>,
}

impl VmResourcesStore {
    pub fn open(data_dir: &Path) -> Result<Self> {
        let path = data_dir.join(STORE_FILE);
        let inner = if path.is_file() {
            let raw = fs::read_to_string(&path)
                .map_err(|e| Error::fail_closed(format!("vm-resources read: {e}")))?;
            serde_json::from_str(&raw).unwrap_or_else(|_| StoreFile::bootstrap())
        } else {
            let mut boot = StoreFile::bootstrap();
            let probe = probe_host();
            boot.desired = compute_defaults(&probe);
            boot.push_event(
                "defaults_computed",
                json!({
                    "cpus": boot.desired.cpus,
                    "memory_mib": boot.desired.memory_mib,
                    "disk_mib": boot.desired.disk_mib,
                    "partial": probe.partial,
                }),
            );
            boot
        };
        let store = Self {
            path,
            inner: Mutex::new(inner),
        };
        {
            let guard = store.inner.lock().expect("vm_resources lock");
            Self::persist_file(&store.path, &guard)?;
        }
        Ok(store)
    }

    fn persist_file(path: &Path, store: &StoreFile) -> Result<()> {
        use std::io::Write;
        use std::sync::atomic::{AtomicU64, Ordering};
        static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| Error::fail_closed(format!("vm-resources mkdir: {e}")))?;
        }
        let raw = serde_json::to_string_pretty(store)
            .map_err(|e| Error::fail_closed(format!("vm-resources serialize: {e}")))?;
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let file_name = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(STORE_FILE);
        let tmp_path = path.with_file_name(format!(
            ".{file_name}.tmp.{}.{seq}",
            std::process::id()
        ));
        let write_result = (|| -> std::io::Result<()> {
            let mut f = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)?;
            f.write_all(raw.as_bytes())?;
            f.sync_all()?;
            drop(f);
            fs::rename(&tmp_path, path)?;
            Ok(())
        })();
        if let Err(e) = write_result {
            let _ = fs::remove_file(&tmp_path);
            return Err(Error::fail_closed(format!("vm-resources write: {e}")));
        }
        Ok(())
    }

    pub fn probe(&self) -> HostProbe {
        probe_host()
    }

    pub fn defaults(&self) -> Desired {
        compute_defaults(&probe_host())
    }

    pub fn get(&self) -> Result<Value> {
        let g = self.inner.lock().expect("vm_resources lock");
        Ok(Self::snapshot_json(&g))
    }

    fn snapshot_json(g: &StoreFile) -> Value {
        json!({
            "desired": g.desired,
            "applied": g.applied,
            "apply_state": ApplyState::from(g.apply_state.clone()).as_str(),
            "tracked_name": g.tracked_name,
        })
    }

    fn apply_desired_locked(
        &self,
        g: &mut StoreFile,
        cpus: u32,
        memory_mib: u32,
        disk_mib: u32,
        profile: Profile,
        name: Option<&str>,
        machine_running: bool,
    ) -> Result<Value> {
        if matches!(g.apply_state, ApplyStateStored::Recreating) {
            return Err(Error::fail_closed("vm_resources recreate already in progress"));
        }
        let desired = Desired {
            cpus: clamp_cpus(cpus)?,
            memory_mib: clamp_memory(memory_mib)?,
            disk_mib: clamp_disk(disk_mib)?,
            profile,
        };
        let mut candidate = g.clone();
        candidate.desired = desired.clone();
        if let Some(n) = name {
            candidate.tracked_name = Some(n.to_string());
        }
        let state = if machine_running {
            ApplyState::NeedsRestart
        } else if candidate.applied.as_ref().is_some_and(|a| {
            a.cpus != desired.cpus || a.memory_mib != desired.memory_mib
        }) {
            ApplyState::NeedsRestart
        } else {
            ApplyState::Applied
        };
        candidate.apply_state = state.clone().into();
        candidate.push_event(
            "desired_changed",
            json!({
                "cpus": desired.cpus,
                "memory_mib": desired.memory_mib,
                "disk_mib": desired.disk_mib,
                "profile": desired.profile,
            }),
        );
        if matches!(state, ApplyState::NeedsRestart) {
            candidate.push_event(
                "needs_restart",
                json!({ "reason": "desired differs from applied or machine running" }),
            );
        }
        // F7: Atomically persist BEFORE publishing into in-memory state.
        Self::persist_file(&self.path, &candidate)?;
        *g = candidate;
        Ok(Self::snapshot_json(g))
    }

    pub fn set(
        &self,
        cpus: u32,
        memory_mib: u32,
        disk_mib: u32,
        profile: Profile,
        name: Option<&str>,
        machine_running: bool,
    ) -> Result<Value> {
        let mut g = self.inner.lock().expect("vm_resources lock");
        self.apply_desired_locked(&mut g, cpus, memory_mib, disk_mib, profile, name, machine_running)
    }

    pub fn adjust(
        &self,
        cpus: Option<u32>,
        memory_mib: Option<u32>,
        disk_mib: Option<u32>,
        name: Option<&str>,
        machine_running: bool,
    ) -> Result<Value> {
        // Hold a single mutex across read → validate → atomic persist → publish
        // so concurrent adjust calls never lose updates.
        let mut g = self.inner.lock().expect("vm_resources lock");
        let next_cpus = cpus.unwrap_or(g.desired.cpus);
        let next_mem = memory_mib.unwrap_or(g.desired.memory_mib);
        let next_disk = disk_mib.unwrap_or(g.desired.disk_mib);
        self.apply_desired_locked(
            &mut g,
            next_cpus,
            next_mem,
            next_disk,
            Profile::Manual,
            name,
            machine_running,
        )
    }

    pub fn status(&self, machine_running: Option<bool>) -> Result<Value> {
        let probe = probe_host();
        let g = self.inner.lock().expect("vm_resources lock");
        let pressure = pressure_flags(&probe, &g.desired);
        let mut apply_state = ApplyState::from(g.apply_state.clone());
        if matches!(apply_state, ApplyState::Applied)
            && machine_running == Some(true)
            && g.applied.as_ref().is_some_and(|a| {
                a.cpus != g.desired.cpus || a.memory_mib != g.desired.memory_mib
            })
        {
            apply_state = ApplyState::NeedsRestart;
        }
        Ok(json!({
            "probe": probe_dto(&probe),
            "desired": g.desired,
            "applied": g.applied,
            "apply_state": apply_state.as_str(),
            "pressure": pressure,
            "tracked_name": g.tracked_name,
            "probe_partial": probe.partial,
        }))
    }

    pub fn events(&self, since_seq: u64) -> Result<Value> {
        let g = self.inner.lock().expect("vm_resources lock");
        let events: Vec<_> = g
            .events
            .iter()
            .filter(|e| e.seq > since_seq)
            .cloned()
            .collect();
        Ok(json!({
            "events": events,
            "next_seq": g.next_seq,
        }))
    }

    pub fn begin_recreate(&self, name: &str) -> Result<Desired> {
        let mut g = self.inner.lock().expect("vm_resources lock");
        if matches!(g.apply_state, ApplyStateStored::Recreating) {
            return Err(Error::fail_closed("vm_resources recreate already in progress"));
        }
        let mut candidate = g.clone();
        candidate.apply_state = ApplyStateStored::Recreating;
        candidate.tracked_name = Some(name.to_string());
        Self::persist_file(&self.path, &candidate)?;
        let desired = candidate.desired.clone();
        *g = candidate;
        Ok(desired)
    }

    pub fn finish_recreate(&self, ok: bool) -> Result<Value> {
        let mut g = self.inner.lock().expect("vm_resources lock");
        let mut candidate = g.clone();
        let tracked = candidate.tracked_name.clone();
        if ok {
            candidate.applied = Some(Applied {
                cpus: candidate.desired.cpus,
                memory_mib: candidate.desired.memory_mib,
                disk_mib: candidate.desired.disk_mib,
            });
            candidate.apply_state = ApplyStateStored::Applied;
            candidate.push_event(
                "recreate_finished",
                json!({ "ok": true, "name": tracked }),
            );
        } else {
            candidate.apply_state = ApplyStateStored::NeedsRestart;
            candidate.push_event(
                "recreate_finished",
                json!({ "ok": false, "name": tracked }),
            );
        }
        Self::persist_file(&self.path, &candidate)?;
        *g = candidate;
        Ok(Self::snapshot_json(&g))
    }

    /// Mark resources applied after successful create/start injection.
    pub fn mark_applied_from_env_or_desired(&self, cpus: u32, memory_mib: u32) -> Result<()> {
        let mut g = self.inner.lock().expect("vm_resources lock");
        let mut candidate = g.clone();
        candidate.applied = Some(Applied {
            cpus,
            memory_mib,
            disk_mib: candidate.desired.disk_mib,
        });
        candidate.apply_state = ApplyStateStored::Applied;
        Self::persist_file(&self.path, &candidate)?;
        *g = candidate;
        Ok(())
    }

    pub fn desired_snapshot(&self) -> Desired {
        self.inner.lock().expect("vm_resources lock").desired.clone()
    }

    pub fn doctor_summary(&self) -> Value {
        let probe = probe_host();
        let defaults = compute_defaults(&probe);
        let g = self.inner.lock().expect("vm_resources lock");
        json!({
            "status": "available",
            "available": true,
            "methods": [
                "vm_resources/probe",
                "vm_resources/defaults",
                "vm_resources/get",
                "vm_resources/set",
                "vm_resources/adjust",
                "vm_resources/status",
                "vm_resources/events",
                "vm_resources/recreate"
            ],
            "defaults_summary": {
                "cpus": defaults.cpus,
                "memory_mib": defaults.memory_mib,
                "disk_mib": defaults.disk_mib,
            },
            "desired": g.desired,
            "apply_state": ApplyState::from(g.apply_state.clone()).as_str(),
            "probe_partial": probe.partial,
            "note": "desired-only; no hot resize; Main proxy only; see krun.vm-resources.v1",
        })
    }
}

impl StoreFile {
    fn bootstrap() -> Self {
        Self {
            desired: Desired {
                cpus: 2,
                memory_mib: 512,
                disk_mib: 1024,
                profile: Profile::Auto,
            },
            applied: None,
            apply_state: ApplyStateStored::Applied,
            events: Vec::new(),
            next_seq: 1,
            tracked_name: None,
        }
    }

    fn push_event(&mut self, kind: &str, detail: Value) {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        self.events.push(ResourceEvent {
            seq,
            kind: kind.to_string(),
            ts: now_secs(),
            detail,
        });
        if self.events.len() > EVENT_RING {
            let drop_n = self.events.len() - EVENT_RING;
            self.events.drain(0..drop_n);
        }
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn clamp_cpus(v: u32) -> Result<u32> {
    if !(CPUS_MIN..=CPUS_MAX).contains(&v) {
        return Err(Error::fail_closed(format!(
            "cpus out of range [{CPUS_MIN},{CPUS_MAX}]: {v}"
        )));
    }
    Ok(v)
}

fn clamp_memory(v: u32) -> Result<u32> {
    if !(MEM_MIN..=MEM_MAX).contains(&v) {
        return Err(Error::fail_closed(format!(
            "memory_mib out of range [{MEM_MIN},{MEM_MAX}]: {v}"
        )));
    }
    Ok(v)
}

fn clamp_disk(v: u32) -> Result<u32> {
    if !(DISK_MIN..=DISK_MAX).contains(&v) {
        return Err(Error::fail_closed(format!(
            "disk_mib out of range [{DISK_MIN},{DISK_MAX}]: {v}"
        )));
    }
    Ok(v)
}

fn clamp_auto(v: u32, lo: u32, hi: u32) -> u32 {
    v.clamp(lo, hi)
}

/// Policy from contract `default_policy`.
pub fn compute_defaults(probe: &HostProbe) -> Desired {
    let cpus = match probe.cpu_logical {
        Some(n) => clamp_auto(n / 2, CPUS_MIN, CPUS_AUTO_MAX),
        None => 2,
    };
    let memory_mib = match probe.mem_available_mib {
        Some(n) => clamp_auto(n / 4, MEM_AUTO_MIN, MEM_AUTO_MAX),
        None => MEM_AUTO_MIN,
    };
    let disk_mib = match probe.disk_free_mib {
        Some(n) => clamp_auto((n / 10) as u32, DISK_AUTO_MIN, DISK_AUTO_MAX),
        None => DISK_AUTO_MIN,
    };
    Desired {
        cpus,
        memory_mib,
        disk_mib,
        profile: Profile::Auto,
    }
}

pub fn probe_host() -> HostProbe {
    let mut partial = false;
    let cpu_logical = std::thread::available_parallelism()
        .ok()
        .map(|n| n.get() as u32);
    if cpu_logical.is_none() {
        partial = true;
    }

    let (mem_total_mib, mem_available_mib, mem_partial) = probe_memory();
    if mem_partial {
        partial = true;
    }

    let (disk_free_mib, disk_root, disk_partial) = probe_disk();
    if disk_partial {
        partial = true;
    }

    HostProbe {
        cpu_logical,
        mem_total_mib,
        mem_available_mib,
        disk_free_mib,
        disk_root,
        partial,
    }
}

fn probe_dto(p: &HostProbe) -> Value {
    json!({
        "cpu_logical": p.cpu_logical,
        "mem_total_mib": p.mem_total_mib,
        "mem_available_mib": p.mem_available_mib,
        "disk_free_mib": p.disk_free_mib,
        "disk_root": p.disk_root,
        "partial": p.partial,
    })
}

fn pressure_flags(probe: &HostProbe, desired: &Desired) -> Value {
    let mem_tight = probe
        .mem_available_mib
        .is_some_and(|a| desired.memory_mib as u64 * 2 > a as u64);
    let disk_tight = probe
        .disk_free_mib
        .is_some_and(|d| desired.disk_mib as u64 * 2 > d);
    let cpu_tight = probe
        .cpu_logical
        .is_some_and(|c| desired.cpus * 2 > c);
    json!({
        "mem_tight": mem_tight,
        "disk_tight": disk_tight,
        "cpu_tight": cpu_tight,
        "any": mem_tight || disk_tight || cpu_tight,
    })
}

fn probe_disk() -> (Option<u64>, String, bool) {
    let (path, label) = if let Ok(p) = std::env::var("KRUN_VM_STATE_DIR") {
        if !p.is_empty() {
            (PathBuf::from(p), "state".to_string())
        } else {
            home_disk()
        }
    } else {
        home_disk()
    };
    match disk_free_mib(&path) {
        Some(mib) => (Some(mib), label, false),
        None => (None, label, true),
    }
}

fn home_disk() -> (PathBuf, String) {
    if let Ok(h) = std::env::var("HOME") {
        if !h.is_empty() {
            return (PathBuf::from(h), "home".to_string());
        }
    }
    (PathBuf::from("."), "other".to_string())
}

#[cfg(unix)]
fn disk_free_mib(path: &Path) -> Option<u64> {
    use std::ffi::CString;
    let c = CString::new(path.to_string_lossy().as_bytes()).ok()?;
    unsafe {
        let mut st: libc::statvfs = std::mem::zeroed();
        if libc::statvfs(c.as_ptr(), &mut st) != 0 {
            return None;
        }
        let free = st.f_bavail as u64 * st.f_frsize as u64;
        Some(free / (1024 * 1024))
    }
}

#[cfg(not(unix))]
fn disk_free_mib(_path: &Path) -> Option<u64> {
    None
}

#[cfg(target_os = "macos")]
fn probe_memory() -> (Option<u32>, Option<u32>, bool) {
    let total = sysctl_u64("hw.memsize").map(|b| (b / (1024 * 1024)) as u32);
    let page_size = sysctl_u64("hw.pagesize").unwrap_or(4096);
    let free_pages = sysctl_u64("vm.page_free_count");
    let avail = free_pages.map(|p| ((p * page_size) / (1024 * 1024)) as u32);
    // mac free pages understate reclaimable; if avail missing or tiny, soft-partial.
    let (avail, partial) = match (total, avail) {
        (Some(_), Some(a)) if a >= MEM_AUTO_MIN => (Some(a), false),
        (Some(t), Some(a)) => (Some(a.max(t / 4)), true),
        (Some(t), None) => (Some(t / 2), true),
        (None, a) => (a, true),
    };
    (total, avail, partial || total.is_none())
}

#[cfg(target_os = "linux")]
fn probe_memory() -> (Option<u32>, Option<u32>, bool) {
    let Ok(text) = fs::read_to_string("/proc/meminfo") else {
        return (None, None, true);
    };
    let mut total = None;
    let mut avail = None;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            total = parse_meminfo_kib(rest).map(|kib| (kib / 1024) as u32);
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            avail = parse_meminfo_kib(rest).map(|kib| (kib / 1024) as u32);
        }
    }
    (total, avail, total.is_none() || avail.is_none())
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn probe_memory() -> (Option<u32>, Option<u32>, bool) {
    (None, None, true)
}

#[cfg(target_os = "linux")]
fn parse_meminfo_kib(rest: &str) -> Option<u64> {
    let num = rest.split_whitespace().next()?;
    num.parse().ok()
}

#[cfg(target_os = "macos")]
fn sysctl_u64(name: &str) -> Option<u64> {
    use std::ffi::CString;
    let cname = CString::new(name).ok()?;
    let mut val: u64 = 0;
    let mut len = std::mem::size_of::<u64>();
    let rc = unsafe {
        libc::sysctlbyname(
            cname.as_ptr(),
            &mut val as *mut u64 as *mut libc::c_void,
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc == 0 { Some(val) } else { None }
}

/// Resolve SMP/memory for a create/start Command: explicit process env wins.
pub fn resolve_create_resources(desired: &Desired) -> (u32, u32, bool) {
    let env_override = std::env::var_os("KRUN_VM_SMP").is_some()
        || std::env::var_os("KRUN_VM_MEMORY_MIB").is_some();
    let cpus = std::env::var("KRUN_VM_SMP")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(desired.cpus);
    let memory_mib = std::env::var("KRUN_VM_MEMORY_MIB")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(desired.memory_mib);
    (cpus, memory_mib, env_override)
}

/// Apply desired (or env override) onto a `krun-vm` Command without clobbering
/// explicit process env that Command inherits.
pub fn apply_resources_to_command(cmd: &mut Command, desired: &Desired) {
    let (cpus, memory_mib, _) = resolve_create_resources(desired);
    if std::env::var_os("KRUN_VM_SMP").is_none() {
        cmd.env("KRUN_VM_SMP", cpus.to_string());
    }
    if std::env::var_os("KRUN_VM_MEMORY_MIB").is_none() {
        cmd.env("KRUN_VM_MEMORY_MIB", memory_mib.to_string());
    }
}

/// Load desired from data dir store (for vm_machine without RuntimeSvc handle).
pub fn load_desired_from_data_dir(data_dir: &Path) -> Desired {
    let path = data_dir.join(STORE_FILE);
    if let Ok(raw) = fs::read_to_string(&path) {
        if let Ok(s) = serde_json::from_str::<StoreFile>(&raw) {
            return s.desired;
        }
    }
    compute_defaults(&probe_host())
}

pub fn data_dir_from_env() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("KRUN_DATA_DIR") {
        if !p.is_empty() {
            return Some(PathBuf::from(p));
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        if !home.is_empty() {
            return Some(PathBuf::from(home).join(".local/share/krun"));
        }
    }
    None
}

/// `krun-vm machine status --name` → running?
pub fn machine_is_running(bin: &Path, name: &str) -> Result<bool> {
    let out = Command::new(bin)
        .args(["machine", "status", "--name", name])
        .output()
        .map_err(|e| Error::fail_closed(format!("krun-vm status: {e}")))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        if stderr.contains("unknown") || stderr.contains("No such") {
            return Ok(false);
        }
        return Err(Error::fail_closed(format!(
            "krun-vm status failed: {stderr}"
        )));
    }
    let v: Value = serde_json::from_slice(&out.stdout)
        .map_err(|e| Error::fail_closed(format!("status json: {e}")))?;
    Ok(v.get("state").and_then(|s| s.as_str()) == Some("running"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_clamp_policy() {
        let probe = HostProbe {
            cpu_logical: Some(16),
            mem_total_mib: Some(32768),
            mem_available_mib: Some(16000),
            disk_free_mib: Some(500_000),
            disk_root: "home".into(),
            partial: false,
        };
        let d = compute_defaults(&probe);
        assert_eq!(d.cpus, 8); // floor(16/2)=8, clamp max 8
        assert_eq!(d.memory_mib, 4000); // 16000/4
        assert_eq!(d.disk_mib, 50000); // 500000/10 clamp max 65536 → 50000
        assert_eq!(d.profile, Profile::Auto);
    }

    #[test]
    fn defaults_floor_mins() {
        let probe = HostProbe {
            cpu_logical: Some(1),
            mem_total_mib: Some(1024),
            mem_available_mib: Some(800),
            disk_free_mib: Some(1000),
            disk_root: "home".into(),
            partial: false,
        };
        let d = compute_defaults(&probe);
        assert_eq!(d.cpus, 1);
        assert_eq!(d.memory_mib, 512);
        assert_eq!(d.disk_mib, 1024);
    }

    #[test]
    fn set_rejects_out_of_range() {
        let dir = std::env::temp_dir().join(format!("krun-vr-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let store = VmResourcesStore::open(&dir).unwrap();
        assert!(store.set(0, 512, 1024, Profile::Manual, None, false).is_err());
        assert!(store
            .set(2, 64, 1024, Profile::Manual, None, false)
            .is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn events_ring_and_since() {
        let dir = std::env::temp_dir().join(format!("krun-vr-ev-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let store = VmResourcesStore::open(&dir).unwrap();
        let _ = store
            .set(2, 512, 1024, Profile::Manual, None, false)
            .unwrap();
        let ev = store.events(0).unwrap();
        let arr = ev["events"].as_array().unwrap();
        assert!(!arr.is_empty());
        let last = arr.last().unwrap()["seq"].as_u64().unwrap();
        let empty = store.events(last).unwrap();
        assert!(empty["events"].as_array().unwrap().is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn f7_persist_failure_does_not_mutate_memory_and_concurrent_adjust_is_atomic() {
        use std::sync::Arc;
        let dir = std::env::temp_dir().join(format!(
            "krun-vr-f7-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let store = Arc::new(VmResourcesStore::open(&dir).unwrap());
        store.set(2, 768, 1024, Profile::Manual, None, false).unwrap();

        // Replace store file with a directory to force rename/write failure
        let store_file = dir.join(STORE_FILE);
        fs::remove_file(&store_file).unwrap();
        fs::create_dir(&store_file).unwrap();
        let err = store.adjust(None, Some(1536), None, None, false);
        assert!(err.is_err(), "adjust must fail closed when persist fails");
        // In-memory state MUST remain 768 MiB (never published!)
        assert_eq!(store.desired_snapshot().memory_mib, 768);
        assert_eq!(store.desired_snapshot().cpus, 2);

        // Restore writable path and verify concurrent adjusts keep both mutations
        fs::remove_dir(&store_file).unwrap();
        let s1 = Arc::clone(&store);
        let s2 = Arc::clone(&store);
        let t1 = std::thread::spawn(move || s1.adjust(Some(4), None, None, None, false));
        let t2 = std::thread::spawn(move || s2.adjust(None, Some(1536), None, None, false));
        t1.join().unwrap().unwrap();
        t2.join().unwrap().unwrap();
        let snap = store.desired_snapshot();
        assert_eq!(snap.cpus, 4);
        assert_eq!(snap.memory_mib, 1536);

        // Reopen from disk to verify restart persistence
        let reloaded = VmResourcesStore::open(&dir).unwrap();
        assert_eq!(reloaded.desired_snapshot().cpus, 4);
        assert_eq!(reloaded.desired_snapshot().memory_mib, 1536);
        let _ = fs::remove_dir_all(&dir);
    }
}
