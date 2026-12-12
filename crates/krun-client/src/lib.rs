//! Rust client SDK for the `krun-vm` persistent warm execution broker (`krun.broker.v1`).
//!
//! Speaks 4-byte big-endian length-prefixed JSON frames over `krun-vm machine broker --name <vm> [--start]`
//! stdio, supporting isolated `broker_exec`, workspace FUSE mounts, managed background services,
//! `clock_sync`, `health`, async `reclaim`, and graceful EOF shutdown.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const MAX_BROKER_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// Capabilities advertised by `krun-guest` in its initial `ready` frame.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReadyInfo {
    #[serde(default)]
    pub guest_pid: Option<u32>,
    #[serde(default)]
    pub pool_slots: Option<u32>,
    #[serde(default)]
    pub cgroup_v2: bool,
    #[serde(default)]
    pub cgroup_controllers: Vec<String>,
    #[serde(default)]
    pub seccomp_enabled: bool,
    #[serde(default)]
    pub pid_namespace_isolation: bool,
    #[serde(default)]
    pub loopback_netns_isolated: bool,
    #[serde(default)]
    pub pty_supported: bool,
    #[serde(default)]
    pub managed_services: bool,
    #[serde(default)]
    pub fuse_binary_frames: bool,
    #[serde(default)]
    pub cache_root: Option<String>,
}

/// Options for one isolated `broker_exec` invocation inside the warm pool.
#[derive(Debug, Clone, Default)]
pub struct ExecOptions {
    pub argv: Vec<String>,
    pub cwd: Option<String>,
    pub env: BTreeMap<String, String>,
    /// Network isolation mode: `"offline"` (default), `"loopback"`, or `"online"`.
    pub network: Option<String>,
    pub timeout_ms: Option<u64>,
    pub memory_max_bytes: Option<u64>,
    pub pids_max: Option<u64>,
    pub cpu_quota_percent: Option<u64>,
    /// Optional per-job kernel `RLIMIT_FSIZE` cap in bytes.
    pub max_file_size_bytes: Option<u64>,
    pub stdin: Option<Vec<u8>>,
    pub mounts: Vec<MountGrant>,
}

/// Per-job dynamic workspace mount grant.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MountGrant {
    pub lease_id: String,
    pub guest_path: String,
    #[serde(default)]
    pub read_only: bool,
}

/// Result of one `broker_exec` invocation.
#[derive(Debug, Clone, Default)]
pub struct ExecOutput {
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub timed_out: bool,
    pub cancelled: bool,
    pub oom_killed: bool,
    pub memory_peak_bytes: Option<u64>,
    pub cpu_time_ms: Option<u64>,
    pub pids_peak: Option<u64>,
}

/// Options for opening an interactive pipe or PTY session (`session_open`).
#[derive(Debug, Clone, Default)]
pub struct SessionOptions {
    pub session_id: String,
    pub argv: Vec<String>,
    pub cwd: Option<String>,
    pub env: BTreeMap<String, String>,
    pub network: Option<String>,
    pub pty: bool,
    pub cols: Option<u16>,
    pub rows: Option<u16>,
    pub mounts: Vec<MountGrant>,
}

/// Terminal exit record and collected output for an interactive session.
#[derive(Debug, Clone, Default)]
pub struct SessionOutput {
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// Options for asynchronous guest cache pruning and NTFS/ext4 `FITRIM` reclamation.
#[derive(Debug, Clone)]
pub struct ReclaimOptions {
    pub drop_caches: bool,
    pub gc_disk: bool,
    pub fstrim: bool,
    pub max_cache_bytes: Option<u64>,
}

impl Default for ReclaimOptions {
    fn default() -> Self {
        Self {
            drop_caches: true,
            gc_disk: true,
            fstrim: true,
            max_cache_bytes: None,
        }
    }
}

/// Persistent client connected to a `krun-vm machine broker` stdio channel.
pub struct BrokerClient {
    child: Option<Child>,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    ready: ReadyInfo,
    next_id: AtomicU64,
}

impl BrokerClient {
    /// Spawn `krun-vm machine broker --name <machine_name> [--start]` and wait for the `ready` frame.
    pub fn connect(
        krun_vm_bin: impl AsRef<Path>,
        machine_name: &str,
        auto_start: bool,
    ) -> Result<Self> {
        let mut cmd = Command::new(krun_vm_bin.as_ref());
        cmd.args(["machine", "broker", "--name", machine_name]);
        if auto_start {
            cmd.arg("--start");
        }
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let child = cmd
            .spawn()
            .with_context(|| format!("spawn krun-vm broker for `{machine_name}`"))?;
        Self::from_child(child)
    }

    /// Attach to an already-spawned broker child process (piped stdin/stdout).
    pub fn from_child(mut child: Child) -> Result<Self> {
        let stdin = child.stdin.take().context("broker child missing stdin")?;
        let raw_stdout = child.stdout.take().context("broker child missing stdout")?;
        let mut stdout = BufReader::with_capacity(64 * 1024, raw_stdout);
        let ready = loop {
            let ev = read_json_frame(&mut stdout).with_context(|| {
                let stderr = child
                    .stderr
                    .take()
                    .and_then(|mut s| {
                        let mut buf = String::new();
                        let _ = s.read_to_string(&mut buf);
                        (!buf.trim().is_empty()).then_some(buf)
                    })
                    .unwrap_or_default();
                if stderr.is_empty() {
                    "wait for broker ready frame".to_owned()
                } else {
                    format!("wait for broker ready frame: {}", stderr.trim())
                }
            })?;
            match ev.get("type").and_then(Value::as_str) {
                Some("ready") => break serde_json::from_value::<ReadyInfo>(ev)?,
                Some("error") => {
                    let msg = ev.get("error").and_then(Value::as_str).unwrap_or("unknown");
                    bail!("broker failed before ready: {msg}");
                }
                _ => continue,
            }
        };
        Ok(Self {
            child: Some(child),
            stdin: Some(stdin),
            stdout,
            ready,
            next_id: AtomicU64::new(1),
        })
    }

    /// Capabilities advertised by the guest broker at handshake time.
    #[must_use]
    pub const fn ready_info(&self) -> &ReadyInfo {
        &self.ready
    }

    fn alloc_id(&self, prefix: &str) -> String {
        let n = self.next_id.fetch_add(1, Ordering::Relaxed);
        format!("{prefix}-{n}")
    }

    fn send_json(&mut self, value: &Value) -> Result<()> {
        let stdin = self
            .stdin
            .as_mut()
            .context("broker stdin already closed")?;
        write_json_frame(stdin, value)
    }

    fn wait_simple_result(&mut self, id: &str) -> Result<Value> {
        loop {
            let ev = read_json_frame(&mut self.stdout)?;
            if ev.get("id").and_then(Value::as_str) != Some(id) {
                continue;
            }
            match ev.get("type").and_then(Value::as_str) {
                Some("result") => return Ok(ev),
                Some("error") => {
                    let msg = ev.get("error").and_then(Value::as_str).unwrap_or("broker error");
                    bail!("broker RPC `{id}` failed: {msg}");
                }
                _ => continue,
            }
        }
    }

    /// Execute one isolated command inside the guest warm execution pool.
    pub fn exec(&mut self, opts: &ExecOptions) -> Result<ExecOutput> {
        ensure!(!opts.argv.is_empty(), "broker_exec requires non-empty argv");
        let id = self.alloc_id("exec");
        let mut req = serde_json::Map::new();
        req.insert("id".into(), Value::String(id.clone()));
        req.insert("op".into(), Value::String("broker_exec".into()));
        req.insert("argv".into(), json!(opts.argv));
        if let Some(cwd) = &opts.cwd {
            req.insert("cwd".into(), Value::String(cwd.clone()));
        }
        if !opts.env.is_empty() {
            req.insert("env".into(), json!(opts.env));
        }
        if let Some(net) = &opts.network {
            req.insert("network".into(), Value::String(net.clone()));
        }
        if let Some(ms) = opts.timeout_ms {
            req.insert("timeoutMs".into(), json!(ms));
        }
        if let Some(mem) = opts.memory_max_bytes {
            req.insert("memoryMaxBytes".into(), json!(mem));
        }
        if let Some(pids) = opts.pids_max {
            req.insert("pidsMax".into(), json!(pids));
        }
        if let Some(cpu) = opts.cpu_quota_percent {
            req.insert("cpuQuotaPercent".into(), json!(cpu));
        }
        if let Some(fsize) = opts.max_file_size_bytes {
            req.insert("maxFileSizeBytes".into(), json!(fsize));
        }
        if let Some(stdin_bytes) = &opts.stdin {
            req.insert("stdin_b64".into(), Value::String(encode_base64(stdin_bytes)));
        }
        if !opts.mounts.is_empty() {
            req.insert("mounts".into(), json!(opts.mounts));
        }
        self.send_json(&Value::Object(req))?;

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        loop {
            let ev = read_json_frame(&mut self.stdout)?;
            if ev.get("id").and_then(Value::as_str) != Some(id.as_str()) {
                continue;
            }
            match ev.get("type").and_then(Value::as_str) {
                Some("stdout") => {
                    if let Some(b64) = ev.get("data_b64").and_then(Value::as_str) {
                        stdout.extend_from_slice(&decode_base64(b64)?);
                    }
                }
                Some("stderr") => {
                    if let Some(b64) = ev.get("data_b64").and_then(Value::as_str) {
                        stderr.extend_from_slice(&decode_base64(b64)?);
                    }
                }
                Some("result") => {
                    return Ok(ExecOutput {
                        exit_code: ev
                            .get("exitCode")
                            .and_then(Value::as_i64)
                            .and_then(|v| i32::try_from(v).ok())
                            .unwrap_or(1),
                        stdout,
                        stderr,
                        timed_out: ev.get("timedOut").and_then(Value::as_bool).unwrap_or(false),
                        cancelled: ev.get("cancelled").and_then(Value::as_bool).unwrap_or(false),
                        oom_killed: ev.get("oomKilled").and_then(Value::as_bool).unwrap_or(false),
                        memory_peak_bytes: ev.get("memoryPeakBytes").and_then(Value::as_u64),
                        cpu_time_ms: ev.get("cpuTimeMs").and_then(Value::as_u64),
                        pids_peak: ev.get("pidsPeak").and_then(Value::as_u64),
                    });
                }
                Some("error") => {
                    let msg = ev.get("error").and_then(Value::as_str).unwrap_or("broker error");
                    bail!("broker_exec failed: {msg}");
                }
                _ => continue,
            }
        }
    }

    /// Query guest health metrics (RSS, open FDs, cgroup controllers, guest clock, cache free space).
    pub fn health(&mut self) -> Result<Value> {
        let id = self.alloc_id("health");
        self.send_json(&json!({ "id": id, "op": "health" }))?;
        self.wait_simple_result(&id)
    }

    /// Resynchronize guest `CLOCK_REALTIME` from host epoch milliseconds.
    pub fn clock_sync(&mut self, epoch_ms: u64) -> Result<()> {
        let id = self.alloc_id("clk");
        self.send_json(&json!({ "id": id, "op": "clock_sync", "epochMs": epoch_ms }))?;
        let res = self.wait_simple_result(&id)?;
        ensure!(res.get("ok").and_then(Value::as_bool) == Some(true), "clock_sync rejected");
        Ok(())
    }

    /// Trigger asynchronous LRU cache pruning, page-cache drop, and `FITRIM`.
    pub fn reclaim(&mut self, opts: &ReclaimOptions) -> Result<Value> {
        let id = self.alloc_id("reclaim");
        let mut req = json!({
            "id": id,
            "op": "reclaim",
            "dropCaches": opts.drop_caches,
            "gcDisk": opts.gc_disk,
            "fstrim": opts.fstrim,
        });
        if let Some(max_bytes) = opts.max_cache_bytes
            && let Some(map) = req.as_object_mut()
        {
            map.insert("maxCacheBytes".into(), json!(max_bytes));
        }
        self.send_json(&req)?;
        self.wait_simple_result(&id)
    }

    /// Dynamically mount a capability-token-authenticated host workspace directory over FUSE.
    pub fn mount_workspace(
        &mut self,
        lease_id: &str,
        guest_path: &str,
        fuse_token: Option<&str>,
        read_only: bool,
    ) -> Result<Value> {
        let id = self.alloc_id("mnt");
        let mut req = json!({
            "id": id,
            "op": "mount_workspace",
            "leaseId": lease_id,
            "guestPath": guest_path,
            "readOnly": read_only,
        });
        if let Some(tok) = fuse_token
            && let Some(map) = req.as_object_mut()
        {
            map.insert("fuseToken".into(), Value::String(tok.to_owned()));
        }
        self.send_json(&req)?;
        self.wait_simple_result(&id)
    }

    /// Unmount a previously mounted dynamic workspace lease.
    pub fn unmount_workspace(&mut self, lease_id: &str) -> Result<Value> {
        let id = self.alloc_id("umnt");
        self.send_json(&json!({
            "id": id,
            "op": "unmount_workspace",
            "leaseId": lease_id,
        }))?;
        self.wait_simple_result(&id)
    }

    /// Start a managed background service inside the guest.
    pub fn service_start(
        &mut self,
        service_id: &str,
        argv: &[String],
        network: &str,
        ready_port: Option<u16>,
        ready_timeout_ms: Option<u64>,
    ) -> Result<Value> {
        let id = self.alloc_id("svc");
        let mut req = json!({
            "id": id,
            "op": "service_start",
            "serviceId": service_id,
            "argv": argv,
            "network": network,
        });
        if let Some(map) = req.as_object_mut() {
            if let Some(port) = ready_port {
                map.insert("readyPort".into(), json!(port));
            }
            if let Some(ms) = ready_timeout_ms {
                map.insert("readyTimeoutMs".into(), json!(ms));
            }
        }
        self.send_json(&req)?;
        self.wait_simple_result(&id)
    }

    /// Stop a managed background service.
    pub fn service_stop(&mut self, service_id: &str) -> Result<Value> {
        let id = self.alloc_id("svcs");
        self.send_json(&json!({
            "id": id,
            "op": "service_stop",
            "serviceId": service_id,
        }))?;
        self.wait_simple_result(&id)
    }

    /// Fetch buffered stdout/stderr logs for a managed background service.
    pub fn service_logs(&mut self, service_id: &str) -> Result<Value> {
        let id = self.alloc_id("svcl");
        self.send_json(&json!({
            "id": id,
            "op": "service_logs",
            "serviceId": service_id,
        }))?;
        self.wait_simple_result(&id)
    }

    /// List managed background services currently tracked by the guest broker.
    pub fn service_list(&mut self) -> Result<Value> {
        let id = self.alloc_id("svcls");
        self.send_json(&json!({
            "id": id,
            "op": "service_list",
        }))?;
        self.wait_simple_result(&id)
    }

    /// Cancel an active `broker_exec` job by its request ID (kills the job's cgroup tree).
    pub fn cancel(&mut self, job_id: &str) -> Result<()> {
        let id = self.alloc_id("cancel");
        self.send_json(&json!({
            "id": id,
            "op": "broker_cancel",
            "jobId": job_id,
        }))
    }

    /// Open a stateful interactive pipe or PTY session (`session_open`).
    pub fn session_open(&mut self, opts: &SessionOptions) -> Result<()> {
        ensure!(!opts.session_id.is_empty(), "session_open requires non-empty session_id");
        ensure!(!opts.argv.is_empty(), "session_open requires non-empty argv");
        let id = self.alloc_id("sopen");
        let mut req = serde_json::Map::new();
        req.insert("id".into(), Value::String(id));
        req.insert("op".into(), Value::String("session_open".into()));
        req.insert("sessionId".into(), Value::String(opts.session_id.clone()));
        req.insert("argv".into(), json!(opts.argv));
        req.insert("pty".into(), json!(opts.pty));
        if let Some(cols) = opts.cols {
            req.insert("cols".into(), json!(cols));
        }
        if let Some(rows) = opts.rows {
            req.insert("rows".into(), json!(rows));
        }
        if let Some(cwd) = &opts.cwd {
            req.insert("cwd".into(), Value::String(cwd.clone()));
        }
        if !opts.env.is_empty() {
            req.insert("env".into(), json!(opts.env));
        }
        if let Some(net) = &opts.network {
            req.insert("network".into(), Value::String(net.clone()));
        }
        if !opts.mounts.is_empty() {
            req.insert("mounts".into(), json!(opts.mounts));
        }
        self.send_json(&Value::Object(req))
    }

    /// Write raw bytes to an interactive session's stdin/PTY master.
    pub fn session_stdin(&mut self, session_id: &str, data: &[u8]) -> Result<()> {
        let id = self.alloc_id("sin");
        self.send_json(&json!({
            "id": id,
            "op": "session_stdin",
            "sessionId": session_id,
            "data_b64": encode_base64(data),
        }))
    }

    /// Resize a PTY session (`TIOCSWINSZ` + `SIGWINCH`).
    pub fn session_resize(&mut self, session_id: &str, cols: u16, rows: u16) -> Result<Value> {
        let id = self.alloc_id("sres");
        self.send_json(&json!({
            "id": id,
            "op": "session_resize",
            "sessionId": session_id,
            "cols": cols,
            "rows": rows,
        }))?;
        self.wait_simple_result(&id)
    }

    /// Send a POSIX signal (`SIGINT`, `SIGTERM`, `SIGKILL`, `SIGHUP`) to a session process group.
    pub fn session_signal(&mut self, session_id: &str, signal: &str) -> Result<()> {
        let id = self.alloc_id("ssig");
        self.send_json(&json!({
            "id": id,
            "op": "session_signal",
            "sessionId": session_id,
            "signal": signal,
        }))
    }

    /// Read session frames until `session_exit` for `session_id` (optionally stopping early if `on_chunk` returns `true`).
    pub fn session_read_until<F>(&mut self, session_id: &str, mut stop_when: F) -> Result<SessionOutput>
    where
        F: FnMut(&[u8], &[u8]) -> bool,
    {
        let mut out = SessionOutput::default();
        loop {
            let ev = read_json_frame(&mut self.stdout)?;
            let ev_id = ev.get("id").and_then(Value::as_str);
            match ev.get("type").and_then(Value::as_str) {
                Some("session_stdout") if ev_id == Some(session_id) => {
                    if let Some(b64) = ev.get("data_b64").and_then(Value::as_str) {
                        out.stdout.extend_from_slice(&decode_base64(b64)?);
                        if stop_when(&out.stdout, &out.stderr) {
                            return Ok(out);
                        }
                    }
                }
                Some("session_stderr") if ev_id == Some(session_id) => {
                    if let Some(b64) = ev.get("data_b64").and_then(Value::as_str) {
                        out.stderr.extend_from_slice(&decode_base64(b64)?);
                        if stop_when(&out.stdout, &out.stderr) {
                            return Ok(out);
                        }
                    }
                }
                Some("session_exit") if ev_id == Some(session_id) => {
                    out.exit_code = ev
                        .get("exitCode")
                        .and_then(Value::as_i64)
                        .and_then(|v| i32::try_from(v).ok())
                        .unwrap_or(0);
                    return Ok(out);
                }
                Some("error") => {
                    let msg = ev.get("error").and_then(Value::as_str).unwrap_or("session error");
                    bail!("session `{session_id}` failed: {msg}");
                }
                _ => continue,
            }
        }
    }

    /// Gracefully shut down the broker channel and wait for the driver process to exit.
    pub fn shutdown(mut self) -> Result<()> {
        if let Some(mut stdin) = self.stdin.take() {
            let id = self.alloc_id("shut");
            let _ = write_json_frame(&mut stdin, &json!({ "id": id, "op": "shutdown" }));
            drop(stdin);
        }
        if let Some(mut child) = self.child.take() {
            let _ = child.wait();
        }
        Ok(())
    }
}

impl Drop for BrokerClient {
    fn drop(&mut self) {
        self.stdin.take();
        if let Some(mut child) = self.child.take() {
            if !matches!(child.try_wait(), Ok(Some(_))) {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }
}

/// Managed `krun-vm native-workspace-io --dynamic-leases` host FUSE lease server.
pub struct WsIoLeaseServer {
    endpoint: PathBuf,
    child: Option<Child>,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
}

impl WsIoLeaseServer {
    /// Spawn `krun-vm native-workspace-io --endpoint <endpoint> --dynamic-leases` and wait for readiness.
    pub fn start(krun_vm_bin: impl AsRef<Path>, endpoint: impl AsRef<Path>) -> Result<Self> {
        let raw_ep = endpoint.as_ref();
        let endpoint_path = match (
            raw_ep.parent().and_then(|p| p.canonicalize().ok()),
            raw_ep.file_name(),
        ) {
            (Some(dir), Some(name)) => dir.join(name),
            _ => raw_ep.to_path_buf(),
        };
        let mut child = Command::new(krun_vm_bin.as_ref())
            .args(["native-workspace-io", "--endpoint"])
            .arg(&endpoint_path)
            .arg("--dynamic-leases")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .with_context(|| format!("spawn native-workspace-io at {}", endpoint_path.display()))?;
        let stdin = child.stdin.take().context("wsio missing stdin")?;
        let mut stdout = BufReader::new(child.stdout.take().context("wsio missing stdout")?);
        let mut line = String::new();
        stdout
            .read_line(&mut line)
            .context("read native-workspace-io readiness banner")?;
        ensure!(
            line.trim() == "KRUN_WORKSPACE_IO_READY",
            "native-workspace-io failed to start: {:?}",
            line.trim()
        );
        Ok(Self {
            endpoint: endpoint_path,
            child: Some(child),
            stdin: Some(stdin),
            stdout,
        })
    }

    /// Socket endpoint path passed to `krun-vm machine create --host-tools-endpoint`.
    #[must_use]
    pub fn endpoint(&self) -> &Path {
        &self.endpoint
    }

    fn send_cmd(&mut self, cmd: &Value) -> Result<Value> {
        let stdin = self.stdin.as_mut().context("wsio server already closed")?;
        writeln!(stdin, "{cmd}")?;
        stdin.flush()?;
        let mut resp = String::new();
        self.stdout
            .read_line(&mut resp)
            .context("read wsio lease response")?;
        serde_json::from_str(resp.trim()).context("parse wsio lease response")
    }

    /// Authorize a 64-hex capability token for a host directory.
    pub fn add_lease(
        &mut self,
        token: &str,
        host_dir: impl AsRef<Path>,
        read_only: bool,
        read_only_files: &[String],
    ) -> Result<Value> {
        self.send_cmd(&json!({
            "op": "add_lease",
            "token": token,
            "path": host_dir.as_ref().to_string_lossy(),
            "readOnly": read_only,
            "readOnlyFiles": read_only_files,
        }))
    }

    /// Revoke a previously added capability token.
    pub fn remove_lease(&mut self, token: &str) -> Result<Value> {
        self.send_cmd(&json!({ "op": "remove_lease", "token": token }))
    }
}

impl Drop for WsIoLeaseServer {
    fn drop(&mut self) {
        self.stdin.take();
        if let Some(mut child) = self.child.take() {
            if !matches!(child.try_wait(), Ok(Some(_))) {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }
}

/// Write one 4-byte big-endian length-prefixed JSON frame in a single write syscall.
pub fn write_json_frame(w: &mut impl Write, value: &Value) -> Result<()> {
    let mut frame = Vec::with_capacity(256);
    frame.extend_from_slice(&[0u8; 4]);
    serde_json::to_writer(&mut frame, value)?;
    let payload_len = frame.len() - 4;
    ensure!(
        payload_len > 0 && payload_len <= MAX_BROKER_FRAME_BYTES,
        "invalid broker frame length: {payload_len}"
    );
    frame[..4].copy_from_slice(&(payload_len as u32).to_be_bytes());
    w.write_all(&frame)?;
    w.flush()?;
    Ok(())
}

/// Read one 4-byte big-endian length-prefixed JSON frame.
pub fn read_json_frame(r: &mut impl Read) -> Result<Value> {
    let mut hdr = [0u8; 4];
    r.read_exact(&mut hdr).context("read broker frame header")?;
    let len = u32::from_be_bytes(hdr) as usize;
    ensure!(
        len > 0 && len <= MAX_BROKER_FRAME_BYTES,
        "invalid broker frame length: {len}"
    );
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf).context("read broker frame body")?;
    serde_json::from_slice(&buf).context("decode broker JSON frame")
}

/// Encode bytes to standard RFC 4648 base64.
#[must_use]
pub fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 { u32::from(chunk[1]) } else { 0 };
        let b2 = if chunk.len() > 2 { u32::from(chunk[2]) } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 { TABLE[((n >> 6) & 0x3f) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { TABLE[(n & 0x3f) as usize] as char } else { '=' });
    }
    out
}

/// Decode standard RFC 4648 base64.
pub fn decode_base64(input: &str) -> Result<Vec<u8>> {
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let bytes = input.as_bytes();
    ensure!(bytes.len().is_multiple_of(4), "invalid base64 length");
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    for chunk in bytes.chunks_exact(4) {
        let a = val(chunk[0]).context("invalid base64 byte")?;
        let b = val(chunk[1]).context("invalid base64 byte")?;
        out.push((a << 2) | (b >> 4));
        if chunk[2] != b'=' {
            let c = val(chunk[2]).context("invalid base64 byte")?;
            out.push((b << 4) | (c >> 2));
            if chunk[3] != b'=' {
                let d = val(chunk[3]).context("invalid base64 byte")?;
                out.push((c << 6) | d);
            }
        } else {
            ensure!(chunk[3] == b'=', "malformed base64 padding");
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn json_framing_and_base64_round_trip() {
        let mut wire = Vec::new();
        let msg = json!({"type": "ready", "poolSlots": 16, "seccompEnabled": true});
        write_json_frame(&mut wire, &msg).unwrap();
        let decoded = read_json_frame(&mut Cursor::new(&wire)).unwrap();
        assert_eq!(decoded, msg);

        for sample in [b"".as_slice(), b"a", b"ab", b"abc", b"hello\x00\xffworld"] {
            let enc = encode_base64(sample);
            assert_eq!(decode_base64(&enc).unwrap(), sample);
        }
        assert!(decode_base64("abc").is_err());
        assert!(decode_base64("a=aa").is_err());
        assert!(read_json_frame(&mut Cursor::new(&[0u8; 4])).is_err());
    }

    #[test]
    fn ready_info_deserializes_full_and_partial_payloads() {
        let full = json!({
            "type": "ready",
            "guestPid": 42,
            "poolSlots": 16,
            "cgroupV2": true,
            "cgroupControllers": ["cpu", "memory", "pids"],
            "seccompEnabled": true,
            "pidNamespaceIsolation": true,
            "loopbackNetnsIsolated": true,
            "ptySupported": true,
            "managedServices": true,
            "fuseBinaryFrames": true,
            "cacheRoot": "/var/lib/krun/caches"
        });
        let info: ReadyInfo = serde_json::from_value(full).unwrap();
        assert_eq!(info.guest_pid, Some(42));
        assert_eq!(info.pool_slots, Some(16));
        assert!(info.seccomp_enabled && info.cgroup_v2 && info.fuse_binary_frames);
    }
}
