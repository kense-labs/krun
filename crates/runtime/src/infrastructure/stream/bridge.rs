//! AcpStream bridge: local socket ↔ harness NDJSON (architecture S1/S3/S10).
//!
//! Line-framed ACP: idle 60s / frame >16MiB / batch → `-32600` + break + O2 audit.
//! Violation/idle/initialize-timeout → FailClosed hook (deactivate + seal).

use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{ChildStdin, ChildStdout};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;
#[cfg(unix)]
use std::time::Instant;

use interprocess::local_socket::{
    Stream,
    traits::{Listener, Stream as IpStream},
};
use serde_json::json;

use crate::error::{Error, Result};
use crate::infrastructure::audit::AuditLog;
use crate::infrastructure::local_socket_name::endpoint_for_handle;
use crate::infrastructure::stream::frame::{MAX_FRAME_BYTES, decode_frame_line};
use crate::infrastructure::stream::idle::IDLE_READ_TIMEOUT;
#[cfg(unix)]
use crate::infrastructure::stream::idle::set_recv_timeout;

/// Resilience §1: ACP `initialize` budget.
pub const INITIALIZE_TIMEOUT: Duration = Duration::from_secs(15);

/// Invoked once on stream FailClosed (idle / frame / initialize timeout).
pub type StreamFailHook = Arc<dyn Fn(String, u64, String) + Send + Sync>;

/// Optional O2 audit + FailClosed context for stream violations.
#[derive(Clone)]
pub struct BridgeAudit {
    pub log: Option<Arc<AuditLog>>,
    pub task_id: String,
    pub generation: u64,
    fail_once: Arc<AtomicBool>,
    pub on_fail: Option<StreamFailHook>,
    /// Set when an `initialize` result for the pending request id is observed.
    pub initialize_ok: Arc<AtomicBool>,
    pending_init_id: Arc<Mutex<Option<serde_json::Value>>>,
    /// Negotiated version from activate (S8); Agent must echo it as `protocolVersion`.
    pub expected_acp_version: Option<String>,
}

impl BridgeAudit {
    #[must_use]
    pub fn new(task_id: impl Into<String>, generation: u64) -> Self {
        Self {
            log: None,
            task_id: task_id.into(),
            generation,
            fail_once: Arc::new(AtomicBool::new(false)),
            on_fail: None,
            initialize_ok: Arc::new(AtomicBool::new(false)),
            pending_init_id: Arc::new(Mutex::new(None)),
            expected_acp_version: None,
        }
    }

    #[must_use]
    pub fn with_log(mut self, log: Arc<AuditLog>) -> Self {
        self.log = Some(log);
        self
    }

    #[must_use]
    pub fn with_on_fail(mut self, hook: StreamFailHook) -> Self {
        self.on_fail = Some(hook);
        self
    }

    #[must_use]
    pub fn with_expected_acp_version(mut self, version: impl Into<String>) -> Self {
        self.expected_acp_version = Some(version.into());
        self
    }

    fn emit(&self, detail: &str) {
        if let Some(log) = &self.log {
            let _ = log.protocol_violation(Some(&self.task_id), Some(self.generation), detail);
        }
    }

    /// Audit + one-shot FailClosed hook (never joins the calling pump thread).
    fn trigger_fail(&self, stop: &AtomicBool, detail: &str) {
        stop.store(true, Ordering::Relaxed);
        if self.fail_once.swap(true, Ordering::SeqCst) {
            return;
        }
        self.emit(detail);
        if let Some(h) = &self.on_fail {
            let tid = self.task_id.clone();
            let g = self.generation;
            let d = detail.to_string();
            let h = Arc::clone(h);
            thread::spawn(move || h(tid, g, d));
        }
    }
}

/// Bidirectional bridge bound to a filesystem socket path.
pub struct AcpBridge {
    pub path: PathBuf,
    stop: Arc<AtomicBool>,
    #[cfg(unix)]
    client: Arc<Mutex<Option<Arc<Stream>>>>,
    join: Option<JoinHandle<()>>,
}

impl AcpBridge {
    /// Listen on `path`; when Core connects, pump framed ACP until stop/EOF/idle/violation.
    pub fn spawn(
        path: impl Into<PathBuf>,
        child_in: ChildStdin,
        child_out: ChildStdout,
        audit: Option<BridgeAudit>,
    ) -> Result<Self> {
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            let _ = set_recv_timeout(child_out.as_raw_fd(), IDLE_READ_TIMEOUT);
        }
        Self::spawn_rw_with(
            path,
            Box::new(child_in),
            Box::new(child_out),
            IDLE_READ_TIMEOUT,
            audit,
        )
    }

    /// Same as [`Self::spawn`] for any Read/Write peer.
    pub fn spawn_rw(
        path: impl Into<PathBuf>,
        peer_in: Box<dyn Write + Send>,
        peer_out: Box<dyn Read + Send>,
        audit: Option<BridgeAudit>,
    ) -> Result<Self> {
        Self::spawn_rw_with(path, peer_in, peer_out, IDLE_READ_TIMEOUT, audit)
    }

    pub(crate) fn spawn_rw_with(
        path: impl Into<PathBuf>,
        peer_in: Box<dyn Write + Send>,
        mut peer_out: Box<dyn Read + Send>,
        idle: Duration,
        audit: Option<BridgeAudit>,
    ) -> Result<Self> {
        let logical = path.into();
        #[cfg(unix)]
        if let Some(parent) = logical.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let _ = std::fs::remove_file(&logical);

        let endpoint = endpoint_for_handle(&logical)?;
        let path = PathBuf::from(&endpoint.handle);
        let listener = tools::secure_listener_options(&path)?
            .create_sync()
            .map_err(|e| Error::fail_closed(format!("stream listen: {e}")))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
        }

        let stop = Arc::new(AtomicBool::new(false));
        let stop_t = Arc::clone(&stop);
        #[cfg(unix)]
        let client = Arc::new(Mutex::new(None));
        #[cfg(unix)]
        let client_t = Arc::clone(&client);
        // Prefer removing the logical sidecar (Windows) or UDS node (Unix).
        let path_t = logical;
        let audit_t = audit;

        let join = thread::spawn(move || {
            let client = loop {
                if stop_t.load(Ordering::Relaxed) {
                    let _ = std::fs::remove_file(&path_t);
                    return;
                }
                match listener.accept() {
                    Ok(c) => break c,
                    Err(e) => {
                        // On Windows, busy-looping accept Err without a blocking wait
                        // leaves clients stuck in ConnectNamedPipe. FailClosed instead.
                        if stop_t.load(Ordering::Relaxed) {
                            let _ = std::fs::remove_file(&path_t);
                            return;
                        }
                        #[cfg(windows)]
                        {
                            eprintln!("krun: AcpStream accept error: {e}");
                            let _ = std::fs::remove_file(&path_t);
                            return;
                        }
                        #[cfg(not(windows))]
                        {
                            let _ = e;
                            thread::sleep(Duration::from_millis(20));
                        }
                    }
                }
            };

            if stop_t.load(Ordering::Relaxed) {
                let _ = std::fs::remove_file(&path_t);
                return;
            }

            // P8: data-plane accept must be same user (matches control plane).
            #[cfg(unix)]
            {
                use interprocess::local_socket::Stream as LsStream;
                use std::os::fd::{AsFd, AsRawFd};
                let auth = match &client {
                    LsStream::UdSocket(s) => {
                        crate::infrastructure::local_peer::authorize_same_uid(s.as_fd().as_raw_fd())
                    }
                };
                if let Err(e) = auth {
                    if let Some(ref a) = audit_t {
                        a.trigger_fail(&stop_t, &format!("AcpStream unauthorized: {e}"));
                    }
                    let _ = std::fs::remove_file(&path_t);
                    return;
                }
            }
            #[cfg(windows)]
            {
                if let Err(e) = crate::infrastructure::local_peer::authorize_windows_peer(&client) {
                    if let Some(ref a) = audit_t {
                        a.trigger_fail(&stop_t, &format!("AcpStream unauthorized: {e}"));
                    }
                    let _ = std::fs::remove_file(&path_t);
                    return;
                }
            }

            // interprocess ≥2.4.7: Arc<Stream> (+ &Stream: Read+Write) instead of split/try_clone.
            // Unix: SO_RCVTIMEO. Windows NPFS: timeouts unsupported → nonblocking + pump idle.
            let _ = client.set_recv_timeout(Some(idle));
            #[cfg(windows)]
            {
                if let Err(e) = client.set_nonblocking(true) {
                    eprintln!("krun: AcpStream set_nonblocking: {e}");
                    let _ = std::fs::remove_file(&path_t);
                    return;
                }
            }
            let client = Arc::new(client);
            let mut client_read = ArcStreamRead(Arc::clone(&client));
            let mut client_write = ArcStreamWrite(Arc::clone(&client));
            let mut client_write_reply = ArcStreamWrite(Arc::clone(&client));

            // initialize 15s watchdog (resilience §1).
            if let Some(ref a) = audit_t {
                let stop_w = Arc::clone(&stop_t);
                let init_ok = Arc::clone(&a.initialize_ok);
                let audit_w = a.clone();
                thread::spawn(move || {
                    thread::sleep(INITIALIZE_TIMEOUT);
                    if stop_w.load(Ordering::Relaxed) || init_ok.load(Ordering::Relaxed) {
                        return;
                    }
                    audit_w.trigger_fail(&stop_w, "ACP initialize exceeded 15s");
                });
            }

            #[cfg(unix)]
            {
                let mut slot = client_t.lock().expect("bridge client lock");
                if stop_t.load(Ordering::Relaxed) {
                    let _ = std::fs::remove_file(&path_t);
                    return;
                }
                *slot = Some(Arc::clone(&client));
            }
            // Share agent stdin so Client→Agent forward and Agent→Client batch replies both work.
            let agent_in = Arc::new(Mutex::new(peer_in));
            let mut agent_forward = SharedWrite(Arc::clone(&agent_in));
            let mut agent_reply = SharedWrite(Arc::clone(&agent_in));

            let stop_w = Arc::clone(&stop_t);
            let audit_w = audit_t.clone();
            let idle_w = idle;
            let to_peer = thread::spawn(move || {
                pump_framed(
                    &mut client_read,
                    &mut agent_forward,
                    &mut client_write_reply,
                    &stop_w,
                    audit_w.as_ref(),
                    PumpRole::ClientToAgent,
                    idle_w,
                );
            });
            let stop_r = Arc::clone(&stop_t);
            let audit_r = audit_t;
            let idle_r = idle;
            let from_peer = thread::spawn(move || {
                pump_framed(
                    &mut peer_out,
                    &mut client_write,
                    &mut agent_reply,
                    &stop_r,
                    audit_r.as_ref(),
                    PumpRole::AgentToClient,
                    idle_r,
                );
            });
            let _ = to_peer.join();
            let _ = from_peer.join();
            #[cfg(unix)]
            client_t.lock().expect("bridge client lock").take();
            let _ = std::fs::remove_file(&path_t);
        });

        // Windows: ConnectNamedPipe needs a brief head-start. Unix: poll until the
        // UDS node exists (usually <<50ms) instead of a fixed sleep.
        #[cfg(windows)]
        thread::sleep(Duration::from_millis(50));
        #[cfg(unix)]
        {
            let deadline = Instant::now() + Duration::from_millis(50);
            while !path.exists() && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(1));
            }
        }

        Ok(Self {
            path,
            stop,
            #[cfg(unix)]
            client,
            join: Some(join),
        })
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Bridge thread still running (and, on Unix, UDS node still present).
    #[must_use]
    pub fn is_alive(&self) -> bool {
        !self.stop.load(Ordering::Relaxed)
            && self.join.as_ref().is_some_and(|join| !join.is_finished())
            && (!cfg!(unix) || self.path.exists())
    }

    /// Signal stop without joining (safe from FailClosed hook / pump context).
    pub fn request_stop(&self) {
        self.stop.store(true, Ordering::Relaxed);
        #[cfg(unix)]
        if let Some(client) = self.client.lock().expect("bridge client lock").as_ref() {
            use std::os::fd::{AsFd, AsRawFd};
            // Interrupt a live peer read instead of waiting for its idle timeout.
            let Stream::UdSocket(stream) = &**client;
            // SAFETY: the mutex guard keeps the shared socket open for this call.
            unsafe {
                libc::shutdown(stream.as_fd().as_raw_fd(), libc::SHUT_RDWR);
            }
        }
        if let Ok(ep) = crate::infrastructure::local_socket_name::endpoint_for_handle(&self.path) {
            let _ = Stream::connect(ep.name);
        } else {
            use interprocess::local_socket::{GenericFilePath, ToFsName};
            if let Ok(name) = self.path.clone().to_fs_name::<GenericFilePath>() {
                let _ = Stream::connect(name);
            }
        }
    }

    pub fn shutdown(mut self) {
        self.request_stop();
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
        let _ = std::fs::remove_file(&self.path);
    }
}

#[derive(Clone, Copy)]
enum PumpRole {
    ClientToAgent,
    AgentToClient,
}

/// Mutex-backed writer so forward + batch-reply can share agent stdin.
struct SharedWrite(Arc<Mutex<Box<dyn Write + Send>>>);

impl Write for SharedWrite {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("shared write").write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.0.lock().expect("shared write").flush()
    }
}

struct ArcStreamRead(Arc<Stream>);
impl Read for ArcStreamRead {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        (&*self.0).read(buf)
    }
}

struct ArcStreamWrite(Arc<Stream>);
impl Write for ArcStreamWrite {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        (&*self.0).write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        (&*self.0).flush()
    }
}

/// NDJSON pump: one JSON-RPC object per line; enforce idle / size / S2 / S11.
fn pump_framed(
    reader: &mut dyn Read,
    forward: &mut dyn Write,
    reply: &mut dyn Write,
    stop: &AtomicBool,
    audit: Option<&BridgeAudit>,
    role: PumpRole,
    idle: Duration,
) {
    use std::time::Instant;
    let mut pending = Vec::new();
    let mut buf = [0u8; 8192];
    let mut last_progress = Instant::now();
    while !stop.load(Ordering::Relaxed) {
        match reader.read(&mut buf) {
            Ok(0) => {
                // Windows nonblocking NPFS may report "no data" as Ok(0) on the
                // client half. Child stdout EOF must still break the agent→client pump.
                #[cfg(windows)]
                if matches!(role, PumpRole::ClientToAgent) {
                    if last_progress.elapsed() >= idle {
                        if let Some(a) = audit {
                            a.trigger_fail(stop, "ACP idle read timeout (60s)");
                        }
                        return;
                    }
                    thread::sleep(Duration::from_millis(10));
                    continue;
                }
                break;
            }
            Ok(n) => {
                last_progress = Instant::now();
                for &b in &buf[..n] {
                    if b == b'\n' {
                        let line = match std::str::from_utf8(&pending) {
                            Ok(s) => s,
                            Err(_) => {
                                if let Some(a) = audit {
                                    a.trigger_fail(stop, "ACP frame is not valid UTF-8");
                                }
                                return;
                            }
                        };
                        match decode_frame_line(line) {
                            Ok(frame) => {
                                if !note_initialize(audit, role, &frame.value, stop) {
                                    return;
                                }
                                if forward.write_all(&pending).is_err()
                                    || forward.write_all(b"\n").is_err()
                                {
                                    return;
                                }
                                let _ = forward.flush();
                            }
                            Err(e) => {
                                let detail = e.to_string();
                                if detail.contains("batch") {
                                    let _ = write_batch_rejected(reply);
                                }
                                if let Some(a) = audit {
                                    a.trigger_fail(stop, &detail);
                                }
                                return;
                            }
                        }
                        pending.clear();
                    } else {
                        pending.push(b);
                        if pending.len() > MAX_FRAME_BYTES {
                            if let Some(a) = audit {
                                a.trigger_fail(
                                    stop,
                                    &format!("ACP frame exceeds {MAX_FRAME_BYTES} bytes"),
                                );
                            }
                            return;
                        }
                    }
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => {
                if last_progress.elapsed() >= idle {
                    if let Some(a) = audit {
                        a.trigger_fail(stop, "ACP idle read timeout (60s)");
                    }
                    return;
                }
                continue;
            }
            Err(e) if is_idle_timeout(&e) => {
                if let Some(a) = audit {
                    a.trigger_fail(stop, "ACP idle read timeout (60s)");
                }
                return;
            }
            Err(e)
                if e.kind() == ErrorKind::WouldBlock
                    || e.kind() == ErrorKind::TimedOut
                    // ERROR_NO_DATA (232) on nonblocking Win32 named-pipe reads.
                    || e.raw_os_error() == Some(232) =>
            {
                // Windows NPFS: nonblocking read + software idle deadline.
                if last_progress.elapsed() >= idle {
                    if let Some(a) = audit {
                        a.trigger_fail(stop, "ACP idle read timeout (60s)");
                    }
                    return;
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(_) => return,
        }
    }
}

/// Returns false when initialize negotiation FailClosed (caller must stop pumping).
fn note_initialize(
    audit: Option<&BridgeAudit>,
    role: PumpRole,
    value: &serde_json::Value,
    stop: &AtomicBool,
) -> bool {
    let Some(a) = audit else {
        return true;
    };
    match role {
        PumpRole::ClientToAgent => {
            if value.get("method").and_then(|m| m.as_str()) == Some("initialize") {
                let id = value.get("id").cloned();
                *a.pending_init_id.lock().expect("init id lock") = id;
            }
            true
        }
        PumpRole::AgentToClient => {
            if value.get("error").is_some() {
                let pending = a.pending_init_id.lock().expect("init id lock");
                if pending.as_ref() == value.get("id") {
                    drop(pending);
                    a.trigger_fail(stop, "ACP initialize returned error");
                    return false;
                }
                return true;
            }
            let Some(result) = value.get("result") else {
                return true;
            };
            let pending = a.pending_init_id.lock().expect("init id lock");
            let Some(ref want_id) = *pending else {
                return true;
            };
            if value.get("id") != Some(want_id) {
                return true;
            }
            drop(pending);
            let Some(want_ver) = a.expected_acp_version.as_deref() else {
                a.initialize_ok.store(true, Ordering::Relaxed);
                return true;
            };
            let got = result
                .get("protocolVersion")
                .or_else(|| result.get("protocol_version"))
                .and_then(|v| v.as_str());
            match got {
                Some(v) if v == want_ver => {
                    a.initialize_ok.store(true, Ordering::Relaxed);
                    true
                }
                Some(v) => {
                    a.trigger_fail(
                        stop,
                        &format!("ACP initialize protocolVersion `{v}` != negotiated `{want_ver}`"),
                    );
                    false
                }
                None => {
                    a.trigger_fail(
                        stop,
                        "ACP initialize result missing protocolVersion (S8/O5)",
                    );
                    false
                }
            }
        }
    }
}

fn write_batch_rejected(reply: &mut dyn Write) -> std::io::Result<()> {
    // S11: JSON-RPC Invalid Request
    let body = json!({
        "jsonrpc": "2.0",
        "id": null,
        "error": {
            "code": -32600,
            "message": "ACP batch arrays are forbidden"
        }
    });
    let mut line = serde_json::to_string(&body).unwrap_or_default();
    line.push('\n');
    reply.write_all(line.as_bytes())?;
    reply.flush()?;
    Ok(())
}

fn is_idle_timeout(err: &std::io::Error) -> bool {
    matches!(err.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock)
}

impl Drop for AcpBridge {
    fn drop(&mut self) {
        self.request_stop();
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
        let _ = std::fs::remove_file(&self.path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::sync::mpsc;

    fn test_dir(label: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("krun-bridge-{}-{}", label, std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn idle_timeout_breaks_and_audits() {
        let dir = test_dir("idle");
        let audit_dir = dir.join("audit");
        let log = Arc::new(AuditLog::open(&audit_dir).unwrap());
        let sock = dir.join("acp.sock");

        let (tx, _rx) = mpsc::channel::<Vec<u8>>();
        struct Sink(mpsc::Sender<Vec<u8>>);
        impl Write for Sink {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                let _ = self.0.send(buf.to_vec());
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let peer_out: Box<dyn Read + Send> = Box::new(Cursor::new(Vec::<u8>::new()));
        let peer_in: Box<dyn Write + Send> = Box::new(Sink(tx));

        let fail_hit = Arc::new(AtomicBool::new(false));
        let fail_hit_t = Arc::clone(&fail_hit);
        let bridge = AcpBridge::spawn_rw_with(
            &sock,
            peer_in,
            peer_out,
            Duration::from_millis(150),
            Some(
                BridgeAudit::new("t-idle", 7)
                    .with_log(Arc::clone(&log))
                    .with_on_fail(Arc::new(move |_, _, _| {
                        fail_hit_t.store(true, Ordering::SeqCst);
                    })),
            ),
        )
        .unwrap();

        // Mark initialize ok so 15s watchdog does not fire in this short test.
        // (audit.initialize_ok is inside bridge — set via connecting and sleeping only idle)
        let ep =
            crate::infrastructure::local_socket_name::endpoint_for_handle(bridge.path()).unwrap();
        let _client = Stream::connect(ep.name).expect("connect acp");
        thread::sleep(Duration::from_millis(400));
        bridge.shutdown();

        let text = std::fs::read_to_string(log.path()).unwrap();
        assert!(
            text.contains("protocol_violation") && text.contains("idle"),
            "audit missing idle: {text}"
        );
        assert!(
            fail_hit.load(Ordering::SeqCst),
            "FailClosed hook not called"
        );
    }

    #[test]
    fn agent_to_client_batch_writes_invalid_request_to_agent() {
        let dir = test_dir("batch-a2c");
        let sock = dir.join("acp.sock");

        // Agent emits a batch line (must end with `\n` for framing).
        let agent_out = Cursor::new({
            let mut v = br#"[{"jsonrpc":"2.0","method":"x"}]"#.to_vec();
            v.push(b'\n');
            v
        });
        let (tx, rx) = mpsc::channel::<Vec<u8>>();
        struct Sink(mpsc::Sender<Vec<u8>>);
        impl Write for Sink {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                let _ = self.0.send(buf.to_vec());
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let bridge = AcpBridge::spawn_rw_with(
            &sock,
            Box::new(Sink(tx)),
            Box::new(agent_out),
            Duration::from_secs(5),
            Some(BridgeAudit::new("t-a2c", 1)),
        )
        .unwrap();

        let ep =
            crate::infrastructure::local_socket_name::endpoint_for_handle(bridge.path()).unwrap();
        let _client = Stream::connect(ep.name).unwrap();
        // Agent stdin should receive -32600 (shared write path).
        let mut got = Vec::new();
        for _ in 0..30 {
            if let Ok(chunk) = rx.try_recv() {
                got.extend(chunk);
                if got.contains(&b'\n') {
                    break;
                }
            }
            thread::sleep(Duration::from_millis(20));
        }
        bridge.shutdown();
        let reply = String::from_utf8_lossy(&got);
        assert!(
            reply.contains("-32600"),
            "agent must receive -32600 for its batch: {reply}"
        );
    }

    #[test]
    fn batch_writes_invalid_request_then_stops() {
        let dir = test_dir("batch");
        let audit_dir = dir.join("audit");
        let log = Arc::new(AuditLog::open(&audit_dir).unwrap());
        let sock = dir.join("acp.sock");

        let (tx, rx) = mpsc::channel::<Vec<u8>>();
        struct Sink(mpsc::Sender<Vec<u8>>);
        impl Write for Sink {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                let _ = self.0.send(buf.to_vec());
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let peer_out: Box<dyn Read + Send> = Box::new(Cursor::new(Vec::<u8>::new()));
        let peer_in: Box<dyn Write + Send> = Box::new(Sink(tx));

        let bridge = AcpBridge::spawn_rw_with(
            &sock,
            peer_in,
            peer_out,
            Duration::from_secs(5),
            Some(BridgeAudit::new("t-batch", 1).with_log(Arc::clone(&log))),
        )
        .unwrap();

        let ep =
            crate::infrastructure::local_socket_name::endpoint_for_handle(bridge.path()).unwrap();
        let mut client = Stream::connect(ep.name).unwrap();
        let _ = client.write_all(br#"[{"jsonrpc":"2.0","method":"x"}]"#);
        let _ = client.write_all(b"\n");
        let _ = client.flush();

        let mut got = Vec::new();
        let mut buf = [0u8; 512];
        // Read -32600 reply from bridge.
        for _ in 0..20 {
            if let Ok(n) = client.read(&mut buf) {
                if n > 0 {
                    got.extend_from_slice(&buf[..n]);
                    if got.contains(&b'\n') {
                        break;
                    }
                }
            }
            thread::sleep(Duration::from_millis(20));
        }
        bridge.shutdown();

        let reply = String::from_utf8_lossy(&got);
        assert!(
            reply.contains("-32600") && reply.contains("batch"),
            "missing -32600 reply: {reply}"
        );
        // Must not forward batch to agent.
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn initialize_protocol_version_mismatch_fail_closes() {
        let dir = test_dir("init-ver");
        let audit_dir = dir.join("audit");
        let log = Arc::new(AuditLog::open(&audit_dir).unwrap());
        let sock = dir.join("acp.sock");

        // Agent answers initialize with wrong protocolVersion.
        let agent_out = Cursor::new(
            concat!(
                r#"{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"9"}}"#,
                "\n"
            )
            .as_bytes()
            .to_vec(),
        );
        let (tx, rx) = mpsc::channel::<Vec<u8>>();
        struct AgentOut(mpsc::Receiver<Vec<u8>>, Cursor<Vec<u8>>);
        impl Read for AgentOut {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.1.position() == 0 {
                    self.0
                        .recv_timeout(Duration::from_secs(5))
                        .map_err(std::io::Error::other)?;
                }
                self.1.read(buf)
            }
        }
        struct Sink(mpsc::Sender<Vec<u8>>);
        impl Write for Sink {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                let _ = self.0.send(buf.to_vec());
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let (fail_tx, fail_rx) = mpsc::channel();
        let bridge = AcpBridge::spawn_rw_with(
            &sock,
            Box::new(Sink(tx)),
            Box::new(AgentOut(rx, agent_out)),
            Duration::from_secs(5),
            Some(
                BridgeAudit::new("t-init", 1)
                    .with_log(Arc::clone(&log))
                    .with_expected_acp_version("1")
                    .with_on_fail(Arc::new(move |_, _, _| {
                        let _ = fail_tx.send(());
                    })),
            ),
        )
        .unwrap();

        let ep =
            crate::infrastructure::local_socket_name::endpoint_for_handle(bridge.path()).unwrap();
        let mut client = Stream::connect(ep.name).unwrap();
        let _ = client.write_all(br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#);
        let _ = client.write_all(b"\n");
        let _ = client.flush();
        let failed = fail_rx.recv_timeout(Duration::from_secs(5)).is_ok();
        bridge.shutdown();

        assert!(failed, "version mismatch must FailClosed");
        let text = std::fs::read_to_string(log.path()).unwrap();
        assert!(
            text.contains("protocolVersion") || text.contains("protocol_violation"),
            "audit missing version fail: {text}"
        );
    }

    #[test]
    fn oversized_frame_audits_and_stops() {
        let dir = test_dir("big");
        let audit_dir = dir.join("audit");
        let log = Arc::new(AuditLog::open(&audit_dir).unwrap());
        let sock = dir.join("acp.sock");

        let (tx, rx) = mpsc::channel::<Vec<u8>>();
        struct Sink(mpsc::Sender<Vec<u8>>);
        impl Write for Sink {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                let _ = self.0.send(buf.to_vec());
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let peer_out: Box<dyn Read + Send> = Box::new(Cursor::new(Vec::<u8>::new()));
        let peer_in: Box<dyn Write + Send> = Box::new(Sink(tx));

        let bridge = AcpBridge::spawn_rw_with(
            &sock,
            peer_in,
            peer_out,
            Duration::from_secs(5),
            Some(BridgeAudit::new("t-big", 1).with_log(Arc::clone(&log))),
        )
        .unwrap();

        let ep =
            crate::infrastructure::local_socket_name::endpoint_for_handle(bridge.path()).unwrap();
        let mut client = Stream::connect(ep.name).unwrap();
        let chunk = vec![b'x'; MAX_FRAME_BYTES + 8];
        let _ = client.write_all(&chunk);
        let _ = client.flush();
        thread::sleep(Duration::from_millis(200));
        bridge.shutdown();

        assert!(rx.try_recv().is_err());
        let text = std::fs::read_to_string(log.path()).unwrap();
        assert!(
            text.contains("protocol_violation") && text.contains("exceeds"),
            "audit missing oversized: {text}"
        );
    }
}
