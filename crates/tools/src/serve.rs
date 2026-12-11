//! Asynchronous, session-scoped tools: Unix sockets or user-restricted Windows pipes.
use crate::grant::SessionGrant;
use crate::handlers::{ToolRegistry, call_tool_with_cancel, list_tools};
use crate::path::PathSandbox;
use crate::protocol::{
    TOOLS_SCHEMA_V1, ToolsCallParams, ToolsCancelParams, ToolsErrorBody, ToolsResponse,
    decode_request_line, encode_response,
};
use crate::transport::{listener_options, read_frame_async};
use interprocess::local_socket::{tokio::Stream, traits::tokio::Listener as _};
use std::collections::{HashSet, VecDeque};
#[cfg(all(test, unix))]
use std::io::BufReader;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use tokio::io::{AsyncWriteExt, BufReader as AsyncBufReader};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;

#[derive(Debug, Clone)]
pub struct ServiceWorkerConfig {
    pub socket_path: PathBuf,
    pub workspace_root: PathBuf,
    pub read_only: bool,
    pub admitted: Vec<String>,
}

/// Only the trusted activator can configure authority and concurrency.
#[derive(Debug, Clone)]
pub struct ServiceWorkerOptions {
    pub grant: SessionGrant,
    pub max_connections: usize,
    pub max_inflight: usize,
    pub commands: crate::CommandPolicy,
    pub network: crate::NetworkPolicy,
}
impl Default for ServiceWorkerOptions {
    fn default() -> Self {
        Self {
            grant: SessionGrant::default(),
            max_connections: 64,
            max_inflight: 16,
            commands: crate::CommandPolicy::default(),
            network: crate::NetworkPolicy::default(),
        }
    }
}
#[derive(Debug, Default)]
struct CancelState {
    cancelled: Mutex<(HashSet<String>, VecDeque<String>)>,
    inflight: Mutex<HashSet<String>>,
    drained: std::sync::Condvar,
    grant: SessionGrant,
}
impl CancelState {
    fn request_cancel(&self, id: &str) -> bool {
        let active = self.inflight.lock().expect("inflight").contains(id);
        let mut pending = self.cancelled.lock().expect("cancel");
        if pending.0.insert(id.to_owned()) {
            pending.1.push_back(id.to_owned());
        }
        while pending.1.len() > 1024 {
            if let Some(old) = pending.1.pop_front() {
                pending.0.remove(&old);
            }
        }
        active
    }
    fn begin(&self, id: &str) -> bool {
        self.inflight
            .lock()
            .expect("inflight")
            .insert(id.to_owned())
    }
    fn end(&self, id: &str) {
        self.inflight.lock().expect("inflight").remove(id);
        self.drained.notify_all();
        let mut pending = self.cancelled.lock().expect("cancel");
        pending.0.remove(id);
        pending.1.retain(|item| item != id);
    }
    fn is_cancelled(&self, id: &str) -> bool {
        !self.grant.is_active() || self.cancelled.lock().expect("cancel").0.contains(id)
    }
}

/// An owning lease. Drop revokes authority, cancels calls and waits for cleanup.
pub struct ServiceWorker {
    stop: watch::Sender<bool>,
    grant: SessionGrant,
    join: Option<JoinHandle<()>>,
    pub socket_path: PathBuf,
    service: ToolsService,
}

/// Trusted in-process ingress shares admission, cancellation and limits with IPC clients.
#[derive(Clone)]
pub struct ToolsService {
    sandbox: PathSandbox,
    registry: ToolRegistry,
    cancel: Arc<CancelState>,
    calls: Arc<Semaphore>,
    output: crate::OutputStore,
}

impl ToolsService {
    pub fn request(&self, request: crate::ToolsRequest) -> ToolsResponse {
        if let Err(code) = self
            .cancel
            .grant
            .authorize(request.session.as_ref(), request.authorization.as_deref())
        {
            return error_response(request.id, code, "tools session authority rejected");
        }
        if request.v != TOOLS_SCHEMA_V1 || request.id.is_empty() || request.id.len() > 256 {
            return error_response(request.id, "protocol_violation", "invalid tools envelope");
        }
        if request.method == "resources/read" {
            use std::io::{Read, Seek, SeekFrom};
            let Ok(_permit) = self.calls.try_acquire() else {
                return error_response(request.id, "busy", "tools concurrency limit reached");
            };
            if !self.cancel.begin(&request.id) {
                return error_response(request.id, "duplicate_id", "request id is already active");
            }
            let result = (|| -> std::io::Result<_> {
                let reference = request
                    .params
                    .get("reference")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or_default();
                let offset = request
                    .params
                    .get("offset")
                    .map(serde_json::Value::as_u64)
                    .unwrap_or(Some(0))
                    .ok_or_else(|| std::io::Error::other("invalid resource offset"))?;
                let length = request
                    .params
                    .get("length")
                    .map(serde_json::Value::as_u64)
                    .unwrap_or(Some(256 * 1024))
                    .ok_or_else(|| std::io::Error::other("invalid resource length"))?
                    .clamp(1, 256 * 1024);
                let mut file = self.output.open(reference)?;
                let total = file.metadata()?.len();
                if offset > total {
                    return Err(std::io::Error::other("invalid resource offset"));
                }
                file.seek(SeekFrom::Start(offset))?;
                let mut bytes = Vec::new();
                file.take(length).read_to_end(&mut bytes)?;
                let next = offset + bytes.len() as u64;
                Ok(
                    serde_json::json!({"content":String::from_utf8_lossy(&bytes),"offset":offset,"bytes":bytes.len(),"total_bytes":total,"next_offset":if next < total {Some(next)} else {None}}),
                )
            })();
            let cancelled = self.cancel.is_cancelled(&request.id);
            self.cancel.end(&request.id);
            if cancelled {
                return error_response(request.id, "cancelled", "resource read cancelled");
            }
            return match result {
                Ok(result) => ToolsResponse {
                    v: TOOLS_SCHEMA_V1.into(),
                    id: request.id,
                    result: Some(result),
                    error: None,
                },
                Err(_) => {
                    error_response(request.id, "resource_denied", "output resource unavailable")
                }
            };
        }
        if !matches!(
            request.method.as_str(),
            "tools/call" | "tools/list" | "tools/cancel" | "tools/hello"
        ) {
            return error_response(
                request.id,
                "method_not_found",
                "method requires a dedicated IPC connection",
            );
        }
        if request.method != "tools/call" {
            return dispatch(request, &self.sandbox, &self.registry, &self.cancel);
        }
        let Ok(_permit) = self.calls.try_acquire() else {
            return error_response(request.id, "busy", "tools concurrency limit reached");
        };
        if !self.cancel.begin(&request.id) {
            return error_response(request.id, "duplicate_id", "request id is already active");
        }
        let id = request.id.clone();
        let response = dispatch(request, &self.sandbox, &self.registry, &self.cancel);
        self.cancel.end(&id);
        response
    }
}
impl ServiceWorker {
    pub fn grant(&self) -> &SessionGrant {
        &self.grant
    }
    pub fn service(&self) -> ToolsService {
        self.service.clone()
    }
    pub fn stop(mut self) {
        self.shutdown();
    }
    /// Blocks on the worker itself; the process supervisor owns termination.
    pub fn wait(mut self) {
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
    fn shutdown(&mut self) {
        self.grant.revoke();
        let _ = self.stop.send(true);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
        let mut active = self.service.cancel.inflight.lock().expect("inflight");
        while !active.is_empty() {
            active = self
                .service
                .cancel
                .drained
                .wait(active)
                .expect("tools drain");
        }
    }
}
impl Drop for ServiceWorker {
    fn drop(&mut self) {
        self.shutdown();
    }
}

pub fn spawn_worker(config: ServiceWorkerConfig) -> Result<ServiceWorker, String> {
    spawn_worker_with_options(config, ServiceWorkerOptions::default())
}
pub fn spawn_worker_with_options(
    mut config: ServiceWorkerConfig,
    options: ServiceWorkerOptions,
) -> Result<ServiceWorker, String> {
    let sandbox =
        PathSandbox::new(&config.workspace_root, config.read_only).map_err(|e| e.to_string())?;
    config.workspace_root = sandbox.root().to_path_buf();
    spawn_worker_in_sandbox(config, options, sandbox)
}

/// Retains the exact directory handle selected by the host authorization service.
pub fn spawn_worker_in_sandbox(
    config: ServiceWorkerConfig,
    options: ServiceWorkerOptions,
    sandbox: PathSandbox,
) -> Result<ServiceWorker, String> {
    if sandbox.root() != config.workspace_root || sandbox.read_only() != config.read_only {
        return Err("tools worker scope does not match its pinned sandbox".into());
    }
    sandbox.validate_binding().map_err(|e| e.to_string())?;
    if options.max_connections == 0
        || options.max_inflight == 0
        || options.max_connections > 1024
        || options.max_inflight > options.max_connections
    {
        return Err("invalid tools concurrency limits".into());
    }
    #[cfg(unix)]
    if let Some(parent) = config
        .socket_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)
            .map_err(|e| e.to_string())?;
    }
    let mut commands = options.commands;
    if commands.output.is_none() {
        commands.output =
            Some(crate::OutputStore::temporary(256 * 1024 * 1024).map_err(|e| e.to_string())?);
    }
    let output = commands.output.clone().expect("output store");
    let registry = ToolRegistry::explicit(config.admitted).with_command_policy(commands);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(options.max_inflight + 2)
        .build()
        .map_err(|e| e.to_string())?;
    let listener = {
        let _entered = runtime.enter();
        listener_options(&config.socket_path)
            .and_then(|o| o.create_tokio())
            .map_err(|e| e.to_string())?
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&config.socket_path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| e.to_string())?;
    }
    let (stop, mut stopped) = watch::channel(false);
    let grant = options.grant.clone();
    let cancel = Arc::new(CancelState {
        grant: grant.clone(),
        ..CancelState::default()
    });
    let connections = Arc::new(Semaphore::new(options.max_connections));
    let calls = Arc::new(Semaphore::new(options.max_inflight));
    let service = ToolsService {
        sandbox: sandbox.clone(),
        registry: registry.clone(),
        cancel: cancel.clone(),
        calls: calls.clone(),
        output: output.clone(),
    };
    let socket_path = config.socket_path;
    let network = options.network;
    let network_budget = Arc::new(std::sync::atomic::AtomicU64::new(256 * 1024 * 1024));
    let join = thread::spawn(move || {
        runtime.block_on(async move {
        let mut clients = JoinSet::new();
        loop {
            tokio::select! {
                _ = stopped.changed() => break,
                Some(_) = clients.join_next(), if !clients.is_empty() => {},
                accepted = listener.accept() => {
                    let Ok(stream) = accepted else { break; };
                    let Ok(permit) = Arc::clone(&connections).try_acquire_owned() else { continue; };
                    #[cfg(unix)]
                    {
                        use interprocess::local_socket::traits::StreamCommon;
                        // SAFETY: geteuid has no pointer arguments.
                        if stream.peer_creds().ok().and_then(|creds| creds.euid()) != Some(unsafe { libc::geteuid() }) { continue; }
                    }
                    let sandbox = sandbox.clone(); let registry = registry.clone();
                    let cancel = Arc::clone(&cancel); let calls = Arc::clone(&calls);
                    let stopped = stopped.clone();
                    let output = output.clone();
                    let network = network.clone(); let network_budget = network_budget.clone();
                    clients.spawn(async move { let _permit = permit; handle_client(stream, sandbox, registry, cancel, calls, stopped, output, network, network_budget).await; });
                }
            }
        }
        cancel.grant.revoke();
        while clients.join_next().await.is_some() {}
    })
    });
    Ok(ServiceWorker {
        stop,
        grant,
        join: Some(join),
        socket_path,
        service,
    })
}
fn error_response(
    id: impl Into<String>,
    code: impl Into<String>,
    message: impl Into<String>,
) -> ToolsResponse {
    ToolsResponse {
        v: TOOLS_SCHEMA_V1.into(),
        id: id.into(),
        result: None,
        error: Some(ToolsErrorBody {
            code: code.into(),
            message: message.into(),
        }),
    }
}
struct ResponseWriter {
    stream: tokio::sync::Mutex<tokio::io::WriteHalf<Stream>>,
    stopped: watch::Receiver<bool>,
}
async fn write_response(writer: &ResponseWriter, response: ToolsResponse) {
    let mut bytes = match encode_response(&response) {
        Ok(bytes) => bytes,
        Err(_) => return,
    };
    if bytes.len() > crate::MAX_TOOLS_FRAME_BYTES + 1 {
        bytes = encode_response(&error_response(
            response.id,
            "output_too_large",
            "response exceeds tools frame budget",
        ))
        .expect("small response");
    }
    let mut stopped = writer.stopped.clone();
    if *stopped.borrow() {
        return;
    }
    tokio::select! {
        _ = stopped.changed() => {},
        _ = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let mut stream = writer.stream.lock().await;
            stream.write_all(&bytes).await
        }) => {}
    }
}
async fn handle_client(
    stream: Stream,
    sandbox: PathSandbox,
    registry: ToolRegistry,
    cancel: Arc<CancelState>,
    calls: Arc<Semaphore>,
    mut stopped: watch::Receiver<bool>,
    output: crate::OutputStore,
    network: crate::NetworkPolicy,
    network_budget: Arc<std::sync::atomic::AtomicU64>,
) {
    let (reader, writer) = tokio::io::split(stream);
    let mut reader = AsyncBufReader::new(reader);
    let writer = Arc::new(ResponseWriter {
        stream: tokio::sync::Mutex::new(writer),
        stopped: stopped.clone(),
    });
    let ids = Arc::new(Mutex::new(HashSet::<String>::new()));
    let mut jobs = JoinSet::new();
    loop {
        while jobs.try_join_next().is_some() {}
        let line = tokio::select! {
            _ = stopped.changed() => break,
            frame = read_frame_async(&mut reader) => match frame {
                Ok(Some(line)) => line, Ok(None) => break,
                Err(_) => { write_response(&writer, error_response("0", "protocol_violation", "invalid or oversized tools frame")).await; break; }
            }
        };
        if line.is_empty() {
            continue;
        }
        let req = match decode_request_line(&line) {
            Ok(req) => req,
            Err(_) => {
                write_response(
                    &writer,
                    error_response("0", "protocol_violation", "invalid tools frame"),
                )
                .await;
                break;
            }
        };
        if let Err(code) = cancel
            .grant
            .authorize(req.session.as_ref(), req.authorization.as_deref())
        {
            write_response(
                &writer,
                error_response(req.id, code, "tools session authority rejected"),
            )
            .await;
            continue;
        }
        if req.id.is_empty() || req.id.len() > 256 {
            write_response(
                &writer,
                error_response(
                    req.id,
                    "invalid_params",
                    "request id must contain 1..256 bytes",
                ),
            )
            .await;
            continue;
        }
        if req.v != TOOLS_SCHEMA_V1 {
            write_response(
                &writer,
                error_response(req.id, "protocol_violation", "unsupported tools schema"),
            )
            .await;
            continue;
        }
        if matches!(
            req.method.as_str(),
            "resources/open" | "resources/open_workspace" | "network/connect"
        ) {
            if !jobs.is_empty() {
                write_response(
                    &writer,
                    error_response(
                        req.id,
                        "busy",
                        "resource streams require a dedicated connection",
                    ),
                )
                .await;
                break;
            }
            let Ok(_permit) = Arc::clone(&calls).try_acquire_owned() else {
                write_response(
                    &writer,
                    error_response(req.id, "busy", "tools concurrency limit reached"),
                )
                .await;
                break;
            };
            tokio::select! {
                _ = cancel.grant.revoked() => {},
                _ = async {
                    if req.method == "network/connect" { stream_network(req, &network, &network_budget, &mut reader, &writer).await; }
                    else { stream_resource(req, &sandbox, &registry, &output, &writer).await; }
                } => {},
            }
            break;
        }
        if req.method != "tools/call" {
            write_response(&writer, dispatch(req, &sandbox, &registry, &cancel)).await;
            continue;
        }
        let Ok(permit) = Arc::clone(&calls).try_acquire_owned() else {
            write_response(
                &writer,
                error_response(req.id, "busy", "tools concurrency limit reached"),
            )
            .await;
            continue;
        };
        if !cancel.begin(&req.id) {
            write_response(
                &writer,
                error_response(req.id, "duplicate_id", "request id is already active"),
            )
            .await;
            continue;
        }
        ids.lock().expect("connection ids").insert(req.id.clone());
        let sb = sandbox.clone();
        let reg = registry.clone();
        let cancels = Arc::clone(&cancel);
        let writer = Arc::clone(&writer);
        let ids = Arc::clone(&ids);
        jobs.spawn(async move {
            let id = req.id.clone();
            let state = Arc::clone(&cancels);
            let response = tokio::task::spawn_blocking(move || {
                let _permit = permit;
                dispatch(req, &sb, &reg, &state)
            })
            .await
            .unwrap_or_else(|_| error_response(&id, "tool_failed", "tool worker failed"));
            cancels.end(&id);
            ids.lock().expect("connection ids").remove(&id);
            write_response(&writer, response).await;
        });
    }
    for id in ids.lock().expect("connection ids").iter() {
        cancel.request_cancel(id);
    }
    while jobs.join_next().await.is_some() {}
}

async fn stream_network(
    req: crate::ToolsRequest,
    policy: &crate::NetworkPolicy,
    budget: &std::sync::atomic::AtomicU64,
    reader: &mut (impl tokio::io::AsyncRead + Unpin),
    writer: &ResponseWriter,
) {
    let host = req
        .params
        .get("host")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default();
    let port = req
        .params
        .get("port")
        .and_then(serde_json::Value::as_u64)
        .and_then(|port| u16::try_from(port).ok())
        .unwrap_or(0);
    let upstream = match policy.connect(host, port).await {
        Ok(stream) => stream,
        Err(_) => {
            write_response(
                writer,
                error_response(
                    req.id,
                    "network_denied",
                    "destination is unavailable or outside the network grant",
                ),
            )
            .await;
            return;
        }
    };
    let response = ToolsResponse {
        v: TOOLS_SCHEMA_V1.into(),
        id: req.id,
        result: Some(
            serde_json::json!({"connected":true,"max_bytes":64 * 1024 * 1024,"max_duration_ms":60_000}),
        ),
        error: None,
    };
    let header = encode_response(&response).expect("network header");
    let mut stopped = writer.stopped.clone();
    if *stopped.borrow() {
        return;
    }
    let (mut upstream_read, mut upstream_write) = upstream.into_split();
    let connection_budget = std::sync::atomic::AtomicU64::new(64 * 1024 * 1024);
    tokio::select! {
        _ = stopped.changed() => {},
        _ = tokio::time::timeout(std::time::Duration::from_secs(60), async {
            let mut downstream = writer.stream.lock().await;
            downstream.write_all(&header).await?;
            tokio::try_join!(relay(reader, &mut upstream_write, budget, &connection_budget), relay(&mut upstream_read, &mut *downstream, budget, &connection_budget))
        }) => {},
    }
}

async fn relay(
    reader: &mut (impl tokio::io::AsyncRead + Unpin),
    writer: &mut (impl tokio::io::AsyncWrite + Unpin),
    session_budget: &std::sync::atomic::AtomicU64,
    connection_budget: &std::sync::atomic::AtomicU64,
) -> std::io::Result<()> {
    use std::sync::atomic::Ordering;
    use tokio::io::AsyncReadExt;
    let mut bytes = [0u8; 32 * 1024];
    loop {
        let n = reader.read(&mut bytes).await?;
        if n == 0 {
            return writer.shutdown().await;
        }
        for budget in [session_budget, connection_budget] {
            #[allow(deprecated)]
            budget
                .fetch_update(Ordering::AcqRel, Ordering::Acquire, |remaining| {
                    remaining.checked_sub(n as u64)
                })
                .map_err(|_| std::io::Error::other("network byte quota exhausted"))?;
        }
        writer.write_all(&bytes[..n]).await?;
    }
}

async fn stream_resource(
    req: crate::ToolsRequest,
    sandbox: &PathSandbox,
    registry: &ToolRegistry,
    output: &crate::OutputStore,
    writer: &ResponseWriter,
) {
    use std::io::{Seek, SeekFrom};
    use tokio::io::AsyncReadExt;
    let sandbox = sandbox.clone();
    let registry = registry.clone();
    let output = output.clone();
    let params = req.params.clone();
    let workspace = req.method == "resources/open_workspace";
    let opened = tokio::task::spawn_blocking(move || -> std::io::Result<_> {
        let mut file = if workspace {
            registry
                .ensure_admitted("Read")
                .map_err(std::io::Error::other)?;
            let path = params
                .get("file_path")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| std::io::Error::other("file_path required"))?;
            let path = sandbox.resolve(path).map_err(std::io::Error::other)?;
            sandbox.open_file(&path, false, false)?
        } else {
            output.open(
                params
                    .get("reference")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or_default(),
            )?
        };
        let total = file.metadata()?.len();
        let offset = params
            .get("offset")
            .map(serde_json::Value::as_u64)
            .unwrap_or(Some(0))
            .ok_or_else(|| std::io::Error::other("invalid offset"))?;
        if offset > total {
            return Err(std::io::Error::other("offset exceeds resource length"));
        }
        let length = params
            .get("length")
            .map(serde_json::Value::as_u64)
            .unwrap_or(Some(total - offset))
            .ok_or_else(|| std::io::Error::other("invalid length"))?
            .min(total - offset);
        file.seek(SeekFrom::Start(offset))?;
        Ok((file, total, offset, length))
    })
    .await;
    let (file, total, offset, length) = match opened {
        Ok(Ok(opened)) => opened,
        _ => {
            write_response(
                writer,
                error_response(
                    req.id,
                    "resource_denied",
                    "resource is unavailable or outside the grant",
                ),
            )
            .await;
            return;
        }
    };
    let response = ToolsResponse {
        v: TOOLS_SCHEMA_V1.into(),
        id: req.id,
        result: Some(
            serde_json::json!({ "length": length, "offset": offset, "total_bytes": total }),
        ),
        error: None,
    };
    let bytes = encode_response(&response).expect("resource header");
    let mut stopped = writer.stopped.clone();
    if *stopped.borrow() {
        return;
    }
    tokio::select! {
        _ = stopped.changed() => {},
        _ = tokio::time::timeout(std::time::Duration::from_secs(60), async {
            let mut stream = writer.stream.lock().await;
            stream.write_all(&bytes).await?;
            let mut file = tokio::fs::File::from_std(file).take(length);
            tokio::io::copy(&mut file, &mut *stream).await
        }) => {}
    }
}
fn dispatch(
    req: crate::protocol::ToolsRequest,
    sandbox: &PathSandbox,
    registry: &ToolRegistry,
    cancel: &CancelState,
) -> ToolsResponse {
    if req.v != TOOLS_SCHEMA_V1 && !req.v.is_empty() {
        return ToolsResponse {
            v: TOOLS_SCHEMA_V1.into(),
            id: req.id,
            result: None,
            error: Some(ToolsErrorBody {
                code: "protocol_violation".into(),
                message: format!("expected schema {TOOLS_SCHEMA_V1}"),
            }),
        };
    }
    match req.method.as_str() {
        "tools/hello" => ToolsResponse {
            v: TOOLS_SCHEMA_V1.into(),
            id: req.id,
            result: Some(
                serde_json::json!({ "authenticated": cancel.grant.identity().is_some(), "session": cancel.grant.identity(), "capabilities": { "session_auth": true, "persistent": true, "resources": true } }),
            ),
            error: None,
        },
        "tools/list" => ToolsResponse {
            v: TOOLS_SCHEMA_V1.into(),
            id: req.id,
            result: Some(list_tools(registry)),
            error: None,
        },
        "tools/cancel" => {
            let params: ToolsCancelParams = match serde_json::from_value(req.params.clone()) {
                Ok(p) => p,
                Err(e) => {
                    return ToolsResponse {
                        v: TOOLS_SCHEMA_V1.into(),
                        id: req.id,
                        result: None,
                        error: Some(ToolsErrorBody {
                            code: "invalid_params".into(),
                            message: e.to_string(),
                        }),
                    };
                }
            };
            let was_inflight = cancel.request_cancel(&params.id);
            ToolsResponse {
                v: TOOLS_SCHEMA_V1.into(),
                id: req.id,
                result: Some(serde_json::json!({
                    "ok": true,
                    "id": params.id,
                    "was_inflight": was_inflight,
                })),
                error: None,
            }
        }
        "tools/call" => {
            let params: ToolsCallParams = match serde_json::from_value(req.params.clone()) {
                Ok(p) => p,
                Err(e) => {
                    return ToolsResponse {
                        v: TOOLS_SCHEMA_V1.into(),
                        id: req.id,
                        result: None,
                        error: Some(ToolsErrorBody {
                            code: "invalid_params".into(),
                            message: e.to_string(),
                        }),
                    };
                }
            };
            if cancel.is_cancelled(&req.id) {
                return ToolsResponse {
                    v: TOOLS_SCHEMA_V1.into(),
                    id: req.id,
                    result: None,
                    error: Some(ToolsErrorBody {
                        code: "cancelled".into(),
                        message: "tools/call cancelled".into(),
                    }),
                };
            }
            let call_id = req.id.clone();
            let cancel_flag = || cancel.is_cancelled(&call_id);
            let out = call_tool_with_cancel(
                registry,
                sandbox,
                &params.name,
                &params.arguments,
                Some(&cancel_flag),
            );
            let cancelled = cancel.is_cancelled(&req.id)
                || matches!(out, Err(crate::handlers::ToolError::Cancelled));
            if cancelled {
                return ToolsResponse {
                    v: TOOLS_SCHEMA_V1.into(),
                    id: req.id,
                    result: None,
                    error: Some(ToolsErrorBody {
                        code: "cancelled".into(),
                        message: "tools/call cancelled".into(),
                    }),
                };
            }
            match out {
                Ok(result) => ToolsResponse {
                    v: TOOLS_SCHEMA_V1.into(),
                    id: req.id,
                    result: Some(result),
                    error: None,
                },
                Err(e) => {
                    let code = match &e {
                        crate::handlers::ToolError::NotAdmitted(_) => "not_admitted",
                        crate::handlers::ToolError::Unknown(_) => "unknown_tool",
                        crate::handlers::ToolError::InvalidArgs(_) => "invalid_params",
                        crate::handlers::ToolError::Cancelled => "cancelled",
                        crate::handlers::ToolError::ResourceExhausted(_) => "resource_exhausted",
                        _ => "tool_failed",
                    };
                    ToolsResponse {
                        v: TOOLS_SCHEMA_V1.into(),
                        id: req.id,
                        result: None,
                        error: Some(ToolsErrorBody {
                            code: code.into(),
                            message: e.to_string(),
                        }),
                    }
                }
            }
        }
        other => ToolsResponse {
            v: TOOLS_SCHEMA_V1.into(),
            id: req.id,
            result: None,
            error: Some(ToolsErrorBody {
                code: "method_not_found".into(),
                message: format!("unknown method `{other}`"),
            }),
        },
    }
}
#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use serde_json::json;
    use std::io::{BufRead, Write};
    use std::os::unix::net::UnixStream;

    #[test]
    fn list_and_call_over_socket() {
        let root = std::env::temp_dir().join(format!("krun-tw-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let sock = root.join("tools.sock");
        let worker = spawn_worker(ServiceWorkerConfig {
            socket_path: sock.clone(),
            workspace_root: root.clone(),
            read_only: false,
            admitted: vec!["Read".into(), "Write".into()],
        })
        .unwrap();

        let mut stream = UnixStream::connect(&sock).unwrap();
        let req = json!({
            "v": TOOLS_SCHEMA_V1,
            "id": "1",
            "method": "tools/call",
            "params": {"name":"Write","arguments":{"file_path":"t.txt","content":"z"}}
        });
        stream.write_all(format!("{req}\n").as_bytes()).unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert!(line.contains("\"ok\":true") || line.contains("\"ok\": true"));

        worker.stop();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn cancel_idle_id_ack() {
        let root = std::env::temp_dir().join(format!("krun-tw-c-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let sock = root.join("tools.sock");
        let worker = spawn_worker(ServiceWorkerConfig {
            socket_path: sock.clone(),
            workspace_root: root.clone(),
            read_only: false,
            admitted: vec!["Read".into()],
        })
        .unwrap();

        let mut stream = UnixStream::connect(&sock).unwrap();
        let req = json!({
            "v": TOOLS_SCHEMA_V1,
            "id": "c1",
            "method": "tools/cancel",
            "params": {"id": "missing-call"}
        });
        stream.write_all(format!("{req}\n").as_bytes()).unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert!(line.contains("\"ok\":true") || line.contains("\"ok\": true"));
        assert!(line.contains("was_inflight"));

        worker.stop();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn cancel_inflight_bash_kills_child() {
        let root = std::env::temp_dir().join(format!("krun-tw-bash-c-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let sock = root.join("tools.sock");
        let worker = spawn_worker(ServiceWorkerConfig {
            socket_path: sock.clone(),
            workspace_root: root.clone(),
            read_only: false,
            admitted: vec!["Bash".into()],
        })
        .unwrap();

        let sock_call = sock.clone();
        let caller = thread::spawn(move || {
            let mut stream = UnixStream::connect(&sock_call).unwrap();
            // Long deadline: cancel must win before sleep finishes.
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(15)));
            let req = json!({
                "v": TOOLS_SCHEMA_V1,
                "id": "slow-bash",
                "method": "tools/call",
                "params": {
                    "name": "Bash",
                    "arguments": {"command": "sleep 30", "timeout_ms": 60000}
                }
            });
            stream.write_all(format!("{req}\n").as_bytes()).unwrap();
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            line
        });

        // Wait until the bash call is inflight, then cancel on a second connection.
        thread::sleep(std::time::Duration::from_millis(200));
        let mut cancel_stream = UnixStream::connect(&sock).unwrap();
        let cancel_req = json!({
            "v": TOOLS_SCHEMA_V1,
            "id": "cancel-1",
            "method": "tools/cancel",
            "params": {"id": "slow-bash"}
        });
        cancel_stream
            .write_all(format!("{cancel_req}\n").as_bytes())
            .unwrap();
        let mut cancel_reader = BufReader::new(cancel_stream);
        let mut cancel_line = String::new();
        cancel_reader.read_line(&mut cancel_line).unwrap();
        assert!(
            cancel_line.contains("\"ok\":true") || cancel_line.contains("\"ok\": true"),
            "cancel ack: {cancel_line}"
        );
        assert!(
            cancel_line.contains("\"was_inflight\":true")
                || cancel_line.contains("\"was_inflight\": true"),
            "expected inflight cancel: {cancel_line}"
        );

        let call_line = caller.join().unwrap();
        assert!(
            call_line.contains("cancelled"),
            "expected cancelled tools/call, got: {call_line}"
        );

        worker.stop();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn spawn_worker_rejects_windows_named_pipe() {
        let res = spawn_worker(ServiceWorkerConfig {
            socket_path: std::path::PathBuf::from(r"\\.\pipe\krun-tools-test"),
            workspace_root: std::env::temp_dir(),
            read_only: false,
            admitted: vec!["Read".into()],
        });
        let Err(err) = res else {
            panic!("named pipe must FailClosed");
        };
        assert!(
            err.contains("not_implemented") || err.contains("named-pipe"),
            "unexpected err: {err}"
        );
    }
}
