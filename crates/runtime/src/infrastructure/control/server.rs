//! Local-socket control server (architecture P8).
//!
//! Unix: `std::os::unix::net` + peer UID check (`getpeereid` / `SO_PEERCRED`).
//! Windows: `interprocess` named local socket (pipe).

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
#[cfg(unix)]
use std::time::Duration;

/// Resilience §1: control-plane single-call idle/read budget.
#[cfg(unix)]
const CONTROL_IO_TIMEOUT: Duration = Duration::from_secs(5);

use serde_json::json;

use crate::application::{ActivateCommand, RuntimeSvc};
use crate::domain::{
    ContentDigest, ControlErrorCode, Generation, HandoffAbortCmd, HandoffCommitCmd,
    HandoffPrepareCmd,
};
use crate::error::Error;
use crate::infrastructure::control::protocol::{
    ActivateOk, ActivateParams, CONTROL_SCHEMA, ControlResponse, DeactivateParams, GcPinsParams,
    ReclaimPinParams, ValidateParams, encode_response, parse_request_line,
};

#[derive(Debug, Clone)]
pub struct ControlPaths {
    pub sock: PathBuf,
}

/// True when a peer can connect to the control socket (doctor / health).
#[must_use]
pub fn control_socket_listening(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::net::UnixStream;
        if !path.exists() {
            return false;
        }
        UnixStream::connect(path).is_ok()
    }
    #[cfg(not(unix))]
    {
        use interprocess::local_socket::{Stream, traits::Stream as _};
        let Ok(ep) = crate::infrastructure::local_socket_name::endpoint_for_handle(path) else {
            return false;
        };
        Stream::connect(ep.name).is_ok()
    }
}

pub fn default_control_path() -> Result<PathBuf, Error> {
    if let Ok(p) = std::env::var("KRUN_CONTROL_SOCK") {
        if !p.is_empty() {
            return Ok(PathBuf::from(p));
        }
    }
    let base = if let Ok(p) = std::env::var("KRUN_DATA_DIR") {
        if !p.is_empty() {
            PathBuf::from(p)
        } else {
            return Err(Error::fail_closed(
                "KRUN_CONTROL_SOCK, KRUN_DATA_DIR, or HOME required",
            ));
        }
    } else if let Ok(home) = std::env::var("HOME") {
        if home.is_empty() {
            return Err(Error::fail_closed(
                "KRUN_CONTROL_SOCK, KRUN_DATA_DIR, or HOME required",
            ));
        }
        PathBuf::from(home).join(".local/share/krun")
    } else {
        return Err(Error::fail_closed(
            "KRUN_CONTROL_SOCK, KRUN_DATA_DIR, or HOME required; refusing temp_dir fallback",
        ));
    };
    Ok(base.join("control.sock"))
}

/// Serve `krun.control.v1` until process exit.
pub fn serve_control(runtime: Arc<RuntimeSvc>, sock: impl AsRef<Path>) -> Result<(), Error> {
    #[cfg(unix)]
    {
        return serve_control_unix(runtime, sock.as_ref());
    }
    #[cfg(windows)]
    {
        return serve_control_windows(runtime, sock.as_ref());
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (runtime, sock);
        Err(Error::fail_closed("control socket unsupported on this OS"))
    }
}

#[cfg(unix)]
fn bind_control_unix(
    sock: &Path,
) -> Result<(std::fs::File, std::os::unix::net::UnixListener), Error> {
    use std::fs::{self, OpenOptions};
    use std::io::ErrorKind;
    use std::os::unix::fs::{FileTypeExt, OpenOptionsExt, PermissionsExt};
    use std::os::unix::net::{UnixListener, UnixStream};

    let parent = sock.parent().filter(|path| !path.as_os_str().is_empty());
    let parent = parent.unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let name = sock
        .file_name()
        .ok_or_else(|| Error::fail_closed("control socket filename required"))?;
    let mut lock_name = std::ffi::OsString::from(".");
    lock_name.push(name);
    lock_name.push(".owner.lock");
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(parent.join(lock_name))?;
    if !lock.metadata()?.is_file() {
        return Err(Error::fail_closed(
            "control owner lock must be a regular file",
        ));
    }
    crate::infrastructure::recovery_owner::try_lock_exclusive(&lock)
        .map_err(|e| Error::fail_closed(format!("control endpoint ownership: {e}")))?;

    match fs::symlink_metadata(sock) {
        Ok(meta) if meta.file_type().is_socket() => match UnixStream::connect(sock) {
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::ConnectionRefused | ErrorKind::ConnectionReset
                ) =>
            {
                fs::remove_file(sock)?
            }
            _ => {
                return Err(Error::fail_closed(
                    "control endpoint already in use or inaccessible",
                ));
            }
        },
        Ok(_) => return Err(Error::fail_closed("control socket path is occupied")),
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    let listener =
        UnixListener::bind(sock).map_err(|e| Error::fail_closed(format!("control listen: {e}")))?;
    fs::set_permissions(sock, fs::Permissions::from_mode(0o600))?;
    Ok((lock, listener))
}

#[cfg(any(unix, windows))]
fn reclaim_on_serve_start(runtime: &RuntimeSvc) -> Result<(), Error> {
    if runtime.has_recovery_ownership() {
        let names = runtime.reclaim_orphans().map_err(|e| {
            Error::fail_closed(format!(
                "serve startup reclaim failed (cleanup evidence retained): {e}"
            ))
        })?;
        if !names.is_empty() {
            eprintln!("krun: reclaimed orphans on serve: {names:?}");
        }
    } else {
        eprintln!("krun: skipping startup reclaim (no recovery ownership)");
    }
    Ok(())
}

#[cfg(unix)]
fn serve_control_unix(runtime: Arc<RuntimeSvc>, sock: &Path) -> Result<(), Error> {
    let (_owner, listener) = bind_control_unix(sock)?;
    reclaim_on_serve_start(&runtime)?;
    runtime.set_control_sock(sock);
    eprintln!("krun: control listening on {}", sock.display());

    loop {
        let (stream, _) = listener
            .accept()
            .map_err(|e| Error::fail_closed(format!("control accept: {e}")))?;
        if let Err(e) = crate::infrastructure::control::peer::authorize_unix_peer(&stream) {
            eprintln!("krun: control unauthorized: {e}");
            let _ = write_err_line(&stream, "0", ControlErrorCode::Unauthorized, e.to_string());
            continue;
        }
        let _ = stream.set_read_timeout(Some(CONTROL_IO_TIMEOUT));
        let _ = stream.set_write_timeout(Some(CONTROL_IO_TIMEOUT));
        let runtime = Arc::clone(&runtime);
        thread::spawn(move || {
            if let Err(e) = handle_rw(runtime, stream) {
                eprintln!("krun: control session error: {e}");
            }
        });
    }
}

#[cfg(windows)]
fn serve_control_windows(runtime: Arc<RuntimeSvc>, sock: &Path) -> Result<(), Error> {
    use interprocess::local_socket::traits::Listener;

    let endpoint = crate::infrastructure::local_socket_name::endpoint_for_handle(sock)?;
    let listener = tools::secure_listener_options(Path::new(&endpoint.handle))?
        .create_sync()
        .map_err(|e| Error::fail_closed(format!("control listen: {e}")))?;
    reclaim_on_serve_start(&runtime)?;
    // Dial handle is NPFS; keep logical path in env for operators, clients use endpoint_for_handle.
    runtime.set_control_sock(Path::new(&endpoint.handle));
    eprintln!(
        "krun: control listening on {} (logical {})",
        endpoint.handle,
        sock.display()
    );

    loop {
        let stream = listener
            .accept()
            .map_err(|e| Error::fail_closed(format!("control accept: {e}")))?;
        if let Err(e) = crate::infrastructure::control::peer::authorize_windows_peer(&stream) {
            eprintln!("krun: control unauthorized: {e}");
            let _ = write_err_line_ip(stream, "0", ControlErrorCode::Unauthorized, e.to_string());
            continue;
        }
        let runtime = Arc::clone(&runtime);
        thread::spawn(move || {
            if let Err(e) = handle_ip(runtime, stream) {
                eprintln!("krun: control session error: {e}");
            }
        });
    }
}

#[cfg(windows)]
fn write_err_line_ip(
    mut stream: impl Write,
    id: &str,
    code: ControlErrorCode,
    message: impl Into<String>,
) -> Result<(), Error> {
    let resp = ControlResponse::err(id, code, message);
    let encoded = encode_response(&resp).map_err(|e| Error::msg(e.to_string()))?;
    stream.write_all(encoded.as_bytes())?;
    stream.flush()?;
    Ok(())
}

#[cfg(unix)]
fn write_err_line(
    mut stream: &std::os::unix::net::UnixStream,
    id: &str,
    code: ControlErrorCode,
    message: impl Into<String>,
) -> Result<(), Error> {
    let resp = ControlResponse::err(id, code, message);
    let encoded = encode_response(&resp).map_err(|e| Error::msg(e.to_string()))?;
    stream.write_all(encoded.as_bytes())?;
    stream.flush()?;
    Ok(())
}

#[cfg(unix)]
fn handle_rw(
    runtime: Arc<RuntimeSvc>,
    stream: std::os::unix::net::UnixStream,
) -> Result<(), Error> {
    let writer = stream
        .try_clone()
        .map_err(|e| Error::fail_closed(format!("control clone: {e}")))?;
    let deadlines = stream.try_clone()?;
    pump(runtime, BufReader::new(stream), writer, |executing| {
        let timeout = if executing {
            Duration::from_secs(600)
        } else {
            CONTROL_IO_TIMEOUT
        };
        let _ = deadlines.set_read_timeout(Some(timeout));
    })
}

#[cfg(windows)]
fn handle_ip(
    runtime: Arc<RuntimeSvc>,
    stream: impl interprocess::TryClone + std::io::Read + std::io::Write + Send + 'static,
) -> Result<(), Error> {
    let writer = stream
        .try_clone()
        .map_err(|e| Error::fail_closed(format!("control clone: {e}")))?;
    pump(runtime, BufReader::new(stream), writer, |_| {})
}

fn pump(
    runtime: Arc<RuntimeSvc>,
    mut reader: impl BufRead,
    writer: impl Write + Send,
    mut deadline: impl FnMut(bool),
) -> Result<(), Error> {
    let writer = std::sync::Mutex::new(writer);
    thread::scope(|scope| {
        let mut calls: Vec<thread::ScopedJoinHandle<'_, Result<(), Error>>> = Vec::new();
        let result = (|| {
            loop {
                let Some(line) = read_control_frame(&mut reader)? else {
                    break;
                };
                let mut index = 0;
                while index < calls.len() {
                    if calls[index].is_finished() {
                        calls
                            .swap_remove(index)
                            .join()
                            .map_err(|_| Error::fail_closed("control call panicked"))??;
                    } else {
                        index += 1;
                    }
                }
                let req = parse_request_line(&line).ok();
                if req
                    .as_ref()
                    .is_some_and(|request| request.method == "host_call")
                    && calls.len() < 16
                {
                    let writer = &writer;
                    let runtime = &runtime;
                    calls.push(scope.spawn(move || {
                        let response = dispatch(runtime, &line);
                        write_control_response(
                            &mut *writer.lock().expect("control writer"),
                            &response,
                        )
                    }));
                    deadline(true);
                    continue;
                }
                let response = if let Some(req) =
                    req.as_ref().filter(|request| request.method == "host_call")
                {
                    ControlResponse::err(
                        &req.id,
                        ControlErrorCode::FailClosed,
                        "control call concurrency limit reached",
                    )
                } else if let Some(req) =
                    req.filter(|request| request.method == "capabilities/call")
                {
                    deadline(true);
                    dispatch_capability_call(
                        &runtime,
                        &req,
                        &mut reader,
                        &mut *writer.lock().expect("control writer"),
                    )
                } else {
                    dispatch(&runtime, &line)
                };
                deadline(!calls.is_empty());
                write_control_response(&mut *writer.lock().expect("control writer"), &response)?;
            }
            Ok(())
        })();
        for call in calls {
            call.join()
                .map_err(|_| Error::fail_closed("control call panicked"))??;
        }
        result
    })
}

fn write_control_response(
    writer: &mut impl Write,
    response: &ControlResponse,
) -> Result<(), Error> {
    let encoded = encode_response(response).map_err(|e| Error::msg(e.to_string()))?;
    writer.write_all(encoded.as_bytes())?;
    writer.flush()?;
    Ok(())
}

fn read_control_frame(reader: &mut impl BufRead) -> std::io::Result<Option<String>> {
    let mut frame = Vec::new();
    loop {
        let available = match reader.fill_buf() {
            Ok(buf) => buf,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        };
        if available.is_empty() {
            if frame.is_empty() {
                return Ok(None);
            }
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "partial control frame",
            ));
        }
        let count = available
            .iter()
            .position(|byte| *byte == b'\n')
            .map_or(available.len(), |index| index + 1);
        if frame.len() + count > tools::MAX_TOOLS_FRAME_BYTES + 1 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "control frame exceeds budget",
            ));
        }
        let complete = available[count - 1] == b'\n';
        frame.extend_from_slice(&available[..count]);
        reader.consume(count);
        if complete {
            return String::from_utf8(frame).map(Some).map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "control frame is not UTF-8",
                )
            });
        }
    }
}

fn capability_error(id: &str, error: tools::capability::CapabilityError) -> ControlResponse {
    ControlResponse {
        v: CONTROL_SCHEMA.into(),
        id: id.into(),
        result: None,
        error: Some(crate::infrastructure::control::protocol::ControlErrorBody {
            code: error.code.into(),
            message: error.message,
        }),
    }
}

fn dispatch_capability_call(
    runtime: &RuntimeSvc,
    req: &crate::infrastructure::control::protocol::ControlRequest,
    reader: &mut impl BufRead,
    writer: &mut impl Write,
) -> ControlResponse {
    use tools::capability::CapabilityError;
    let request = match serde_json::from_value::<
        crate::infrastructure::capabilities::ExecuteCapability,
    >(req.params.clone())
    {
        Ok(request) => request,
        Err(_) => {
            return capability_error(
                &req.id,
                CapabilityError::new("invalid_params", "invalid capability call"),
            );
        }
    };
    let result = runtime.execute_capability(&request, |capability, call| {
        let id = format!("{}:provider", req.id);
        let callback = json!({"v":CONTROL_SCHEMA,"id":id,"method":"provider/call","params":{"capability":capability,"call":{"id":call.id,"name":call.name}}});
        let bytes = serde_json::to_vec(&callback).map_err(|_| CapabilityError::new("protocol_violation", "provider request encoding failed"))?;
        if bytes.len() > tools::MAX_TOOLS_FRAME_BYTES { return Err(CapabilityError::new("resource_exhausted", "provider request exceeds frame budget")); }
        writer.write_all(&bytes).and_then(|()| writer.write_all(b"\n")).and_then(|()| writer.flush()).map_err(|_| CapabilityError::new("provider_failed", "provider connection ended; completion is uncertain"))?;
        let line = read_control_frame(reader).map_err(|_| CapabilityError::new("provider_failed", "provider response unavailable; completion is uncertain"))?
            .ok_or_else(|| CapabilityError::new("provider_failed", "provider disconnected; completion is uncertain"))?;
        let response: ControlResponse = serde_json::from_str(&line).map_err(|_| CapabilityError::new("protocol_violation", "invalid provider response"))?;
        if response.v != CONTROL_SCHEMA || response.id != id || response.result.is_some() == response.error.is_some() { return Err(CapabilityError::new("protocol_violation", "invalid provider response envelope")); }
        if response.error.is_some() { return Err(CapabilityError::new("provider_failed", "provider rejected execution")); }
        response.result.ok_or_else(|| CapabilityError::new("protocol_violation", "provider result missing"))
    });
    match result {
        Ok(result) => ControlResponse::ok(&req.id, result),
        Err(error) => capability_error(&req.id, error),
    }
}

fn dispatch(runtime: &RuntimeSvc, line: &str) -> ControlResponse {
    let req = match parse_request_line(line) {
        Ok(r) => r,
        Err(e) => {
            return ControlResponse::err("0", ControlErrorCode::ProtocolViolation, e);
        }
    };

    match req.method.as_str() {
        "capabilities/execute" | "capabilities/cancel" => {
            let request = match serde_json::from_value(req.params.clone()) {
                Ok(request) => request,
                Err(_) => {
                    return capability_error(
                        &req.id,
                        tools::capability::CapabilityError::new(
                            "invalid_params",
                            "invalid Rust capability invocation",
                        ),
                    );
                }
            };
            let result = if req.method == "capabilities/execute" {
                runtime.execute_rust_capability(&request)
            } else {
                runtime.cancel_rust_capability(&request)
            };
            match result {
                Ok(result) => ControlResponse::ok(req.id, result),
                Err(error) => capability_error(&req.id, error),
            }
        }
        "host_endpoint" => {
            let params: DeactivateParams = match serde_json::from_value(req.params.clone()) {
                Ok(params) => params,
                Err(_) => {
                    return ControlResponse::err(
                        req.id,
                        ControlErrorCode::ProtocolViolation,
                        "invalid host session reference",
                    );
                }
            };
            match runtime.host_endpoint(&params.task_id, params.generation) {
                Ok(result) => ControlResponse::ok(req.id, result),
                Err(error) => map_err(req.id, error),
            }
        }
        "host_tools/prepare" => {
            let request = match serde_json::from_value::<crate::infrastructure::HostToolsPrepare>(
                req.params.clone(),
            ) {
                Ok(request) => request,
                Err(_) => {
                    return ControlResponse::err(
                        req.id,
                        ControlErrorCode::ProtocolViolation,
                        "invalid host tools prepare",
                    );
                }
            };
            match runtime.prepare_host_tools(request) {
                Ok(grant) => {
                    ControlResponse::ok(req.id, serde_json::to_value(grant).unwrap_or(json!({})))
                }
                Err(error) => map_err(req.id, error),
            }
        }
        "host_tools/discard" => {
            let task_id = req
                .params
                .get("task_id")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            match runtime.discard_host_tools(task_id) {
                Ok(result) => ControlResponse::ok(req.id, result),
                Err(error) => map_err(req.id, error),
            }
        }
        "guest_shares/add" | "guest_shares/remove" => {
            if req.params.get("host_path").is_some() {
                return ControlResponse::err(
                    req.id,
                    ControlErrorCode::ProtocolViolation,
                    "guest_shares/* refuses host_path; use tree-internal share_id only",
                );
            }
            let name = req
                .params
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            let share_id = req
                .params
                .get("share_id")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            if name.is_empty() || share_id.is_empty() {
                return ControlResponse::err(
                    req.id,
                    ControlErrorCode::ProtocolViolation,
                    "guest_shares/* requires name and share_id",
                );
            }
            let result = if req.method == "guest_shares/add" {
                runtime.guest_shares_add(name, share_id)
            } else {
                runtime.guest_shares_remove(name, share_id)
            };
            match result {
                Ok(value) => ControlResponse::ok(req.id, value),
                Err(error) => map_err(req.id, error),
            }
        }
        "guest_shares/list" => {
            let name = req
                .params
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            if name.is_empty() {
                return ControlResponse::err(
                    req.id,
                    ControlErrorCode::ProtocolViolation,
                    "guest_shares/list requires name",
                );
            }
            match runtime.guest_shares_list(name) {
                Ok(value) => ControlResponse::ok(req.id, value),
                Err(error) => map_err(req.id, error),
            }
        }
        "vm_resources/probe" => match runtime.vm_resources_probe() {
            Ok(value) => ControlResponse::ok(req.id, value),
            Err(error) => map_err(req.id, error),
        },
        "vm_resources/defaults" => match runtime.vm_resources_defaults() {
            Ok(value) => ControlResponse::ok(req.id, value),
            Err(error) => map_err(req.id, error),
        },
        "vm_resources/get" => match runtime.vm_resources_get() {
            Ok(value) => ControlResponse::ok(req.id, value),
            Err(error) => map_err(req.id, error),
        },
        "vm_resources/set" => {
            let parse_u32_strict = |key: &str| -> std::result::Result<Option<u32>, String> {
                match req.params.get(key) {
                    None | Some(serde_json::Value::Null) => Ok(None),
                    Some(v) => match v.as_u64() {
                        Some(n) => u32::try_from(n).map(Some).map_err(|_| {
                            format!("{key} out of u32 range (0..={}): {n}", u32::MAX)
                        }),
                        None => Err(format!("{key} must be an unsigned 32-bit integer")),
                    },
                }
            };
            let cpus = match parse_u32_strict("cpus") {
                Ok(v) => v,
                Err(msg) => {
                    return ControlResponse::err(
                        req.id,
                        ControlErrorCode::ProtocolViolation,
                        msg,
                    );
                }
            };
            let memory_mib = match parse_u32_strict("memory_mib") {
                Ok(v) => v,
                Err(msg) => {
                    return ControlResponse::err(
                        req.id,
                        ControlErrorCode::ProtocolViolation,
                        msg,
                    );
                }
            };
            let disk_mib = match parse_u32_strict("disk_mib") {
                Ok(v) => v,
                Err(msg) => {
                    return ControlResponse::err(
                        req.id,
                        ControlErrorCode::ProtocolViolation,
                        msg,
                    );
                }
            };
            let (Some(cpus), Some(memory_mib), Some(disk_mib)) = (cpus, memory_mib, disk_mib)
            else {
                return ControlResponse::err(
                    req.id,
                    ControlErrorCode::ProtocolViolation,
                    "vm_resources/set requires cpus, memory_mib, disk_mib",
                );
            };
            let profile = match req
                .params
                .get("profile")
                .and_then(|v| v.as_str())
                .unwrap_or("manual")
            {
                "auto" => crate::vm_resources::Profile::Auto,
                _ => crate::vm_resources::Profile::Manual,
            };
            let name = req.params.get("name").and_then(|v| v.as_str());
            match runtime.vm_resources_set(cpus, memory_mib, disk_mib, profile, name) {
                Ok(value) => ControlResponse::ok(req.id, value),
                Err(error) => map_err(req.id, error),
            }
        }
        "vm_resources/adjust" => {
            let parse_u32_strict = |key: &str| -> std::result::Result<Option<u32>, String> {
                match req.params.get(key) {
                    None | Some(serde_json::Value::Null) => Ok(None),
                    Some(v) => match v.as_u64() {
                        Some(n) => u32::try_from(n).map(Some).map_err(|_| {
                            format!("{key} out of u32 range (0..={}): {n}", u32::MAX)
                        }),
                        None => Err(format!("{key} must be an unsigned 32-bit integer")),
                    },
                }
            };
            let cpus = match parse_u32_strict("cpus") {
                Ok(v) => v,
                Err(msg) => {
                    return ControlResponse::err(
                        req.id,
                        ControlErrorCode::ProtocolViolation,
                        msg,
                    );
                }
            };
            let memory_mib = match parse_u32_strict("memory_mib") {
                Ok(v) => v,
                Err(msg) => {
                    return ControlResponse::err(
                        req.id,
                        ControlErrorCode::ProtocolViolation,
                        msg,
                    );
                }
            };
            let disk_mib = match parse_u32_strict("disk_mib") {
                Ok(v) => v,
                Err(msg) => {
                    return ControlResponse::err(
                        req.id,
                        ControlErrorCode::ProtocolViolation,
                        msg,
                    );
                }
            };
            if cpus.is_none() && memory_mib.is_none() && disk_mib.is_none() {
                return ControlResponse::err(
                    req.id,
                    ControlErrorCode::ProtocolViolation,
                    "vm_resources/adjust requires at least one of cpus, memory_mib, disk_mib",
                );
            }
            let name = req.params.get("name").and_then(|v| v.as_str());
            match runtime.vm_resources_adjust(cpus, memory_mib, disk_mib, name) {
                Ok(value) => ControlResponse::ok(req.id, value),
                Err(error) => map_err(req.id, error),
            }
        }
        "vm_resources/status" => {
            let name = req.params.get("name").and_then(|v| v.as_str());
            match runtime.vm_resources_status(name) {
                Ok(value) => ControlResponse::ok(req.id, value),
                Err(error) => map_err(req.id, error),
            }
        }
        "vm_resources/events" => {
            let since_seq = req
                .params
                .get("since_seq")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            match runtime.vm_resources_events(since_seq) {
                Ok(value) => ControlResponse::ok(req.id, value),
                Err(error) => map_err(req.id, error),
            }
        }
        "lifecycle/events" => {
            let since_seq = req
                .params
                .get("since_seq")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            match runtime.lifecycle_events_poll(since_seq) {
                Ok(value) => ControlResponse::ok(req.id, value),
                Err(error) => map_err(req.id, error),
            }
        }
        "vm_resources/recreate" => {
            let name = req
                .params
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            if name.is_empty() {
                return ControlResponse::err(
                    req.id,
                    ControlErrorCode::ProtocolViolation,
                    "vm_resources/recreate requires name",
                );
            }
            match runtime.vm_resources_recreate(name) {
                Ok(value) => ControlResponse::ok(req.id, value),
                Err(error) => map_err(req.id, error),
            }
        }
        "core_impl/list" => match runtime.core_impl_list() {
            Ok(value) => ControlResponse::ok(req.id, value),
            Err(error) => map_err(req.id, error),
        },
        "core_impl/get" => match runtime.core_impl_get() {
            Ok(value) => ControlResponse::ok(req.id, value),
            Err(error) => map_err(req.id, error),
        },
        "core_impl/set" => {
            // Missing / null / "" → normalize to default inside store.
            let impl_id = req
                .params
                .get("impl")
                .and_then(|v| if v.is_null() { None } else { v.as_str() });
            let name = req.params.get("name").and_then(|v| v.as_str());
            match runtime.core_impl_set(impl_id, name) {
                Ok(value) => ControlResponse::ok(req.id, value),
                Err(error) => map_err(req.id, error),
            }
        }
        "core_impl/status" => {
            let name = req.params.get("name").and_then(|v| v.as_str());
            match runtime.core_impl_status(name) {
                Ok(value) => ControlResponse::ok(req.id, value),
                Err(error) => map_err(req.id, error),
            }
        }
        "directories/grant" => {
            let request = match serde_json::from_value(req.params.clone()) {
                Ok(request) => request,
                Err(_) => {
                    return ControlResponse::err(
                        req.id,
                        ControlErrorCode::ProtocolViolation,
                        "invalid directory grant",
                    );
                }
            };
            match runtime.grant_directory(&request) {
                Ok(result) => ControlResponse::ok(
                    req.id,
                    serde_json::to_value(result).expect("directory grant"),
                ),
                Err(error) => capability_error(&req.id, error),
            }
        }
        "directories/update" => {
            let request = match serde_json::from_value(req.params.clone()) {
                Ok(request) => request,
                Err(_) => {
                    return ControlResponse::err(
                        req.id,
                        ControlErrorCode::ProtocolViolation,
                        "invalid directory update",
                    );
                }
            };
            match runtime.update_directory(&request) {
                Ok(result) => ControlResponse::ok(
                    req.id,
                    serde_json::to_value(result).expect("directory grant"),
                ),
                Err(error) => capability_error(&req.id, error),
            }
        }
        "directories/revoke" => {
            let request = match serde_json::from_value(req.params.clone()) {
                Ok(request) => request,
                Err(_) => {
                    return ControlResponse::err(
                        req.id,
                        ControlErrorCode::ProtocolViolation,
                        "invalid directory revoke",
                    );
                }
            };
            match runtime.revoke_directory(&request) {
                Ok(result) => ControlResponse::ok(
                    req.id,
                    serde_json::to_value(result).expect("directory grant"),
                ),
                Err(error) => capability_error(&req.id, error),
            }
        }
        "directories/list" => {
            let lease = match serde_json::from_value(req.params.clone()) {
                Ok(lease) => lease,
                Err(_) => {
                    return ControlResponse::err(
                        req.id,
                        ControlErrorCode::ProtocolViolation,
                        "invalid capability lease",
                    );
                }
            };
            match runtime.list_directories(&lease) {
                Ok(result) => ControlResponse::ok(
                    req.id,
                    serde_json::to_value(result).expect("directory list"),
                ),
                Err(error) => capability_error(&req.id, error),
            }
        }
        "capabilities/open" => {
            let request = match serde_json::from_value(req.params.clone()) {
                Ok(request) => request,
                Err(_) => {
                    return ControlResponse::err(
                        req.id,
                        ControlErrorCode::ProtocolViolation,
                        "invalid capability catalog",
                    );
                }
            };
            match runtime.open_capabilities(request) {
                Ok(lease) => ControlResponse::ok(
                    req.id,
                    serde_json::to_value(lease).expect("capability lease"),
                ),
                Err(error) => capability_error(&req.id, error),
            }
        }
        "capabilities/close" => {
            let lease = match serde_json::from_value(req.params.clone()) {
                Ok(lease) => lease,
                Err(_) => {
                    return ControlResponse::err(
                        req.id,
                        ControlErrorCode::ProtocolViolation,
                        "invalid capability lease",
                    );
                }
            };
            match runtime.close_capabilities(&lease) {
                Ok(()) => ControlResponse::ok(req.id, json!({"closed":true})),
                Err(error) => capability_error(&req.id, error),
            }
        }
        "doctor" => match runtime.doctor_json() {
            Ok(v) => ControlResponse::ok(req.id, v),
            Err(e) => map_err(req.id, e),
        },
        // Wave4 A3: egress Authz surface — default deny; guest native unsupported.
        crate::egress_admit::EGRESS_STATUS => {
            ControlResponse::ok(req.id, crate::egress_admit::egress_status_json())
        }
        crate::egress_admit::EGRESS_ADMIT => {
            let scope_raw = req
                .params
                .get("scope")
                .and_then(|v| v.as_str())
                .unwrap_or("guest_native");
            let Some(scope) = crate::egress_admit::EgressAdmitScope::parse(scope_raw) else {
                return ControlResponse::err(
                    req.id,
                    ControlErrorCode::ProtocolViolation,
                    "egress/admit scope must be guest_native|tools_mediated",
                );
            };
            let body = crate::egress_admit::admit_response_json(scope);
            if body.get("ok") == Some(&json!(false)) {
                return ControlResponse::err(
                    req.id,
                    ControlErrorCode::FailClosed,
                    body.get("code")
                        .and_then(|c| c.as_str())
                        .unwrap_or("egress_backend_unsupported"),
                );
            }
            ControlResponse::ok(req.id, body)
        }
        crate::egress_admit::EGRESS_REVOKE => {
            ControlResponse::ok(req.id, crate::egress_admit::revoke_response_json())
        }
        "list" => match runtime.list() {
            Ok(_) => ControlResponse::err(
                req.id,
                ControlErrorCode::FailClosed,
                "list succeeded unexpectedly",
            ),
            Err(e) => map_err(req.id, e),
        },
        "validate" => {
            let params: ValidateParams = match serde_json::from_value(req.params.clone()) {
                Ok(p) => p,
                Err(e) => {
                    return ControlResponse::err(
                        req.id,
                        ControlErrorCode::ProtocolViolation,
                        e.to_string(),
                    );
                }
            };
            let expect = match params.expect.as_deref() {
                Some(s) => match ContentDigest::parse(s) {
                    Ok(d) => Some(d),
                    Err(e) => return map_err(req.id, e),
                },
                None => None,
            };
            match runtime.validate_path(Path::new(&params.path), expect.as_ref()) {
                Ok(()) => ControlResponse::err(
                    req.id,
                    ControlErrorCode::FailClosed,
                    "validate succeeded unexpectedly",
                ),
                Err(e) => map_err(req.id, e),
            }
        }
        "host_call" | "host_cancel" => {
            let command = match serde_json::from_value::<crate::application::HostCallCommand>(
                req.params.clone(),
            ) {
                Ok(command) => command,
                Err(_) => {
                    return ControlResponse::err(
                        req.id,
                        ControlErrorCode::ProtocolViolation,
                        "invalid host capability request",
                    );
                }
            };
            match runtime.host_call(&command, req.method == "host_cancel") {
                Ok(result) => ControlResponse::ok(req.id, result),
                Err(error) => map_err(req.id, error),
            }
        }
        "activate" => {
            let params: ActivateParams = match serde_json::from_value(req.params.clone()) {
                Ok(p) => p,
                Err(e) => {
                    return ControlResponse::err(
                        req.id,
                        ControlErrorCode::ProtocolViolation,
                        e.to_string(),
                    );
                }
            };
            let cmd = ActivateCommand {
                harness: params.harness,
                task_id: params.task_id,
                request_id: params.request_id,
                workspace_bind: params.workspace_bind,
                tools_admitted: params.tools_admitted,
                workspace_binding: params.workspace_binding,
                runtime_generation: params.runtime_generation,
                host_capabilities: params.host_capabilities,
                host_tools_endpoint: params.host_tools_endpoint,
                host_tools_reserved_generation: None,
            };
            match runtime.activate(cmd) {
                Ok(r) => ControlResponse::ok(
                    req.id,
                    serde_json::to_value(ActivateOk {
                        harness: r.harness,
                        generation: r.generation.get(),
                        stream_handle: r.stream_handle,
                        backend: r.backend,
                        acp_version: r.acp_version,
                        warm_hit: r.warm_hit,
                    })
                    .unwrap_or(json!({})),
                ),
                Err(e) => map_err(req.id, e),
            }
        }
        "deactivate" => {
            let params: DeactivateParams = match serde_json::from_value(req.params.clone()) {
                Ok(p) => p,
                Err(e) => {
                    return ControlResponse::err(
                        req.id,
                        ControlErrorCode::ProtocolViolation,
                        e.to_string(),
                    );
                }
            };
            match runtime.deactivate(&params.task_id, Generation::new(params.generation)) {
                Ok(()) => ControlResponse::ok(req.id, json!({"ok": true})),
                Err(e) => map_err(req.id, e),
            }
        }
        "handoff_prepare" => {
            match serde_json::from_value::<HandoffPrepareCmd>(req.params.clone()) {
                Ok(p) => match runtime.handoff_prepare(p) {
                    Ok(r) => {
                        ControlResponse::ok(req.id, serde_json::to_value(r).unwrap_or(json!({})))
                    }
                    Err(e) => map_err(req.id, e),
                },
                Err(e) => {
                    ControlResponse::err(req.id, ControlErrorCode::ProtocolViolation, e.to_string())
                }
            }
        }
        "handoff_commit" => match serde_json::from_value::<HandoffCommitCmd>(req.params.clone()) {
            Ok(p) => match runtime.handoff_commit(p) {
                Ok(r) => ControlResponse::ok(req.id, serde_json::to_value(r).unwrap_or(json!({}))),
                Err(e) => map_err(req.id, e),
            },
            Err(e) => {
                ControlResponse::err(req.id, ControlErrorCode::ProtocolViolation, e.to_string())
            }
        },
        "handoff_abort" => match serde_json::from_value::<HandoffAbortCmd>(req.params.clone()) {
            Ok(p) => match runtime.handoff_abort(p) {
                Ok(r) => ControlResponse::ok(req.id, serde_json::to_value(r).unwrap_or(json!({}))),
                Err(e) => map_err(req.id, e),
            },
            Err(e) => {
                ControlResponse::err(req.id, ControlErrorCode::ProtocolViolation, e.to_string())
            }
        },
        "reclaim_orphans" => match runtime.reclaim_orphans() {
            Ok(names) => ControlResponse::ok(req.id, json!({"reclaimed": names})),
            Err(e) => map_err(req.id, e),
        },
        "reclaim_pin" | "uninstall_pin" => {
            let params: ReclaimPinParams = match serde_json::from_value(req.params.clone()) {
                Ok(p) => p,
                Err(e) => {
                    return ControlResponse::err(
                        req.id,
                        ControlErrorCode::ProtocolViolation,
                        e.to_string(),
                    );
                }
            };
            let digest = match ContentDigest::parse(&params.pin) {
                Ok(d) => d,
                Err(e) => return map_err(req.id, e),
            };
            let out = if req.method == "uninstall_pin" {
                runtime.uninstall_pin(&digest)
            } else {
                runtime.reclaim_pin(&digest)
            };
            match out {
                Ok(v) => ControlResponse::ok(req.id, v),
                Err(e) => map_err(req.id, e),
            }
        }
        "gc_pins" => {
            let params: GcPinsParams = match serde_json::from_value(if req.params.is_null() {
                serde_json::json!({})
            } else {
                req.params.clone()
            }) {
                Ok(p) => p,
                Err(e) => {
                    return ControlResponse::err(
                        req.id,
                        ControlErrorCode::ProtocolViolation,
                        e.to_string(),
                    );
                }
            };
            match runtime.gc_pins(params.need_bytes, params.keep_unreferenced) {
                Ok(v) => ControlResponse::ok(req.id, v),
                Err(e) => map_err(req.id, e),
            }
        }
        other => ControlResponse::err(
            req.id,
            ControlErrorCode::ProtocolViolation,
            format!("unknown method `{other}`"),
        ),
    }
}

fn map_err(id: String, err: Error) -> ControlResponse {
    let code = err.control_code().unwrap_or(ControlErrorCode::FailClosed);
    ControlResponse::err(id, code, err.to_string())
}

/// One-shot client helper for CLI.
pub fn call_control(
    sock: &Path,
    method: &str,
    params: serde_json::Value,
) -> Result<ControlResponse, Error> {
    #[cfg(unix)]
    {
        use std::os::unix::net::UnixStream;
        let mut stream = UnixStream::connect(sock)
            .map_err(|e| Error::fail_closed(format!("control connect: {e}")))?;
        return call_on_stream(&mut stream, method, params);
    }
    #[cfg(windows)]
    {
        use interprocess::local_socket::{Stream, traits::Stream as _};
        let ep = crate::infrastructure::local_socket_name::endpoint_for_handle(sock)?;
        let mut stream = Stream::connect(ep.name)
            .map_err(|e| Error::fail_closed(format!("control connect: {e}")))?;
        return call_on_stream(&mut stream, method, params);
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (sock, method, params);
        Err(Error::fail_closed("control client unsupported on this OS"))
    }
}

fn call_on_stream(
    stream: &mut (impl std::io::Read + std::io::Write),
    method: &str,
    params: serde_json::Value,
) -> Result<ControlResponse, Error> {
    let id = format!("cli-{}", std::process::id());
    let req = json!({
        "v": CONTROL_SCHEMA,
        "id": id,
        "method": method,
        "params": params,
    });
    let mut line = serde_json::to_string(&req).map_err(|e| Error::msg(e.to_string()))?;
    line.push('\n');
    stream.write_all(line.as_bytes())?;
    stream.flush()?;
    let mut reader = BufReader::new(stream);
    let mut resp_line = String::new();
    reader.read_line(&mut resp_line)?;
    let resp: ControlResponse =
        serde_json::from_str(resp_line.trim()).map_err(|e| Error::msg(e.to_string()))?;
    Ok(resp)
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use super::*;
    #[cfg(unix)]
    use crate::application::RuntimePaths;
    #[cfg(unix)]
    use crate::backend::{Backend, BackendId, Capability, Session, Spec, Strength};
    #[cfg(unix)]
    use crate::domain::ContentDigest;
    #[cfg(unix)]
    use crate::infrastructure::LOCAL_ZIP_EXITED;
    #[cfg(unix)]
    use crate::launch::{Launch, RunOptions};
    #[cfg(unix)]
    use crate::outcome::Completion;
    #[cfg(unix)]
    use crate::runtime::{Manager, execute_via_session};

    #[cfg(unix)]
    static CONTROL_TEST_FORK_GUARD: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[cfg(unix)]
    #[test]
    fn control_endpoint_preserves_live_owner_and_non_socket_paths() {
        use std::fs;
        use std::os::unix::net::{UnixListener, UnixStream};

        let _guard = CONTROL_TEST_FORK_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!("krun-ctl-owner-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("control.sock");
        fs::write(&sock, b"keep this file").unwrap();
        assert!(bind_control_unix(&sock).is_err());
        assert_eq!(fs::read(&sock).unwrap(), b"keep this file");
        fs::remove_file(&sock).unwrap();

        let legacy = UnixListener::bind(&sock).unwrap();
        assert!(bind_control_unix(&sock).is_err());
        UnixStream::connect(&sock).unwrap();
        drop(legacy);

        let (owner, listener) = bind_control_unix(&sock).unwrap();
        assert!(bind_control_unix(&sock).is_err());
        UnixStream::connect(&sock).unwrap();
        drop((listener, owner));
        assert!(bind_control_unix(&sock).is_ok());
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    struct AllowOs;
    #[cfg(unix)]
    impl Backend for AllowOs {
        fn id(&self) -> BackendId {
            BackendId::Krun
        }
        fn available(&self) -> Result<Capability, Error> {
            Ok(Capability {
                available: true,
                strength: Strength::Os,
                ..Default::default()
            })
        }
        fn open(&self, _spec: Spec) -> Result<Box<dyn Session>, Error> {
            Err(Error::msg("not used"))
        }
        fn execute(&self, launch: Launch, options: RunOptions) -> Result<Completion, Error> {
            execute_via_session(self, launch, options)
        }
    }

    #[cfg(unix)]
    #[test]
    fn control_same_connection_cancel_does_not_wait_for_call() {
        control_cancel_during_call(false, false);
    }

    #[cfg(unix)]
    #[test]
    fn control_other_connection_cancel_does_not_wait_for_call() {
        control_cancel_during_call(true, false);
    }

    #[cfg(unix)]
    #[test]
    fn control_deactivate_during_call_rejects_late_result() {
        control_cancel_during_call(true, true);
    }

    #[cfg(unix)]
    fn control_cancel_during_call(other_connection: bool, deactivate: bool) {
        use std::os::unix::net::UnixStream;
        use std::sync::mpsc;
        let _guard = CONTROL_TEST_FORK_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let root = std::env::temp_dir().join(format!(
            "krun-control-cancel-{}-{other_connection}-{deactivate}",
            std::process::id()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let rt = Arc::new(
            RuntimeSvc::open(
                RuntimePaths {
                    cas: root.join("cas"),
                    sessions: root.join("sessions"),
                    harness_dir: root.join("harness"),
                    audit: root.join("audit"),
                },
                Manager::new(vec![]),
            )
            .unwrap(),
        );
        rt.install_control_test_session(&root);
        let (server, mut client) = UnixStream::pair().unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let server_rt = Arc::clone(&rt);
        let handle = thread::spawn(move || handle_rw(server_rt, server));
        let command = json!({"task_id":"cancel-test", "generation":1, "call_id":"blocked", "name":"Bash", "arguments":{"argv":["/usr/bin/python3","-c","import pathlib,time; pathlib.Path('ready').touch(); time.sleep(4)"]}});
        writeln!(
            client,
            "{}",
            json!({"v":CONTROL_SCHEMA,"id":"call","method":"host_call","params":command})
        )
        .unwrap();
        let (tx, rx) = mpsc::channel();
        let ready = root.join("ready");
        let watcher = thread::spawn(move || {
            let until = std::time::Instant::now() + Duration::from_secs(2);
            while !ready.exists() && std::time::Instant::now() < until {
                thread::yield_now();
            }
            tx.send(ready.exists()).unwrap();
        });
        assert!(rx.recv_timeout(Duration::from_secs(3)).unwrap());
        watcher.join().unwrap();
        let extra = if other_connection {
            let (server, client) = UnixStream::pair().unwrap();
            client
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let runtime = Arc::clone(&rt);
            Some((client, thread::spawn(move || handle_rw(runtime, server))))
        } else {
            None
        };
        let mut target = extra.as_ref().map(|(client, _)| client).unwrap_or(&client);
        if deactivate {
            writeln!(target, "{}", json!({"v":CONTROL_SCHEMA,"id":"cancel","method":"deactivate","params":{"task_id":"cancel-test","generation":1}})).unwrap();
        } else {
            writeln!(
                target,
                "{}",
                json!({"v":CONTROL_SCHEMA,"id":"cancel","method":"host_cancel","params":command})
            )
            .unwrap();
        }
        let mut reader = BufReader::new(client.try_clone().unwrap());
        let mut responses = Vec::new();
        if let Some((client, _)) = extra.as_ref() {
            let mut line = String::new();
            BufReader::new(client).read_line(&mut line).unwrap();
            responses.push(serde_json::from_str::<ControlResponse>(&line).unwrap());
        }
        for _ in 0..if other_connection { 1 } else { 2 } {
            let mut line = String::new();
            if reader.read_line(&mut line).is_err() {
                break;
            }
            responses.push(serde_json::from_str::<ControlResponse>(&line).unwrap());
        }
        drop(reader);
        client.shutdown(std::net::Shutdown::Both).unwrap();
        let _ = handle.join();
        if let Some((client, handle)) = extra {
            client.shutdown(std::net::Shutdown::Both).unwrap();
            let _ = handle.join();
        }
        rt.deactivate("cancel-test", Generation::new(1)).unwrap();
        std::fs::remove_dir_all(&root).unwrap();
        assert_eq!(responses.len(), 2, "cancel was blocked by the running call");
        assert!(
            responses
                .iter()
                .any(|response| response.id == "cancel" && response.error.is_none()),
            "{responses:?}"
        );
        assert!(
            responses
                .iter()
                .any(|response| response.id == "call" && response.error.is_some()),
            "{responses:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn control_listening_probes_socket() {
        let dir = std::env::temp_dir().join(format!("krun-ctl-probe-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let sock = dir.join("c.sock");
        let _ = std::fs::remove_file(&sock);
        assert!(!control_socket_listening(&sock));
        let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        assert!(control_socket_listening(&sock));
        drop(listener);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn serve_activate_validate_list_fail_closed() {
        let root = std::env::temp_dir().join(format!("krun-ctl-exit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        unsafe {
            std::env::set_var("KRUN_DATA_DIR", root.join("data"));
            std::env::set_var(
                "KRUN_CONTROL_SOCK",
                root.join("control.sock").display().to_string(),
            );
        }
        let paths = RuntimePaths {
            cas: root.join("cas"),
            sessions: root.join("sessions"),
            harness_dir: root.join("harness"),
            audit: root.join("audit"),
        };
        let mgr = Manager::new(vec![Arc::new(AllowOs) as Arc<dyn Backend>]);
        let rt = Arc::new(RuntimeSvc::open(paths, mgr).unwrap());
        let sock = root.join("control.sock");
        let rt_serve = Arc::clone(&rt);
        let sock_serve = sock.clone();
        let serve_h = std::thread::spawn(move || {
            let _ = serve_control(rt_serve, sock_serve);
        });
        for _ in 0..50 {
            if control_socket_listening(&sock) {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(control_socket_listening(&sock));

        let digest = ContentDigest::sha256_bytes(b"demo");
        let act = call_control(
            &sock,
            "activate",
            json!({
                "harness": {
                    "id": "demo",
                    "source": "local_zip",
                    "pin": digest.as_str(),
                },
                "task_id": "t",
                "request_id": "req-1",
            }),
        )
        .unwrap();
        assert!(act.error.is_some(), "{act:?}");
        assert!(
            act.error.as_ref().unwrap().message.contains("local_zip"),
            "{act:?}"
        );

        let list = call_control(&sock, "list", json!({})).unwrap();
        assert!(list.error.is_some());
        assert!(list.error.as_ref().unwrap().message.contains("local_zip"));

        let validate = call_control(
            &sock,
            "validate",
            json!({ "path": root.join("harness/x.zip").display().to_string() }),
        )
        .unwrap();
        assert!(validate.error.is_some());
        assert!(
            validate
                .error
                .as_ref()
                .unwrap()
                .message
                .contains("local_zip"),
            "{}",
            validate.error.as_ref().unwrap().message
        );

        let doctor = call_control(&sock, "doctor", json!({})).unwrap();
        assert!(doctor.error.is_none(), "{doctor:?}");
        assert!(
            doctor.result.as_ref().unwrap()["gaps"]
                .as_array()
                .unwrap()
                .iter()
                .any(|g| g.as_str() == Some(LOCAL_ZIP_EXITED))
        );

        let prepared = call_control(
            &sock,
            "host_tools/prepare",
            json!({
                "task_id": "t-prepare",
                "runtime_generation": "core-prepare",
                "workspace_binding": "ws-prepare",
            }),
        )
        .unwrap();
        assert!(prepared.error.is_none(), "{prepared:?}");

        unsafe {
            std::env::remove_var("KRUN_DATA_DIR");
            std::env::remove_var("KRUN_CONTROL_SOCK");
        }
        let _ = std::fs::remove_dir_all(&root);
        drop(serve_h);
    }
}
