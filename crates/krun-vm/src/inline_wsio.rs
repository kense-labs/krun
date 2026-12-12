//! In-process dynamic workspace-io lease registry & broker stdin frame filter.
//!
//! Eliminates the separate `krun-vm native-workspace-io` process and its extra
//! add-lease IPC round-trip by allowing the host broker stdio bridge to intercept
//! `mount_workspace` frames carrying a `hostPath` field, authenticate and register
//! the host directory under `tools::PathSandbox`, strip `hostPath`, and forward
//! the standard `mount_workspace` frame to `krun-guest`.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, bail, ensure};

const MAX_BROKER_FRAME: usize = 32 * 1024 * 1024;

#[derive(Clone)]
pub(crate) struct DynamicLease {
    pub(crate) path: PathBuf,
    pub(crate) read_only: bool,
    pub(crate) read_only_files: Vec<String>,
}

pub(crate) struct InlineLeaseRegistry {
    leases: Arc<Mutex<HashMap<String, DynamicLease>>>,
    lease_tokens: Arc<Mutex<HashMap<String, String>>>,
    endpoint_scope: Arc<tools::PathSandbox>,
    stop: Arc<AtomicBool>,
}

impl InlineLeaseRegistry {
    pub(crate) fn new(endpoint_scope: tools::PathSandbox) -> Self {
        Self {
            leases: Arc::new(Mutex::new(HashMap::new())),
            lease_tokens: Arc::new(Mutex::new(HashMap::new())),
            endpoint_scope: Arc::new(endpoint_scope),
            stop: Arc::new(AtomicBool::new(false)),
        }
    }

    pub(crate) fn endpoint_scope(&self) -> Arc<tools::PathSandbox> {
        Arc::clone(&self.endpoint_scope)
    }

    pub(crate) fn stop_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.stop)
    }

    pub(crate) fn leases_map(&self) -> Arc<Mutex<HashMap<String, DynamicLease>>> {
        Arc::clone(&self.leases)
    }

    pub(crate) fn add_lease(
        &self,
        lease_id: Option<&str>,
        token: &str,
        path: PathBuf,
        read_only: bool,
        read_only_files: Vec<String>,
    ) -> Result<()> {
        ensure!(
            token.len() == 64 && token.bytes().all(|b| b.is_ascii_hexdigit()),
            "invalid lease token"
        );
        let sb = tools::PathSandbox::open_existing(&path, read_only)
            .with_context(|| format!("open workspace lease {}", path.display()))?;
        if sb.overlaps(&self.endpoint_scope)? {
            bail!("workspace and transport directory overlap");
        }
        {
            let mut guard = self
                .leases
                .lock()
                .map_err(|_| anyhow::anyhow!("lease registry lock poisoned"))?;
            guard.insert(
                token.to_owned(),
                DynamicLease {
                    path,
                    read_only,
                    read_only_files,
                },
            );
        }
        if let Some(id) = lease_id {
            if let Ok(mut map) = self.lease_tokens.lock() {
                if let Some(old_tok) = map.insert(id.to_owned(), token.to_owned()) {
                    if old_tok != token {
                        if let Ok(mut guard) = self.leases.lock() {
                            guard.remove(&old_tok);
                        }
                    }
                }
            }
        }
        Ok(())
    }

    pub(crate) fn remove_lease_by_id(&self, lease_id: &str) {
        let old_tok = self
            .lease_tokens
            .lock()
            .ok()
            .and_then(|mut map| map.remove(lease_id));
        if let Some(tok) = old_tok {
            if let Ok(mut guard) = self.leases.lock() {
                guard.remove(&tok);
            }
        }
    }

    /// Constant-time 64-byte hex token lookup matching `serve_workspace_io_dynamic`.
    pub(crate) fn lookup_constant_time(
        leases: &Mutex<HashMap<String, DynamicLease>>,
        token_bytes: &[u8],
    ) -> Result<Option<DynamicLease>> {
        let guard = leases
            .lock()
            .map_err(|_| anyhow::anyhow!("lease registry lock poisoned"))?;
        let mut found: Option<DynamicLease> = None;
        for (k, v) in guard.iter() {
            if k.len() == 64
                && token_bytes.len() == 64
                && k.as_bytes()
                    .iter()
                    .zip(token_bytes)
                    .fold(0u8, |d, (a, b)| d | (a ^ b))
                    == 0
            {
                found = Some(v.clone());
            }
        }
        Ok(found)
    }
}

fn generate_hex_token_64() -> Result<String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|e| anyhow::anyhow!("generate fuse token: {e}"))?;
    let mut out = String::with_capacity(64);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    Ok(out)
}

fn append_frame(dst: &mut Vec<u8>, payload: &[u8]) {
    dst.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    dst.extend_from_slice(payload);
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

/// Stateful broker stdin frame interceptor for `--inline-workspace-io`.
pub(crate) struct InlineFrameFilter {
    registry: Arc<InlineLeaseRegistry>,
    buf: Vec<u8>,
}

impl InlineFrameFilter {
    pub(crate) fn new(registry: Arc<InlineLeaseRegistry>) -> Self {
        Self {
            registry,
            buf: Vec::new(),
        }
    }

    /// Feed raw bytes read from stdin; appends frames to forward to the guest into
    /// `out_to_guest` and any immediate host-side error frames into `local_replies`.
    pub(crate) fn feed(
        &mut self,
        chunk: &[u8],
        out_to_guest: &mut Vec<u8>,
        local_replies: &mut Vec<Vec<u8>>,
    ) {
        self.buf.extend_from_slice(chunk);
        let mut offset = 0usize;
        while self.buf.len() - offset >= 4 {
            let len = u32::from_be_bytes([
                self.buf[offset],
                self.buf[offset + 1],
                self.buf[offset + 2],
                self.buf[offset + 3],
            ]) as usize;
            if len == 0 || len > MAX_BROKER_FRAME {
                // Corrupt/oversized frame: forward remaining bytes verbatim so guest rejects cleanly.
                out_to_guest.extend_from_slice(&self.buf[offset..]);
                self.buf.clear();
                return;
            }
            if self.buf.len() - offset < 4 + len {
                break;
            }
            let payload = &self.buf[offset + 4..offset + 4 + len];
            offset += 4 + len;

            // Hot path: skip JSON parsing entirely for exec/stdin/health frames.
            if !contains_bytes(payload, b"hostPath") && !contains_bytes(payload, b"unmount_workspace") {
                append_frame(out_to_guest, payload);
                continue;
            }

            let Ok(mut val) = serde_json::from_slice::<serde_json::Value>(payload) else {
                append_frame(out_to_guest, payload);
                continue;
            };
            let op = val
                .get("op")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default()
                .to_owned();

            if op == "mount_workspace" {
                let host_path = val
                    .get("hostPath")
                    .and_then(serde_json::Value::as_str)
                    .map(PathBuf::from);
                if let Some(host_path) = host_path {
                    let id = val
                        .get("id")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or_default()
                        .to_owned();
                    let lease_id = val
                        .get("leaseId")
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_owned);
                    let read_only = val
                        .get("readOnly")
                        .and_then(serde_json::Value::as_bool)
                        .unwrap_or(false);
                    let read_only_files: Vec<String> = val
                        .get("readOnlyFiles")
                        .and_then(serde_json::Value::as_array)
                        .map(|arr| {
                            arr.iter()
                                .filter_map(serde_json::Value::as_str)
                                .map(str::to_owned)
                                .collect()
                        })
                        .unwrap_or_default();
                    let token = match val.get("fuseToken").and_then(serde_json::Value::as_str) {
                        Some(tok) if !tok.is_empty() => tok.to_owned(),
                        _ => match generate_hex_token_64() {
                            Ok(t) => t,
                            Err(err) => {
                                let reply = serde_json::json!({
                                    "id": id,
                                    "type": "error",
                                    "error": err.to_string(),
                                })
                                .to_string();
                                let mut framed = Vec::with_capacity(4 + reply.len());
                                append_frame(&mut framed, reply.as_bytes());
                                local_replies.push(framed);
                                continue;
                            }
                        },
                    };
                    match self.registry.add_lease(
                        lease_id.as_deref(),
                        &token,
                        host_path,
                        read_only,
                        read_only_files,
                    ) {
                        Ok(()) => {
                            if let Some(obj) = val.as_object_mut() {
                                obj.remove("hostPath");
                                obj.remove("readOnlyFiles");
                                obj.insert(
                                    "fuseToken".into(),
                                    serde_json::Value::String(token),
                                );
                            }
                            if let Ok(rewritten) = serde_json::to_vec(&val) {
                                append_frame(out_to_guest, &rewritten);
                            } else {
                                append_frame(out_to_guest, payload);
                            }
                        }
                        Err(err) => {
                            let reply = serde_json::json!({
                                "id": id,
                                "type": "error",
                                "error": err.to_string(),
                            })
                            .to_string();
                            let mut framed = Vec::with_capacity(4 + reply.len());
                            append_frame(&mut framed, reply.as_bytes());
                            local_replies.push(framed);
                        }
                    }
                    continue;
                }
            } else if op == "unmount_workspace" {
                if let Some(lease_id) = val.get("leaseId").and_then(serde_json::Value::as_str) {
                    self.registry.remove_lease_by_id(lease_id);
                }
            }

            append_frame(out_to_guest, payload);
        }
        if offset > 0 {
            self.buf.drain(..offset);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_frame(v: serde_json::Value) -> Vec<u8> {
        let s = v.to_string();
        let mut out = Vec::with_capacity(4 + s.len());
        append_frame(&mut out, s.as_bytes());
        out
    }

    #[test]
    fn inline_filter_registers_strips_host_path_rejects_overlap_and_cleans_up() {
        let base = std::env::temp_dir().join(format!(
            "krun-inline-wsio-test-{}",
            std::process::id()
        ));
        let ep_dir = base.join("ep");
        let ws_dir = base.join("ws");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&ep_dir).unwrap();
        std::fs::create_dir_all(&ws_dir).unwrap();
        let ep_dir = ep_dir.canonicalize().unwrap();
        let ws_dir = ws_dir.canonicalize().unwrap();

        let ep_sb = tools::PathSandbox::open_existing(&ep_dir, true).unwrap();
        let reg = Arc::new(InlineLeaseRegistry::new(ep_sb));
        let mut filter = InlineFrameFilter::new(Arc::clone(&reg));

        // 1) Fast-path exec frame passes verbatim even when split across chunks
        let exec_f = mk_frame(serde_json::json!({"id": "e1", "op": "exec", "argv": ["true"]}));
        let mut out = Vec::new();
        let mut replies = Vec::new();
        filter.feed(&exec_f[..3], &mut out, &mut replies);
        assert!(out.is_empty());
        filter.feed(&exec_f[3..], &mut out, &mut replies);
        assert_eq!(out, exec_f);
        assert!(replies.is_empty());

        // 2) mount_workspace with hostPath registers lease, strips hostPath, generates 64-hex token
        out.clear();
        let m_f = mk_frame(serde_json::json!({
            "id": "m1",
            "op": "mount_workspace",
            "leaseId": "l1",
            "guestPath": "/mnt/workspace",
            "hostPath": ws_dir.to_string_lossy(),
            "readOnly": true,
            "readOnlyFiles": ["secret.txt"]
        }));
        filter.feed(&m_f, &mut out, &mut replies);
        assert!(replies.is_empty());
        let payload_len = u32::from_be_bytes(out[0..4].try_into().unwrap()) as usize;
        let forwarded: serde_json::Value = serde_json::from_slice(&out[4..4 + payload_len]).unwrap();
        assert!(forwarded.get("hostPath").is_none());
        assert!(forwarded.get("readOnlyFiles").is_none());
        let tok = forwarded["fuseToken"].as_str().unwrap();
        assert_eq!(tok.len(), 64);
        let found = InlineLeaseRegistry::lookup_constant_time(&reg.leases_map(), tok.as_bytes())
            .unwrap()
            .expect("lease registered");
        assert!(found.read_only);
        assert_eq!(found.read_only_files, vec!["secret.txt".to_string()]);

        // 3) mount_workspace overlapping endpoint directory returns local error and does not forward
        out.clear();
        let bad_f = mk_frame(serde_json::json!({
            "id": "m2",
            "op": "mount_workspace",
            "leaseId": "l2",
            "guestPath": "/mnt/workspace",
            "hostPath": ep_dir.to_string_lossy(),
        }));
        filter.feed(&bad_f, &mut out, &mut replies);
        assert!(out.is_empty());
        assert_eq!(replies.len(), 1);
        let rlen = u32::from_be_bytes(replies[0][0..4].try_into().unwrap()) as usize;
        let reply: serde_json::Value = serde_json::from_slice(&replies[0][4..4 + rlen]).unwrap();
        assert_eq!(reply["id"], "m2");
        assert_eq!(reply["type"], "error");

        // 4) unmount_workspace evicts token from registry and forwards frame
        out.clear();
        replies.clear();
        let u_f = mk_frame(serde_json::json!({"id": "u1", "op": "unmount_workspace", "leaseId": "l1"}));
        filter.feed(&u_f, &mut out, &mut replies);
        assert_eq!(out, u_f);
        assert!(
            InlineLeaseRegistry::lookup_constant_time(&reg.leases_map(), tok.as_bytes())
                .unwrap()
                .is_none()
        );

        let _ = std::fs::remove_dir_all(&base);
    }
}
