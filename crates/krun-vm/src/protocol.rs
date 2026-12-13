//! Bounded binary stdio frames over the private host/guest vsock connection.
use std::io::{self, Read, Seek, SeekFrom, Write};

use serde::{Deserialize, Serialize};

/// Hardware-accelerated SHA-256 on macOS/Linux-glibc (ARMv8 Crypto / SHA-NI) and Windows
/// via `ring`, with pure-Rust `sha2` fallback on static Linux musl (keeps `krun-guest` C-free).
#[allow(dead_code)]
pub(crate) struct FastSha256 {
    #[cfg(not(all(target_os = "linux", target_env = "musl")))]
    inner: ring::digest::Context,
    #[cfg(all(target_os = "linux", target_env = "musl"))]
    inner: sha2::Sha256,
}

#[allow(dead_code)]
impl FastSha256 {
    pub(crate) fn new() -> Self {
        #[cfg(not(all(target_os = "linux", target_env = "musl")))]
        {
            Self {
                inner: ring::digest::Context::new(&ring::digest::SHA256),
            }
        }
        #[cfg(all(target_os = "linux", target_env = "musl"))]
        {
            use sha2::Digest;
            Self {
                inner: sha2::Sha256::new(),
            }
        }
    }

    #[inline]
    pub(crate) fn update(&mut self, data: &[u8]) {
        #[cfg(not(all(target_os = "linux", target_env = "musl")))]
        self.inner.update(data);
        #[cfg(all(target_os = "linux", target_env = "musl"))]
        {
            use sha2::Digest;
            self.inner.update(data);
        }
    }

    pub(crate) fn finalize_hex(self) -> String {
        #[cfg(not(all(target_os = "linux", target_env = "musl")))]
        let bytes = self.inner.finish();
        #[cfg(not(all(target_os = "linux", target_env = "musl")))]
        let slice = bytes.as_ref();
        #[cfg(all(target_os = "linux", target_env = "musl"))]
        let bytes = {
            use sha2::Digest;
            self.inner.finalize()
        };
        #[cfg(all(target_os = "linux", target_env = "musl"))]
        let slice = bytes.as_slice();
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(64);
        for &b in slice {
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
        out
    }

    pub(crate) fn finalize_reset_hex(&mut self) -> String {
        let finished = std::mem::replace(self, Self::new());
        finished.finalize_hex()
    }

    pub(crate) fn digest_hex(data: &[u8]) -> String {
        let mut h = Self::new();
        h.update(data);
        h.finalize_hex()
    }
}

pub(crate) const PORT: u32 = 4050;
pub(crate) const HOST_TOOLS_PORT: u32 = 4051;
#[allow(dead_code)]
pub(crate) const HOST_EXT_PORT: u32 = 4054;
/// Host->guest loopback HTTP CONNECT egress proxy vsock port (online workspaces only).
#[allow(dead_code)]
pub(crate) const HOST_EGRESS_PROXY_PORT: u32 = 4056;
/// Guest->host reverse preview tunnel vsock port.
#[allow(dead_code)]
pub(crate) const REVERSE_PREVIEW_PORT: u32 = 4057;
/// Host->guest fail-closed SSH Agent forwarding vsock port (LIST/SIGN only).
#[allow(dead_code)]
pub(crate) const HOST_SSH_AGENT_PORT: u32 = 4058;
/// Host→guest framed service channel 1 (host local socket → guest vsock).
#[allow(dead_code)]
pub(crate) const CORE_AGENT_PORT: u32 = 4052;
/// Host→guest framed service channel 2 (host local socket → guest vsock).
#[allow(dead_code)]
pub(crate) const CORE_BROKER_PORT: u32 = 4053;
#[allow(dead_code)]
pub(crate) const HOST_TOOLS_SOCKET: &str = "/run/krun/host-tools.sock";
#[allow(dead_code)]
pub(crate) const HOST_EXT_SOCKET: &str = "/run/krun/host-ext.sock";
#[allow(dead_code)]
pub(crate) const CORE_AGENT_SOCKET: &str = "/run/krun/core-agent.sock";
#[allow(dead_code)]
pub(crate) const CORE_BROKER_SOCKET: &str = "/run/krun/core-broker.sock";
/// Guest root-only SSH Agent listener socket (inside masked `/run/krun`).
#[allow(dead_code)]
pub(crate) const HOST_SSH_AGENT_SOCKET: &str = "/run/krun/ssh-agent.sock";
/// Empty directory where online broker jobs mount a private tmpfs + bind-mounted SSH Agent socket.
#[allow(dead_code)]
pub(crate) const GUEST_JOB_SSH_AGENT_DIR: &str = "/run/krun-agent";
/// Path exported as `SSH_AUTH_SOCK` inside online broker jobs when SSH Agent forwarding is enabled.
#[allow(dead_code)]
pub(crate) const GUEST_JOB_SSH_AGENT_SOCKET: &str = "/run/krun-agent/ssh-agent.sock";
/// Guest-local reverse relay for Core model and host tool traffic.
#[cfg(target_os = "linux")]
#[allow(dead_code)]
pub(crate) const CORE_RELAY_LOOPBACK_PORT: u16 = 4055;
pub(crate) const INPUT: u8 = 0;
pub(crate) const OUTPUT: u8 = 1;
pub(crate) const STDERR: u8 = 2;
pub(crate) const EXIT: u8 = 3;
pub(crate) const INPUT_EOF: u8 = 4;
pub(crate) const REQUEST: u8 = 5;
pub(crate) const MAX_FRAME: usize = 64 * 1024;
/// Maximum length-prefixed JSON frame carried over `Request::OpenBroker`.
#[allow(dead_code)]
pub(crate) const MAX_BROKER_FRAME: usize = 16 * 1024 * 1024;
/// Max decoded mount/block JSON bytes carried through libkrun env (fail closed).
pub(crate) const GUEST_MOUNT_CONFIG_MAX: usize = 64 * 1024;

/// Encode structured guest mount JSON for libkrun env transport.
///
/// libkrun 1.19.8 wraps each env entry in double quotes without escaping inner
/// JSON quotes; Linux `next_arg` then ends the token at the first unquoted
/// space (e.g. `Application Support`). Hex has no spaces or quotes.
#[allow(dead_code)]
pub(crate) fn encode_guest_env_json(json: &str) -> Result<String, &'static str> {
    let bytes = json.as_bytes();
    if bytes.len() > GUEST_MOUNT_CONFIG_MAX {
        return Err("guest mount config exceeds size limit");
    }
    let mut out = String::with_capacity(2 + bytes.len() * 2);
    out.push_str("h1");
    for byte in bytes {
        out.push(char::from_digit(u32::from(byte >> 4), 16).unwrap());
        out.push(char::from_digit(u32::from(byte & 0x0f), 16).unwrap());
    }
    Ok(out)
}

/// Decode `encode_guest_env_json` payloads. Rejects legacy raw JSON (fail closed).
#[allow(dead_code)]
pub(crate) fn decode_guest_env_json(raw: &str) -> Result<String, String> {
    let hex = raw.strip_prefix("h1").ok_or_else(|| {
        "guest_mount_config_invalid: missing h1 encoding prefix".to_string()
    })?;
    if hex.len() % 2 != 0 {
        return Err("guest_mount_config_invalid: odd hex length".into());
    }
    if hex.len() / 2 > GUEST_MOUNT_CONFIG_MAX {
        return Err("guest_mount_config_invalid: exceeds size limit".into());
    }
    if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("guest_mount_config_invalid: non-hex payload".into());
    }
    let mut bytes = Vec::with_capacity(hex.len() / 2);
    let chars: Vec<u8> = hex.bytes().collect();
    for chunk in chars.chunks_exact(2) {
        let hi = (chunk[0] as char).to_digit(16).unwrap() as u8;
        let lo = (chunk[1] as char).to_digit(16).unwrap() as u8;
        bytes.push((hi << 4) | lo);
    }
    String::from_utf8(bytes).map_err(|_| {
        "guest_mount_config_invalid: payload is not utf-8".into()
    })
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Request {
    Ping,
    Sync,
    SetClock { unix_ms: u64 },
    OpenCore { endpoint: CoreEndpoint },
    /// Upgrade command vsock stream into a multiplexed Warm Execution Pool broker
    /// (optionally setting guest wall-clock atomically in the same round-trip).
    OpenBroker {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sync_epoch_ms: Option<u64>,
    },
    /// Forward host stream to a guest loopback TCP service port (zero-firewall preview tunnel).
    OpenReverseTunnel { guest_port: u16 },
    Exec { argv: Vec<String> },
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum CoreEndpoint {
    Agent,
    Broker,
    Relay,
}

impl Request {
    pub(crate) fn validate(&self) -> io::Result<()> {
        if let Self::Exec { argv } = self {
            if argv.is_empty()
                || argv.len() > 512
                || argv[0].is_empty()
                || argv.iter().any(|arg| arg.contains('\0'))
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid guest argv",
                ));
            }
        }
        if let Self::OpenReverseTunnel { guest_port } = self {
            if *guest_port == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid guest_port 0",
                ));
            }
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Mount {
    pub tag: String,
    pub guest: String,
    pub read_only: bool,
}

/// Guest mount of a virtio-blk disk identified by serial (`block_id`).
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BlockMount {
    pub block_id: String,
    pub guest: String,
    pub fstype: String,
    pub read_only: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ext4_uuid: Option<[u8; 16]>,
}

pub(crate) fn read_ext4_uuid(disk: &mut (impl Read + Seek)) -> io::Result<[u8; 16]> {
    // The ext4 superblock begins at byte 1024. Verify the magic before using its UUID.
    disk.seek(SeekFrom::Start(1024 + 0x38))?;
    let mut signature = [0; 2];
    disk.read_exact(&mut signature)?;
    if signature != [0x53, 0xef] {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "not an ext4 disk"));
    }
    disk.seek(SeekFrom::Start(1024 + 0x68))?;
    let mut uuid = [0; 16];
    disk.read_exact(&mut uuid)?;
    Ok(uuid)
}

pub(crate) fn write_frame(writer: &mut impl Write, kind: u8, bytes: &[u8]) -> io::Result<()> {
    if bytes.len() > MAX_FRAME || kind > REQUEST {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid guest frame",
        ));
    }
    writer.write_all(&[kind])?;
    writer.write_all(&(bytes.len() as u32).to_be_bytes())?;
    writer.write_all(bytes)?;
    writer.flush()
}

pub(crate) fn read_frame(reader: &mut impl Read) -> io::Result<(u8, Vec<u8>)> {
    let mut header = [0; 5];
    reader.read_exact(&mut header)?;
    let size = u32::from_be_bytes(header[1..].try_into().unwrap()) as usize;
    if size > MAX_FRAME || header[0] > REQUEST {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid guest frame",
        ));
    }
    let mut data = vec![0; size];
    reader.read_exact(&mut data)?;
    Ok((header[0], data))
}


/// Write a 4-byte big-endian length-prefixed JSON broker frame (aligned with `LibkrunSandboxBroker`).
#[allow(dead_code)]
pub(crate) fn write_broker_frame(writer: &mut impl Write, payload: &[u8]) -> io::Result<()> {
    if payload.is_empty() || payload.len() > MAX_BROKER_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid broker frame length",
        ));
    }
    writer.write_all(&(payload.len() as u32).to_be_bytes())?;
    writer.write_all(payload)?;
    writer.flush()
}

/// Read a 4-byte big-endian length-prefixed JSON broker frame. Returns `Ok(None)` on clean EOF.
#[allow(dead_code)]
pub(crate) fn read_broker_frame(reader: &mut impl Read) -> io::Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 4];
    let mut read = 0usize;
    while read < 4 {
        match reader.read(&mut len_buf[read..]) {
            Ok(0) if read == 0 => return Ok(None),
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated broker frame header",
                ));
            }
            Ok(n) => read += n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    let size = u32::from_be_bytes(len_buf) as usize;
    if size == 0 || size > MAX_BROKER_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "broker frame length out of bounds",
        ));
    }
    let mut payload = vec![0u8; size];
    reader.read_exact(&mut payload)?;
    Ok(Some(payload))
}

#[allow(dead_code)]
pub(crate) fn validate_broker_lease_id(lease_id: &str) -> io::Result<()> {
    let bytes = lease_id.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid broker lease_id",
        ));
    }
    let mut prev_dot = false;
    for &b in bytes {
        if !(b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid broker lease_id",
            ));
        }
        if b == b'.' && prev_dot {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid broker lease_id",
            ));
        }
        prev_dot = b == b'.';
    }
    Ok(())
}

#[allow(dead_code)]
pub(crate) fn validate_guest_mount_path(path: &str) -> io::Result<()> {
    let bytes = path.as_bytes();
    if !bytes.starts_with(b"/mnt/") || bytes.len() > 256 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid guest mount path",
        ));
    }
    let mut seg_start = 0usize;
    for i in 0..=bytes.len() {
        if i < bytes.len() {
            let b = bytes[i];
            if b < 0x20 || b == 0x7f {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid guest mount path",
                ));
            }
        }
        if i == bytes.len() || bytes[i] == b'/' {
            if i - seg_start == 2 && bytes[seg_start] == b'.' && bytes[seg_start + 1] == b'.' {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid guest mount path",
                ));
            }
            seg_start = i + 1;
        }
    }
    Ok(())
}

#[allow(dead_code)]
pub(crate) fn validate_cache_subdir(subdir: &str) -> io::Result<()> {
    let bytes = subdir.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 || bytes[0] == b'/' {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid ext4 cache subdir",
        ));
    }
    let mut seg_start = 0usize;
    for i in 0..=bytes.len() {
        if i < bytes.len() {
            let b = bytes[i];
            if b == b'\\' || b < 0x20 || b == 0x7f {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid ext4 cache subdir",
                ));
            }
        }
        if i == bytes.len() || bytes[i] == b'/' {
            let seg_len = i - seg_start;
            if seg_len == 0
                || (seg_len == 1 && bytes[seg_start] == b'.')
                || (seg_len == 2 && bytes[seg_start] == b'.' && bytes[seg_start + 1] == b'.')
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid ext4 cache subdir",
                ));
            }
            seg_start = i + 1;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_block_id_requires_ext4_magic_and_a_complete_uuid() {
        let mut disk = vec![0; 1024 + 0x68 + 16];
        assert!(read_ext4_uuid(&mut io::Cursor::new(&disk)).is_err());
        disk[1024 + 0x38..1024 + 0x3a].copy_from_slice(&[0x53, 0xef]);
        disk[1024 + 0x68..].copy_from_slice(&[0x7f; 16]);
        assert_eq!(read_ext4_uuid(&mut io::Cursor::new(&disk)).unwrap(), [0x7f; 16]);
        assert!(read_ext4_uuid(&mut io::Cursor::new(&disk[..disk.len() - 1])).is_err());
    }

    #[test]
    fn host_channel_matches_the_endpoint_contract() {
        let contract: serde_json::Value =
            serde_json::from_str(include_str!("../../../contracts/local-endpoints.json")).unwrap();
        assert_eq!(contract["guest_host_tools"], HOST_TOOLS_SOCKET);
        assert_eq!(contract["host_tools_vsock_port"], HOST_TOOLS_PORT);
        assert_eq!(contract["guest_host_ext"], HOST_EXT_SOCKET);
        assert_eq!(contract["host_ext_vsock_port"], HOST_EXT_PORT);
        assert_eq!(contract["guest_core_agent"], CORE_AGENT_SOCKET);
        assert_eq!(contract["guest_core_broker"], CORE_BROKER_SOCKET);
        assert_eq!(contract["core_agent_vsock_port"], CORE_AGENT_PORT);
        assert_eq!(contract["core_broker_vsock_port"], CORE_BROKER_PORT);
    }

    #[test]
    fn stdio_frames_preserve_binary_and_reject_bad_lengths() {
        let mut bytes = Vec::new();
        write_frame(&mut bytes, OUTPUT, b"a\0\xff\n").unwrap();
        assert_eq!(
            read_frame(&mut bytes.as_slice()).unwrap(),
            (OUTPUT, b"a\0\xff\n".to_vec())
        );
        assert!(read_frame(&mut [OUTPUT, 0, 1, 0, 1].as_slice()).is_err());
        assert!(read_frame(&mut [OUTPUT, 0, 0, 0, 2, 1].as_slice()).is_err());
        assert!(write_frame(&mut Vec::new(), INPUT, &vec![0; MAX_FRAME + 1]).is_err());
    }

    #[test]
    fn exec_request_rejects_empty_and_nul_argv() {
        for argv in [vec![], vec![String::new()], vec!["sh\0".into()]] {
            assert!(Request::Exec { argv }.validate().is_err());
        }
        assert!(
            Request::Exec {
                argv: vec!["sh".into(), "a b;$x".into()]
            }
            .validate()
            .is_ok()
        );
    }

    /// Simulate libkrun quote wrap + Linux next_arg space truncation.
    fn libkrun_delivered_env_value(name: &str, raw: &str) -> String {
        // libkrun wraps the whole entry; next_arg starts inside that quote.
        let wrapped = format!("\"{name}={raw}\"");
        let argument = &wrapped[1..];
        let mut in_quote = true;
        let mut end = argument.len();
        for (index, character) in argument.char_indices() {
            match character {
                '"' => in_quote = !in_quote,
                ' ' | '\t' | '\n' | '\r' | '\u{0b}' | '\u{0c}' if !in_quote => {
                    end = index;
                    break;
                }
                _ => {}
            }
        }
        let mut token = &argument[..end];
        if let Some(stripped) = token.strip_suffix('"') {
            token = stripped;
        }
        let (_key, value) = token.split_once('=').unwrap();
        value.to_string()
    }

    #[test]
    fn guest_env_json_survives_libkrun_space_truncation() {
        let json = r#"[{"tag":"krun0","guest":"/Users/x/Library/Application Support/krun","read_only":false}]"#;
        assert!(json.contains(' '));
        let encoded = encode_guest_env_json(json).unwrap();
        assert!(!encoded.as_bytes().iter().any(|&b| b == b' ' || b == b'"'));
        let delivered = libkrun_delivered_env_value("KRUN_GUEST_MOUNTS", &encoded);
        assert_eq!(delivered, encoded);
        assert_eq!(decode_guest_env_json(&delivered).unwrap(), json);
        // Raw JSON still truncates — proves why encoding is required.
        let truncated = libkrun_delivered_env_value("KRUN_GUEST_MOUNTS", json);
        assert!(truncated.len() < json.len());
        assert!(decode_guest_env_json(json).is_err());
    }

    #[test]
    fn guest_env_json_rejects_oversized_payload() {
        let huge = "x".repeat(GUEST_MOUNT_CONFIG_MAX + 1);
        assert!(encode_guest_env_json(&huge).is_err());
    }

    #[test]
    fn broker_frame_codec_and_validation_enforce_bounds_and_reject_traversal() {
        let mut wire = Vec::new();
        let body = br#"{"id":"1","op":"health"}"#;
        write_broker_frame(&mut wire, body).unwrap();
        assert_eq!(&wire[..4], &(body.len() as u32).to_be_bytes());
        let mut cursor = io::Cursor::new(&wire);
        assert_eq!(read_broker_frame(&mut cursor).unwrap().as_deref(), Some(body.as_slice()));
        assert_eq!(read_broker_frame(&mut cursor).unwrap(), None);

        assert!(write_broker_frame(&mut Vec::new(), &[]).is_err());
        let zero_hdr = [0u8; 4];
        assert!(read_broker_frame(&mut io::Cursor::new(&zero_hdr)).is_err());

        assert!(validate_broker_lease_id("lease-01_a.b").is_ok());
        assert!(validate_broker_lease_id("../escape").is_err());
        assert!(validate_broker_lease_id("").is_err());

        assert!(validate_guest_mount_path("/mnt/ws/l1").is_ok());
        assert!(validate_guest_mount_path("/etc/passwd").is_err());
        assert!(validate_guest_mount_path("/mnt/ws/../../etc").is_err());

        assert!(validate_cache_subdir(".venv").is_ok());
        assert!(validate_cache_subdir("node_modules").is_ok());
        assert!(validate_cache_subdir("../outside").is_err());
        assert!(validate_cache_subdir("/abs").is_err());

        let open_broker: Request = serde_json::from_str(r#"{"op":"open_broker"}"#).unwrap();
        assert!(matches!(open_broker, Request::OpenBroker { sync_epoch_ms: None }));
        let open_broker_sync: Request =
            serde_json::from_str(r#"{"op":"open_broker","sync_epoch_ms":1700000000000}"#).unwrap();
        assert!(matches!(
            open_broker_sync,
            Request::OpenBroker {
                sync_epoch_ms: Some(1_700_000_000_000)
            }
        ));
        assert!(open_broker.validate().is_ok());
        let rev_ok: Request = serde_json::from_str(r#"{"op":"open_reverse_tunnel","guest_port":8080}"#).unwrap();
        assert!(rev_ok.validate().is_ok());
        let rev_bad: Request = serde_json::from_str(r#"{"op":"open_reverse_tunnel","guest_port":0}"#).unwrap();
        assert!(rev_bad.validate().is_err());
    }

    #[test]
    fn adversarial_protocol_frame_and_env_fuzz_corpus() {
        // Oversized & truncated frame headers must fail closed.
        let huge_broker = ((MAX_BROKER_FRAME as u32) + 1).to_be_bytes();
        assert!(read_broker_frame(&mut io::Cursor::new(&huge_broker)).is_err());
        assert!(read_broker_frame(&mut io::Cursor::new(&[0u8, 0, 0, 10, 1, 2])).is_err());
        assert!(read_frame(&mut io::Cursor::new(&[OUTPUT, 0xff, 0xff, 0xff, 0xff])).is_err());
        assert!(read_frame(&mut io::Cursor::new(&[OUTPUT, 0, 0, 0, 5, 1, 2])).is_err());

        // Malformed h1 guest env encodings (odd hex, bad chars, invalid UTF-8, oversized).
        for bad in ["", "raw-json", "h1a", "h1zz", "h1ffff", "h1c328"] {
            assert!(decode_guest_env_json(bad).is_err(), "expected failure for {bad:?}");
        }

        // Request::Exec validation bounds (>512 args, empty argv0, embedded NUL).
        assert!(Request::Exec { argv: vec![] }.validate().is_err());
        assert!(Request::Exec { argv: vec!["".into()] }.validate().is_err());
        assert!(Request::Exec { argv: vec!["sh".into(), "a\0b".into()] }.validate().is_err());
        assert!(Request::Exec { argv: vec!["a".into(); 513] }.validate().is_err());
    }
}

#[cfg(kani)]
mod bmc_proofs {
    use super::*;

    fn has_dotdot_bytes(b: &[u8]) -> bool {
        let mut i = 0;
        while i + 1 < b.len() {
            if b[i] == b'.' && b[i + 1] == b'.' {
                return true;
            }
            i += 1;
        }
        false
    }

    /// O(n) single-pass oracle scanning `/`-separated segments (no nested loop).
    fn scan_segments(b: &[u8]) -> (bool, bool, bool) {
        let mut has_empty = false;
        let mut has_dot = false;
        let mut has_dotdot = false;
        let mut seg_len = 0usize;
        let mut prev1 = 0u8;
        let mut prev2 = 0u8;
        let mut i = 0usize;
        while i <= b.len() {
            if i == b.len() || b[i] == b'/' {
                if seg_len == 0 {
                    has_empty = true;
                } else if seg_len == 1 && prev1 == b'.' {
                    has_dot = true;
                } else if seg_len == 2 && prev2 == b'.' && prev1 == b'.' {
                    has_dotdot = true;
                }
                seg_len = 0;
                prev1 = 0;
                prev2 = 0;
            } else {
                prev2 = prev1;
                prev1 = b[i];
                seg_len += 1;
            }
            i += 1;
        }
        (has_empty, has_dot, has_dotdot)
    }

    /// Rule R10a: `validate_broker_lease_id` rejects empty, oversize (>64),
    /// non-[A-Za-z0-9._-] characters (slashes, NUL/control, shell metachars),
    /// and any `".."` traversal pair, with zero panics or OOB accesses.
    #[kani::proof]
    #[kani::unwind(10)] // bound: <= 8-byte symbolic ASCII slice + 1; 65-byte cap returns before byte scan
    fn broker_lease_id_validation_sound() {
        kani::cover!(true, "body reached");

        let raw: [u8; 8] = kani::any();
        let ascii: [u8; 8] = [
            raw[0] & 0x7f, raw[1] & 0x7f, raw[2] & 0x7f, raw[3] & 0x7f,
            raw[4] & 0x7f, raw[5] & 0x7f, raw[6] & 0x7f, raw[7] & 0x7f,
        ];
        let len: usize = kani::any();
        kani::assume(len <= 8); // bound: every character/dotdot branch triggers within <= 8 bytes
        // SAFETY: every byte in `ascii` is < 0x80, so any prefix slice is valid UTF-8.
        let s = unsafe { std::str::from_utf8_unchecked(&ascii[..len]) };
        let bytes = s.as_bytes();

        let res = validate_broker_lease_id(s);
        let has_dd = has_dotdot_bytes(bytes);
        kani::cover!(res.is_ok(), "valid lease_id accepted");
        kani::cover!(res.is_err() && len == 0, "empty lease_id rejected");
        kani::cover!(res.is_err() && has_dd, "dotdot traversal lease_id rejected");
        kani::cover!(res.is_err() && len > 0 && !has_dd, "invalid char lease_id rejected");

        if res.is_ok() {
            assert!(!bytes.is_empty() && bytes.len() <= 64);
            let mut j = 0;
            while j < bytes.len() {
                let b = bytes[j];
                assert!(b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.');
                j += 1;
            }
            assert!(!has_dd);
        }

        // Explicit length boundary: 65 valid ASCII bytes must fail closed in O(1).
        let oversize = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let oversize_res = validate_broker_lease_id(oversize);
        kani::cover!(oversize_res.is_err(), "oversize >64 lease_id rejected");
        assert!(oversize_res.is_err());
    }

    /// Rule R10b: `validate_guest_mount_path` and `validate_cache_subdir`
    /// fail closed on prefix escape, path traversal (`..`, `.`), empty segments,
    /// backslashes, control/NUL/DEL bytes, and oversize inputs.
    #[kani::proof]
    #[kani::unwind(14)] // bound: <= 11-byte mount path / <= 6-byte cache subdir + 1; oversize checks short-circuit
    fn guest_mount_and_cache_subdir_validation_sound() {
        kani::cover!(true, "body reached");

        // Part 1: `validate_guest_mount_path`
        let has_mnt_prefix: bool = kani::any();
        let raw6: [u8; 6] = kani::any();
        let suf6: [u8; 6] = [
            raw6[0] & 0x7f, raw6[1] & 0x7f, raw6[2] & 0x7f,
            raw6[3] & 0x7f, raw6[4] & 0x7f, raw6[5] & 0x7f,
        ];
        let mut mnt_buf = [
            if has_mnt_prefix { b'/' } else { suf6[0] },
            if has_mnt_prefix { b'm' } else { suf6[1] },
            if has_mnt_prefix { b'n' } else { suf6[2] },
            if has_mnt_prefix { b't' } else { suf6[3] },
            if has_mnt_prefix { b'/' } else { suf6[4] },
            if has_mnt_prefix { suf6[0] } else { suf6[5] },
            suf6[1],
            suf6[2],
            suf6[3],
            suf6[4],
            suf6[5],
        ]; // bound: 5-byte "/mnt/" prefix + up to 6-byte symbolic suffix
        let sub_len_in: usize = kani::any();
        kani::assume(sub_len_in <= 6); // bound: covers "..", "a/..", "a/../b", control bytes, and non-/mnt/
        let mnt_len = if has_mnt_prefix { 5 + sub_len_in } else { sub_len_in };
        let _ = &mut mnt_buf;
        // SAFETY: every byte in `mnt_buf[..mnt_len]` is < 0x80.
        let mnt_path = unsafe { std::str::from_utf8_unchecked(&mnt_buf[..mnt_len]) };
        let mnt_bytes = mnt_path.as_bytes();
        let mnt_res = validate_guest_mount_path(mnt_path);

        let mut mnt_has_ctrl = false;
        let mut i = 0;
        while i < mnt_bytes.len() {
            if mnt_bytes[i] < 0x20 || mnt_bytes[i] == 0x7f {
                mnt_has_ctrl = true;
            }
            i += 1;
        }
        let (_, _, mnt_has_dd) = scan_segments(mnt_bytes);

        kani::cover!(mnt_res.is_ok(), "valid guest mount path accepted");
        kani::cover!(mnt_res.is_err() && !has_mnt_prefix, "non-/mnt/ mount path rejected");
        kani::cover!(mnt_res.is_err() && has_mnt_prefix && mnt_has_dd, "mount path dotdot segment rejected");
        kani::cover!(mnt_res.is_err() && has_mnt_prefix && mnt_has_ctrl, "mount path control byte rejected");
        if mnt_res.is_ok() {
            assert!(mnt_bytes.len() >= 5 && mnt_bytes.len() <= 256);
            assert!(
                mnt_bytes[0] == b'/'
                    && mnt_bytes[1] == b'm'
                    && mnt_bytes[2] == b'n'
                    && mnt_bytes[3] == b't'
                    && mnt_bytes[4] == b'/'
            );
            assert!(!mnt_has_ctrl);
            assert!(!mnt_has_dd);
        }
        let oversize_mnt = concat!(
            "/mnt/",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        );
        assert!(oversize_mnt.len() == 257);
        assert!(validate_guest_mount_path(oversize_mnt).is_err());

        // Part 2: `validate_cache_subdir`
        let sub_raw: [u8; 6] = kani::any();
        let sub_ascii: [u8; 6] = [
            sub_raw[0] & 0x7f, sub_raw[1] & 0x7f, sub_raw[2] & 0x7f,
            sub_raw[3] & 0x7f, sub_raw[4] & 0x7f, sub_raw[5] & 0x7f,
        ];
        let sub_len: usize = kani::any();
        kani::assume(sub_len <= 6); // bound: every cache-subdir branch triggers within <= 6 bytes
        // SAFETY: every byte in `sub_ascii` is < 0x80.
        let sub = unsafe { std::str::from_utf8_unchecked(&sub_ascii[..sub_len]) };
        let sb = sub.as_bytes();
        let sub_res = validate_cache_subdir(sub);

        let mut sb_has_bs = false;
        let mut sb_has_ctrl = false;
        let mut k = 0;
        while k < sb.len() {
            if sb[k] == b'\\' {
                sb_has_bs = true;
            }
            if sb[k] < 0x20 || sb[k] == 0x7f {
                sb_has_ctrl = true;
            }
            k += 1;
        }
        let (sb_empty, sb_dot, sb_dd) = scan_segments(sb);
        let sb_bad_seg = sb_empty || sb_dot || sb_dd;

        kani::cover!(sub_res.is_ok(), "valid cache subdir accepted");
        kani::cover!(sub_res.is_err() && sub_len > 0 && sb[0] == b'/', "leading-slash cache subdir rejected");
        kani::cover!(sub_res.is_err() && sb_has_bs, "backslash cache subdir rejected");
        kani::cover!(
            sub_res.is_err() && sub_len > 0 && sb[0] != b'/' && !sb_has_bs && sb_bad_seg,
            "traversal or empty-segment cache subdir rejected"
        );
        if sub_res.is_ok() {
            assert!(!sb.is_empty() && sb.len() <= 128);
            assert!(sb[0] != b'/' && sb[sb.len() - 1] != b'/');
            assert!(!sb_has_bs && !sb_has_ctrl && !sb_bad_seg);
        }
        let oversize_sub = concat!(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        );
        assert!(oversize_sub.len() == 129);
        assert!(validate_cache_subdir(oversize_sub).is_err());
    }
}
