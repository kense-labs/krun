//! Bounded binary stdio frames over the private host/guest vsock connection.
use std::io::{self, Read, Seek, SeekFrom, Write};

use serde::{Deserialize, Serialize};

/// Hardware-accelerated SHA-256 on macOS (ARMv8 Crypto) and Windows (SHA-NI/AVX2)
/// via `ring`, with pure-Rust `sha2` fallback on Linux (keeps musl `krun-guest` C-free).
#[allow(dead_code)]
pub(crate) struct FastSha256 {
    #[cfg(not(target_os = "linux"))]
    inner: ring::digest::Context,
    #[cfg(target_os = "linux")]
    inner: sha2::Sha256,
}

#[allow(dead_code)]
impl FastSha256 {
    pub(crate) fn new() -> Self {
        #[cfg(not(target_os = "linux"))]
        {
            Self {
                inner: ring::digest::Context::new(&ring::digest::SHA256),
            }
        }
        #[cfg(target_os = "linux")]
        {
            use sha2::Digest;
            Self {
                inner: sha2::Sha256::new(),
            }
        }
    }

    #[inline]
    pub(crate) fn update(&mut self, data: &[u8]) {
        #[cfg(not(target_os = "linux"))]
        self.inner.update(data);
        #[cfg(target_os = "linux")]
        {
            use sha2::Digest;
            self.inner.update(data);
        }
    }

    pub(crate) fn finalize_hex(self) -> String {
        #[cfg(not(target_os = "linux"))]
        let bytes = self.inner.finish();
        #[cfg(not(target_os = "linux"))]
        let slice = bytes.as_ref();
        #[cfg(target_os = "linux")]
        let bytes = {
            use sha2::Digest;
            self.inner.finalize()
        };
        #[cfg(target_os = "linux")]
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
    if lease_id.is_empty()
        || lease_id.len() > 64
        || !lease_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        || lease_id.contains("..")
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid broker lease_id",
        ));
    }
    Ok(())
}

#[allow(dead_code)]
pub(crate) fn validate_guest_mount_path(path: &str) -> io::Result<()> {
    if !path.starts_with("/mnt/")
        || path.len() > 256
        || path.bytes().any(|b| b < 0x20 || b == 0x7f)
        || path.split('/').any(|seg| seg == "..")
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid guest mount path",
        ));
    }
    Ok(())
}

#[allow(dead_code)]
pub(crate) fn validate_cache_subdir(subdir: &str) -> io::Result<()> {
    if subdir.is_empty()
        || subdir.len() > 128
        || subdir.starts_with('/')
        || subdir.contains('\\')
        || subdir.bytes().any(|b| b < 0x20 || b == 0x7f)
        || subdir.split('/').any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid ext4 cache subdir",
        ));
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
