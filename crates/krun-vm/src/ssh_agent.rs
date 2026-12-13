//! Cross-platform fail-closed SSH Agent forwarding bridge (RFC draft-miller-ssh-agent).
//!
//! Host side accepts guest connections arriving over private `AF_VSOCK` port `HOST_SSH_AGENT_PORT`
//! (`4058`), parses framed SSH Agent messages (`[u32 BE len][u8 type][payload]`), strictly allows
//! read-only/signing operations (`REQUEST_IDENTITIES = 11`, `SIGN_REQUEST = 13`), blocks every
//! mutating or unknown opcode fail-closed with `SSH_AGENT_FAILURE (5)` without contacting the host
//! agent, and forwards allowed frames to:
//! - macOS / Linux: `$SSH_AUTH_SOCK` or an explicit Unix domain socket path
//! - Windows: `\\.\pipe\openssh-ssh-agent` (or `SSH_AUTH_SOCK` / explicit `\\.\pipe\<name>`)
//!
//! Private SSH key files never enter the microVM.

use std::io::{self, Read, Write};

use anyhow::{Result, bail};

/// `SSH_AGENT_FAILURE` response code (RFC draft-miller-ssh-agent §5.1).
pub(crate) const SSH_AGENT_FAILURE: u8 = 5;
/// `SSH_AGENTC_REQUEST_IDENTITIES` — list public keys held by the host agent.
pub(crate) const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
/// `SSH_AGENTC_SIGN_REQUEST` — sign a challenge using a host-held key (private key stays on host).
pub(crate) const SSH_AGENTC_SIGN_REQUEST: u8 = 13;

/// Maximum framed SSH Agent message size (`256 KiB`, matching OpenSSH `MAX_AGENT_MSG_LEN`).
pub(crate) const MAX_SSH_AGENT_MSG: usize = 256 * 1024;
/// Maximum concurrent forwarded SSH Agent connections per microVM.
#[allow(dead_code)]
pub(crate) const MAX_SSH_AGENT_CONNS: usize = 16;
/// Maximum UTF-8 byte length accepted for a configured host SSH Agent endpoint spec.
pub(crate) const MAX_ENDPOINT_BYTES: usize = 256;
/// Default Windows OpenSSH Authentication Agent named pipe path.
#[allow(dead_code)]
pub(crate) const WINDOWS_DEFAULT_SSH_AGENT_PIPE: &str = r"\\.\pipe\openssh-ssh-agent";

/// Atomically acquire a bounded concurrent SSH Agent slot (`active < max`).
#[allow(dead_code)]
pub(crate) fn try_acquire_conn_slot(
    active: &std::sync::atomic::AtomicUsize,
    max: usize,
) -> bool {
    use std::sync::atomic::Ordering;
    let mut cur = active.load(Ordering::Acquire);
    while cur < max {
        match active.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return true,
            Err(next) => cur = next,
        }
    }
    false
}

const WINDOWS_PIPE_PREFIX: &str = r"\\.\pipe\";
const SSH_AGENT_FAILURE_FRAME: [u8; 5] = [0, 0, 0, 1, SSH_AGENT_FAILURE];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SshAgentDecision {
    /// Forward the framed message to the host SSH Agent and relay its framed response.
    Allow,
    /// Reply `SSH_AGENT_FAILURE` (`5`) directly to the guest without contacting the host agent.
    RejectFailure,
    /// Malformed or oversized frame header — close the connection immediately.
    ProtocolError,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SshAgentAuditCounters {
    pub(crate) allowed_list: u64,
    pub(crate) allowed_sign: u64,
    pub(crate) blocked_mutating: u64,
    pub(crate) protocol_errors: u64,
}

/// Parse a 4-byte big-endian SSH Agent frame length header (`1..=MAX_SSH_AGENT_MSG`).
pub(crate) fn parse_frame_header(hdr: [u8; 4]) -> Option<usize> {
    let len = u32::from_be_bytes(hdr) as usize;
    if (1..=MAX_SSH_AGENT_MSG).contains(&len) {
        Some(len)
    } else {
        None
    }
}

/// Fail-closed SSH Agent request classifier.
///
/// Only `SSH_AGENTC_REQUEST_IDENTITIES (11)` and `SSH_AGENTC_SIGN_REQUEST (13)` with a valid
/// bounded frame length (`1..=MAX_SSH_AGENT_MSG`) are permitted to reach the host SSH Agent.
/// All mutating opcodes (`ADD_IDENTITY=17`, `REMOVE_IDENTITY=18`, `REMOVE_ALL_IDENTITIES=19`,
/// `ADD_SMARTCARD_KEY=20`, `REMOVE_SMARTCARD_KEY=21`, `LOCK=22`, `UNLOCK=23`,
/// `ADD_ID_CONSTRAINED=25`, `ADD_SMARTCARD_KEY_CONSTRAINED=26`), extensions (`27`), legacy v1
/// operations (`1..=9`), and unknown opcodes are rejected fail-closed with `SSH_AGENT_FAILURE`.
pub(crate) fn classify_client_message(msg_len: u32, opcode: u8) -> SshAgentDecision {
    if msg_len == 0 || (msg_len as usize) > MAX_SSH_AGENT_MSG {
        return SshAgentDecision::ProtocolError;
    }
    match opcode {
        SSH_AGENTC_REQUEST_IDENTITIES | SSH_AGENTC_SIGN_REQUEST => SshAgentDecision::Allow,
        _ => SshAgentDecision::RejectFailure,
    }
}

/// Validate a configured host SSH Agent endpoint specification for Unix or Windows.
///
/// Accepts:
/// - `"auto"` (resolved at boot/connect time from `$SSH_AUTH_SOCK` on Unix, or `SSH_AUTH_SOCK`
///   if it is a Windows named pipe else `\\.\pipe\openssh-ssh-agent` on Windows)
/// - Unix (`is_windows == false`): an absolute socket path without `..` segments, trailing `/`,
///   leading/trailing whitespace, or ASCII control/NUL bytes.
/// - Windows (`is_windows == true`): a local named pipe `\\.\pipe\<name>` with non-empty `<name>`
///   containing no `/`, `\`, `..`, whitespace ends, or ASCII control/NUL bytes.
pub(crate) fn validate_ssh_agent_endpoint(raw: &str, is_windows: bool) -> Result<&str, &'static str> {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_ENDPOINT_BYTES {
        return Err("ssh-agent endpoint must be 1..=256 bytes");
    }
    if bytes[0].is_ascii_whitespace() || bytes[bytes.len() - 1].is_ascii_whitespace() {
        return Err("ssh-agent endpoint must not have leading or trailing whitespace");
    }
    for &b in bytes {
        if b < 0x20 || b == 0x7f {
            return Err("ssh-agent endpoint contains control or NUL byte");
        }
    }
    if raw == "auto" {
        return Ok(raw);
    }
    if is_windows {
        let prefix = WINDOWS_PIPE_PREFIX.as_bytes();
        if bytes.len() <= prefix.len() || &bytes[..prefix.len()] != prefix {
            return Err("Windows ssh-agent endpoint must be `auto` or `\\\\.\\pipe\\<name>`");
        }
        let suffix = &bytes[prefix.len()..];
        let mut prev_dot = false;
        for &b in suffix {
            if b == b'/' || b == b'\\' || (b == b'.' && prev_dot) {
                return Err("invalid Windows ssh-agent named pipe name");
            }
            prev_dot = b == b'.';
        }
        Ok(raw)
    } else {
        if bytes[0] != b'/' || bytes[bytes.len() - 1] == b'/' {
            return Err("Unix ssh-agent endpoint must be `auto` or an absolute socket path");
        }
        let mut seg_start = 0usize;
        for i in 0..=bytes.len() {
            if i == bytes.len() || bytes[i] == b'/' {
                if i - seg_start == 2 && bytes[seg_start] == b'.' && bytes[seg_start + 1] == b'.' {
                    return Err("Unix ssh-agent endpoint must not contain `..` traversal");
                }
                seg_start = i + 1;
            }
        }
        Ok(raw)
    }
}

pub(crate) fn resolve_host_ssh_agent_endpoint_with_env(
    spec: &str,
    env_ssh_auth_sock: Option<&str>,
    is_windows: bool,
) -> Result<String> {
    validate_ssh_agent_endpoint(spec, is_windows).map_err(anyhow::Error::msg)?;
    if spec != "auto" {
        return Ok(spec.to_owned());
    }
    if is_windows {
        if let Some(env_val) = env_ssh_auth_sock
            && env_val != "auto"
            && validate_ssh_agent_endpoint(env_val, true).is_ok()
        {
            return Ok(env_val.to_owned());
        }
        return Ok(WINDOWS_DEFAULT_SSH_AGENT_PIPE.to_owned());
    }
    let Some(sock) = env_ssh_auth_sock.filter(|s| !s.is_empty()) else {
        bail!("SSH_AUTH_SOCK is not set; start ssh-agent or pass --ssh-agent <socket-path>");
    };
    if sock == "auto" {
        bail!("SSH_AUTH_SOCK cannot be literal `auto`");
    }
    validate_ssh_agent_endpoint(sock, false).map_err(anyhow::Error::msg)?;
    Ok(sock.to_owned())
}

/// Resolve the configured `--ssh-agent` spec into a concrete host Unix socket or Windows pipe.
#[allow(dead_code)]
pub(crate) fn resolve_host_ssh_agent_endpoint(spec: &str) -> Result<String> {
    let env_val = std::env::var("SSH_AUTH_SOCK").ok();
    resolve_host_ssh_agent_endpoint_with_env(spec, env_val.as_deref(), cfg!(windows))
}

#[cfg(unix)]
#[allow(dead_code)]
pub(crate) fn connect_host_ssh_agent(endpoint: &str) -> io::Result<std::os::unix::net::UnixStream> {
    use std::time::Duration;
    validate_ssh_agent_endpoint(endpoint, false)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    if endpoint == "auto" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "unresolved `auto` ssh-agent endpoint",
        ));
    }
    let stream = std::os::unix::net::UnixStream::connect(endpoint)?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
    Ok(stream)
}

#[cfg(windows)]
#[allow(dead_code)]
pub(crate) fn connect_host_ssh_agent(endpoint: &str) -> io::Result<std::fs::File> {
    use std::fs::OpenOptions;
    use std::time::Duration;
    validate_ssh_agent_endpoint(endpoint, true)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    if endpoint == "auto" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "unresolved `auto` ssh-agent endpoint",
        ));
    }
    // Windows OpenSSH ssh-agent named pipe returns ERROR_PIPE_BUSY (231) briefly under contention.
    const ERROR_PIPE_BUSY: i32 = 231;
    let mut last_err = None;
    for attempt in 0..20 {
        match OpenOptions::new().read(true).write(true).open(endpoint) {
            Ok(file) => return Ok(file),
            Err(err) if err.raw_os_error() == Some(ERROR_PIPE_BUSY) && attempt < 19 => {
                last_err = Some(err);
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(err) => return Err(err),
        }
    }
    Err(last_err.unwrap_or_else(|| io::Error::other("ssh-agent named pipe busy")))
}

fn read_header_or_eof<R: Read>(reader: &mut R) -> io::Result<Option<[u8; 4]>> {
    let mut hdr = [0u8; 4];
    let mut read = 0usize;
    while read < 4 {
        match reader.read(&mut hdr[read..]) {
            Ok(0) if read == 0 => return Ok(None),
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated ssh-agent frame header",
                ));
            }
            Ok(n) => read += n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(Some(hdr))
}

/// Framed fail-closed SSH Agent proxy loop with lazy host-agent connection.
///
/// Connects to the host SSH Agent only when a permitted opcode (`REQUEST_IDENTITIES` or
/// `SIGN_REQUEST`) arrives; mutating or unknown opcodes receive `SSH_AGENT_FAILURE` directly
/// without ever touching the host agent.
#[allow(dead_code)]
pub(crate) fn bridge_ssh_agent_with_connector<G, H, F>(
    guest: &mut G,
    mut connect_host: F,
) -> SshAgentAuditCounters
where
    G: Read + Write,
    H: Read + Write,
    F: FnMut() -> io::Result<H>,
{
    let mut counters = SshAgentAuditCounters::default();
    let mut host_conn: Option<H> = None;
    let mut req_buf: Vec<u8> = Vec::new();
    let mut resp_buf: Vec<u8> = Vec::new();

    loop {
        let hdr = match read_header_or_eof(guest) {
            Ok(Some(h)) => h,
            Ok(None) => break,
            Err(_) => {
                counters.protocol_errors = counters.protocol_errors.saturating_add(1);
                break;
            }
        };
        let Some(len) = parse_frame_header(hdr) else {
            counters.protocol_errors = counters.protocol_errors.saturating_add(1);
            break;
        };
        req_buf.resize(len, 0);
        if guest.read_exact(&mut req_buf[..len]).is_err() {
            counters.protocol_errors = counters.protocol_errors.saturating_add(1);
            break;
        }
        let opcode = req_buf[0];
        match classify_client_message(len as u32, opcode) {
            SshAgentDecision::Allow => {
                if host_conn.is_none() {
                    match connect_host() {
                        Ok(h) => host_conn = Some(h),
                        Err(_) => {
                            let _ = guest.write_all(&SSH_AGENT_FAILURE_FRAME);
                            let _ = guest.flush();
                            break;
                        }
                    }
                }
                let host = host_conn.as_mut().expect("host connected");
                if host.write_all(&hdr).is_err()
                    || host.write_all(&req_buf[..len]).is_err()
                    || host.flush().is_err()
                {
                    let _ = guest.write_all(&SSH_AGENT_FAILURE_FRAME);
                    let _ = guest.flush();
                    break;
                }
                let mut resp_hdr = [0u8; 4];
                if host.read_exact(&mut resp_hdr).is_err() {
                    let _ = guest.write_all(&SSH_AGENT_FAILURE_FRAME);
                    let _ = guest.flush();
                    break;
                }
                let Some(resp_len) = parse_frame_header(resp_hdr) else {
                    counters.protocol_errors = counters.protocol_errors.saturating_add(1);
                    let _ = guest.write_all(&SSH_AGENT_FAILURE_FRAME);
                    let _ = guest.flush();
                    break;
                };
                resp_buf.resize(resp_len, 0);
                if host.read_exact(&mut resp_buf[..resp_len]).is_err() {
                    let _ = guest.write_all(&SSH_AGENT_FAILURE_FRAME);
                    let _ = guest.flush();
                    break;
                }
                if guest.write_all(&resp_hdr).is_err()
                    || guest.write_all(&resp_buf[..resp_len]).is_err()
                    || guest.flush().is_err()
                {
                    break;
                }
                if opcode == SSH_AGENTC_REQUEST_IDENTITIES {
                    counters.allowed_list = counters.allowed_list.saturating_add(1);
                } else {
                    counters.allowed_sign = counters.allowed_sign.saturating_add(1);
                }
            }
            SshAgentDecision::RejectFailure => {
                counters.blocked_mutating = counters.blocked_mutating.saturating_add(1);
                if guest.write_all(&SSH_AGENT_FAILURE_FRAME).is_err() || guest.flush().is_err() {
                    break;
                }
            }
            SshAgentDecision::ProtocolError => {
                counters.protocol_errors = counters.protocol_errors.saturating_add(1);
                break;
            }
        }
    }
    counters
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    struct DuplexMock {
        rx: Cursor<Vec<u8>>,
        tx: Vec<u8>,
    }

    impl DuplexMock {
        fn new(rx: Vec<u8>) -> Self {
            Self {
                rx: Cursor::new(rx),
                tx: Vec::new(),
            }
        }
    }

    impl Read for DuplexMock {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.rx.read(buf)
        }
    }

    impl Write for DuplexMock {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.tx.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn frame(opcode: u8, body: &[u8]) -> Vec<u8> {
        let len = (1 + body.len()) as u32;
        let mut out = Vec::with_capacity(4 + len as usize);
        out.extend_from_slice(&len.to_be_bytes());
        out.push(opcode);
        out.extend_from_slice(body);
        out
    }

    #[test]
    fn classify_client_message_allows_only_list_and_sign_and_bounds_length() {
        for op in 0u8..=255 {
            let expected = match op {
                SSH_AGENTC_REQUEST_IDENTITIES | SSH_AGENTC_SIGN_REQUEST => SshAgentDecision::Allow,
                _ => SshAgentDecision::RejectFailure,
            };
            assert_eq!(classify_client_message(1, op), expected, "opcode={op}");
            assert_eq!(
                classify_client_message(MAX_SSH_AGENT_MSG as u32, op),
                expected,
                "max opcode={op}"
            );
            assert_eq!(classify_client_message(0, op), SshAgentDecision::ProtocolError);
            assert_eq!(
                classify_client_message((MAX_SSH_AGENT_MSG + 1) as u32, op),
                SshAgentDecision::ProtocolError
            );
        }
    }

    #[test]
    fn endpoint_validation_enforces_unix_and_windows_boundaries() {
        // Unix valid & invalid
        assert_eq!(validate_ssh_agent_endpoint("auto", false), Ok("auto"));
        assert_eq!(
            validate_ssh_agent_endpoint("/tmp/ssh-agent.sock", false),
            Ok("/tmp/ssh-agent.sock")
        );
        assert!(validate_ssh_agent_endpoint("relative/agent.sock", false).is_err());
        assert!(validate_ssh_agent_endpoint("/tmp/../etc/shadow", false).is_err());
        assert!(validate_ssh_agent_endpoint("/tmp/dir/", false).is_err());
        assert!(validate_ssh_agent_endpoint("/tmp/bad\0sock", false).is_err());
        assert!(validate_ssh_agent_endpoint(" /tmp/sock", false).is_err());
        assert!(validate_ssh_agent_endpoint("", false).is_err());

        // Windows valid & invalid
        assert_eq!(validate_ssh_agent_endpoint("auto", true), Ok("auto"));
        assert_eq!(
            validate_ssh_agent_endpoint(WINDOWS_DEFAULT_SSH_AGENT_PIPE, true),
            Ok(WINDOWS_DEFAULT_SSH_AGENT_PIPE)
        );
        assert_eq!(
            validate_ssh_agent_endpoint(r"\\.\pipe\1password-ssh-agent", true),
            Ok(r"\\.\pipe\1password-ssh-agent")
        );
        assert!(validate_ssh_agent_endpoint(r"\\.\pipe\", true).is_err());
        assert!(validate_ssh_agent_endpoint(r"\\.\pipe\sub\pipe", true).is_err());
        assert!(validate_ssh_agent_endpoint(r"\\.\pipe\..\evil", true).is_err());
        assert!(validate_ssh_agent_endpoint(r"C:\Users\me\agent.sock", true).is_err());
        assert!(validate_ssh_agent_endpoint("/tmp/ssh-agent.sock", true).is_err());
    }

    #[test]
    fn auto_resolution_cross_platform() {
        assert_eq!(
            resolve_host_ssh_agent_endpoint_with_env("auto", None, true).unwrap(),
            WINDOWS_DEFAULT_SSH_AGENT_PIPE
        );
        assert_eq!(
            resolve_host_ssh_agent_endpoint_with_env(
                "auto",
                Some(r"\\.\pipe\custom-agent"),
                true
            )
            .unwrap(),
            r"\\.\pipe\custom-agent"
        );
        // Non-pipe SSH_AUTH_SOCK (e.g. Git Bash) safely falls back to OpenSSH Windows pipe.
        assert_eq!(
            resolve_host_ssh_agent_endpoint_with_env("auto", Some("/tmp/msys.sock"), true).unwrap(),
            WINDOWS_DEFAULT_SSH_AGENT_PIPE
        );
        assert!(resolve_host_ssh_agent_endpoint_with_env("auto", None, false).is_err());
        assert_eq!(
            resolve_host_ssh_agent_endpoint_with_env("auto", Some("/run/user/1000/ssh.sock"), false)
                .unwrap(),
            "/run/user/1000/ssh.sock"
        );
    }

    #[test]
    fn bridge_forwards_list_and_sign_blocks_mutating_without_touching_host() {
        // Guest sends: LIST(11), ADD_IDENTITY(17), REMOVE_ALL(19), LOCK(22), SIGN(13), then oversize frame.
        let mut guest_in = Vec::new();
        guest_in.extend_from_slice(&frame(SSH_AGENTC_REQUEST_IDENTITIES, &[]));
        guest_in.extend_from_slice(&frame(17, b"evil-private-key"));
        guest_in.extend_from_slice(&frame(19, &[]));
        guest_in.extend_from_slice(&frame(22, b"passphrase"));
        guest_in.extend_from_slice(&frame(SSH_AGENTC_SIGN_REQUEST, b"challenge"));
        guest_in.extend_from_slice(&((MAX_SSH_AGENT_MSG + 1) as u32).to_be_bytes());

        // Host agent only expects LIST(11) and SIGN(13) responses.
        let mut host_replies = Vec::new();
        let list_reply = frame(12, &[0, 0, 0, 1, 0xaa]);
        let sign_reply = frame(14, b"sig-ok");
        host_replies.extend_from_slice(&list_reply);
        host_replies.extend_from_slice(&sign_reply);

        let mut guest = DuplexMock::new(guest_in);
        let host_captured = std::sync::Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        let host_cap_clone = host_captured.clone();

        struct CapturingHost {
            inner: DuplexMock,
            sink: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
        }
        impl Read for CapturingHost {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                self.inner.read(buf)
            }
        }
        impl Write for CapturingHost {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.sink.lock().unwrap().extend_from_slice(buf);
                self.inner.write(buf)
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let counters = bridge_ssh_agent_with_connector(&mut guest, move || {
            Ok(CapturingHost {
                inner: DuplexMock::new(host_replies.clone()),
                sink: host_cap_clone.clone(),
            })
        });

        assert_eq!(counters.allowed_list, 1);
        assert_eq!(counters.allowed_sign, 1);
        assert_eq!(counters.blocked_mutating, 3);
        assert_eq!(counters.protocol_errors, 1);

        // Verify host ONLY ever received LIST(11) and SIGN(13) — zero mutating frames!
        let mut expected_host_rx = Vec::new();
        expected_host_rx.extend_from_slice(&frame(SSH_AGENTC_REQUEST_IDENTITIES, &[]));
        expected_host_rx.extend_from_slice(&frame(SSH_AGENTC_SIGN_REQUEST, b"challenge"));
        assert_eq!(*host_captured.lock().unwrap(), expected_host_rx);

        // Verify guest received: list_reply, 3x SSH_AGENT_FAILURE, sign_reply.
        let mut expected_guest_tx = Vec::new();
        expected_guest_tx.extend_from_slice(&list_reply);
        expected_guest_tx.extend_from_slice(&SSH_AGENT_FAILURE_FRAME);
        expected_guest_tx.extend_from_slice(&SSH_AGENT_FAILURE_FRAME);
        expected_guest_tx.extend_from_slice(&SSH_AGENT_FAILURE_FRAME);
        expected_guest_tx.extend_from_slice(&sign_reply);
        assert_eq!(guest.tx, expected_guest_tx);
    }

    #[test]
    fn bridge_never_connects_host_if_only_mutating_opcodes_sent() {
        let mut guest = DuplexMock::new(frame(19, &[]));
        let connect_called = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = connect_called.clone();
        let counters = bridge_ssh_agent_with_connector(&mut guest, move || {
            flag.store(true, std::sync::atomic::Ordering::SeqCst);
            Ok(DuplexMock::new(Vec::new()))
        });
        assert!(!connect_called.load(std::sync::atomic::Ordering::SeqCst));
        assert_eq!(counters.blocked_mutating, 1);
        assert_eq!(guest.tx, SSH_AGENT_FAILURE_FRAME);
    }
}

#[cfg(kani)]
mod bmc_proofs {
    use super::*;

    /// Rule R12a: Unbounded 32-bit length + 8-bit opcode verification of `parse_frame_header`
    /// and `classify_client_message`. No bounds or assumptions needed — covers the entire
    /// `u32 x u8` input space exhaustively.
    #[kani::proof]
    fn ssh_agent_opcode_policy_fail_closed_full_range() {
        let msg_len: u32 = kani::any();
        let opcode: u8 = kani::any();

        let parsed = parse_frame_header(msg_len.to_be_bytes());
        let len_valid = msg_len >= 1 && (msg_len as usize) <= MAX_SSH_AGENT_MSG;
        assert_eq!(parsed.is_some(), len_valid);
        if let Some(n) = parsed {
            assert_eq!(n, msg_len as usize);
        }

        let decision = classify_client_message(msg_len, opcode);
        kani::cover!(decision == SshAgentDecision::Allow);
        kani::cover!(decision == SshAgentDecision::RejectFailure);
        kani::cover!(decision == SshAgentDecision::ProtocolError);

        if !len_valid {
            assert_eq!(decision, SshAgentDecision::ProtocolError);
        } else if opcode == SSH_AGENTC_REQUEST_IDENTITIES || opcode == SSH_AGENTC_SIGN_REQUEST {
            assert_eq!(decision, SshAgentDecision::Allow);
        } else {
            // Fail-closed: all mutating opcodes (17..=26), extensions (27), legacy v1 (1..=9),
            // and unknown opcodes must never be allowed to reach the host SSH Agent.
            assert_eq!(decision, SshAgentDecision::RejectFailure);
        }
    }

    /// Rule R12b: Cross-platform endpoint validator (`validate_ssh_agent_endpoint`) verification.
    ///
    /// Bound `sub_len <= 5`: covers every acceptance and rejection branch for both Windows
    /// (`\\.\pipe\` + up to 5 symbolic ASCII bytes: empty, valid, `..`, `/`, `\`, control, trailing
    /// whitespace, or non-pipe prefix) and Unix (up to 5 symbolic ASCII bytes: `auto`, `/a`,
    /// `/..`, `/a/`, relative, control, whitespace).
    /// Bitmask `& 0x7f`: constructs valid single-byte UTF-8 ASCII covering all delimiters and
    /// control/NUL bytes without spending SAT clauses on multi-byte UTF-8 decoding.
    #[kani::proof]
    #[kani::unwind(17)] // bound: max 14-byte symbolic endpoint + 1 sentinel iteration; 257-byte oversize short-circuits in O(1)
    fn ssh_agent_endpoint_validation_cross_platform_sound() {
        let is_windows: bool = kani::any();
        let has_pipe_prefix: bool = kani::any();
        let raw5: [u8; 5] = kani::any();
        let suf5: [u8; 5] = [
            raw5[0] & 0x7f,
            raw5[1] & 0x7f,
            raw5[2] & 0x7f,
            raw5[3] & 0x7f,
            raw5[4] & 0x7f,
        ];
        // Bound: every Windows pipe and Unix path branch triggers within <= 5 suffix bytes (0..=5).
        let sub_len: usize = (kani::any::<u8>() % 6) as usize;

        let buf: [u8; 14] = if is_windows && has_pipe_prefix {
            [
                b'\\', b'\\', b'.', b'\\', b'p', b'i', b'p', b'e', b'\\',
                suf5[0], suf5[1], suf5[2], suf5[3], suf5[4],
            ]
        } else {
            [
                suf5[0], suf5[1], suf5[2], suf5[3], suf5[4],
                0, 0, 0, 0, 0, 0, 0, 0, 0,
            ]
        };
        let total_len = if is_windows && has_pipe_prefix {
            9 + sub_len
        } else {
            sub_len
        };
        // SAFETY: every byte in `buf[..total_len]` is < 0x80.
        let s = unsafe { core::str::from_utf8_unchecked(&buf[..total_len]) };
        let res = validate_ssh_agent_endpoint(s, is_windows);

        kani::cover!(res.is_ok() && !is_windows && s != "auto", "valid Unix ssh-agent path accepted");
        kani::cover!(res.is_ok() && is_windows && s != "auto", "valid Windows ssh-agent pipe accepted");
        kani::cover!(res.is_err() && !is_windows, "invalid Unix ssh-agent path rejected");
        kani::cover!(res.is_err() && is_windows, "invalid Windows ssh-agent pipe rejected");

        if let Ok(ep) = res {
            let b = ep.as_bytes();
            assert!(!b.is_empty() && b.len() <= MAX_ENDPOINT_BYTES);
            assert!(!b[0].is_ascii_whitespace() && !b[b.len() - 1].is_ascii_whitespace());
            let mut j = 0;
            while j < b.len() {
                assert!(b[j] >= 0x20 && b[j] != 0x7f);
                j += 1;
            }
            if ep != "auto" {
                if is_windows {
                    assert!(b.len() > WINDOWS_PIPE_PREFIX.len());
                    assert!(&b[..WINDOWS_PIPE_PREFIX.len()] == WINDOWS_PIPE_PREFIX.as_bytes());
                    let suffix = &b[WINDOWS_PIPE_PREFIX.len()..];
                    let mut k = 0;
                    while k < suffix.len() {
                        assert!(suffix[k] != b'/' && suffix[k] != b'\\');
                        if k + 1 < suffix.len() {
                            assert!(!(suffix[k] == b'.' && suffix[k + 1] == b'.'));
                        }
                        k += 1;
                    }
                } else {
                    assert!(b[0] == b'/' && b[b.len() - 1] != b'/');
                    let mut seg_start = 0usize;
                    let mut k = 0usize;
                    while k <= b.len() {
                        if k == b.len() || b[k] == b'/' {
                            assert!(!(k - seg_start == 2 && b[seg_start] == b'.' && b[seg_start + 1] == b'.'));
                            seg_start = k + 1;
                        }
                        k += 1;
                    }
                }
            }
        }

        // Explicit oversize boundary (> MAX_ENDPOINT_BYTES = 256) rejected on both platforms.
        let oversize_unix = concat!(
            "/",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        );
        let oversize_win = concat!(
            r"\\.\pipe\",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        );
        assert!(oversize_unix.len() == MAX_ENDPOINT_BYTES + 1);
        assert!(oversize_win.len() == MAX_ENDPOINT_BYTES + 1);
        assert!(validate_ssh_agent_endpoint(oversize_unix, false).is_err());
        assert!(validate_ssh_agent_endpoint(oversize_win, true).is_err());
    }
}
