namespace krun_ssh_agent;

let SSH_AGENT_FAILURE: u8 = 5;
let SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
let SSH_AGENTC_SIGN_REQUEST: u8 = 13;

let MAX_MSG_BYTES: u32 = 262144;
let MAX_CONNS: i64 = 16;
let MAX_ENDPOINT_BYTES: i64 = 256;

enum Decision { Allow, RejectFailure, ProtocolError }

fn parse_frame_header(b0: u8, b1: u8, b2: u8, b3: u8) -> u32, bool {
    let len: u32 = ((b0 as u32) << 24) | ((b1 as u32) << 16) | ((b2 as u32) << 8) | b3;
    if len == 0 || len > MAX_MSG_BYTES { return 0, false; }
    return len, true;
}

fn classify_client_message(msg_len: u32, opcode: u8) -> Decision {
    if msg_len == 0 || msg_len > MAX_MSG_BYTES { return .ProtocolError; }
    if opcode == SSH_AGENTC_REQUEST_IDENTITIES || opcode == SSH_AGENTC_SIGN_REQUEST {
        return .Allow;
    }
    return .RejectFailure;
}

fn is_ascii_space(b: u8) -> bool {
    return b == 32 || b == 9 || b == 10 || b == 13 || b == 11 || b == 12;
}

fn validate_endpoint(raw: const u8[:], is_windows: bool) -> bool {
    if raw.len == 0 || raw.len > MAX_ENDPOINT_BYTES { return false; }
    if is_ascii_space(raw[0]) || is_ascii_space(raw[raw.len - 1]) { return false; }
    for i in raw.len {
        let b = raw[i];
        if b < 0x20 || b == 0x7f { return false; }
    }
    if raw.len == 4 && raw[0] == 97 && raw[1] == 117 && raw[2] == 116 && raw[3] == 111 {
        return true;
    }
    if is_windows {
        if raw.len <= 9 { return false; }
        if raw[0] != 92 || raw[1] != 92 || raw[2] != 46 || raw[3] != 92 ||
           raw[4] != 112 || raw[5] != 105 || raw[6] != 112 || raw[7] != 101 || raw[8] != 92 {
            return false;
        }
        let name_len = raw.len - 9;
        if (name_len == 1 && raw[9] == 46) || (name_len == 2 && raw[9] == 46 && raw[10] == 46) { return false; }
        for i in 9..raw.len {
            if raw[i] == 47 || raw[i] == 92 { return false; }
        }
        return true;
    }
    if raw[0] != 47 || raw[raw.len - 1] == 47 { return false; }
    var i: i64 = 0;
    while i + 2 <= raw.len {
        if raw[i] == 46 && raw[i + 1] == 46 {
            let left_ok = i == 0 || raw[i - 1] == 47;
            let right_ok = i + 2 == raw.len || raw[i + 2] == 47;
            if left_ok && right_ok { return false; }
        }
        i += 1;
    }
    return true;
}
