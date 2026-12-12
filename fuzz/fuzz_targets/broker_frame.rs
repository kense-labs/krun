#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() >= 4 {
        let len = u32::from_be_bytes([data[0], data[1], data[2], data[3]]) as usize;
        let body = &data[4..];
        if len <= body.len() && len <= 16 * 1024 * 1024 {
            let _ = serde_json::from_slice::<krun_client::ReadyInfo>(&body[..len]);
        }
    }
    let _ = serde_json::from_slice::<krun_client::ReadyInfo>(data);
});
