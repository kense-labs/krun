#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "../../crates/krun-vm/src/dns.rs"]
mod dns;

fuzz_target!(|data: &[u8]| {
    let _ = dns::parse_dns_qname(data);
    let _ = dns::build_dns_refused_reply(data);
    let _ = dns::skip_dns_name(data, 12);
    let _ = dns::extract_dns_response_records(data);
});
