// Infrastructure: CNI v1.0.0 ADD / DEL / CHECK Plugin Request & Result Formatter
namespace krun_cni_plugin;

import std;
import json;

struct CniConfig {
    cni_version: u8[..15] = "1.0.0",
    name: u8[..63] = "krun-bridge",
    bridge: u8[..31] = "krun0",
    subnet: u8[..63] = "10.88.0.0/16",
}

fn validate_command(cmd: const u8[:]) -> bool {
    return cmd == "ADD" || cmd == "DEL" || cmd == "CHECK" || cmd == "VERSION";
}

fn format_add_result(cni_version: const u8[:], ip_cidr: const u8[:], gateway: const u8[:], iface: const u8[:], out: u8[>..]&) -> bool {
    if ip_cidr.len == 0 || gateway.len == 0 || iface.len == 0 { return false; }
    out.clear();
    out.append("{\"cniVersion\":");
    json::format_string(out, if cni_version.len > 0 { cni_version } else { "1.0.0" });
    out.append(",\"interfaces\":[{\"name\":");
    json::format_string(out, iface);
    out.append("}],\"ips\":[{\"interface\":0,\"address\":");
    json::format_string(out, ip_cidr);
    out.append(",\"gateway\":");
    json::format_string(out, gateway);
    out.append("}]}");
    return true;
}
