import std;
import krun_core from "../src";
import krun_core.domain.net_policy;
import krun_core.domain.ssh_agent;
import krun_core.domain.policy;
import krun_core.domain.protocol;
import krun_core.domain.oci;
import krun_core.domain.sci_env;

fn main() {
    // 1. Network policy
    assert(krun_net_policy::is_blocked_egress_ipv4(krun_net_policy::ipv4_be(10, 0, 0, 1)));
    assert(krun_net_policy::is_blocked_egress_ipv4(krun_net_policy::ipv4_be(169, 254, 169, 254)));
    assert(krun_net_policy::is_blocked_egress_ipv4(krun_net_policy::ipv4_be(127, 0, 0, 1)));
    assert(!krun_net_policy::is_blocked_egress_ipv4(krun_net_policy::ipv4_be(1, 1, 1, 1)));
    assert(krun_net_policy::is_blocked_egress_ipv6(0, 1));
    assert(krun_net_policy::is_blocked_egress_ipv6(0, 0x0000ffff0a000001));
    assert(!krun_net_policy::is_blocked_egress_ipv6(0x2606470047000000, 0x1111));
    assert(!krun_net_policy::is_allowed_preview_port(22));
    assert(!krun_net_policy::is_allowed_preview_port(4058));
    assert(!krun_net_policy::is_allowed_preview_port(5432));
    assert(krun_net_policy::is_allowed_preview_port(80));
    assert(krun_net_policy::is_allowed_preview_port(8080));
    assert(krun_net_policy::domain_matches_rule("api.github.com", "*.github.com"));
    assert(!krun_net_policy::domain_matches_rule("evilgithub.com", "*.github.com"));

    // 2. SSH Agent
    assert(krun_ssh_agent::classify_client_message(1, 11) == .Allow);
    assert(krun_ssh_agent::classify_client_message(128, 13) == .Allow);
    assert(krun_ssh_agent::classify_client_message(1, 17) == .RejectFailure);
    assert(krun_ssh_agent::classify_client_message(0, 11) == .ProtocolError);
    assert(krun_ssh_agent::validate_endpoint("auto", false));
    assert(krun_ssh_agent::validate_endpoint("/tmp/agent.sock", false));
    assert(!krun_ssh_agent::validate_endpoint("/tmp/../etc/passwd", false));
    assert(krun_ssh_agent::validate_endpoint("\\\\.\\pipe\\openssh-ssh-agent", true));

    // 3. Enterprise Policy
    let pf = krun_policy::PolicyFlags {
        has_max_cpus: true, max_cpus: 4,
        has_max_memory_mib: true, max_memory_mib: 1024,
        has_allow_online_network: true, allow_online_network: true,
        has_require_block_private: true, require_block_private: true,
        has_allow_ssh_agent: true, allow_ssh_agent: false,
        require_egress_allow_domains: true,
    };
    assert(krun_policy::check_core_policy(pf, krun_policy::MachineRequest { cpus: 8 }) == .DenyCpuCap);
    assert(krun_policy::check_core_policy(pf, krun_policy::MachineRequest { memory_mib: 2048 }) == .DenyMemoryCap);
    assert(krun_policy::check_core_policy(pf, krun_policy::MachineRequest { ssh_agent: true }) == .DenySshAgent);
    assert(krun_policy::check_core_policy(pf, krun_policy::MachineRequest { network_online: true, block_private: false }) == .DenyBlockPrivateRequired);
    assert(krun_policy::check_core_policy(pf, krun_policy::MachineRequest { network_online: true, block_private: true, egress_allow_count: 0 }) == .DenyAllowDomainsRequired);
    assert(krun_policy::check_core_policy(pf, krun_policy::MachineRequest { network_online: true, block_private: true, egress_allow_count: 1 }) == .Allow);
    assert(krun_policy::validate_lease_id("ws_alpha-1.0"));
    assert(!krun_policy::validate_lease_id(".."));
    assert(krun_policy::validate_guest_mount_path("/mnt/work"));
    assert(!krun_policy::validate_guest_mount_path("/etc/passwd"));
    assert(!krun_policy::validate_guest_mount_path("/mnt/../etc"));
    assert(krun_policy::path_matches_prefix("/etc/shadow", "/etc"));
    assert(!krun_policy::path_matches_prefix("/etc2/file", "/etc"));
    assert(krun_policy::path_matches_prefix("c:/windows/system32", "C:\\Windows"));
    assert(!krun_policy::path_matches_prefix("C:\\WindowsOld", "C:\\Windows"));

    // 4. Protocol h1 round-trip & static ELF64 header classification
    var enc: u8[64] = [0; 64];
    var dec: u8[64] = [0; 64];
    let elen = krun_protocol::encode_h1_env("{\"ok\":true}", enc[..]);
    assert(elen == 24);
    let dlen = krun_protocol::decode_h1_env(enc[..elen], dec[..]);
    assert(dlen == 11 && dec[..dlen] == "{\"ok\":true}");
    var hdr: u8[4] = [0; 4];
    assert(krun_protocol::encode_broker_frame_len(1024, hdr[..]));
    let blen, bok = krun_protocol::parse_broker_frame_len(hdr[0], hdr[1], hdr[2], hdr[3]);
    assert(bok && blen == 1024);

    var elf_buf: u8[128] = [0; 128];
    elf_buf[0] = 0x7f; elf_buf[1] = 69; elf_buf[2] = 76; elf_buf[3] = 70;
    elf_buf[4] = 2; elf_buf[5] = 1;
    elf_buf[32] = 64; elf_buf[54] = 56; elf_buf[56] = 1;
    elf_buf[64] = 1; // PT_LOAD
    assert(krun_protocol::is_static_elf64_header(elf_buf[..]));
    elf_buf[64] = 3; // PT_INTERP
    assert(!krun_protocol::is_static_elf64_header(elf_buf[..]));

    // 5. Control handoff state machine & service-log ring buffer accounting
    let h1, ok1 = krun_protocol::handoff_transition(.Idle, 1);
    assert(ok1 && h1 == .Prepared);
    let _, bad_commit = krun_protocol::handoff_transition(.Idle, 2);
    assert(!bad_commit);
    let h2, ok2 = krun_protocol::handoff_transition(.Prepared, 2);
    assert(ok2 && h2 == .Committed);
    let h3, ok3 = krun_protocol::handoff_transition(.Prepared, 3);
    assert(ok3 && h3 == .Idle);
    let rl, rt, rtr = krun_protocol::ring_append_bounds(60000, 60000, 10000, 65536);
    assert(rl == 65536 && rt == 70000 && rtr);

    // 6. OCI Container Runtime & Image Domain Invariants
    assert(krun_oci::validate_container_id("oci-app_01.test"));
    assert(!krun_oci::validate_container_id("../escape"));
    assert(!krun_oci::validate_container_id("-leading"));
    assert(krun_oci::validate_oci_version("1.0.2"));
    assert(!krun_oci::validate_oci_version("2.0.0"));
    assert(krun_oci::validate_oci_digest("sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"));
    assert(!krun_oci::validate_oci_digest("sha256:UPPER00000000000000000000000000000000000000000000000000000000000"));

    let os1, ook1 = krun_oci::oci_state_transition(.Creating, 1, false);
    assert(ook1 && os1 == .Created);
    let os2, ook2 = krun_oci::oci_state_transition(os1, 2, false);
    assert(ook2 && os2 == .Running);
    let _, obad = krun_oci::oci_state_transition(os2, 4, false);
    assert(!obad);
    let osd, ookd = krun_oci::oci_state_transition(os2, 4, true);
    assert(ookd && osd == .Deleted);
    let os3, ook3 = krun_oci::oci_state_transition(os2, 3, false);
    assert(ook3 && os3 == .Stopped);
    let os4, ook4 = krun_oci::oci_state_transition(os3, 4, false);
    assert(ook4 && os4 == .Deleted);

    var norm: u8[>..] = [];
    assert(krun_oci::classify_tar_entry_path("./bin/app", norm) == 1 && norm[..] == "bin/app");
    assert(krun_oci::classify_tar_entry_path("../../etc/passwd", norm) == 0);
    assert(krun_oci::classify_tar_entry_path("var/.wh.stale.txt", norm) == 2 && norm[..] == "var/stale.txt");
    assert(krun_oci::classify_tar_entry_path("opt/dir/.wh..wh..opq", norm) == 3 && norm[..] == "opt/dir");
    assert(krun_oci::is_symlink_within_rootfs("usr/bin/sh", "../bin/busybox"));
    assert(!krun_oci::is_symlink_within_rootfs("usr/bin/sh", "../../../etc/passwd"));
    assert(krun_oci::validate_oci_mount_dest("/mnt/data"));
    assert(!krun_oci::validate_oci_mount_dest("/proc/sysrq-trigger"));
    assert(krun_oci::validate_oci_image_ref("alpine:3.20"));
    assert(krun_oci::validate_oci_image_ref("127.0.0.1:5000/krun/demo:v1"));
    assert(!krun_oci::validate_oci_image_ref("alpine:latest?evil=1"));
    assert(!krun_oci::validate_oci_image_ref("../evil:latest"));
    var oreg: u8[>..] = []; var orepo: u8[>..] = []; var oref: u8[>..] = [];
    assert(krun_oci::parse_oci_image_ref("alpine:3.20", oreg, orepo, oref));
    assert(oreg[..] == "registry-1.docker.io" && orepo[..] == "library/alpine" && oref[..] == "3.20");
    assert(krun_oci::parse_oci_image_ref("127.0.0.1:5000/krun/demo:v1", oreg, orepo, oref));
    assert(oreg[..] == "127.0.0.1:5000" && orepo[..] == "krun/demo" && oref[..] == "v1");

    // 7. Scientific Computing Domain Invariants
    assert(krun_sci_env::clamp_compute_threads(0) == 1);
    assert(krun_sci_env::clamp_compute_threads(4) == 4);
    assert(krun_sci_env::clamp_compute_threads(512) == 64);
    var bsrc: u8[>..] = [];
    var bgst: u8[>..] = [];
    assert(krun_sci_env::parse_block_spec("/opt/packs/sci:/opt/krun/sci:ext4", bsrc, bgst));
    assert(bsrc[..] == "/opt/packs/sci" && bgst[..] == "/opt/krun/sci");
    assert(krun_sci_env::parse_block_spec("C:\\packs\\sci:/opt/krun/sci:ext4", bsrc, bgst));
    assert(bsrc[..] == "C:\\packs\\sci" && bgst[..] == "/opt/krun/sci");
    assert(krun_sci_env::is_sci_overlay_mount(bgst[..]));

    print("ALL_DDD_DOMAIN_CONTRACTS_PASSED");
}
