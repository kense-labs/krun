namespace domain_contracts;
import std;
import sdks.k.krun_client;
import sdks.k.wire;
import src.krun_core;
import src.domain.net_policy;
import src.domain.lifecycle;
import src.domain.ssh_agent;
import src.domain.policy;
import src.domain.protocol;
import src.domain.oci;
import src.domain.cri;
import src.domain.sci_env;
import src.domain.snapshot;

fn run() {
    assert(krun_cri::udp_transfer_allowed(false,true,0));
    assert(krun_cri::udp_transfer_allowed(false,true,4096));
    assert(!krun_cri::udp_transfer_allowed(false,true,4097));
    assert(!krun_cri::udp_transfer_allowed(false,true,-1));
    assert(!krun_cri::udp_transfer_allowed(true,true,8));
    assert(!krun_cri::udp_transfer_allowed(false,false,1));
    assert(krun_cri::needs_source_peer(1,false,true));
    assert(!krun_cri::needs_source_peer(1,true,true));
    assert(!krun_cri::needs_source_peer(1,false,false));
    assert(!krun_cri::needs_source_peer(2,false,true));
    assert(!krun_cri::needs_source_peer(0,false,true));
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
    assert(!krun_policy::validate_guest_mount_path("/mnt/./work"));
    assert(!krun_policy::validate_guest_mount_path("/mnt/a\\b"));
    assert(krun_policy::path_matches_prefix("/etc/shadow", "/etc"));
    assert(krun_policy::path_matches_prefix("//etc/shadow", "/etc"));
    assert(krun_policy::path_matches_prefix("/./etc/shadow", "/etc"));
    assert(!krun_policy::path_matches_prefix("/etc2/file", "/etc"));
    assert(krun_policy::path_matches_prefix("c:/windows/system32", "C:\\Windows"));
    assert(krun_policy::path_matches_prefix("C:\\\\Windows\\\\System32", "C:\\Windows"));
    assert(!krun_policy::path_matches_prefix("C:\\WindowsOld", "C:\\Windows"));
    assert(!krun_ssh_agent::validate_endpoint("\\\\.\\pipe\\..", true));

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
    let rl2, rt2, rtr2 = krun_protocol::ring_append_bounds(9223372036854775807, 9223372036854775807, 1, 65536);
    assert(rl2 == 65536 && rt2 == 9223372036854775807 && rtr2);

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
    assert(!krun_oci::validate_oci_mount_dest("//proc/kcore"));
    assert(!krun_oci::validate_oci_mount_dest("/./dev/mem"));
    assert(krun_oci::validate_oci_image_ref("alpine:3.20"));
    assert(krun_oci::validate_oci_image_ref("127.0.0.1:5000/krun/demo:v1"));
    assert(!krun_oci::validate_oci_image_ref("alpine:latest?evil=1"));
    assert(!krun_oci::validate_oci_image_ref("../evil:latest"));
    var oreg: u8[>..] = []; var orepo: u8[>..] = []; var oref: u8[>..] = [];
    assert(krun_oci::parse_oci_image_ref("alpine:3.20", oreg, orepo, oref));
    assert(oreg[..] == "registry-1.docker.io" && orepo[..] == "library/alpine" && oref[..] == "3.20");
    assert(krun_oci::parse_oci_image_ref("docker.io/alpine/socat:1.7.4.3-r1",oreg,orepo,oref));
    assert(oreg[..] == "registry-1.docker.io" && orepo[..] == "alpine/socat" && oref[..] == "1.7.4.3-r1");
    assert(krun_oci::parse_oci_image_ref("docker.io/alpine",oreg,orepo,oref));
    assert(oreg[..] == "registry-1.docker.io" && orepo[..] == "library/alpine" && oref[..] == "latest");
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
    assert(!krun_sci_env::parse_block_spec("/opt/packs/sci:/../etc:ext4", bsrc, bgst));

    // 8. OCI Config Merge, Hardlink Guard, and Numeric User Parsing
    var hl_norm: u8[>..] = [];
    assert(krun_oci::is_hardlink_within_rootfs("usr/bin/busybox", hl_norm) && hl_norm[..] == "usr/bin/busybox");
    assert(!krun_oci::is_hardlink_within_rootfs("../../etc/passwd", hl_norm));
    assert(!krun_oci::is_hardlink_within_rootfs("usr/.wh.foo", hl_norm));
    var puid: i32 = -1; var pgid: i32 = -1;
    assert(krun_oci::parse_numeric_user("999:999", puid, pgid) && puid == 999 && pgid == 999);
    assert(krun_oci::parse_numeric_user("1000", puid, pgid) && puid == 1000 && pgid == 1000);
    assert(!krun_oci::parse_numeric_user("postgres", puid, pgid));

    var img_ep: u8[>..] = []; img_ep.append("docker-entrypoint.sh"); img_ep.push(0);
    var img_cmd: u8[>..] = []; img_cmd.append("postgres"); img_cmd.push(0);
    var ov_cmd: u8[>..] = []; ov_cmd.append("redis-server"); ov_cmd.push(0); ov_cmd.append("--appendonly"); ov_cmd.push(0);
    var merged_cmd: u8[>..] = [];
    assert(krun_oci::merge_oci_command_nul(img_ep[..], img_cmd[..], "", "", merged_cmd) == 2);
    assert(krun_oci::merge_oci_command_nul(img_ep[..], img_cmd[..], "", ov_cmd[..], merged_cmd) == 3);
    assert(krun_oci::merge_oci_command_nul(img_ep[..], img_cmd[..], ov_cmd[..], "", merged_cmd) == 2);

    var ie: u8[>..] = []; ie.append("PATH=/usr/bin"); ie.push(0); ie.append("PGDATA=/var/lib/postgresql/data"); ie.push(0);
    var re: u8[>..] = []; re.append("PATH=/custom/bin:/usr/bin"); re.push(0); re.append("POSTGRES_DB=kspace"); re.push(0);
    var me: u8[>..] = [];
    assert(krun_oci::merge_oci_env_nul(ie[..], re[..], me) == 3);

    // 9. CRI v1 PodSandbox/Container FSM, Guards, IPAM, Protobuf v3, HTTP/2 h2c & gRPC
    assert(krun_cri::can_create_container_in_sandbox(.SandboxReady));
    assert(!krun_cri::can_create_container_in_sandbox(.SandboxNotReady));
    assert(!krun_cri::can_create_container_in_sandbox(.SandboxRemoved));
    let sb_stop, sb_ok1 = krun_cri::sandbox_transition(.SandboxReady, 1, 0, false);
    assert(sb_ok1 && sb_stop == .SandboxNotReady);
    let _, sb_bad_rm = krun_cri::sandbox_transition(.SandboxNotReady, 2, 1, false);
    assert(!sb_bad_rm);
    let sb_rm, sb_ok2 = krun_cri::sandbox_transition(.SandboxNotReady, 2, 0, false);
    assert(sb_ok2 && sb_rm == .SandboxRemoved);
    let sb_crm, sb_ok3 = krun_cri::sandbox_transition(.SandboxReady, 2, 2, true);
    assert(sb_ok3 && sb_crm == .SandboxRemoved);

    let cs1, cok1 = krun_cri::container_transition(.ContainerCreated, 1);
    assert(cok1 && cs1 == .ContainerRunning);
    let _, cbad_rm = krun_cri::container_transition(.ContainerRunning, 3);
    assert(!cbad_rm);
    let cs2, cok2 = krun_cri::container_transition(.ContainerRunning, 2);
    assert(cok2 && cs2 == .ContainerExited);
    let cs3, cok3 = krun_cri::container_transition(.ContainerExited, 3);
    assert(cok3 && cs3 == .ContainerRemoved);

    assert(krun_cri::is_valid_cri_hex_id("0123456789abcdef0123456789abcdef"));
    assert(!krun_cri::is_valid_cri_hex_id("short"));
    assert(!krun_cri::is_valid_cri_hex_id("not-hex-chars-1234"));
    assert(krun_cri::validate_host_bind_path("/var/lib/krun/pvc/pgdata"));
    assert(!krun_cri::validate_host_bind_path("/"));
    assert(!krun_cri::validate_host_bind_path("/proc/kcore"));
    assert(!krun_cri::validate_host_bind_path("/etc/shadow"));
    assert(!krun_cri::validate_host_bind_path("/var/run/docker.sock"));
    assert(!krun_cri::validate_host_bind_path("//proc/kcore"));
    assert(!krun_cri::validate_host_bind_path("/./etc/shadow"));
    assert(!krun_cri::validate_host_bind_path("/run/docker.sock"));
    assert(!krun_cri::validate_host_bind_path("/private/etc/shadow"));
    assert(!krun_cri::validate_host_bind_path("/tmp/../etc/passwd"));
    assert(krun_cri::validate_port_mapping(15432, 5432));
    assert(krun_cri::validate_port_mapping(0, 6379));
    assert(!krun_cri::validate_port_mapping(70000, 5432));
    assert(!krun_cri::validate_port_mapping(15432, 0));
    assert(krun_cri::validate_env_entry("DATABASE_URL=postgresql://kspace:pw@10.88.0.2:5432/kspace"));
    assert(!krun_cri::validate_env_entry("NOEQUALS"));
    assert(!krun_cri::validate_env_entry("=emptykey"));

    var net_u: u32 = 0; var pfx: i32 = 0;
    assert(krun_cri::parse_ipv4_cidr("10.88.0.0/16", net_u, pfx) && pfx == 16);
    assert(krun_cri::ipam_host_capacity(16) == 4096);
    assert(krun_cri::ipam_host_capacity(24) == 253);
    let ip0, ip0_ok = krun_cri::ipam_slot_to_ipv4(net_u, pfx, 0);
    assert(ip0_ok);
    var ip_s: u8[>..] = [];
    krun_cri::format_ipv4(ip0, ip_s);
    assert(ip_s[..] == "10.88.0.2");
    var ipam_bm: u8[8] = [0; 8];
    assert(krun_cri::ipam_alloc_slot(ipam_bm[..], 8) == 0);
    assert(krun_cri::ipam_alloc_slot(ipam_bm[..], 8) == 1);
    assert(krun_cri::ipam_release_slot(ipam_bm[..], 0));
    assert(krun_cri::ipam_alloc_slot(ipam_bm[..], 8) == 0);

    // Protobuf v3 roundtrip & malformed frame defense
    var pb: u8[>..] = [];
    krun_cri::pb_write_varint_field(pb, 1, 300);
    krun_cri::pb_write_string_field(pb, 2, "krun-cri");
    let f1, w1, p1, ok_t1 = krun_cri::pb_read_tag(pb[..], 0, pb.len);
    assert(ok_t1 && f1 == 1 && w1 == krun_cri::PB_WIRE_VARINT);
    let v1, p2, ok_v1 = krun_cri::pb_decode_varint(pb[..], p1, pb.len);
    assert(ok_v1 && v1 == 300);
    let f2, w2, p3, ok_t2 = krun_cri::pb_read_tag(pb[..], p2, pb.len);
    assert(ok_t2 && f2 == 2 && w2 == krun_cri::PB_WIRE_BYTES);
    let bs, bl, p4, ok_b2 = krun_cri::pb_read_bytes_range(pb[..], p3, pb.len);
    assert(ok_b2 && pb[bs..(bs + bl)] == "krun-cri" && p4 == pb.len);
    // Reject truncated/overflow varint, zero field tag, and excessive depth
    var bad_v: u8[11] = [0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01];
    let _, _, bad_v_ok = krun_cri::pb_decode_varint(bad_v[..], 0, 11);
    assert(!bad_v_ok);
    var zero_tag: u8[1] = [0];
    let _, _, _, bad_t_ok = krun_cri::pb_read_tag(zero_tag[..], 0, 1);
    assert(!bad_t_ok);
    let _, bad_depth_ok = krun_cri::pb_skip_field(pb[..], 0, pb.len, krun_cri::PB_WIRE_VARINT, 20);
    assert(!bad_depth_ok);

    // HTTP/2 (h2c) & gRPC framing + HPACK decode
    var h2f: u8[>..] = [];
    assert(krun_cri::h2_encode_frame_header(h2f, 128, krun_cri::H2_HEADERS, krun_cri::H2_FLAG_END_HEADERS, 3));
    let fh, fh_ok = krun_cri::h2_parse_frame_header(h2f[..]);
    assert(fh_ok && fh.length == 128 && fh.ftype == krun_cri::H2_HEADERS && fh.stream_id == 3);
    var gf: u8[>..] = [];
    assert(krun_cri::grpc_encode_frame(gf, "hello"));
    let gc, gl, g_ok = krun_cri::grpc_parse_frame_header(gf[..]);
    assert(g_ok && gc == 0 && gl == 5);
    gf[0] = 1; // compressed flag rejected fail-closed
    let _, _, g_bad = krun_cri::grpc_parse_frame_header(gf[..]);
    assert(!g_bad);
    var hblk: u8[>..] = [];
    hblk.push(0x83); // :method POST
    krun_cri::hpack_append_literal(hblk, ":path", "/runtime.v1.RuntimeService/Version");
    krun_cri::hpack_append_literal(hblk, "content-type", "application/grpc");
    var dt = krun_cri::HpackDynTable {};
    var hm: u8[>..] = []; var hp: u8[>..] = []; var hct: u8[>..] = [];
    assert(krun_cri::hpack_decode_request_headers(hblk[..], dt, hm, hp, hct));
    assert(hm[..] == "POST" && hp[..] == "/runtime.v1.RuntimeService/Version" && hct[..] == "application/grpc");

    // Enterprise GA CRI Domain Contracts (SO_PEERCRED, log rotation, cgroup2, ImageGC, StreamToken, UDP/CNI)
    assert(krun_cri::is_peer_authorized(0, 0, true, -1, -1));
    assert(!krun_cri::is_peer_authorized(0, 0, false, -1, -1));
    assert(!krun_cri::is_peer_authorized(1000, 1000, true, -1, -1));
    assert(krun_cri::is_peer_authorized(501, 20, true, 501, -1));
    assert(krun_cri::is_peer_authorized(1000, 999, true, -1, 999));
    assert(!krun_cri::is_peer_authorized(-1, 0, true, 0, 0));
    assert(krun_cri::is_safe_socket_mode(0x180)); // 0600
    assert(krun_cri::is_safe_socket_mode(0x1b0)); // 0660
    assert(!krun_cri::is_safe_socket_mode(0x1b6)); // 0666 rejected!

    assert(krun_cri::validate_log_rotation_config(10485760, 5));
    assert(!krun_cri::validate_log_rotation_config(1024, 5));
    assert(!krun_cri::validate_log_rotation_config(10485760, 0));
    assert(krun_cri::log_rotation_should_rotate(10485700, 100, 10485760));
    assert(!krun_cri::log_rotation_should_rotate(100, 100, 10485760));
    let lbound, lbok = krun_cri::log_rotation_total_bound(10485760, 5);
    assert(lbok && lbound == 62914560);

    assert(krun_cri::validate_cgroup_resources(67108864, 50000, 100000, 512));
    assert(!krun_cri::validate_cgroup_resources(1024, 0, 100000, 512));
    assert(!krun_cri::validate_cgroup_resources(0, 500, 100000, 512));

    assert(krun_cri::can_gc_image(0, false, false));
    assert(!krun_cri::can_gc_image(1, false, false));
    assert(!krun_cri::can_gc_image(0, true, false));
    assert(!krun_cri::can_gc_image(0, false, true));
    let r1, rok1 = krun_cri::image_ref_inc(0);
    assert(rok1 && r1 == 1);
    let r0, rok0 = krun_cri::image_ref_dec(1);
    assert(rok0 && r0 == 0);
    let _, rbad = krun_cri::image_ref_dec(0);
    assert(!rbad);

    let tok64 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let tok64_bad = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde0";
    assert(krun_cri::is_stream_token_valid(100, 200, false, tok64, tok64));
    assert(!krun_cri::is_stream_token_valid(200, 200, false, tok64, tok64));
    assert(!krun_cri::is_stream_token_valid(100, 200, true, tok64, tok64));
    assert(!krun_cri::is_stream_token_valid(100, 200, false, tok64, tok64_bad));

    assert(krun_cri::validate_port_proto_mapping(0, 15432, 5432));
    assert(krun_cri::validate_port_proto_mapping(1, 15353, 53));
    assert(!krun_cri::validate_port_proto_mapping(2, 8080, 80));
    assert(krun_cri::port_proto_conflict(0, 8080, 0, 8080));
    assert(!krun_cri::port_proto_conflict(0, 8080, 1, 8080));

    assert(krun_cri::validate_cni_plugin_name("bridge"));
    assert(krun_cri::validate_cni_plugin_name("cilium-cni"));
    assert(!krun_cri::validate_cni_plugin_name("../evil"));
    assert(!krun_cri::validate_cni_plugin_name("/bin/sh"));
    assert(!krun_cri::validate_cni_plugin_name("a..b"));

    // Domain completeness: protocol hex uppercase/invalid, ssh_agent frame header, cri wire/HPACK edge paths
    var h1_in: u8[6] = [104, 49, 52, 49, 52, 70]; // "h1414F"
    var h1_bad: u8[4] = [104, 49, 52, 71];        // "h14G"
    var h1_out: u8[8] = [0; 8];
    assert(krun_protocol::decode_h1_env(h1_in[..], h1_out[..]) == 2 && h1_out[0] == 65 && h1_out[1] == 79);
    assert(krun_protocol::decode_h1_env(h1_bad[..], h1_out[..]) == -1);
    let flen1, fok1 = krun_ssh_agent::parse_frame_header(0, 0, 0, 17);
    assert(fok1 && flen1 == 17);
    let _, fok0 = krun_ssh_agent::parse_frame_header(0, 0, 0, 0);
    assert(!fok0);
    let _, fok_big = krun_ssh_agent::parse_frame_header(0, 5, 0, 0);
    assert(!fok_big);

    assert(krun_cri::container_state_i32(.ContainerUnknown) == 3);
    assert(krun_cri::container_state_i32(.ContainerRemoved) == 4);
    var pbf: u8[>..] = [];
    krun_cri::pb_write_kv_entry(pbf, 5, "k", "v");
    assert(pbf.len > 4);
    let f32_bytes: u8[4] = [0x78, 0x56, 0x34, 0x12];
    let f32v, f32p, f32ok = krun_cri::pb_read_fixed32(f32_bytes[..], 0, 4);
    assert(f32ok && f32v == 0x12345678 && f32p == 4);
    let _, _, f32bad = krun_cri::pb_read_fixed32(f32_bytes[..], 2, 4);
    assert(!f32bad);
    let f64_bytes: u8[8] = [1, 0, 0, 0, 0, 0, 0, 0];
    let f64v, f64p, f64ok = krun_cri::pb_read_fixed64(f64_bytes[..], 0, 8);
    assert(f64ok && f64v == 1 && f64p == 8);
    let _, _, f64bad = krun_cri::pb_read_fixed64(f64_bytes[..], 4, 8);
    assert(!f64bad);
    let sk32, sk32ok = krun_cri::pb_skip_field(f32_bytes[..], 0, 4, krun_cri::PB_WIRE_FIXED32, 0);
    assert(sk32ok && sk32 == 4);
    let sk64, sk64ok = krun_cri::pb_skip_field(f64_bytes[..], 0, 8, krun_cri::PB_WIRE_FIXED64, 0);
    assert(sk64ok && sk64 == 8);
    let _, skbad = krun_cri::pb_skip_field(f64_bytes[..], 0, 8, 7, 0);
    assert(!skbad);
    let _, skdeep = krun_cri::pb_skip_field(f64_bytes[..], 0, 8, krun_cri::PB_WIRE_FIXED64, 99);
    assert(!skdeep);

    var hdt = krun_cri::HpackDynTable {};
    krun_cri::hpack_dyn_set_max(hdt, 128);
    krun_cri::hpack_dyn_add(hdt, "x-k1", "val1");
    krun_cri::hpack_dyn_add(hdt, "x-k2", "val2");
    krun_cri::hpack_dyn_add(hdt, "x-k3", "very-long-value-to-trigger-dynamic-table-eviction-0123456789");
    krun_cri::hpack_dyn_set_max(hdt, 0);
    // RFC 7541 Huffman decode: "www.example.com" = f1 e3 c2 e5 f2 3a 6b a0 ab 90 f4 ff
    let huf_in: u8[12] = [0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff];
    var huf_out: u8[>..] = [];
    assert(krun_cri::hpack_huffman_decode(huf_in[..], huf_out) && huf_out[..] == "www.example.com");

    // Cross-platform boundary contracts: macOS/Windows case-insensitive prefix & UNC + IPv6 host:port
    assert(krun_policy::path_matches_prefix_ci("/users/alice/.ssh/id_rsa", "/Users/alice/.ssh", true));
    assert(!krun_policy::path_matches_prefix_ci("/users/alice/.ssh/id_rsa", "/Users/alice/.ssh", false));
    assert(krun_policy::path_matches_prefix_ci("\\\\server\\share\\file", "\\\\SERVER\\SHARE", false));
    assert(!krun_policy::path_matches_prefix_ci("\\\\server\\share2\\file", "\\\\SERVER\\SHARE", false));
    var hs: i64 = 0; var he: i64 = 0;
    assert(krun_oci::parse_registry_host_port("[::1]:5000", 80, hs, he) == 5000 && hs == 1 && he == 4);
    assert(krun_oci::parse_registry_host_port("[2001:db8::1]", 443, hs, he) == 443 && hs == 1 && he == 12);
    assert(krun_oci::parse_registry_host_port("127.0.0.1:8080", 80, hs, he) == 8080 && hs == 0 && he == 9);
    assert(krun_oci::parse_registry_host_port("registry-1.docker.io", 443, hs, he) == 443 && hs == 0 && he == 20);
    assert(krun_oci::parse_registry_host_port("[::1]:99999", 443, hs, he) == 443);
    assert(krun_oci::parse_registry_host_port("[::1", 443, hs, he) == 443 && hs == 0 && he == 4);

    // Shebang (#!) script entrypoint parser contracts (Linux binfmt_script semantics)
    var sb_is: i64 = 0; var sb_ie: i64 = 0; var sb_as: i64 = 0; var sb_ae: i64 = 0;
    assert(krun_oci::parse_shebang_bounds("#!/bin/sh\necho hi\n", sb_is, sb_ie, sb_as, sb_ae) &&
           sb_is == 2 && sb_ie == 9 && sb_as == 0 && sb_ae == 0);
    assert(krun_oci::parse_shebang_bounds("#! /usr/bin/env bash \r\n", sb_is, sb_ie, sb_as, sb_ae) &&
           sb_is == 3 && sb_ie == 15 && sb_as == 16 && sb_ae == 20);
    assert(!krun_oci::parse_shebang_bounds("#!sh\n", sb_is, sb_ie, sb_as, sb_ae));
    assert(!krun_oci::parse_shebang_bounds("#!/bin/../etc/sh\n", sb_is, sb_ie, sb_as, sb_ae));
    assert(!krun_oci::parse_shebang_bounds("#!/\n", sb_is, sb_ie, sb_as, sb_ae));
    assert(!krun_oci::parse_shebang_bounds("\x7fELF", sb_is, sb_ie, sb_as, sb_ae));

    // Pass 4 domain/wire hardening contracts:
    // 1. Out-of-range HPACK dynamic table index must fail closed (RFC 7541 §2.3.3).
    var h_m: u8[>..] = []; var h_p: u8[>..] = []; var h_c: u8[>..] = [];
    let h_oob: u8[1] = [0xbe]; // index 62 on empty dynamic table
    assert(!krun_cri::hpack_decode_request_headers(h_oob[..], hdt, h_m, h_p, h_c));
    var h_trl: u8[>..] = [];
    krun_cri::hpack_encode_grpc_trailers(-5, "bad", h_trl);
    var hs_out: u8[>..] = []; var hm_out: u8[>..] = []; var hh_out: u8[>..] = [];
    assert(krun_cri::hpack_fields(h_trl[..], hdt, "grpc-status", "grpc-message", ":status", hs_out, hm_out, hh_out) &&
           hs_out[..] == "13" && hm_out[..] == "bad");
    // 2. Single-dot block guest path rejected; malformed hostnames cannot match wildcard domain rules.
    assert(!krun_sci_env::is_safe_block_guest_path("/opt/./sci"));
    assert(!krun_sci_env::is_safe_block_guest_path("/opt/."));
    assert(!krun_net_policy::domain_matches_rule("..example.com", "*.example.com"));
    assert(!krun_net_policy::domain_matches_rule(".example.com", "*.example.com"));
    assert(!krun_net_policy::domain_matches_rule("api.example.com..", "*.example.com"));
    assert(krun_net_policy::domain_matches_rule("api.example.com.", "*.example.com"));
    // 3. OCI Bearer realm URL & parameter injection guards.
    assert(krun_oci::validate_bearer_realm_url("https://auth.docker.io/token"));
    assert(!krun_oci::validate_bearer_realm_url("http://auth.docker.io/token"));
    assert(!krun_oci::validate_bearer_realm_url("file:///etc/passwd"));
    assert(!krun_oci::validate_bearer_realm_url("https://auth.docker.io/token?evil=1"));
    assert(!krun_oci::validate_bearer_realm_url("https:///nohost"));
    assert(krun_oci::validate_bearer_param("registry.docker.io"));
    assert(!krun_oci::validate_bearer_param("svc&evil=1"));

    // 4. Lifecycle timeout policy, saturating RSS accounting, reaper invariants & dynamic egress grants.
    let tk_neg, tv_neg = krun_lifecycle::classify_timeout_ms(-1);
    assert(tk_neg == .Invalid && tv_neg == 0);
    let tk_unb, tv_unb = krun_lifecycle::classify_timeout_ms(0);
    assert(tk_unb == .Unbounded && tv_unb == 0);
    let tk_low, tv_low = krun_lifecycle::classify_timeout_ms(10);
    assert(tk_low == .Bounded && tv_low == 100);
    let tk_hi, tv_hi = krun_lifecycle::classify_timeout_ms(999_999_999);
    assert(tk_hi == .Bounded && tv_hi == 259_290_000);
    assert(krun_lifecycle::saturating_add_rss(1024, 2048) == 3072);
    assert(krun_lifecycle::saturating_add_rss(9223372036854775800, 100) == 9223372036854775807);
    assert(krun_lifecycle::should_oom_kill(100, 101, false));
    assert(!krun_lifecycle::should_oom_kill(100, 101, true));
    assert(!krun_lifecycle::should_oom_kill(0, 101, false));
    var rpt = krun_lifecycle::ReaperState {};
    assert(!krun_lifecycle::reaper_add(rpt, 0));
    assert(!krun_lifecycle::reaper_add(rpt, 1));
    assert(krun_lifecycle::reaper_add(rpt, 4242) && rpt.count == 1);
    assert(krun_lifecycle::reaper_add(rpt, 4242) && rpt.count == 1);
    assert(krun_lifecycle::reaper_contains(rpt, 4242));
    assert(krun_lifecycle::reaper_remove(rpt, 4242) && rpt.count == 0);
    assert(!krun_lifecycle::reaper_contains(rpt, 4242));
    let parsed_ip, parsed_ok = krun_net_policy::parse_ipv4_literal("142.251.34.78");
    assert(parsed_ok && parsed_ip == krun_net_policy::ipv4_be(142, 251, 34, 78));
    let _, bad_zero = krun_net_policy::parse_ipv4_literal("01.1.1.1");
    assert(!bad_zero);
    assert(krun_net_policy::validate_egress_grant_rule("example.com", true));
    assert(krun_net_policy::validate_egress_grant_rule("store.google.com=142.251.34.78", true));
    assert(krun_net_policy::validate_egress_grant_rule("8.8.8.8", true));
    assert(!krun_net_policy::validate_egress_grant_rule("store.google.com=198.18.0.5", true));
    assert(!krun_net_policy::validate_egress_grant_rule("store.google.com=127.0.0.1", true));
    assert(!krun_net_policy::validate_egress_grant_rule("127.0.0.1", true));
    assert(!krun_net_policy::validate_egress_grant_rule("*.google.com", true));

    // 5. High-density capacity tier, CRI stream flags, live resource update & /etc/hosts validators.
    let td, td_ok = krun_cri::parse_capacity_tier("default");
    assert(td_ok && td == krun_cri::CAPACITY_TIER_DEFAULT);
    let tn, tn_ok = krun_cri::parse_capacity_tier("node");
    assert(tn_ok && tn == krun_cri::CAPACITY_TIER_NODE);
    let _, tb_ok = krun_cri::parse_capacity_tier("bogus");
    assert(!tb_ok);
    let p_def = krun_cri::capacity_profile_for_tier(td);
    let p_node = krun_cri::capacity_profile_for_tier(tn);
    assert(p_def.max_h2_conns == 64 && p_node.max_h2_conns == 256 && p_node.max_async_jobs == 128);
    assert(krun_cri::can_admit_slot(127, p_node.max_async_jobs, krun_cri::HARD_CAP_ASYNC_JOBS));
    assert(!krun_cri::can_admit_slot(128, p_node.max_async_jobs, krun_cri::HARD_CAP_ASYNC_JOBS));
    assert(!krun_cri::can_admit_slot(-1, p_node.max_async_jobs, krun_cri::HARD_CAP_ASYNC_JOBS));
    assert(krun_cri::validate_exec_stream_flags(false, false, true, true));
    assert(krun_cri::validate_exec_stream_flags(true, true, true, false));
    assert(!krun_cri::validate_exec_stream_flags(true, true, true, true));
    assert(!krun_cri::validate_exec_stream_flags(false, false, false, false));
    assert(krun_cri::validate_resource_update(134217728, 50000, 100000, 128));
    assert(!krun_cri::validate_resource_update(1024, 50000, 100000, 128));
    assert(!krun_cri::validate_resource_update(2199023255552, 0, 100000, 128));
    assert(!krun_cri::validate_resource_update(0, 0, 100000, 100000));
    assert(krun_cri::validate_hosts_entry("10.88.0.2", "agent-sandbox-1"));
    assert(!krun_cri::validate_hosts_entry("10.88.0.2", "bad host\n"));
    assert(!krun_cri::validate_hosts_entry("999.1.1.1", "agent"));

    // 6. Sandbox snapshot, Golden Snapshot immutability, fork & annotation contracts.
    assert(krun_snapshot::is_valid_snapshot_name("golden-py312.v1"));
    assert(!krun_snapshot::is_valid_snapshot_name(""));
    assert(!krun_snapshot::is_valid_snapshot_name("-bad"));
    assert(!krun_snapshot::is_valid_snapshot_name("a..b"));
    assert(!krun_snapshot::is_valid_snapshot_name("a/b"));
    assert(krun_snapshot::is_valid_snapshot_path("/var/lib/krun/golden.ksnap"));
    assert(!krun_snapshot::is_valid_snapshot_path("rel/snap.ksnap"));
    assert(!krun_snapshot::is_valid_snapshot_path("/var/../etc/shadow"));
    assert(!krun_snapshot::is_valid_snapshot_path("/var//bad"));
    assert(krun_snapshot::can_transition_snap_state(.SnapCreated, .SnapRunning));
    assert(krun_snapshot::can_transition_snap_state(.SnapCreated, .SnapRestoring));
    assert(krun_snapshot::can_transition_snap_state(.SnapRunning, .SnapCheckpointing));
    assert(krun_snapshot::can_transition_snap_state(.SnapCheckpointing, .SnapSuspended));
    assert(krun_snapshot::can_transition_snap_state(.SnapSuspended, .SnapRestoring));
    assert(krun_snapshot::can_transition_snap_state(.SnapRestoring, .SnapRunning));
    assert(krun_snapshot::can_transition_snap_state(.SnapRunning, .SnapStopped));
    assert(!krun_snapshot::can_transition_snap_state(.SnapStopped, .SnapRunning));
    assert(!krun_snapshot::can_transition_snap_state(.SnapSuspended, .SnapRunning));
    let g_sealed = krun_snapshot::SnapshotMeta { kind: .SnapKindGolden, sealed: true, fork_count: 2, mem_released: true };
    let g_open = krun_snapshot::SnapshotMeta { kind: .SnapKindGolden, sealed: false, fork_count: 0, mem_released: false };
    assert(!krun_snapshot::can_mutate_snapshot(g_sealed));
    assert(krun_snapshot::can_mutate_snapshot(g_open));
    assert(krun_snapshot::can_fork_snapshot(g_sealed, 16));
    assert(!krun_snapshot::can_fork_snapshot(g_open, 16));
    assert(!krun_snapshot::can_fork_snapshot(g_sealed, 2));
    assert(!krun_snapshot::can_fork_snapshot(g_sealed, 300));
    assert(krun_snapshot::can_checkpoint_container(krun_snapshot::CRI_CONTAINER_RUNNING, false));
    assert(!krun_snapshot::can_checkpoint_container(krun_snapshot::CRI_CONTAINER_RUNNING, true));
    assert(!krun_snapshot::can_checkpoint_container(krun_snapshot::CRI_CONTAINER_EXITED, false));
    var av: u8[>..] = [];
    let annos = "krun.io/net-mode=offline\x00krun.io/block-private=true\x00";
    assert(krun_snapshot::find_annotation_value(annos, "krun.io/net-mode", av) && av[..] == "offline");
    assert(krun_snapshot::find_annotation_value(annos, "krun.io/block-private", av) && av[..] == "true");
    assert(!krun_snapshot::find_annotation_value(annos, "krun.io/missing", av));

    // Warm-worker burst queue & async reaper slot bounds
    assert(krun_lifecycle::warm_queue_pick_slot(0x01, 0x00, 0x00, 4) == 0);
    assert(krun_lifecycle::warm_queue_pick_slot(0x03, 0x01, 0x02, 4) == 2);
    assert(krun_lifecycle::warm_queue_pick_slot(0x0f, 0x0f, 0x00, 4) == -1);
    assert(krun_lifecycle::warm_queue_pick_slot(0x00, 0x00, 0x00, 0) == 0);
    assert(krun_lifecycle::warm_queue_pick_slot(0xffffffff, 0xffffffff, 0x00, 64) == -1);
    assert(krun_lifecycle::reaper_pick_slot(0x00, 4) == 0);
    assert(krun_lifecycle::reaper_pick_slot(0x07, 4) == 3);
    assert(krun_lifecycle::reaper_pick_slot(0x0f, 4) == -1);
    assert(krun_lifecycle::reaper_pick_slot(0x00, 0) == -1);
    assert(krun_lifecycle::reaper_pick_slot(0xffffffff, 64) == -1);

    print("ALL_DDD_DOMAIN_CONTRACTS_PASSED");
}
