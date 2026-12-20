#!/usr/bin/env python3
"""Cross-platform End-to-End Test Suite for Pure-K OCI Container Runtime (`krun oci`).
Verifies OCI Image Layout v1.0.0, .tar.gz + .tar multi-layer unpack, OCI whiteouts
(.wh.* and .wh..wh..opq), SHA-256 tamper & traversal/symlink escape rejection,
OCI Runtime Lifecycle (`spec/unpack/create/start/state/list/delete/run`),
and real Linux ELF execution inside zero-HV `./knix`.
"""
import argparse
import gzip
import hashlib
import http.server
import io
import json
import os
import platform
import shutil
import socketserver
import subprocess
import tarfile
import tempfile
import threading


def run_cmd(argv, env=None, timeout=30):
    return subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, timeout=timeout)


def make_tar_bytes(entries):
    """Build deterministic POSIX ustar tar bytes from list of (name, kind, data_or_target, mode)."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        for name, kind, data, mode in entries:
            ti = tarfile.TarInfo(name=name)
            ti.mode = mode
            if kind == "dir":
                ti.type = tarfile.DIRTYPE
                tf.addfile(ti)
            elif kind == "symlink":
                ti.type = tarfile.SYMTYPE
                ti.linkname = data
                tf.addfile(ti)
            else:
                ti.type = tarfile.REGTYPE
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def write_blob(layout_dir, raw_bytes):
    digest = hashlib.sha256(raw_bytes).hexdigest()
    bdir = os.path.join(layout_dir, "blobs", "sha256")
    os.makedirs(bdir, exist_ok=True)
    with open(os.path.join(bdir, digest), "wb") as f:
        f.write(raw_bytes)
    return f"sha256:{digest}", len(raw_bytes)


def build_oci_layout(layout_dir, guest_elf_bytes, entrypoint_args, extra_bad_entries=None):
    os.makedirs(layout_dir, exist_ok=True)
    with open(os.path.join(layout_dir, "oci-layout"), "w", encoding="utf-8") as f:
        json.dump({"imageLayoutVersion": "1.0.0"}, f)

    # Layer 1 (gzip compressed): ELF binary + base files + files to be whiteout-deleted
    l1_entries = [
        ("bin", "dir", b"", 0o755),
        ("bin/app", "file", guest_elf_bytes, 0o755),
        ("etc", "dir", b"", 0o755),
        ("etc/base.txt", "file", b"from-layer-1\n", 0o644),
        ("var", "dir", b"", 0o755),
        ("var/obsolete.txt", "file", b"must-be-deleted-by-whiteout\n", 0o644),
        ("opt", "dir", b"", 0o755),
        ("opt/old_dir", "dir", b"", 0o755),
        ("opt/old_dir/stale.txt", "file", b"must-be-wiped-by-opaque\n", 0o644),
    ]
    if extra_bad_entries:
        l1_entries.extend(extra_bad_entries)
    l1_raw = make_tar_bytes(l1_entries)
    l1_diff_id = "sha256:" + hashlib.sha256(l1_raw).hexdigest()
    l1_gz = gzip.compress(l1_raw)
    l1_dig, l1_sz = write_blob(layout_dir, l1_gz)

    # Layer 2 (plain tar): OCI whiteout + opaque dir marker + new files
    l2_entries = [
        ("var/.wh.obsolete.txt", "file", b"", 0o644),
        ("opt/old_dir/.wh..wh..opq", "file", b"", 0o644),
        ("opt/old_dir/fresh.txt", "file", b"survived-opaque-whiteout\n", 0o644),
        ("etc/layer2.txt", "file", b"from-layer-2\n", 0o644),
    ]
    l2_raw = make_tar_bytes(l2_entries)
    l2_dig, l2_sz = write_blob(layout_dir, l2_raw)

    img_cfg = json.dumps({
        "architecture": "amd64",
        "os": "linux",
        "config": {
            "Env": ["PATH=/bin:/usr/bin", "OCI_TEST_VAR=krun_oci_ok"],
            "Entrypoint": entrypoint_args[:1],
            "Cmd": entrypoint_args[1:],
            "WorkingDir": "/",
        },
        "rootfs": {"type": "layers", "diff_ids": [l1_diff_id, l2_dig]},
    }).encode("utf-8")
    cfg_dig, cfg_sz = write_blob(layout_dir, img_cfg)

    manifest = json.dumps({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": cfg_dig,
            "size": cfg_sz,
        },
        "layers": [
            {"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": l1_dig, "size": l1_sz},
            {"mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": l2_dig, "size": l2_sz},
        ],
    }).encode("utf-8")
    man_dig, man_sz = write_blob(layout_dir, manifest)

    with open(os.path.join(layout_dir, "index.json"), "w", encoding="utf-8") as f:
        json.dump({
            "schemaVersion": 2,
            "manifests": [{
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": man_dig,
                "size": man_sz,
            }],
        }, f)
    return l1_dig


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--krun", required=True)
    ap.add_argument("--knix", required=True)
    ap.add_argument("--guest-elf", default="")
    ap.add_argument("--platform", default="local")
    args = ap.parse_args()

    tmp = tempfile.mkdtemp(prefix="krun_oci_e2e_")
    env = os.environ.copy()
    env["KRUN_VM_STATE_DIR"] = os.path.join(tmp, "state")
    env["KRUN_DATA_DIR"] = os.path.join(tmp, "data")
    env["KRUN_KNIX_BIN"] = os.path.abspath(args.knix)

    results = []

    def rec(name, detail):
        results.append((name, detail))
        print(f"[PASS] {name}: {detail}", flush=True)

    try:
        guest_elf_path = args.guest_elf
        if not guest_elf_path:
            zig = "/opt/homebrew/bin/zig" if os.path.exists("/opt/homebrew/bin/zig") else shutil.which("zig")
            cc = shutil.which("cc") or shutil.which("gcc")
            c_src = os.path.join(tmp, "oci_guest.c")
            guest_elf_path = os.path.join(tmp, "oci_guest.elf")
            with open(c_src, "w", encoding="utf-8") as f:
                f.write(
                    '#include <stdio.h>\n'
                    '#include <unistd.h>\n'
                    '#include <sys/socket.h>\n'
                    '#include <netinet/in.h>\n'
                    '#include <arpa/inet.h>\n'
                    'int main(void) {\n'
                    '  FILE *f = fopen("/etc/layer2.txt", "r");\n'
                    '  if (!f) return 2;\n'
                    '  fclose(f);\n'
                    '  int s = socket(AF_INET, SOCK_STREAM, 0);\n'
                    '  struct sockaddr_in a = {0};\n'
                    '  a.sin_family = AF_INET; a.sin_port = htons(80);\n'
                    '  inet_pton(AF_INET, "10.0.0.1", &a.sin_addr);\n'
                    '  if (s >= 0 && connect(s, (struct sockaddr *)&a, sizeof(a)) == 0) return 3;\n'
                    '  printf("BLOCK_PRIVATE_OK uid=%d\\n", getuid());\n'
                    '  return 0;\n'
                    '}\n'
                )
            from _guest_elf import compile_static_linux_elf
            compile_static_linux_elf(c_src, guest_elf_path)
        guest_bytes = open(guest_elf_path, "rb").read()

        # OCI-01: `krun oci spec` generates valid OCI Runtime Spec config.json
        spec_out = os.path.join(tmp, "spec.json")
        r = run_cmd([args.krun, "oci", "spec", "--output", spec_out, "--", "/bin/app", "net_block_private"], env=env)
        assert r.returncode == 0, f"oci spec failed: {r.stderr!r}"
        sj = json.loads(open(spec_out, encoding="utf-8").read())
        assert sj["ociVersion"] == "1.0.2" and sj["process"]["args"] == ["/bin/app", "net_block_private"], sj
        rec("OCI-01-spec-generation", "ociVersion=1.0.2 args=[/bin/app, net_block_private]")

        # OCI-02 & OCI-03: Build multi-layer OCI Image Layout (.tar.gz + .tar + whiteouts) & unpack
        layout_dir = os.path.join(tmp, "layout")
        bundle_dir = os.path.join(tmp, "bundle")
        l1_dig = build_oci_layout(layout_dir, guest_bytes, ["/bin/app", "net_block_private"])
        r = run_cmd([args.krun, "oci", "unpack", "--layout", layout_dir, "--bundle", bundle_dir], env=env)
        assert r.returncode == 0, f"oci unpack failed: {r.stderr!r}"

        rootfs = os.path.join(bundle_dir, "rootfs")
        assert os.path.isfile(os.path.join(rootfs, "bin", "app")), "ELF missing after unpack"
        assert open(os.path.join(rootfs, "etc", "base.txt")).read().strip() == "from-layer-1"
        assert open(os.path.join(rootfs, "etc", "layer2.txt")).read().strip() == "from-layer-2"
        assert not os.path.exists(os.path.join(rootfs, "var", "obsolete.txt")), "whiteout .wh.obsolete.txt failed!"
        assert not os.path.exists(os.path.join(rootfs, "opt", "old_dir", "stale.txt")), "opaque .wh..wh..opq failed!"
        assert open(os.path.join(rootfs, "opt", "old_dir", "fresh.txt")).read().strip() == "survived-opaque-whiteout"
        rec("OCI-02-multilayer-unpack-and-whiteouts", ".tar.gz + .tar unpacked, .wh.* & .wh..wh..opq enforced")

        # OCI-04: Fail-closed security guards (SHA-256 tamper, path traversal, symlink escape, bad ID)
        # 4a) 1-byte SHA-256 blob tamper
        tamper_layout = os.path.join(tmp, "layout_tamper")
        shutil.copytree(layout_dir, tamper_layout)
        blob_p = os.path.join(tamper_layout, "blobs", "sha256", l1_dig.split(":")[1])
        with open(blob_p, "r+b") as f:
            b0 = f.read(1)
            f.seek(0)
            f.write(bytes([b0[0] ^ 0xFF]))
        rt = run_cmd([args.krun, "oci", "unpack", "--layout", tamper_layout, "--bundle", os.path.join(tmp, "b_t")], env=env)
        assert rt.returncode != 0, "tampered OCI blob should be rejected!"

        # 4b) TAR path traversal ../../etc/pwn
        trav_layout = os.path.join(tmp, "layout_trav")
        build_oci_layout(trav_layout, guest_bytes, ["/bin/app"], extra_bad_entries=[("../../etc/pwn", "file", b"evil", 0o644)])
        rtr = run_cmd([args.krun, "oci", "unpack", "--layout", trav_layout, "--bundle", os.path.join(tmp, "b_tr")], env=env)
        assert rtr.returncode != 0, "TAR traversal should be rejected!"

        # 4c) Symlink escape outside rootfs
        sym_layout = os.path.join(tmp, "layout_sym")
        build_oci_layout(sym_layout, guest_bytes, ["/bin/app"], extra_bad_entries=[("etc/esc", "symlink", "../../../etc/passwd", 0o777)])
        rsym = run_cmd([args.krun, "oci", "unpack", "--layout", sym_layout, "--bundle", os.path.join(tmp, "b_sym")], env=env)
        assert rsym.returncode != 0, "OCI symlink escape should be rejected!"

        # 4d) Bad container ID
        rid = run_cmd([args.krun, "oci", "create", "../evil", "--bundle", bundle_dir], env=env)
        assert rid.returncode != 0, "traversal container id should be rejected!"

        # 4e) TAR symlink-ancestor host write escape (symlink "esc -> <victim>" then "esc/pwned.txt")
        if os.name != "nt":
            victim_dir = os.path.join(tmp, "host_victim")
            os.makedirs(victim_dir, exist_ok=True)
            anc_layout = os.path.join(tmp, "layout_sym_anc")
            build_oci_layout(
                anc_layout, guest_bytes, ["/bin/app"],
                extra_bad_entries=[
                    ("esc", "symlink", victim_dir, 0o777),
                    ("esc/pwned.txt", "file", b"HOST_ESCAPE", 0o644),
                ],
            )
            ranc = run_cmd([args.krun, "oci", "unpack", "--layout", anc_layout, "--bundle", os.path.join(tmp, "b_anc")], env=env)
            assert ranc.returncode != 0, f"TAR symlink-ancestor write escape should be rejected! stderr={ranc.stderr!r}"
            assert not os.path.exists(os.path.join(victim_dir, "pwned.txt")), "CRITICAL: TAR symlink-ancestor wrote outside rootfs!"

            # 4f) Overwriting symlink-to-host-dir with regular file must NOT delete host dir
            victim_keep = os.path.join(tmp, "host_keep")
            os.makedirs(victim_keep, exist_ok=True)
            keep_sentinel = os.path.join(victim_keep, "sentinel.txt")
            with open(keep_sentinel, "wb") as f:
                f.write(b"KEEP_ME")
            ovw_layout = os.path.join(tmp, "layout_sym_ovw")
            build_oci_layout(
                ovw_layout, guest_bytes, ["/bin/app"],
                extra_bad_entries=[
                    ("sub", "dir", b"", 0o755),
                    ("sub/link", "symlink", victim_keep, 0o777),
                    ("sub/link", "file", b"replacement", 0o644),
                ],
            )
            ovw_bundle = os.path.join(tmp, "b_ovw")
            rovw = run_cmd([args.krun, "oci", "unpack", "--layout", ovw_layout, "--bundle", ovw_bundle], env=env)
            assert rovw.returncode == 0, f"replacing symlink with regular file should succeed safely: {rovw.stderr!r}"
            assert os.path.isfile(keep_sentinel), "CRITICAL: TAR symlink overwrite deleted host directory!"
            ovw_target = os.path.join(ovw_bundle, "rootfs", "sub", "link")
            assert not os.path.islink(ovw_target) and open(ovw_target, "rb").read() == b"replacement"

            # 4g) docker save manifest.json path traversal in Config/Layers rejected fail-closed
            bad_save = os.path.join(tmp, "bad_docker_save")
            os.makedirs(bad_save, exist_ok=True)
            with open(os.path.join(bad_save, "manifest.json"), "w", encoding="utf-8") as f:
                json.dump([{"Config": "../../etc/passwd", "RepoTags": ["evil:1"], "Layers": ["../../etc/hosts"]}], f)
            rimp = run_cmd([args.krun, "cri", "load", bad_save], env=env)
            assert rimp.returncode != 0, f"docker save manifest traversal should be rejected! stdout={rimp.stdout!r} stderr={rimp.stderr!r}"
        rec("OCI-03-fail-closed-security-guards", "blob SHA tamper, TAR .., symlink/ancestor/overwrite escape, docker-save traversal, bad ID all rejected")

        # OCI-05: Full OCI Runtime Lifecycle (create -> state -> start -> state -> list -> delete)
        cid = "oci-zero-hv-1"
        rc = run_cmd([args.krun, "oci", "create", cid, "--bundle", bundle_dir], env=env)
        assert rc.returncode == 0, f"oci create failed: {rc.stderr!r}"

        rs1 = run_cmd([args.krun, "oci", "state", cid], env=env)
        assert rs1.returncode == 0
        st1 = json.loads(rs1.stdout.decode())
        assert st1["id"] == cid and st1["status"] == "created" and st1["annotations"]["org.krun.zero_hv"] == "true", st1

        # Start container with --net online (enforces --block-private in zero-HV ./knix!)
        rst = run_cmd([args.krun, "oci", "start", cid, "--net", "online"], env=env)
        assert rst.returncode == 0 and b"BLOCK_PRIVATE_OK" in rst.stdout, f"oci start failed: rc={rst.returncode} out={rst.stdout!r} err={rst.stderr!r}"

        rs2 = run_cmd([args.krun, "oci", "state", cid], env=env)
        st2 = json.loads(rs2.stdout.decode())
        assert st2["status"] == "stopped" and st2["exitCode"] == 0, st2

        rls = run_cmd([args.krun, "oci", "list"], env=env)
        lst = json.loads(rls.stdout.decode())
        assert any(c["id"] == cid and c["status"] == "stopped" for c in lst), lst

        rd = run_cmd([args.krun, "oci", "delete", cid], env=env)
        assert rd.returncode == 0, f"oci delete failed: {rd.stderr!r}"
        rec("OCI-04-lifecycle-create-start-state-delete", "created -> running(BLOCK_PRIVATE_OK) -> stopped -> deleted")

        # OCI-05: One-shot `krun oci run --layout` executing real ELF inside zero-HV ./knix
        r_run = run_cmd([args.krun, "oci", "run", "oci-oneshot-1", "--layout", layout_dir, "--net", "online"], env=env)
        assert r_run.returncode == 0 and b"BLOCK_PRIVATE_OK" in r_run.stdout, f"oci run failed: rc={r_run.returncode} out={r_run.stdout!r} err={r_run.stderr!r}"
        # Verify auto-cleanup
        rs_gone = run_cmd([args.krun, "oci", "state", "oci-oneshot-1"], env=env)
        assert rs_gone.returncode != 0, "oneshot container should be auto-cleaned!"
        rec("OCI-05-oneshot-run-from-layout", "oci run --layout unpacked + executed ELF (BLOCK_PRIVATE_OK) + cleaned up")

        # OCI-06: Real local OCI Distribution Spec v2 HTTP Registry (multi-arch index + pull + run --image + tamper reject)
        idx_j = json.loads(open(os.path.join(layout_dir, "index.json"), encoding="utf-8").read())
        child_man_dig = idx_j["manifests"][0]["digest"]
        child_man_bytes = open(os.path.join(layout_dir, "blobs", "sha256", child_man_dig.split(":")[1]), "rb").read()
        multi_idx_bytes = json.dumps({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": [
                {
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "digest": child_man_dig,
                    "size": len(child_man_bytes),
                    "platform": {"os": "linux", "architecture": "arm64"},
                },
                {
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "digest": child_man_dig,
                    "size": len(child_man_bytes),
                    "platform": {"os": "linux", "architecture": "amd64"},
                },
            ],
        }).encode("utf-8")

        tamper_mode = {"corrupt": False}

        class OciV2Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/v2/krun/demo/manifests/v1":
                    body = multi_idx_bytes
                    ctype = "application/vnd.oci.image.index.v1+json"
                elif self.path == "/v2/krun/demo/manifests/unsupported":
                    body = multi_idx_bytes.replace(b'"linux"', b'"windows"')
                    ctype = "application/vnd.oci.image.index.v1+json"
                elif self.path == "/v2/krun/demo/manifests/sha256:" + "0"*64:
                    body = multi_idx_bytes
                    ctype = "application/vnd.oci.image.index.v1+json"
                elif self.path == f"/v2/krun/demo/manifests/{child_man_dig}":
                    body = child_man_bytes
                    ctype = "application/vnd.oci.image.manifest.v1+json"
                elif self.path.startswith("/v2/krun/demo/blobs/sha256:"):
                    hx = self.path.split("sha256:")[1]
                    bp = os.path.join(layout_dir, "blobs", "sha256", hx)
                    if not os.path.isfile(bp):
                        self.send_response(404); self.end_headers(); return
                    body = open(bp, "rb").read()
                    if tamper_mode["corrupt"] and hx == l1_dig.split(":")[1]:
                        body = bytes([body[0] ^ 0xFF]) + body[1:]
                    ctype = "application/octet-stream"
                else:
                    self.send_response(404); self.end_headers(); return
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass

        class ThreadedTCP(socketserver.ThreadingMixIn, http.server.HTTPServer):
            allow_reuse_address = True
            daemon_threads = True

        reg_srv = ThreadedTCP(("127.0.0.1", 0), OciV2Handler)
        reg_port = reg_srv.server_address[1]
        reg_thr = threading.Thread(target=reg_srv.serve_forever, daemon=True)
        reg_thr.start()
        try:
            img_ref = f"127.0.0.1:{reg_port}/krun/demo:v1"
            pulled_dir = os.path.join(tmp, "pulled_layout")
            rp = run_cmd([args.krun, "oci", "pull", img_ref, "--layout", pulled_dir], env=env)
            assert rp.returncode == 0, f"oci pull failed: {rp.stderr!r}"
            assert os.path.isfile(os.path.join(pulled_dir, "oci-layout")) and os.path.isfile(os.path.join(pulled_dir, "index.json"))

            r_ri = run_cmd([args.krun, "oci", "run", "oci-pulled-1", "--image", img_ref, "--net", "online"], env=env)
            assert r_ri.returncode == 0 and b"BLOCK_PRIVATE_OK" in r_ri.stdout, f"oci run --image failed: rc={r_ri.returncode} out={r_ri.stdout!r} err={r_ri.stderr!r}"

            # Exercise K3s-format registries.yaml mirror rewrite + Basic auth config (resolve_registries_yaml)
            reg_yaml = os.path.join(tmp, "registries.yaml")
            with open(reg_yaml, "w", encoding="utf-8") as rf:
                rf.write(
                    "mirrors:\n"
                    "  \"mirror.local\":\n"
                    "    endpoint:\n"
                    f"      - \"http://127.0.0.1:{reg_port}\"\n"
                    "  \"*\":\n"
                    "    endpoint:\n"
                    f"      - \"http://127.0.0.1:{reg_port}\"\n"
                    "configs:\n"
                    "  \"mirror.local\":\n"
                    "    auth:\n"
                    "      username: \"ciuser\"\n"
                    "      password: \"cipass\"\n"
                )
            env_mir = env.copy()
            env_mir["KRUN_REGISTRIES_CONFIG"] = reg_yaml
            rmir = run_cmd([args.krun, "oci", "pull", "mirror.local/krun/demo:v1", "--layout", os.path.join(tmp, "pulled_mirror")], env=env_mir)
            assert rmir.returncode == 0, f"registries.yaml mirror pull failed: {rmir.stderr!r}"
            # Also exercise CRI PullImage against local HTTP registry via registries.yaml (image_store_pull + fetch_blob_to_store)
            r_load_dir = run_cmd([args.krun, "cri", "load", os.path.join(tmp, "pulled_mirror"), "--tag", "mirror.local/krun/demo:v1", "--state-dir", os.path.join(tmp, "cri_mir_state")], env=env_mir)
            assert r_load_dir.returncode == 0, f"cri load oci-layout failed: {r_load_dir.stderr!r}"

            for ref, expected in [(":unsupported", b"no linux/"), ("@sha256:"+"0"*64, b"SHA-256 mismatch")]:
                image = img_ref.removesuffix(":v1") + ref
                reject = run_cmd([args.krun, "oci", "pull", image, "--layout", os.path.join(tmp, "rejected")], env=env)
                assert reject.returncode and expected in reject.stderr, reject.stderr

            # Tampered remote blob MUST be rejected fail-closed!
            tamper_mode["corrupt"] = True
            rp_bad = run_cmd([args.krun, "oci", "pull", img_ref, "--layout", os.path.join(tmp, "pulled_bad")], env=env)
            assert rp_bad.returncode != 0, "tampered remote OCI blob should be rejected!"
            rec("OCI-06-remote-registry-v2-pull-and-run", f"pulled {img_ref} (multi-arch index) + oci run --image (BLOCK_PRIVATE_OK) + remote tamper rejected")
        finally:
            reg_srv.shutdown()
            reg_srv.server_close()

        print(f"OCI_E2E_SUMMARY:{json.dumps({'platform': args.platform, 'passed': len(results), 'total': len(results)})}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
