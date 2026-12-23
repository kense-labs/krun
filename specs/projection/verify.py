"""Require the exact production obligations on the uncached builtin solver."""
import json
import os
from pathlib import Path
import subprocess

root = Path(__file__).resolve().parents[2]
compiler = os.environ.get("K","k")
subprocess.run([compiler,"--version"],check=True)
for short, clauses in [("cgroup_weight",["bounded","minimum","maximum"]),
                       ("host_ports_publishable",["authorized"]),
                       ("projection_complete",["complete"]),
                       ("sandbox_files_ready",["complete"]),
                       ("udp_transfer_allowed",["live","complete","deliver"]),
                       ("needs_source_peer",["scoped","exclusive","available"])]:
    name = "krun_cri::"+short
    source = "src/domain/cri.k"
    command = [compiler,"verify",source,"--offline","--locked","--solver","builtin","--stats","--no-cache","--json",
               "--only",name,"--check-freeze",f"specs/projection/{short}.lock"]
    report = json.loads(subprocess.check_output(command,cwd=root,timeout=60))
    summary = report["summary"]
    fn, = report["functions"]
    obs = fn["obligations"]
    if (report["ok"] is not True or report["solver"] != "builtin" or report["escape_hatches"]
            or report["assumed_ffi"] or summary["freeze_ok"] is not True
            or fn["name"] != name or fn["file"] != source
            or summary["smt_verified"] != len(clauses)
            or summary["stats"]["total_obligations"] != len(clauses)
            or any(summary[k] for k in ("counterexamples","vacuous","weak_spec","unknown","failed","assumed_ffi"))
            or [o["clause"] for o in obs] != clauses
            or any(o["tier"] != "SMT-Verified" or o["kind"] != "ensures" or o["solver"] != "builtin"
                   or o["cached"] or "witness sat, mutant caught" not in o["detail"] for o in obs)):
        raise RuntimeError(report)
    print("PASS",name,*clauses)

# The native contract proves the decision. Bind its inputs to the actual
# thread exit and channel result before failure cleanup or publication.
gateway = (root/"src/application/cri_gateway.k").read_text()
body = gateway.split("fn gw_create_container(",1)[1].split("\n}",1)[0]
work = body[body.index("let writer = thread_spawn(install_network_files,"):]
steps = ["let projected = writer >= 0 && krun_knix::install_cgroup(",
         "let joined = writer >= 0 && thread_wait(writer);",
         "let network, received = channel::try_recv<i64>(done);",
         "channel::close(done);", "channel::release(done);",
         "if !krun_cri::sandbox_files_ready(joined,received,network,projected) {",
         "krun_knix::cleanup_snapshot(", "return false;",
         "krun_cri_store::save_container(", "krun_cri_store::append_audit_event("]
positions = [work.index(step) for step in steps]
if positions != sorted(positions) or "return " in work[:positions[5]]:
    raise RuntimeError("projection completion must precede cleanup and publication")
print("PASS projection join, acknowledgement, cleanup and publication order")
