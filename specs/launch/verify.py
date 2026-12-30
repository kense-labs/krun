"""Exhaustive CRI launch interleavings and source-bound admission obligations."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def change(source, old, new):
    require(source.count(old) == 1, old)
    return source.replace(old, new)


def tlc():
    module = 'CriLaunchClaim'
    source = (HERE / (module + '.tla')).read_text()
    cases = [('base', source, None),
             ('concurrent', change(source, 'IF admitted = {}', 'IF TRUE'),
              'Invariant StartsOnce is violated.'),
             ('unfair', change(source, 'WF_vars(Next)', 'TRUE'),
              'Temporal property Settles was violated.')]
    jar = Path(os.environ.get("TLA2TOOLS_JAR", "~/.cache/model-check-design/tla2tools-1.8.0.jar")).expanduser().resolve()
    for name, model, violation in cases:
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            (folder / (module + ".tla")).write_text(model)
            (folder / (module + ".cfg")).write_bytes((HERE / (module + ".cfg")).read_bytes())
            command = ["java", "-cp", str(jar), "tlc2.TLC", "-workers", "1"]
            if violation:
                command.append("-continue")
            result = subprocess.run(command + [module], cwd=folder, text=True,
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120)
            log = result.stdout
            totals = re.findall(r"^([\d,]+) states generated, ([\d,]+) distinct states found, 0 states left on queue\.$", log, re.M)
            require(len(totals) == 1 and int(totals[0][1].replace(",", "")) > 0, log)
            errors = set(re.findall("^Error: (.*)$", log, re.M))
            if not violation:
                require(result.returncode == 0 and not errors and
                        "Model checking completed. No error has been found." in log and
                        "Finished checking temporal properties" in log, log)
            else:
                temporal = violation.startswith("Temporal")
                # TLC -continue returns success for invariant violations. Require the actual trace.
                trace = ("The following behavior constitutes a counter-example:" if temporal
                         else "The behavior up to this point is:")
                require(result.returncode == (13 if temporal else 0) and errors == {violation, trace}
                        and "State 1:" in log and "State 2:" in log, log)
            print("TLC", module, name, *totals[0], "0 states left on queue", violation or "PASS")


def admission(source, domain, label, expected):
    # Consider two workers for one resolved container. If both starts succeeded,
    # the second read must see either the original state (overlap) or the first
    # worker's persisted successor. The lock spans both read and write.
    lock = source.index("lifecycle_fd = lifecycle_lock(gw, cid[..]);")
    read = source.index("krun_cri_store::load_container(")
    save = source.rindex("krun_cri_store::save_container(")
    release = source.index("defer { if lifecycle_fd >= 0")
    require(lock < release < save and "c_close(lifecycle_fd)" in source, "lock lifetime")
    exclusive = lock < read and "if lifecycle_fd < 0" in source
    transition = re.search(r"if ev == 1 \{\s*if cur == \.(\w+) \{ return \.(\w+), true;", domain)
    require(transition is not None, "unsupported state transition")
    states = {"ContainerCreated": 0, "ContainerUnknown": 1, "ContainerRunning": 2}
    initial, successor = [states[name] for name in transition.groups()]
    require("c.state = next_st;" in source and "if !ok {" in source, "state write")
    query = f"""
(set-logic QF_LIA)
(declare-const first_read Int)
(declare-const first_write Int)
(declare-const second_read Int)
(assert (< first_read first_write))
(assert (<= first_read second_read))
(assert (=> {str(exclusive).lower()} (< first_write second_read)))
(define-fun observed () Int (ite (< first_write second_read) {successor} 0))
(define-fun twice () Bool (and (= {initial} 0) (= observed {initial})))
(assert twice)
(check-sat)
"""
    if expected == "sat":
        query += "(get-value (first_read first_write second_read observed twice))\n"
    result = subprocess.run(["z3", "-in"], input=query, capture_output=True, text=True, timeout=15, check=True)
    lines = result.stdout.splitlines()
    require(not result.stderr and lines and lines[0] == expected and
            (lines == ["unsat"] or "(twice true)" in result.stdout), result.stdout)
    print("Z3 CRI", label, " ".join(lines))


def function(source, name):
    return source.split("fn " + name + "(", 1)[1].split("\n}", 1)[0]


def check_parent_order(gateway):
    # Source checks complement the two-client test. The launch model below
    # concerns StartContainer and does not model Pod inventory transactions.
    def ordered(name, *steps):
        body = function(gateway, name)
        pos = 0
        for step in steps:
            found = body.find(step, pos)
            require(found >= 0, f"{name} missing or out of order: {step}")
            pos = found + len(step)

    ordered("admit_child", "fd = sandbox_lock(state_dir, sid)", "if fd < 0",
            "!krun_cri_store::load_sandbox(", "!krun_cri::can_create_container_in_sandbox(")
    for name, publish in [("gw_create_container", "save_container("),
                          ("gw_snapshot_fork", "krun_knix::start(")]:
        ordered(name, "defer { if parent_fd >= 0", "c_close(parent_fd)", "if !admit_child(",
                "parent_fd, err_out)", "cleanup_snapshot(", "return false;",
                "refs_fd = image_refs_lock(", "c_close(refs_fd)", "if refs_fd < 0",
                "!images_available(", publish)
    ordered("lifecycle_lock", "is_valid_cri_hex_id(cid)", "inventory_lock(",
            '"/containers_meta"', '".lifecycle-"', "cid[..2]")
    ordered("gw_handle_cri_rpc", '"/runtime.v1.RuntimeService/UpdateContainerResources"',
            "update_fd = lifecycle_lock(", "if update_fd < 0", "c_close(update_fd)",
            "load_container(", "commit_resources(")
    ordered("gw_remove_container", "lifecycle_fd = lifecycle_lock(", "if lifecycle_fd < 0",
            "c_close(lifecycle_fd)", "load_container(", "if c.state != .ContainerRemoved",
            "save_container(", "cleanup_snapshot(", "delete_container_file(")
    ordered("retire_sandbox", "resolve_sandbox_id(", "fd = sandbox_lock(", "if fd < 0",
            "defer { if fd >= 0", "c_close(fd)", "load_sandbox(", "stop_sandbox_locked(",
            "list_container_ids(", "gw_remove_container(", "count_sandbox_containers(",
            "sandbox_transition(sb.state, 2, live, false)", "if !tok", "delete_sandbox_file(")
    ordered("stop_sandbox_locked", "list_container_ids(", "gw_stop_container(", "save_sandbox(")
    print("Pod publication and retirement source order PASS")


def check_supervisor_order(session):
    tracked = function(session, "start_tracked")
    claim = tracked.index("c.launch_prepared = false;")
    save = tracked.index("save_container(", claim)
    send = tracked.index("start_via_mux(")
    unknown = tracked.index("if mux == .Unconfirmed")
    fallback = tracked.index("c_async_fork_pipe(")
    require(save < send < unknown < fallback and
            "dispatched = true;" in tracked[unknown:fallback] and
            "return false;" in tracked[unknown:tracked.index("if mux == .Rejected")],
            "ambiguous dispatch may reach fallback")
    mux = function(session, "start_via_mux")
    after_send = mux[mux.index("var ack:"):]
    require("continue;" not in after_send and "receipt[..] == launch" in after_send
            and "return .Unconfirmed;" in after_send, "ambiguous mux result may be retried")
    accept = function(session, "accept_mux_launch")
    require(accept.index("previous[..] == launch[..]") < accept.index("job_spawn(")
            < accept.index("save_supervision(") < accept.index("write_file_atomic(receipt,")
            < accept.index("slots.push("), "missing generation check or receipt")
    print("Supervisor dispatch and receipt source order PASS")


def prove():
    for path, digest in json.loads((HERE / "sources.json").read_text()).items():
        require(hashlib.sha256((ROOT / path).read_bytes()).hexdigest() == digest, "Review changes to " + path)
    gateway = (ROOT / "src/application/cri_gateway.k").read_text()
    check_parent_order(gateway)
    check_supervisor_order((ROOT / "src/infrastructure/knix_session.k").read_text())
    start = function(gateway, "gw_start_container")
    domain = (ROOT / "src/domain/cri.k").read_text().split("fn container_transition(", 1)[1]
    admission(start, domain, "exclusive", "unsat")
    admission(change(start, "if lifecycle_fd < 0", "if false"), domain, "ignored_busy", "sat")
    admission(start, change(domain, "if cur == .ContainerCreated { return .ContainerRunning, true;",
                             "if cur == .ContainerCreated { return .ContainerCreated, true;"), "stale_state", "sat")
    begin = start.index("    // Windows dispatches")
    end = start.index("    var c = krun_cri_store::ContainerRecord")
    after = start.index("    let next_st, ok")
    late = start[:begin] + start[end:after] + start[begin:end] + start[after:]
    admission(late, domain, "read_before_lock", "sat")


if __name__ == "__main__":
    prove()
    tlc()
