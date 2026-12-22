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


def prove():
    for path, digest in json.loads((HERE / "sources.json").read_text()).items():
        require(hashlib.sha256((ROOT / path).read_bytes()).hexdigest() == digest, "Review changes to " + path)
    gateway = (ROOT / "src/application/cri_gateway.k").read_text()
    start = gateway.split("fn gw_start_container(", 1)[1].split("fn gw_stop_container(", 1)[0]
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
