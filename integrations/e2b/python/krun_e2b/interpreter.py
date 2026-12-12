"""Shared guest scripts, environment discovery, and code-interpreter helpers for `krun_e2b`."""

from __future__ import annotations

import json
import os
import posixpath
import secrets
import sys
import tempfile
from pathlib import Path
from typing import Any, Mapping

from .errors import InvalidArgumentException

SENTINEL = "\x1e"
DEFAULT_TIMEOUT_SEC = 300.0
DEFAULT_USER_CWD = "/home/user"
DEFAULT_WORKSPACE_MOUNT = "/mnt/workspace"
MAX_SINGLE_WRITE_BYTES = 8 * 1024 * 1024

SUPPORTED_LANGUAGES = {"python", "py", "javascript", "js", "bash", "sh"}


def normalize_language(language: str | None = "python") -> str:
    norm = (language or "python").strip().lower()
    if norm not in SUPPORTED_LANGUAGES:
        raise InvalidArgumentException(f"Unsupported code interpreter language: {language}")
    if norm == "py":
        return "python"
    if norm == "js":
        return "javascript"
    if norm == "sh":
        return "bash"
    return norm


def resolve_user_ids(user: str | int | None) -> tuple[int, int]:
    if user is None or user == "" or user == "user":
        return 2000, 2000
    if user == "root" or user == 0 or user == "0":
        return 0, 0
    if isinstance(user, int) and user >= 0:
        return user, user
    if isinstance(user, str) and user.isdigit():
        n = int(user)
        return n, n
    return 2000, 2000


def validate_guest_path(raw_path: str, default_cwd: str) -> str:
    if not isinstance(raw_path, str) or not raw_path or "\0" in raw_path:
        raise InvalidArgumentException(f"Invalid guest path: {raw_path!r}")
    if raw_path.startswith("/"):
        return posixpath.normpath(raw_path)
    return posixpath.normpath(posixpath.join(default_cwd, raw_path))


def _repo_root_guess() -> Path:
    return Path(__file__).resolve().parents[4]


def ensure_krun_client_importable() -> None:
    """Ensure monorepo `sdks/python` is importable when `krun-client` is not pip-installed."""
    try:
        import krun_client  # noqa: F401
        return
    except ImportError:
        sdk_dir = _repo_root_guess() / "sdks" / "python"
        if sdk_dir.is_dir() and str(sdk_dir) not in sys.path:
            sys.path.insert(0, str(sdk_dir))


def default_state_dir(env: Mapping[str, str] | None = None) -> Path:
    env = env if env is not None else os.environ
    if env.get("KRUN_VM_STATE_DIR", "").strip():
        return Path(env["KRUN_VM_STATE_DIR"]).resolve()
    if os.name == "nt":
        base = env.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / "krun-vm"
    base = env.get("XDG_STATE_HOME") or str(Path.home() / ".local" / "state")
    return Path(base) / "krun-vm"


def persistent_registry_dir(env: Mapping[str, str] | None = None) -> Path:
    return default_state_dir(env) / "e2b-sandboxes"


def write_persistent_record(env: Mapping[str, str], record: Mapping[str, Any]) -> None:
    reg_dir = persistent_registry_dir(env)
    reg_dir.mkdir(parents=True, exist_ok=True)
    target = reg_dir / f"{record['sandboxId']}.json"
    tmp = reg_dir / f"{record['sandboxId']}.json.tmp-{os.getpid()}-{secrets.token_hex(4)}"
    tmp.write_text(json.dumps(record, indent=2), encoding="utf-8")
    tmp.replace(target)


def read_persistent_record(env: Mapping[str, str], sandbox_id: str) -> dict[str, Any] | None:
    target = persistent_registry_dir(env) / f"{sandbox_id}.json"
    if not target.is_file():
        return None
    try:
        return json.loads(target.read_text(encoding="utf-8"))
    except Exception:
        return None


def delete_persistent_record(env: Mapping[str, str], sandbox_id: str) -> None:
    target = persistent_registry_dir(env) / f"{sandbox_id}.json"
    try:
        if target.exists():
            target.unlink()
    except Exception:
        pass


def list_persistent_records(env: Mapping[str, str]) -> list[dict[str, Any]]:
    reg_dir = persistent_registry_dir(env)
    if not reg_dir.is_dir():
        return []
    out: list[dict[str, Any]] = []
    for p in reg_dir.glob("*.json"):
        try:
            out.append(json.loads(p.read_text(encoding="utf-8")))
        except Exception:
            pass
    return out


def discover_krun_environment(
    *,
    krun_vm_bin: str | Path | None = None,
    runtime_dir: str | Path | None = None,
    image: str | Path | None = None,
    state_dir: str | Path | None = None,
    env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    base_env = dict(env if env is not None else os.environ)
    bin_name = "krun-vm.exe" if os.name == "nt" else "krun-vm"
    repo_root = _repo_root_guess()

    rt_candidates: list[Path] = []
    if runtime_dir:
        rt_candidates.append(Path(runtime_dir).resolve())
    if base_env.get("KRUN_VM_RUNTIME_DIR", "").strip():
        rt_candidates.append(Path(base_env["KRUN_VM_RUNTIME_DIR"]).resolve())
    rt_candidates.append(repo_root / "target" / "native-runtime")
    resolved_rt = next((d for d in rt_candidates if d.exists()), None)

    resolved_bin: str | None = (
        str(krun_vm_bin)
        if krun_vm_bin
        else base_env.get("KRUN_VM_BIN", "").strip() or None
    )
    if not resolved_bin:
        bin_candidates: list[Path] = []
        if resolved_rt:
            bin_candidates.extend([resolved_rt / "bin" / bin_name, resolved_rt / bin_name])
        bin_candidates.append(repo_root / "target" / "release" / bin_name)
        found_bin = next((p for p in bin_candidates if p.exists()), None)
        resolved_bin = str(found_bin) if found_bin else bin_name

    if not resolved_rt and resolved_bin != bin_name and Path(resolved_bin).is_absolute():
        parent = Path(resolved_bin).parent
        grand = parent.parent
        if (grand / "bundle.json").exists():
            resolved_rt = grand
        elif (parent / "bundle.json").exists():
            resolved_rt = parent

    resolved_image: str | None = (
        str(image) if image else base_env.get("KRUN_VM_IMAGE", "").strip() or None
    )
    if not resolved_image and resolved_rt:
        for cand in ("rootfs.ext4", "rootfs.tar.gz"):
            full = resolved_rt / cand
            if full.exists():
                resolved_image = str(full)
                break

    if resolved_rt and not base_env.get("KRUN_VM_RUNTIME_DIR"):
        base_env["KRUN_VM_RUNTIME_DIR"] = str(resolved_rt)
    if state_dir:
        base_env["KRUN_VM_STATE_DIR"] = str(Path(state_dir).resolve())

    return {
        "krun_vm_bin": resolved_bin,
        "runtime_dir": str(resolved_rt) if resolved_rt else None,
        "image": resolved_image,
        "env": base_env,
    }


def make_short_temp_dir(prefix: str = "ke2b-") -> str:
    return tempfile.mkdtemp(prefix=prefix)


# Identical pure-stdlib Jupyter-compatible Python execution kernel as TS SDK.
GUEST_CODE_INTERPRETER_SCRIPT = "\n".join([
    "import ast, base64, contextlib, io, json, os, sys, traceback",
    "SENTINEL = '\\x1e'",
    "raw_out = sys.stdout",
    "exec_count = 0",
    "def emit(obj):",
    "    raw_out.write(SENTINEL + json.dumps(obj, ensure_ascii=False) + '\\n')",
    "    raw_out.flush()",
    "def _b64(val):",
    "    if isinstance(val, (bytes, bytearray)):",
    "        return base64.b64encode(bytes(val)).decode('ascii')",
    "    return val",
    "def _extract_result(val, is_main=False):",
    "    d = {'isMainResult': is_main}",
    "    for attr, key, is_bin in (",
    "        ('_repr_html_', 'html', False),",
    "        ('_repr_markdown_', 'markdown', False),",
    "        ('_repr_svg_', 'svg', False),",
    "        ('_repr_png_', 'png', True),",
    "        ('_repr_jpeg_', 'jpeg', True),",
    "        ('_repr_pdf_', 'pdf', True),",
    "        ('_repr_latex_', 'latex', False),",
    "        ('_repr_json_', 'json', False),",
    "        ('_repr_javascript_', 'javascript', False),",
    "    ):",
    "        fn = getattr(val, attr, None)",
    "        if callable(fn):",
    "            try:",
    "                out = fn()",
    "                if isinstance(out, tuple) and len(out) >= 1:",
    "                    out = out[0]",
    "                if out is not None:",
    "                    d[key] = _b64(out) if is_bin else out",
    "            except Exception:",
    "                pass",
    "    try:",
    "        d['text'] = repr(val)",
    "    except Exception:",
    "        d['text'] = str(type(val))",
    "    return d",
    "def _capture_matplotlib(results, rid):",
    "    plt = sys.modules.get('matplotlib.pyplot')",
    "    if plt is None:",
    "        return",
    "    try:",
    "        for num in list(plt.get_fignums()):",
    "            fig = plt.figure(num)",
    "            buf = io.BytesIO()",
    "            fig.savefig(buf, format='png', bbox_inches='tight')",
    "            res = {'png': base64.b64encode(buf.getvalue()).decode('ascii'), 'isMainResult': False}",
    "            results.append(res)",
    "            emit({'type': 'result', 'id': rid, 'result': res})",
    "            plt.close(fig)",
    "    except Exception:",
    "        pass",
    "class _StreamWriter(io.TextIOBase):",
    "    def __init__(self, kind, rid, bucket):",
    "        self._kind = kind",
    "        self._rid = rid",
    "        self._bucket = bucket",
    "    def write(self, s):",
    "        if not s:",
    "            return 0",
    "        self._bucket.append(s)",
    "        emit({'type': self._kind, 'id': self._rid, 'line': s})",
    "        return len(s)",
    "    def flush(self):",
    "        pass",
    "def _make_ns():",
    "    return {'__name__': '__main__'}",
    "ns = _make_ns()",
    "for raw in sys.stdin:",
    "    line = raw.strip()",
    "    if not line:",
    "        continue",
    "    req = json.loads(line)",
    "    rid = req.get('id', '')",
    "    op = req.get('op', 'eval')",
    "    if op == 'reset':",
    "        ns.clear()",
    "        ns.update(_make_ns())",
    "        exec_count = 0",
    "        emit({'type': 'done', 'id': rid, 'ok': True, 'results': [], 'stdout': [], 'stderr': [], 'error': None, 'executionCount': 0})",
    "        continue",
    "    exec_count += 1",
    "    results = []",
    "    stdout_lines = []",
    "    stderr_lines = []",
    "    err_obj = None",
    "    def _display(*objs):",
    "        for o in objs:",
    "            res = _extract_result(o, is_main=False)",
    "            results.append(res)",
    "            emit({'type': 'result', 'id': rid, 'result': res})",
    "    ns['display'] = _display",
    "    old_env = {}",
    "    for k, v in (req.get('envs') or {}).items():",
    "        old_env[k] = os.environ.get(k)",
    "        os.environ[str(k)] = str(v)",
    "    old_cwd = None",
    "    req_cwd = req.get('cwd')",
    "    try:",
    "        if req_cwd:",
    "            old_cwd = os.getcwd()",
    "            os.chdir(req_cwd)",
    "        code = req.get('code', '')",
    "        tree = ast.parse(code, filename='<e2b-cell>', mode='exec')",
    "        last_expr = None",
    "        if tree.body and isinstance(tree.body[-1], ast.Expr):",
    "            last_expr = ast.Expression(body=tree.body.pop().value)",
    "            ast.fix_missing_locations(last_expr)",
    "        out_w = _StreamWriter('stdout', rid, stdout_lines)",
    "        err_w = _StreamWriter('stderr', rid, stderr_lines)",
    "        with contextlib.redirect_stdout(out_w), contextlib.redirect_stderr(err_w):",
    "            if tree.body:",
    "                exec(compile(tree, '<e2b-cell>', 'exec'), ns)",
    "            if last_expr is not None:",
    "                val = eval(compile(last_expr, '<e2b-cell>', 'eval'), ns)",
    "                if val is not None:",
    "                    res = _extract_result(val, is_main=True)",
    "                    results.append(res)",
    "                    emit({'type': 'result', 'id': rid, 'result': res})",
    "        _capture_matplotlib(results, rid)",
    "    except BaseException as exc:",
    "        tb = traceback.format_exc()",
    "        err_obj = {'name': type(exc).__name__, 'value': str(exc), 'traceback': tb}",
    "        emit({'type': 'error', 'id': rid, 'error': err_obj})",
    "    finally:",
    "        if old_cwd is not None:",
    "            try:",
    "                os.chdir(old_cwd)",
    "            except Exception:",
    "                pass",
    "        for k, prev in old_env.items():",
    "            if prev is None:",
    "                os.environ.pop(k, None)",
    "            else:",
    "                os.environ[k] = prev",
    "    emit({'type': 'done', 'id': rid, 'ok': err_obj is None, 'results': results, 'stdout': stdout_lines, 'stderr': stderr_lines, 'error': err_obj, 'executionCount': exec_count})",
])

GUEST_STAT_AND_LIST_PY = "\n".join([
    "import datetime, grp, json, os, pwd, stat, sys",
    "mode = sys.argv[1]",
    "target = sys.argv[2]",
    "def entry_dict(p):",
    "    st = os.lstat(p)",
    "    is_link = stat.S_ISLNK(st.st_mode)",
    "    link_target = os.readlink(p) if is_link else None",
    "    eff = os.stat(p) if is_link and os.path.exists(p) else st",
    "    ftype = 'dir' if stat.S_ISDIR(eff.st_mode) else 'file'",
    "    try:",
    "        owner = pwd.getpwuid(st.st_uid).pw_name",
    "    except KeyError:",
    "        owner = str(st.st_uid)",
    "    try:",
    "        group = grp.getgrgid(st.st_gid).gr_name",
    "    except KeyError:",
    "        group = str(st.st_gid)",
    "    mtime = datetime.datetime.fromtimestamp(st.st_mtime, tz=datetime.timezone.utc).isoformat()",
    "    return {",
    "        'name': os.path.basename(p.rstrip('/')) or '/',",
    "        'type': ftype,",
    "        'path': p,",
    "        'size': eff.st_size,",
    "        'mode': stat.S_IMODE(st.st_mode),",
    "        'permissions': stat.filemode(st.st_mode),",
    "        'owner': owner,",
    "        'group': group,",
    "        'modifiedTime': mtime,",
    "        'symlinkTarget': link_target,",
    "    }",
    "if mode == 'info':",
    "    if not os.path.lexists(target):",
    "        sys.exit(44)",
    "    print(json.dumps(entry_dict(target)))",
    "elif mode == 'list':",
    "    depth = max(1, int(sys.argv[3]))",
    "    if not os.path.lexists(target):",
    "        sys.exit(44)",
    "    if not os.path.isdir(target):",
    "        sys.exit(45)",
    "    out = []",
    "    def walk(cur, d):",
    "        try:",
    "            names = sorted(os.listdir(cur))",
    "        except PermissionError:",
    "            return",
    "        for n in names:",
    "            full = os.path.join(cur, n)",
    "            ed = entry_dict(full)",
    "            out.append(ed)",
    "            if ed['type'] == 'dir' and ed['symlinkTarget'] is None and d < depth:",
    "                walk(full, d + 1)",
    "    walk(target, 1)",
    "    print(json.dumps(out))",
])
