"""Synchronous E2B-compatible Sandbox and Code Interpreter backed by `krun` microVMs."""

from __future__ import annotations

import atexit
import io
import json
import os
import posixpath
import queue
import secrets
import shutil
import subprocess
import threading
import time
from contextlib import suppress
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, BinaryIO, Callable, Iterator, Mapping, Sequence

from .errors import (
    CommandExitException,
    InvalidArgumentException,
    NotFoundException,
    SandboxException,
    TimeoutException,
)
from .interpreter import (
    DEFAULT_TIMEOUT_SEC,
    DEFAULT_USER_CWD,
    DEFAULT_WORKSPACE_MOUNT,
    GUEST_CODE_INTERPRETER_SCRIPT,
    GUEST_INOTIFY_WATCH_PY,
    GUEST_METRICS_PY,
    GUEST_STAT_AND_LIST_PY,
    MAX_SINGLE_WRITE_BYTES,
    SENTINEL,
    delete_persistent_record,
    discover_krun_environment,
    ensure_krun_client_importable,
    list_persistent_records,
    make_short_temp_dir,
    normalize_language,
    read_persistent_record,
    resolve_template,
    resolve_user_ids,
    validate_guest_path,
    write_persistent_record,
)
from .models import (
    CommandResult,
    Context,
    EntryInfo,
    Execution,
    ExecutionError,
    FilesystemEvent,
    FilesystemEventType,
    FileType,
    Logs,
    OutputMessage,
    ProcessInfo,
    PtySize,
    Result,
    SandboxInfo,
    SandboxMetric,
    SandboxQuery,
    WriteInfo,
)

ensure_krun_client_importable()
from krun_client import BrokerClient, WsIoLeaseServer  # noqa: E402

_REGISTRY_LOCK = threading.Lock()
_ACTIVE_SANDBOXES: dict[str, Sandbox] = {}


class _HybridKill:
    """Descriptor allowing both `Sandbox.kill(sandbox_id)` and `sandbox.kill()`."""

    def __get__(self, instance: Sandbox | None, owner: type[Sandbox]) -> Any:
        if instance is None:
            return owner._kill_by_id
        return instance._kill_self


def _matches_query(metadata: Mapping[str, str], query: SandboxQuery | Mapping[str, Any] | None) -> bool:
    if query is None:
        return True
    qmeta = query.metadata if isinstance(query, SandboxQuery) else query.get("metadata")
    if not qmeta:
        return True
    return all(metadata.get(k) == v for k, v in qmeta.items())


def _to_bytes(data: str | bytes | bytearray | memoryview | BinaryIO) -> bytes:
    if isinstance(data, bytes):
        return data
    if isinstance(data, (bytearray, memoryview)):
        return bytes(data)
    if isinstance(data, str):
        return data.encode("utf-8")
    if hasattr(data, "read"):
        raw = data.read()
        return raw.encode("utf-8") if isinstance(raw, str) else bytes(raw)
    raise InvalidArgumentException(f"Unsupported write data type: {type(data).__name__}")


class SandboxPaginator:
    def __init__(self, items: list[SandboxInfo], limit: int = 100) -> None:
        self._items = list(items)
        self._offset = 0
        self._limit = max(1, int(limit))

    @property
    def has_next(self) -> bool:
        return self._offset < len(self._items)

    def next_items(self) -> list[SandboxInfo]:
        if not self.has_next:
            return []
        chunk = self._items[self._offset : self._offset + self._limit]
        self._offset += len(chunk)
        return chunk


class _TrackedProcess:
    def __init__(
        self,
        *,
        pid: int,
        session_id: str,
        session: Any,
        cmd: str,
        cwd: str,
        envs: dict[str, str],
        tag: str | None,
        pty: bool,
    ) -> None:
        self.pid = pid
        self.session_id = session_id
        self.session = session
        self.cmd = cmd
        self.cwd = cwd
        self.envs = dict(envs)
        self.tag = tag
        self.pty = pty
        self.stdout_buf = ""
        self.stderr_buf = ""
        self.exit_code: int | None = None
        self.error: str | None = None
        self.exited = False
        self.done = threading.Event()
        self.result: CommandResult | None = None
        self.exc: BaseException | None = None
        self.timeout_timer: threading.Timer | None = None


class CommandHandle:
    """Handle to a running background command or interactive PTY session."""

    def __init__(
        self,
        sandbox: Sandbox,
        record: _TrackedProcess,
        *,
        on_stdout: Callable[[str], None] | None = None,
        on_stderr: Callable[[str], None] | None = None,
        on_data: Callable[[bytes], None] | None = None,
    ) -> None:
        self._sandbox = sandbox
        self._record = record
        self._stdout_cb: Callable[[bytes], None] | None = None
        self._stderr_cb: Callable[[bytes], None] | None = None
        self._data_cb: Callable[[bytes], None] | None = None
        self._disconnected = False

        if on_stdout is not None:
            self._stdout_cb = lambda chunk: on_stdout(chunk.decode("utf-8", errors="replace"))
            record.session.on_stdout(self._stdout_cb)
        if on_stderr is not None:
            self._stderr_cb = lambda chunk: on_stderr(chunk.decode("utf-8", errors="replace"))
            record.session.on_stderr(self._stderr_cb)
        if on_data is not None:
            self._data_cb = on_data
            record.session.on_stdout(self._data_cb)

    @property
    def pid(self) -> int:
        return self._record.pid

    @property
    def stdout(self) -> str:
        return self._record.stdout_buf

    @property
    def stderr(self) -> str:
        return self._record.stderr_buf

    @property
    def exit_code(self) -> int | None:
        return self._record.exit_code

    @property
    def error(self) -> str | None:
        return self._record.error

    def wait(self, timeout: float | None = None) -> CommandResult:
        if not self._record.done.wait(timeout=timeout):
            raise TimeoutException(f"Process {self.pid} timed out after {timeout}s")
        if self._record.exc is not None:
            raise self._record.exc
        assert self._record.result is not None
        if self._record.result.exit_code != 0:
            raise CommandExitException(
                stdout=self._record.result.stdout,
                stderr=self._record.result.stderr,
                exit_code=self._record.result.exit_code,
                error=self._record.result.error,
            )
        return self._record.result

    def send_stdin(self, data: str | bytes) -> None:
        self._sandbox.commands.send_stdin(self.pid, data)

    def send_input(self, data: str | bytes) -> None:
        self._sandbox.pty.send_input(self.pid, data)

    def resize(self, size: PtySize) -> None:
        self._sandbox.pty.resize(self.pid, size)

    def kill(self) -> bool:
        return self._sandbox.commands.kill(self.pid)

    def disconnect(self) -> None:
        if self._disconnected:
            return
        self._disconnected = True
        if self._stdout_cb is not None:
            self._record.session.off_stdout(self._stdout_cb)
        if self._stderr_cb is not None:
            self._record.session.off_stderr(self._stderr_cb)
        if self._data_cb is not None:
            self._record.session.off_stdout(self._data_cb)


class WatchHandle:
    """Directory watcher handle returned by `sandbox.files.watch_dir`.

    Prefers event-driven Linux kernel `inotify` (<2 ms latency) over polling
    when running inside a live microVM; falls back automatically to snapshot
    polling in mock unit tests or minimal images without `python3`/`inotify`.
    """

    def __init__(
        self,
        sandbox: Sandbox,
        guest_path: str,
        depth: int,
        user: str | int | None,
        on_event: Callable[[FilesystemEvent], None] | None,
        interval: float,
        *,
        use_inotify: bool = True,
    ) -> None:
        self._sandbox = sandbox
        self._guest_path = guest_path
        self._depth = depth
        self._user = user
        self._on_event = on_event
        self._interval = max(0.05, float(interval))
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._events: list[FilesystemEvent] = []
        self._session: Any = None
        self._thread: threading.Thread | None = None
        self._prev: dict[str, tuple[Any, int, float]] = {}
        self.backend: str = "poll"

        if use_inotify and sandbox._can_use_inotify() and self._try_start_inotify():
            self.backend = "inotify"
            return

        self._prev = self._snapshot()
        self._thread = threading.Thread(target=self._poll_loop, daemon=True)
        self._thread.start()

    def _emit(self, ev: FilesystemEvent) -> None:
        with self._lock:
            self._events.append(ev)
        if self._on_event is not None:
            try:
                self._on_event(ev)
            except Exception:
                pass

    def _try_start_inotify(self) -> bool:
        broker = self._sandbox._require_broker()
        uid, gid = resolve_user_ids(self._user)
        sid = f"e2b-watch-{secrets.token_hex(4)}"
        ready = threading.Event()
        failed = threading.Event()
        buf = [""]
        type_map = {
            "create": FilesystemEventType.CREATE,
            "write": FilesystemEventType.WRITE,
            "remove": FilesystemEventType.REMOVE,
            "rename": FilesystemEventType.RENAME,
            "chmod": FilesystemEventType.CHMOD,
        }

        def on_stdout(chunk: bytes) -> None:
            if self._stop_event.is_set():
                return
            buf[0] += chunk.decode("utf-8", errors="replace")
            while "\n" in buf[0]:
                line, buf[0] = buf[0].split("\n", 1)
                line = line.strip()
                if not ready.is_set():
                    if line == "INOTIFY_READY":
                        ready.set()
                elif line.startswith("{"):
                    try:
                        obj = json.loads(line)
                        ev_t = type_map.get(obj.get("type", ""))
                        if ev_t is not None and "name" in obj:
                            self._emit(FilesystemEvent(ev_t, str(obj["name"])))
                    except Exception:
                        pass

        try:
            session = broker.session_open(
                sid,
                ["python3", "-u", "-c", GUEST_INOTIFY_WATCH_PY, self._guest_path, "1" if self._depth > 1 else "0"],
                pty=False,
                uid=uid,
                gid=gid,
                network="offline",
                mounts=self._sandbox._default_mounts or None,
                on_stdout=on_stdout,
                timeout_ms=0,
                collect_output=False,
            )
        except Exception:
            return False

        def waiter() -> None:
            try:
                session.wait_exit()
            except Exception:
                pass
            finally:
                if not ready.is_set():
                    failed.set()
                    ready.set()

        t = threading.Thread(target=waiter, daemon=True)
        t.start()
        ready.wait(timeout=1.5)
        if not ready.is_set() or failed.is_set():
            try:
                session.end_stdin()
                session.signal("SIGKILL")
            except Exception:
                pass
            return False

        self._session = session
        self._thread = t
        return True

    def _snapshot(self) -> dict[str, tuple[Any, int, float]]:
        entries = self._sandbox.files.list(self._guest_path, depth=self._depth, user=self._user)
        out: dict[str, tuple[Any, int, float]] = {}
        for e in entries:
            rel = posixpath.relpath(e.path, self._guest_path)
            mt = e.modified_time.timestamp() if e.modified_time else 0.0
            out[rel] = (e.type, e.size, mt)
        return out

    def _poll_loop(self) -> None:
        while not self._stop_event.wait(self._interval):
            if self._sandbox.is_disposed:
                return
            try:
                cur = self._snapshot()
            except Exception:
                return
            batch: list[FilesystemEvent] = []
            for rel, sig in cur.items():
                if rel not in self._prev:
                    batch.append(FilesystemEvent(FilesystemEventType.CREATE, rel))
                elif self._prev[rel] != sig:
                    batch.append(FilesystemEvent(FilesystemEventType.WRITE, rel))
            for rel in self._prev:
                if rel not in cur:
                    batch.append(FilesystemEvent(FilesystemEventType.REMOVE, rel))
            self._prev = cur
            for ev in batch:
                self._emit(ev)

    def get_new_events(self) -> list[FilesystemEvent]:
        with self._lock:
            out = list(self._events)
            self._events.clear()
            return out

    def stop(self) -> None:
        self._stop_event.set()
        self._sandbox._unregister_watcher(self)
        if self._session is not None:
            sess = self._session
            self._session = None
            try:
                sess.end_stdin()
            except Exception:
                pass
            if self._thread is not None and self._thread.is_alive() and threading.current_thread() is not self._thread:
                self._thread.join(timeout=0.5)
                if self._thread.is_alive():
                    try:
                        sess.signal("SIGKILL")
                    except Exception:
                        pass
                    self._thread.join(timeout=0.5)
        elif self._thread is not None and self._thread.is_alive() and threading.current_thread() is not self._thread:
            self._thread.join(timeout=1.0)


class Filesystem:
    def __init__(self, sandbox: Sandbox) -> None:
        self._sandbox = sandbox

    def read(
        self,
        path: str,
        format: str = "text",
        *,
        user: str | int | None = None,
        request_timeout: float | None = 30.0,
    ) -> str | bytes | Iterator[bytes]:
        self._sandbox._assert_alive()
        if format not in ("text", "bytes", "stream"):
            raise InvalidArgumentException(f"Unsupported read format: {format}")
        guest_path = self._sandbox._resolve_guest_path(path)
        uid, gid = resolve_user_ids(user)
        timeout_ms = int(request_timeout * 1000) if request_timeout else None
        if format == "stream":
            # True O(1)-memory chunked streaming directly from broker_exec stdout frames.
            q: queue.Queue[bytes | BaseException | None] = queue.Queue(maxsize=32)
            streamed = [0]
            stderr_parts: list[bytes] = []

            def _on_chunk(chunk: bytes) -> None:
                if chunk:
                    streamed[0] += len(chunk)
                    q.put(chunk)

            def _on_err(chunk: bytes) -> None:
                if sum(len(p) for p in stderr_parts) < 4096:
                    stderr_parts.append(chunk)

            def _worker() -> None:
                try:
                    res = self._sandbox._exec_raw(
                        ["/bin/cat", "--", guest_path],
                        uid=uid,
                        gid=gid,
                        network="offline",
                        timeout_ms=timeout_ms,
                        collect_output=False,
                        on_stdout=_on_chunk,
                        on_stderr=_on_err,
                    )
                    if res.exit_code != 0:
                        raw_err = b"".join(stderr_parts) or res.stderr
                        msg = raw_err.decode("utf-8", errors="replace").strip()
                        if "No such file" in msg or "not found" in msg.lower():
                            q.put(NotFoundException(f"File not found: {guest_path}"))
                        else:
                            q.put(SandboxException(f"Failed to read {guest_path}: {msg or f'exit {res.exit_code}'}"))
                    elif streamed[0] == 0 and res.stdout:
                        q.put(res.stdout)
                except BaseException as exc:
                    q.put(exc)
                finally:
                    q.put(None)

            threading.Thread(target=_worker, daemon=True).start()

            def _gen() -> Iterator[bytes]:
                while True:
                    item = q.get()
                    if item is None:
                        return
                    if isinstance(item, BaseException):
                        raise item
                    yield item

            return _gen()

        res = self._sandbox._exec_raw(
            ["/bin/cat", "--", guest_path],
            uid=uid,
            gid=gid,
            network="offline",
            timeout_ms=timeout_ms,
        )
        if res.exit_code != 0:
            msg = res.stderr.decode("utf-8", errors="replace").strip()
            if "No such file" in msg or "not found" in msg.lower():
                raise NotFoundException(f"File not found: {guest_path}")
            raise SandboxException(f"Failed to read {guest_path}: {msg or f'exit {res.exit_code}'}")
        if format == "text":
            return res.stdout.decode("utf-8")
        return res.stdout

    def write(
        self,
        path: str,
        data: str | bytes | bytearray | memoryview | BinaryIO,
        *,
        user: str | int | None = None,
        request_timeout: float | None = 60.0,
    ) -> WriteInfo:
        self._sandbox._assert_alive()
        guest_path = self._sandbox._resolve_guest_path(path)
        raw = _to_bytes(data)
        uid, gid = resolve_user_ids(user)
        timeout_ms = int(request_timeout * 1000) if request_timeout else None

        if len(raw) <= MAX_SINGLE_WRITE_BYTES:
            res = self._sandbox._exec_raw(
                ["/bin/sh", "-c", 'mkdir -p -- "$(dirname -- "$1")" && exec cat > "$1"', "sh", guest_path],
                stdin=raw,
                uid=uid,
                gid=gid,
                network="offline",
                timeout_ms=timeout_ms,
            )
            if res.exit_code != 0:
                raise SandboxException(
                    f"Failed to write {guest_path}: {res.stderr.decode(errors='replace').strip()}"
                )
        else:
            for off in range(0, len(raw), MAX_SINGLE_WRITE_BYTES):
                chunk = raw[off : off + MAX_SINGLE_WRITE_BYTES]
                script = (
                    'mkdir -p -- "$(dirname -- "$1")" && exec cat > "$1"'
                    if off == 0
                    else 'exec cat >> "$1"'
                )
                res = self._sandbox._exec_raw(
                    ["/bin/sh", "-c", script, "sh", guest_path],
                    stdin=chunk,
                    uid=uid,
                    gid=gid,
                    network="offline",
                    timeout_ms=timeout_ms,
                )
                if res.exit_code != 0:
                    raise SandboxException(
                        f"Failed to write chunk to {guest_path}: {res.stderr.decode(errors='replace').strip()}"
                    )
        return WriteInfo(name=posixpath.basename(guest_path), type=FileType.FILE, path=guest_path)

    def write_files(
        self,
        files: Sequence[Mapping[str, Any]],
        *,
        user: str | int | None = None,
        request_timeout: float | None = 60.0,
    ) -> list[WriteInfo]:
        self._sandbox._assert_alive()
        return [
            self.write(f["path"], f["data"], user=user, request_timeout=request_timeout)
            for f in files
        ]

    def get_info(
        self,
        path: str,
        *,
        user: str | int | None = None,
        request_timeout: float | None = 15.0,
    ) -> EntryInfo:
        self._sandbox._assert_alive()
        guest_path = self._sandbox._resolve_guest_path(path)
        uid, gid = resolve_user_ids(user)
        timeout_ms = int(request_timeout * 1000) if request_timeout else None
        res = self._sandbox._exec_raw(
            ["python3", "-c", GUEST_STAT_AND_LIST_PY, "info", guest_path],
            uid=uid,
            gid=gid,
            network="offline",
            timeout_ms=timeout_ms,
        )
        if res.exit_code == 44:
            raise NotFoundException(f"Path not found: {guest_path}")
        if res.exit_code != 0:
            raise SandboxException(
                f"Failed to inspect {guest_path}: {res.stderr.decode(errors='replace').strip()}"
            )
        return EntryInfo.from_dict(json.loads(res.stdout.decode("utf-8")))

    def list(
        self,
        path: str,
        *,
        depth: int = 1,
        user: str | int | None = None,
        request_timeout: float | None = 20.0,
    ) -> list[EntryInfo]:
        self._sandbox._assert_alive()
        guest_path = self._sandbox._resolve_guest_path(path)
        uid, gid = resolve_user_ids(user)
        timeout_ms = int(request_timeout * 1000) if request_timeout else None
        res = self._sandbox._exec_raw(
            ["python3", "-c", GUEST_STAT_AND_LIST_PY, "list", guest_path, str(max(1, int(depth)))],
            uid=uid,
            gid=gid,
            network="offline",
            timeout_ms=timeout_ms,
        )
        if res.exit_code == 44:
            raise NotFoundException(f"Directory not found: {guest_path}")
        if res.exit_code == 45:
            raise InvalidArgumentException(f"Path is not a directory: {guest_path}")
        if res.exit_code != 0:
            raise SandboxException(
                f"Failed to list {guest_path}: {res.stderr.decode(errors='replace').strip()}"
            )
        return [EntryInfo.from_dict(e) for e in json.loads(res.stdout.decode("utf-8"))]

    def exists(
        self,
        path: str,
        *,
        user: str | int | None = None,
        request_timeout: float | None = 15.0,
    ) -> bool:
        self._sandbox._assert_alive()
        guest_path = self._sandbox._resolve_guest_path(path)
        uid, gid = resolve_user_ids(user)
        timeout_ms = int(request_timeout * 1000) if request_timeout else None
        res = self._sandbox._exec_raw(
            ["/bin/sh", "-c", '[ -e "$1" ] || [ -L "$1" ]', "sh", guest_path],
            uid=uid,
            gid=gid,
            network="offline",
            timeout_ms=timeout_ms,
        )
        return res.exit_code == 0

    def make_dir(
        self,
        path: str,
        *,
        user: str | int | None = None,
        request_timeout: float | None = 15.0,
    ) -> bool:
        self._sandbox._assert_alive()
        guest_path = self._sandbox._resolve_guest_path(path)
        uid, gid = resolve_user_ids(user)
        timeout_ms = int(request_timeout * 1000) if request_timeout else None
        res = self._sandbox._exec_raw(
            [
                "/bin/sh",
                "-c",
                'if [ -d "$1" ]; then printf "0"; else mkdir -p -- "$1" && printf "1"; fi',
                "sh",
                guest_path,
            ],
            uid=uid,
            gid=gid,
            network="offline",
            timeout_ms=timeout_ms,
        )
        if res.exit_code != 0:
            raise SandboxException(
                f"Failed to make_dir {guest_path}: {res.stderr.decode(errors='replace').strip()}"
            )
        return res.stdout.decode("utf-8").strip() == "1"

    def rename(
        self,
        old_path: str,
        new_path: str,
        *,
        user: str | int | None = None,
        request_timeout: float | None = 15.0,
    ) -> EntryInfo:
        self._sandbox._assert_alive()
        src = self._sandbox._resolve_guest_path(old_path)
        dst = self._sandbox._resolve_guest_path(new_path)
        uid, gid = resolve_user_ids(user)
        timeout_ms = int(request_timeout * 1000) if request_timeout else None
        res = self._sandbox._exec_raw(
            [
                "/bin/sh",
                "-c",
                'if [ ! -e "$1" ] && [ ! -L "$1" ]; then exit 44; fi; mkdir -p -- "$(dirname -- "$2")" && mv -f -- "$1" "$2"',
                "sh",
                src,
                dst,
            ],
            uid=uid,
            gid=gid,
            network="offline",
            timeout_ms=timeout_ms,
        )
        if res.exit_code == 44:
            raise NotFoundException(f"Path not found: {src}")
        if res.exit_code != 0:
            raise SandboxException(
                f"Failed to rename {src} -> {dst}: {res.stderr.decode(errors='replace').strip()}"
            )
        return self.get_info(dst, user=user, request_timeout=request_timeout)

    def remove(
        self,
        path: str,
        *,
        user: str | int | None = None,
        request_timeout: float | None = 15.0,
    ) -> None:
        self._sandbox._assert_alive()
        guest_path = self._sandbox._resolve_guest_path(path)
        uid, gid = resolve_user_ids(user)
        timeout_ms = int(request_timeout * 1000) if request_timeout else None
        res = self._sandbox._exec_raw(
            ["/bin/rm", "-rf", "--", guest_path],
            uid=uid,
            gid=gid,
            network="offline",
            timeout_ms=timeout_ms,
        )
        if res.exit_code != 0:
            raise SandboxException(
                f"Failed to remove {guest_path}: {res.stderr.decode(errors='replace').strip()}"
            )

    def watch_dir(
        self,
        path: str,
        *,
        recursive: bool = False,
        user: str | int | None = None,
        on_event: Callable[[FilesystemEvent], None] | None = None,
        interval: float = 0.15,
        use_inotify: bool = True,
    ) -> WatchHandle:
        self._sandbox._assert_alive()
        guest_path = self._sandbox._resolve_guest_path(path)
        handle = WatchHandle(
            self._sandbox,
            guest_path,
            depth=8 if recursive else 1,
            user=user,
            on_event=on_event,
            interval=interval,
            use_inotify=use_inotify,
        )
        self._sandbox._register_watcher(handle)
        return handle


class Commands:
    def __init__(self, sandbox: Sandbox) -> None:
        self._sandbox = sandbox

    def run(
        self,
        cmd: str,
        *,
        background: bool = False,
        envs: Mapping[str, str] | None = None,
        user: str | int | None = None,
        cwd: str | None = None,
        on_stdout: Callable[[str], None] | None = None,
        on_stderr: Callable[[str], None] | None = None,
        stdin: bytes | str | None = None,
        timeout: float | None = 60.0,
        tag: str | None = None,
        network: str | None = None,
    ) -> CommandResult | CommandHandle:
        self._sandbox._assert_alive()
        if not isinstance(cmd, str) or not cmd:
            raise InvalidArgumentException("commands.run requires a non-empty command string")
        if background:
            return self.start(
                cmd,
                envs=envs,
                user=user,
                cwd=cwd,
                on_stdout=on_stdout,
                on_stderr=on_stderr,
                stdin=stdin,
                timeout=timeout,
                tag=tag,
                network=network,
            )

        guest_cwd = self._sandbox._resolve_guest_path(cwd) if cwd else self._sandbox.default_cwd
        uid, gid = resolve_user_ids(user)
        env = self._sandbox._build_job_env(envs)
        timeout_ms = int(timeout * 1000) if timeout is not None and timeout > 0 else None
        res = self._sandbox._exec_raw(
            [self._sandbox._guest_shell, "-c", cmd],
            cwd=guest_cwd,
            env=env,
            uid=uid,
            gid=gid,
            stdin=stdin,
            network=network or self._sandbox._default_network,
            timeout_ms=timeout_ms,
            on_stdout=(lambda b: on_stdout(b.decode("utf-8", errors="replace"))) if on_stdout else None,
            on_stderr=(lambda b: on_stderr(b.decode("utf-8", errors="replace"))) if on_stderr else None,
        )
        if res.timed_out:
            raise TimeoutException(f"Command timed out after {timeout}s: {cmd}")
        stdout = res.stdout.decode("utf-8", errors="replace")
        stderr = res.stderr.decode("utf-8", errors="replace")
        if res.exit_code != 0:
            raise CommandExitException(
                stdout=stdout,
                stderr=stderr,
                exit_code=res.exit_code,
                error=stderr.strip() or f"exit status {res.exit_code}",
            )
        return CommandResult(stdout=stdout, stderr=stderr, exit_code=res.exit_code)

    def start(
        self,
        cmd: str,
        *,
        envs: Mapping[str, str] | None = None,
        user: str | int | None = None,
        cwd: str | None = None,
        on_stdout: Callable[[str], None] | None = None,
        on_stderr: Callable[[str], None] | None = None,
        stdin: bytes | str | None = None,
        timeout: float | None = None,
        tag: str | None = None,
        network: str | None = None,
    ) -> CommandHandle:
        self._sandbox._assert_alive()
        if not isinstance(cmd, str) or not cmd:
            raise InvalidArgumentException("commands.start requires a non-empty command string")
        guest_cwd = self._sandbox._resolve_guest_path(cwd) if cwd else self._sandbox.default_cwd
        uid, gid = resolve_user_ids(user)
        env = self._sandbox._build_job_env(envs)
        rec = self._sandbox._spawn_tracked_session(
            argv=[self._sandbox._guest_shell, "-c", cmd],
            cmd=cmd,
            cwd=guest_cwd,
            env=env,
            uid=uid,
            gid=gid,
            pty=False,
            tag=tag,
            network=network or self._sandbox._default_network,
            timeout=timeout,
        )
        if stdin is not None:
            rec.session.write_stdin(stdin)
        return CommandHandle(self._sandbox, rec, on_stdout=on_stdout, on_stderr=on_stderr)

    def list(self) -> list[ProcessInfo]:
        self._sandbox._assert_alive()
        return self._sandbox._list_processes()

    def connect(
        self,
        pid: int,
        *,
        on_stdout: Callable[[str], None] | None = None,
        on_stderr: Callable[[str], None] | None = None,
    ) -> CommandHandle:
        self._sandbox._assert_alive()
        rec = self._sandbox._get_process(pid)
        return CommandHandle(self._sandbox, rec, on_stdout=on_stdout, on_stderr=on_stderr)

    def send_stdin(self, pid: int, data: str | bytes) -> None:
        self._sandbox._assert_alive()
        rec = self._sandbox._get_process(pid)
        rec.session.write_stdin(data)

    def kill(self, pid: int) -> bool:
        return self._sandbox._kill_process(pid)


class Pty:
    def __init__(self, sandbox: Sandbox) -> None:
        self._sandbox = sandbox

    def create(
        self,
        size: PtySize = PtySize(80, 24),
        *,
        user: str | int | None = None,
        cwd: str | None = None,
        envs: Mapping[str, str] | None = None,
        on_data: Callable[[bytes], None] | None = None,
        timeout: float | None = None,
        network: str | None = None,
    ) -> CommandHandle:
        self._sandbox._assert_alive()
        cols = max(10, min(500, int(size.cols)))
        rows = max(4, min(200, int(size.rows)))
        guest_cwd = self._sandbox._resolve_guest_path(cwd) if cwd else self._sandbox.default_cwd
        uid, gid = resolve_user_ids(user)
        merged_envs = {"TERM": "xterm-256color"}
        if envs:
            merged_envs.update(envs)
        env = self._sandbox._build_job_env(merged_envs)
        shell = self._sandbox._guest_shell
        rec = self._sandbox._spawn_tracked_session(
            argv=[shell, "-i"],
            cmd=f"{shell} -i",
            cwd=guest_cwd,
            env=env,
            uid=uid,
            gid=gid,
            pty=True,
            cols=cols,
            rows=rows,
            network=network or self._sandbox._default_network,
            timeout=timeout,
        )
        return CommandHandle(self._sandbox, rec, on_data=on_data)

    def connect(self, pid: int, *, on_data: Callable[[bytes], None] | None = None) -> CommandHandle:
        self._sandbox._assert_alive()
        rec = self._sandbox._get_process(pid)
        return CommandHandle(self._sandbox, rec, on_data=on_data)

    def send_stdin(self, pid: int, data: str | bytes) -> None:
        self._sandbox._assert_alive()
        rec = self._sandbox._get_process(pid)
        rec.session.write_stdin(data)

    def send_input(self, pid: int, data: str | bytes) -> None:
        self.send_stdin(pid, data)

    def resize(self, pid: int, size: PtySize) -> None:
        self._sandbox._assert_alive()
        rec = self._sandbox._get_process(pid)
        cols = max(10, min(500, int(size.cols)))
        rows = max(4, min(200, int(size.rows)))
        rec.session.resize(cols, rows)

    def kill(self, pid: int) -> bool:
        return self._sandbox._kill_process(pid)


class _SyncCodeContextEntry:
    def __init__(self, context: Context) -> None:
        self.context = context
        self.session: Any = None
        self.removed = False
        self.exec_lock = threading.Lock()
        self.line_buf = ""
        self.req_lock = threading.Lock()
        self.active_req: dict[str, Any] | None = None


class _SyncCodeContextManager:
    def __init__(self, sandbox: Sandbox) -> None:
        self._sandbox = sandbox
        self._lock = threading.Lock()
        self._disposed = False
        self._ctx_seq = 0
        self._req_seq = 0
        self._contexts: dict[str, _SyncCodeContextEntry] = {}
        self._default_ids: dict[str, str] = {}
        self._inflight: dict[str, threading.Event] = {}

    @property
    def active_session_count(self) -> int:
        with self._lock:
            return sum(1 for e in self._contexts.values() if e.session is not None and not e.removed)

    def _attach_python_session(self, entry: _SyncCodeContextEntry) -> None:
        broker = self._sandbox._require_broker()
        with self._lock:
            self._req_seq += 1
            sid = f"e2b-ctx-{entry.context.id}-{self._req_seq}"
        env = self._sandbox._build_job_env()

        def on_stdout(chunk: bytes) -> None:
            entry.line_buf += chunk.decode("utf-8", errors="replace")
            while "\n" in entry.line_buf:
                line, entry.line_buf = entry.line_buf.split("\n", 1)
                idx = line.find(SENTINEL)
                if idx == -1:
                    continue
                try:
                    msg = json.loads(line[idx + 1 :])
                except Exception:
                    continue
                with entry.req_lock:
                    req = entry.active_req
                    if req is None or msg.get("id") != req["id"]:
                        continue
                    mtype = msg.get("type")
                    if mtype == "done":
                        entry.active_req = None
                        req["response"] = msg
                        req["event"].set()
                        continue
                ts = int(time.time() * 1_000_000)
                if mtype == "stdout" and req["on_stdout"]:
                    req["on_stdout"](OutputMessage(line=msg.get("line", ""), timestamp=ts, error=False))
                elif mtype == "stderr" and req["on_stderr"]:
                    req["on_stderr"](OutputMessage(line=msg.get("line", ""), timestamp=ts, error=True))
                elif mtype == "result" and req["on_result"]:
                    req["on_result"](Result.from_dict(msg.get("result", {})))
                elif mtype == "error" and req["on_error"]:
                    e = msg.get("error") or {}
                    req["on_error"](ExecutionError(e.get("name", "Error"), e.get("value", ""), e.get("traceback", "")))

        session = broker.session_open(
            sid,
            ["python3", "-u", "-c", GUEST_CODE_INTERPRETER_SCRIPT],
            cwd=entry.context.cwd,
            env=env,
            network=self._sandbox._default_network,
            mounts=self._sandbox._default_mounts or None,
            pty=False,
            on_stdout=on_stdout,
            timeout_ms=0,
            collect_output=False,
        )
        entry.session = session
        entry.line_buf = ""

        def watch_exit() -> None:
            try:
                res = session.wait_exit()
                err = SandboxException(
                    f"Code context {entry.context.id!r} exited unexpectedly (code={res.exit_code})"
                )
            except BaseException as exc:
                err = exc
            if entry.session is session:
                entry.session = None
            with entry.req_lock:
                req = entry.active_req
                entry.active_req = None
            if req is not None:
                req["error"] = err
                req["event"].set()

        threading.Thread(target=watch_exit, daemon=True).start()

    def _close_entry(self, entry: _SyncCodeContextEntry) -> None:
        session = entry.session
        entry.session = None
        with entry.req_lock:
            req = entry.active_req
            entry.active_req = None
        if req is not None:
            req["error"] = SandboxException(f"Code context {entry.context.id!r} was closed")
            req["event"].set()
        if session is None:
            return
        try:
            session.end_stdin()
        except Exception:
            pass
        try:
            session.wait_exit(timeout=0.75)
        except Exception:
            try:
                session.signal("SIGKILL")
                session.wait_exit(timeout=1.0)
            except Exception:
                pass

    def _create_or_get(self, context_id: str, language: str, cwd: str) -> _SyncCodeContextEntry:
        while True:
            with self._lock:
                if self._disposed or self._sandbox.is_disposed:
                    raise SandboxException("Sandbox has been killed")
                existing = self._contexts.get(context_id)
                if existing is not None and not existing.removed:
                    return existing
                wait_ev = self._inflight.get(context_id)
                if wait_ev is None:
                    wait_ev = threading.Event()
                    self._inflight[context_id] = wait_ev
                    is_creator = True
                else:
                    is_creator = False
            if not is_creator:
                wait_ev.wait()
                continue

            entry = _SyncCodeContextEntry(Context(id=context_id, language=language, cwd=cwd))
            try:
                if language == "python":
                    self._attach_python_session(entry)
                with self._lock:
                    if self._disposed or self._sandbox.is_disposed or entry.removed:
                        entry.removed = True
                        should_close = True
                    else:
                        self._contexts[context_id] = entry
                        should_close = False
                if should_close:
                    self._close_entry(entry)
                    raise SandboxException(f"Sandbox closed during creation of context {context_id!r}")
                return entry
            finally:
                with self._lock:
                    self._inflight.pop(context_id, None)
                    wait_ev.set()

    def create_context(self, *, cwd: str | None = None, language: str = "python") -> Context:
        lang = normalize_language(language)
        guest_cwd = self._sandbox._resolve_guest_path(cwd) if cwd else self._sandbox.default_cwd
        with self._lock:
            if self._disposed or self._sandbox.is_disposed:
                raise SandboxException("Sandbox has been killed")
            self._ctx_seq += 1
            cid = f"ctx-{self._ctx_seq}"
        return self._create_or_get(cid, lang, guest_cwd).context

    def list_contexts(self) -> list[Context]:
        with self._lock:
            if self._disposed or self._sandbox.is_disposed:
                raise SandboxException("Sandbox has been killed")
            return [e.context for e in self._contexts.values() if not e.removed]

    def _resolve_id(self, context: Context | str) -> str:
        cid = context if isinstance(context, str) else context.id
        if not cid:
            raise InvalidArgumentException("context is required")
        return cid

    def _send_python_req(
        self,
        entry: _SyncCodeContextEntry,
        payload: dict[str, Any],
        *,
        timeout: float | None = 60.0,
        on_stdout: Callable[[OutputMessage], None] | None = None,
        on_stderr: Callable[[OutputMessage], None] | None = None,
        on_result: Callable[[Result], None] | None = None,
        on_error: Callable[[ExecutionError], None] | None = None,
    ) -> dict[str, Any]:
        with entry.exec_lock:
            if self._disposed or self._sandbox.is_disposed or entry.removed:
                raise SandboxException(f"Code context {entry.context.id!r} is closed")
            if entry.session is None:
                self._attach_python_session(entry)
                if self._disposed or self._sandbox.is_disposed or entry.removed:
                    self._close_entry(entry)
                    raise SandboxException(f"Code context {entry.context.id!r} closed during respawn")
            with self._lock:
                self._req_seq += 1
                rid = f"cell-{self._req_seq}"
            ev = threading.Event()
            req_state: dict[str, Any] = {
                "id": rid,
                "event": ev,
                "response": None,
                "error": None,
                "on_stdout": on_stdout,
                "on_stderr": on_stderr,
                "on_result": on_result,
                "on_error": on_error,
            }
            with entry.req_lock:
                entry.active_req = req_state
            try:
                entry.session.write_stdin(json.dumps({"id": rid, **payload}) + "\n")
            except Exception:
                with entry.req_lock:
                    if entry.active_req is req_state:
                        entry.active_req = None
                raise

            if not ev.wait(timeout=timeout if timeout and timeout > 0 else None):
                with entry.req_lock:
                    if entry.active_req is req_state:
                        entry.active_req = None
                try:
                    if entry.session is not None:
                        entry.session.signal("SIGINT")
                except Exception:
                    pass
                raise TimeoutException(f"Code execution timed out after {timeout}s")

            if req_state["error"] is not None:
                raise req_state["error"]
            assert req_state["response"] is not None
            return req_state["response"]

    def restart_context(self, context: Context | str) -> None:
        cid = self._resolve_id(context)
        with self._lock:
            entry = self._contexts.get(cid)
        if entry is None or entry.removed:
            raise NotFoundException(f"Code context not found: {cid}")
        if entry.context.language == "python":
            self._send_python_req(entry, {"op": "reset"}, timeout=10.0)

    def remove_context(self, context: Context | str) -> None:
        cid = self._resolve_id(context)
        with self._lock:
            inflight = self._inflight.get(cid)
        if inflight is not None:
            inflight.wait()
        with self._lock:
            entry = self._contexts.pop(cid, None)
            if entry is None:
                raise NotFoundException(f"Code context not found: {cid}")
            entry.removed = True
            for lang, def_id in list(self._default_ids.items()):
                if def_id == cid:
                    del self._default_ids[lang]
        self._close_entry(entry)

    def run_code(
        self,
        code: str,
        *,
        language: str | None = None,
        context: Context | str | None = None,
        envs: Mapping[str, str] | None = None,
        cwd: str | None = None,
        on_stdout: Callable[[OutputMessage], None] | None = None,
        on_stderr: Callable[[OutputMessage], None] | None = None,
        on_result: Callable[[Result], None] | None = None,
        on_error: Callable[[ExecutionError], None] | None = None,
        timeout: float | None = 60.0,
    ) -> Execution:
        if not isinstance(code, str):
            raise InvalidArgumentException("run_code requires a string code argument")
        if context is not None:
            cid = self._resolve_id(context)
            with self._lock:
                entry = self._contexts.get(cid)
            if entry is None or entry.removed:
                raise NotFoundException(f"Code context not found: {cid}")
        else:
            lang = normalize_language(language or "python")
            with self._lock:
                cid = self._default_ids.setdefault(lang, f"default-{lang}")
            entry = self._create_or_get(cid, lang, self._sandbox.default_cwd)

        if entry.context.language == "python":
            payload: dict[str, Any] = {"op": "eval", "code": code}
            if envs:
                payload["envs"] = dict(envs)
            if cwd:
                payload["cwd"] = self._sandbox._resolve_guest_path(cwd)
            res = self._send_python_req(
                entry,
                payload,
                timeout=timeout,
                on_stdout=on_stdout,
                on_stderr=on_stderr,
                on_result=on_result,
                on_error=on_error,
            )
            err = res.get("error")
            return Execution(
                results=[Result.from_dict(r) for r in res.get("results") or []],
                logs=Logs(stdout=list(res.get("stdout") or []), stderr=list(res.get("stderr") or [])),
                error=(
                    ExecutionError(err.get("name", "Error"), err.get("value", ""), err.get("traceback", ""))
                    if err
                    else None
                ),
                execution_count=res.get("executionCount"),
            )

        argv = (
            ["node", "-e", code]
            if entry.context.language == "javascript"
            else [self._sandbox._guest_shell, "-c", code]
        )
        stdout_lines: list[str] = []
        stderr_lines: list[str] = []

        def _cb_out(chunk: bytes) -> None:
            s = chunk.decode("utf-8", errors="replace")
            stdout_lines.append(s)
            if on_stdout:
                on_stdout(OutputMessage(line=s, timestamp=int(time.time() * 1_000_000), error=False))

        def _cb_err(chunk: bytes) -> None:
            s = chunk.decode("utf-8", errors="replace")
            stderr_lines.append(s)
            if on_stderr:
                on_stderr(OutputMessage(line=s, timestamp=int(time.time() * 1_000_000), error=True))

        out = self._sandbox._exec_raw(
            argv,
            cwd=self._sandbox._resolve_guest_path(cwd) if cwd else entry.context.cwd,
            env=self._sandbox._build_job_env(envs),
            network=self._sandbox._default_network,
            timeout_ms=int(timeout * 1000) if timeout and timeout > 0 else None,
            on_stdout=_cb_out,
            on_stderr=_cb_err,
        )
        if out.timed_out:
            raise TimeoutException(f"Code execution timed out after {timeout}s")
        err_obj = None
        if out.exit_code != 0:
            msg = out.stderr.decode("utf-8", errors="replace").strip() or f"exit code {out.exit_code}"
            err_obj = ExecutionError(
                "JavaScriptError" if entry.context.language == "javascript" else "ShellError",
                msg,
                msg,
            )
            if on_error:
                on_error(err_obj)
        return Execution(results=[], logs=Logs(stdout=stdout_lines, stderr=stderr_lines), error=err_obj)

    def dispose_all(self) -> None:
        with self._lock:
            if self._disposed:
                return
            self._disposed = True
            inflight = list(self._inflight.values())
        for ev in inflight:
            ev.wait(timeout=3.0)
        with self._lock:
            entries = list(self._contexts.values())
            self._contexts.clear()
            self._default_ids.clear()
        for entry in entries:
            entry.removed = True
            self._close_entry(entry)


class Sandbox:
    """Synchronous E2B Sandbox and Code Interpreter backed by a `krun` microVM."""

    kill = _HybridKill()

    def __init__(
        self,
        *,
        sandbox_id: str,
        template_id: str,
        machine_name: str,
        persistent: bool,
        remove_on_kill: bool,
        env_info: dict[str, Any],
        broker: Any,
        wsio: WsIoLeaseServer | None = None,
        temp_dir: str | None = None,
        metadata: Mapping[str, str] | None = None,
        envs: Mapping[str, str] | None = None,
        started_at: datetime | None = None,
        timeout: float | None = DEFAULT_TIMEOUT_SEC,
        host_domain: str = "127.0.0.1",
        default_cwd: str = DEFAULT_USER_CWD,
        default_network: str = "online",
        default_mounts: Sequence[Mapping[str, Any]] = (),
        guest_shell: str = "/bin/sh",
        is_mock: bool = False,
    ) -> None:
        self._sandbox_id = sandbox_id
        self._template_id = template_id
        self._machine_name = machine_name
        self._persistent = persistent
        self._remove_on_kill = remove_on_kill
        self._env_info = env_info
        self._broker: Any = broker
        self._wsio = wsio
        self._temp_dir = temp_dir
        self._metadata = dict(metadata or {})
        self._envs = dict(envs or {})
        self._started_at = started_at or datetime.now(timezone.utc)
        self._end_at = self._started_at + timedelta(seconds=timeout or DEFAULT_TIMEOUT_SEC)
        self._host_domain = host_domain
        self._default_cwd = default_cwd
        self._default_network = default_network
        self._default_mounts = [dict(m) for m in default_mounts]
        self._guest_shell = guest_shell
        self._is_mock = is_mock

        self._lock = threading.Lock()
        self._killed = False
        self._kill_done = threading.Event()
        self._timeout_epoch = 0
        self._timeout_timer: threading.Timer | None = None
        self._proc_seq = 0
        self._processes: dict[int, _TrackedProcess] = {}
        self._watchers: set[WatchHandle] = set()

        self.files = Filesystem(self)
        self.commands = Commands(self)
        self.pty = Pty(self)
        self._code_contexts = _SyncCodeContextManager(self)

        with _REGISTRY_LOCK:
            _ACTIVE_SANDBOXES[self._sandbox_id] = self
        if timeout is not None:
            self._schedule_timeout(timeout)

        self._atexit_cb = self._atexit_cleanup
        atexit.register(self._atexit_cb)

    def _atexit_cleanup(self) -> None:
        try:
            self._kill_self()
        except Exception:
            pass

    @classmethod
    def create(
        cls,
        template: str | None = None,
        *,
        timeout: float = DEFAULT_TIMEOUT_SEC,
        metadata: Mapping[str, str] | None = None,
        envs: Mapping[str, str] | None = None,
        allow_internet_access: bool = True,
        sandbox_id: str | None = None,
        machine_name: str | None = None,
        persistent: bool = False,
        remove_on_kill: bool = True,
        block_private: bool = True,
        egress_allow_domains: Sequence[str] = (),
        egress_deny_domains: Sequence[str] = (),
        ro_blocks: Sequence[str] = (),
        cache_blocks: Sequence[str] = (),
        sci_pack: str | Path | None = None,
        workspace_dir: str | Path | None = None,
        workspace_read_only: bool = False,
        cwd: str | None = None,
        network: str | None = None,
        host_domain: str = "127.0.0.1",
        vcpus: int | None = None,
        vm_memory_mib: int | None = None,
        krun_vm_bin: str | Path | None = None,
        runtime_dir: str | Path | None = None,
        image: str | Path | None = None,
        state_dir: str | Path | None = None,
        _broker: Any = None,
        _guest_shell: str = "/bin/sh",
    ) -> Sandbox:
        if not isinstance(timeout, (int, float)) or timeout <= 0:
            raise InvalidArgumentException(f"timeout must be a positive number of seconds, got {timeout!r}")

        template_id = template or "base"
        sid = sandbox_id or f"sbx-{os.getpid():x}-{secrets.token_hex(5)}"
        mname = machine_name or f"krun-{sid}"
        is_persistent = bool(persistent or machine_name)
        env_info = discover_krun_environment(
            krun_vm_bin=krun_vm_bin,
            runtime_dir=runtime_dir,
            image=image,
            state_dir=state_dir,
        )
        tpl = resolve_template(template_id, env_info["env"])
        if tpl:
            if not image and tpl.get("image"):
                image = tpl["image"]
                env_info = discover_krun_environment(
                    krun_vm_bin=krun_vm_bin,
                    runtime_dir=runtime_dir,
                    image=image,
                    state_dir=state_dir,
                )
            if tpl.get("envs"):
                merged_envs = dict(tpl["envs"])
                if envs:
                    merged_envs.update(envs)
                envs = merged_envs
            if tpl.get("roBlocks"):
                ro_blocks = [*tpl["roBlocks"], *ro_blocks]
            if not sci_pack and tpl.get("sciPack"):
                sci_pack = tpl["sciPack"]
            if vcpus is None and tpl.get("vcpus"):
                vcpus = int(tpl["vcpus"])
            if vm_memory_mib is None and tpl.get("vmMemoryMiB"):
                vm_memory_mib = int(tpl["vmMemoryMiB"])
            if cwd is None and tpl.get("cwd"):
                cwd = str(tpl["cwd"])

        if _broker is not None:
            return cls(
                sandbox_id=sid,
                template_id=template_id,
                machine_name=mname,
                persistent=False,
                remove_on_kill=remove_on_kill,
                env_info=env_info,
                broker=_broker,
                metadata=metadata,
                envs=envs,
                timeout=timeout,
                host_domain=host_domain,
                default_cwd=cwd or DEFAULT_USER_CWD,
                default_network="offline" if not allow_internet_access else (network or "online"),
                guest_shell=_guest_shell,
                is_mock=True,
            )

        resolved_image = env_info["image"]
        kbin = env_info["krun_vm_bin"]
        connect_env = dict(env_info["env"])

        sci_path = str(sci_pack) if sci_pack else connect_env.get("KRUN_SCI_PACK", "").strip() or None
        resolved_sci: str | None = None
        if sci_path:
            p = Path(sci_path).resolve()
            if not p.exists():
                raise InvalidArgumentException(f"sci_pack image not found: {p}")
            resolved_sci = str(p)

        common_args = ["--image", resolved_image] if resolved_image else []
        if allow_internet_access:
            common_args.append("--net")
        if block_private:
            common_args.append("--block-private")
        if egress_allow_domains:
            common_args.extend(["--egress-allow-domains", ",".join(egress_allow_domains)])
        if egress_deny_domains:
            common_args.extend(["--egress-deny-domains", ",".join(egress_deny_domains)])

        all_ro = list(ro_blocks)
        if resolved_sci:
            spec = f"{resolved_sci}:/opt/krun/sci:ext4"
            if spec not in all_ro:
                all_ro.append(spec)
        for spec in all_ro:
            common_args.extend(["--ro-block", spec])
        for spec in cache_blocks:
            common_args.extend(["--cache-block", spec])

        if vcpus and vcpus > 0:
            connect_env["KRUN_VM_SMP"] = str(int(vcpus))
        elif resolved_sci:
            connect_env["KRUN_VM_SMP"] = "4"
        if vm_memory_mib and vm_memory_mib > 0:
            connect_env["KRUN_VM_MEMORY_MIB"] = str(int(vm_memory_mib))
        elif resolved_sci:
            connect_env["KRUN_VM_MEMORY_MIB"] = "2048"

        wsio: WsIoLeaseServer | None = None
        temp_dir: str | None = None
        default_mounts: list[dict[str, Any]] = []
        default_cwd = cwd or DEFAULT_USER_CWD

        canonical = None
        if workspace_dir:
            root = Path(workspace_dir).resolve(strict=True)
            if not root.is_dir():
                raise NotADirectoryError(str(root))
            canonical = str(root)
        created = False
        broker = None
        try:
            if not is_persistent:
                if os.name == "nt" and not connect_env.get("KRUN_VM_STATE_DIR"):
                    temp_dir = make_short_temp_dir("ke2b-")
                    connect_env["KRUN_VM_STATE_DIR"] = temp_dir
                broker = BrokerClient.connect(
                    mname,
                    krun_vm_bin=kbin,
                    auto_start=True,
                    ephemeral=True,
                    inline_workspace_io=bool(workspace_dir),
                    create_args=common_args,
                    env=connect_env,
                )
                if workspace_dir:
                    lease_id = "e2b-ws"
                    broker.mount_workspace(
                        lease_id,
                        DEFAULT_WORKSPACE_MOUNT,
                        fuse_token=secrets.token_hex(32),
                        host_path=canonical,
                        read_only=workspace_read_only,
                    )
                    default_mounts = [
                        {"leaseId": lease_id, "guestPath": DEFAULT_WORKSPACE_MOUNT, "readOnly": workspace_read_only}
                    ]
                    if not cwd:
                        default_cwd = DEFAULT_WORKSPACE_MOUNT
            else:
                if workspace_dir:
                    temp_dir = make_short_temp_dir("ke2b-")
                    wsio = WsIoLeaseServer.start(Path(temp_dir) / "w.sock", krun_vm_bin=kbin, env=connect_env)
                create_cmd = [kbin, "machine", "create", "--name", mname, *common_args]
                if wsio is not None:
                    create_cmd.extend(["--host-tools-endpoint", str(wsio.endpoint)])
                proc = subprocess.run(create_cmd, env=connect_env, capture_output=True, text=True)
                if proc.returncode != 0:
                    raise SandboxException(f"Failed to create microVM {mname!r}: {proc.stderr.strip()}")
                created = True
                broker = BrokerClient.connect(mname, krun_vm_bin=kbin, auto_start=True, env=connect_env)
                if workspace_dir and wsio is not None:
                    token = secrets.token_hex(32)
                    wsio.add_lease(token, canonical, read_only=workspace_read_only)
                    lease_id = "e2b-ws"
                    broker.mount_workspace(
                        lease_id,
                        DEFAULT_WORKSPACE_MOUNT,
                        fuse_token=token,
                        read_only=workspace_read_only,
                    )
                    default_mounts = [
                        {"leaseId": lease_id, "guestPath": DEFAULT_WORKSPACE_MOUNT, "readOnly": workspace_read_only}
                    ]
                    if not cwd:
                        default_cwd = DEFAULT_WORKSPACE_MOUNT

            ready_tools = broker.ready_info.get("guestTools") or {}
            shell = ready_tools.get("shell")
            guest_shell = shell if isinstance(shell, str) and shell.startswith("/") else "/bin/sh"

            try:
                broker.exec(
                    ["/bin/sh", "-c", "mkdir -p /home/user && chown 2000:2000 /home/user && chmod 0755 /home/user"],
                    uid=0,
                    gid=0,
                    network="offline",
                    timeout_ms=5000,
                )
            except Exception:
                pass

            started_at = datetime.now(timezone.utc)
            default_network = (network or "online") if allow_internet_access else "offline"
            if is_persistent:
                write_persistent_record(
                    connect_env,
                    {
                        "sandboxId": sid,
                        "machineName": mname,
                        "templateId": template_id,
                        "metadata": dict(metadata or {}),
                        "envs": dict(envs or {}),
                        "startedAt": started_at.isoformat(),
                        "endAt": (started_at + timedelta(seconds=timeout)).isoformat(),
                        "defaultCwd": default_cwd,
                        "defaultNetwork": default_network,
                        "hostDomain": host_domain,
                    },
                )

            return cls(
                sandbox_id=sid,
                template_id=template_id,
                machine_name=mname,
                persistent=is_persistent,
                remove_on_kill=remove_on_kill,
                env_info={**env_info, "env": connect_env},
                broker=broker,
                wsio=wsio,
                temp_dir=temp_dir,
                metadata=metadata,
                envs=envs,
                started_at=started_at,
                timeout=timeout,
                host_domain=host_domain,
                default_cwd=default_cwd,
                default_network=default_network,
                default_mounts=default_mounts,
                guest_shell=guest_shell,
            )
        except BaseException:
            if broker is not None:
                with suppress(Exception):
                    broker.shutdown(fast=True)
            if created:
                delete_cmd = [kbin, "machine", "delete", "--name", mname, "--force"]
                with suppress(Exception):
                    subprocess.run(delete_cmd, env=connect_env, capture_output=True)
            if wsio is not None:
                with suppress(Exception):
                    wsio.close()
            if temp_dir:
                shutil.rmtree(temp_dir, ignore_errors=True)
            raise

    @classmethod
    def connect(
        cls,
        sandbox_id: str,
        *,
        timeout: float | None = None,
        auto_start: bool = True,
        krun_vm_bin: str | Path | None = None,
        runtime_dir: str | Path | None = None,
        state_dir: str | Path | None = None,
    ) -> Sandbox:
        if not isinstance(sandbox_id, str) or not sandbox_id:
            raise InvalidArgumentException("sandbox_id must be a non-empty string")
        with _REGISTRY_LOCK:
            live = _ACTIVE_SANDBOXES.get(sandbox_id)
        if live is not None and not live.is_disposed:
            if timeout is not None:
                live.set_timeout(timeout)
            return live

        env_info = discover_krun_environment(
            krun_vm_bin=krun_vm_bin, runtime_dir=runtime_dir, state_dir=state_dir
        )
        rec = read_persistent_record(env_info["env"], sandbox_id)
        if rec is None:
            raise NotFoundException(f"Sandbox not found: {sandbox_id}")
        st = subprocess.run(
            [env_info["krun_vm_bin"], "machine", "status", "--name", rec["machineName"], "--json"],
            env=env_info["env"],
            capture_output=True,
            text=True,
        )
        if st.returncode != 0:
            delete_persistent_record(env_info["env"], sandbox_id)
            raise NotFoundException(f"Sandbox not found: {sandbox_id}")
        status = json.loads(st.stdout)
        if status.get("state") != "running" and not auto_start:
            raise NotFoundException(f"Sandbox {sandbox_id} is not running")

        broker = BrokerClient.connect(
            rec["machineName"],
            krun_vm_bin=env_info["krun_vm_bin"],
            auto_start=True,
            env=env_info["env"],
        )
        ready_tools = broker.ready_info.get("guestTools") or {}
        shell = ready_tools.get("shell")
        guest_shell = shell if isinstance(shell, str) and shell.startswith("/") else "/bin/sh"
        rem = (
            timeout
            if timeout is not None
            else max(1.0, (datetime.fromisoformat(rec["endAt"]) - datetime.now(timezone.utc)).total_seconds())
        )
        return cls(
            sandbox_id=rec["sandboxId"],
            template_id=rec.get("templateId", "base"),
            machine_name=rec["machineName"],
            persistent=True,
            remove_on_kill=True,
            env_info=env_info,
            broker=broker,
            metadata=rec.get("metadata", {}),
            envs=rec.get("envs", {}),
            started_at=datetime.fromisoformat(rec["startedAt"]),
            timeout=rem,
            host_domain=rec.get("hostDomain", "127.0.0.1"),
            default_cwd=rec.get("defaultCwd", DEFAULT_USER_CWD),
            default_network=rec.get("defaultNetwork", "online"),
            guest_shell=guest_shell,
        )

    @classmethod
    def list(
        cls,
        *,
        query: SandboxQuery | Mapping[str, Any] | None = None,
        limit: int = 100,
        state_dir: str | Path | None = None,
    ) -> SandboxPaginator:
        items: list[SandboxInfo] = []
        seen: set[str] = set()
        with _REGISTRY_LOCK:
            live_list = list(_ACTIVE_SANDBOXES.values())
        for sbx in live_list:
            if sbx.is_disposed:
                continue
            seen.add(sbx.sandbox_id)
            info = sbx._sync_info()
            if _matches_query(info.metadata, query):
                items.append(info)

        env_info = discover_krun_environment(state_dir=state_dir)
        for rec in list_persistent_records(env_info["env"]):
            if rec.get("sandboxId") in seen:
                continue
            if _matches_query(rec.get("metadata", {}), query):
                items.append(
                    SandboxInfo(
                        sandbox_id=rec["sandboxId"],
                        template_id=rec.get("templateId", "base"),
                        name=rec.get("machineName"),
                        metadata=dict(rec.get("metadata", {})),
                        started_at=datetime.fromisoformat(rec["startedAt"]),
                        end_at=datetime.fromisoformat(rec["endAt"]),
                    )
                )
        return SandboxPaginator(items, limit=limit)

    @classmethod
    def _kill_by_id(
        cls,
        sandbox_id: str,
        *,
        krun_vm_bin: str | Path | None = None,
        state_dir: str | Path | None = None,
    ) -> bool:
        with _REGISTRY_LOCK:
            live = _ACTIVE_SANDBOXES.get(sandbox_id)
        if live is not None:
            return live._kill_self()
        env_info = discover_krun_environment(krun_vm_bin=krun_vm_bin, state_dir=state_dir)
        rec = read_persistent_record(env_info["env"], sandbox_id)
        if rec is None:
            return False
        delete_persistent_record(env_info["env"], sandbox_id)
        subprocess.run(
            [env_info["krun_vm_bin"], "machine", "stop", "--name", rec["machineName"]],
            env=env_info["env"],
            capture_output=True,
        )
        subprocess.run(
            [env_info["krun_vm_bin"], "machine", "delete", "--name", rec["machineName"], "--force"],
            env=env_info["env"],
            capture_output=True,
        )
        return True

    def __enter__(self) -> Sandbox:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self._kill_self()

    @property
    def sandbox_id(self) -> str:
        return self._sandbox_id

    @property
    def default_cwd(self) -> str:
        return self._default_cwd

    @property
    def is_disposed(self) -> bool:
        return self._killed

    @property
    def _active_process_count(self) -> int:
        with self._lock:
            return len(self._processes)

    @property
    def _active_code_session_count(self) -> int:
        return self._code_contexts.active_session_count

    def _assert_alive(self) -> None:
        if self._killed or self._broker is None or getattr(self._broker, "is_closed", False):
            raise SandboxException(f"Sandbox {self._sandbox_id!r} is not running")

    def _require_broker(self) -> Any:
        self._assert_alive()
        return self._broker

    def _resolve_guest_path(self, raw_path: str) -> str:
        return validate_guest_path(raw_path, self._default_cwd)

    def _build_job_env(self, extra: Mapping[str, str] | None = None) -> dict[str, str]:
        merged = {"HOME": self._default_cwd, **self._envs}
        if extra:
            for k, v in extra.items():
                if v is not None:
                    merged[str(k)] = str(v)
        return merged

    def _exec_raw(self, argv: Sequence[str], **kwargs: Any) -> Any:
        broker = self._require_broker()
        if "mounts" not in kwargs and self._default_mounts:
            kwargs["mounts"] = self._default_mounts
        return broker.exec(argv, **kwargs)

    def _can_use_inotify(self) -> bool:
        return (not self._is_mock) and self._broker is not None and hasattr(self._broker, "session_open")

    def _register_watcher(self, handle: WatchHandle) -> None:
        with self._lock:
            self._watchers.add(handle)

    def _unregister_watcher(self, handle: WatchHandle) -> None:
        with self._lock:
            self._watchers.discard(handle)

    def _spawn_tracked_session(
        self,
        *,
        argv: Sequence[str],
        cmd: str,
        cwd: str,
        env: dict[str, str],
        uid: int,
        gid: int,
        pty: bool,
        cols: int | None = None,
        rows: int | None = None,
        tag: str | None = None,
        network: str = "online",
        timeout: float | None = None,
    ) -> _TrackedProcess:
        broker = self._require_broker()
        with self._lock:
            self._proc_seq += 1
            pid = self._proc_seq
        sid = f"e2b-{'pty' if pty else 'cmd'}-{pid}"
        if timeout is not None and timeout < 0:
            raise ValueError("timeout must be non-negative")
        deadline = time.monotonic() + (timeout or 0)
        session = broker.session_open(
            sid,
            argv,
            pty=pty,
            cols=cols,
            rows=rows,
            cwd=cwd,
            env=env,
            uid=uid,
            gid=gid,
            network=network,
            mounts=self._default_mounts or None,
            timeout_ms=max(1, int(timeout * 1000)) if timeout else 0,
            collect_output=True,
        )
        rec = _TrackedProcess(
            pid=pid,
            session_id=sid,
            session=session,
            cmd=cmd,
            cwd=cwd,
            envs=env,
            tag=tag,
            pty=pty,
        )
        session.on_stdout(lambda b: setattr(rec, "stdout_buf", rec.stdout_buf + b.decode("utf-8", errors="replace")))
        session.on_stderr(lambda b: setattr(rec, "stderr_buf", rec.stderr_buf + b.decode("utf-8", errors="replace")))

        if timeout is not None and timeout > 0:
            def on_timeout() -> None:
                if not rec.exited:
                    rec.error = f"Process timed out after {timeout}s"
                    try:
                        session.signal("SIGKILL")
                    except Exception:
                        pass

            rec.timeout_timer = threading.Timer(max(0, deadline - time.monotonic()), on_timeout)
            rec.timeout_timer.daemon = True
            rec.timeout_timer.start()

        with self._lock:
            self._processes[pid] = rec

        def waiter() -> None:
            try:
                out = session.wait_exit()
                rec.exit_code = out.exit_code
                rec.stdout_buf = out.stdout.decode("utf-8", errors="replace")
                rec.stderr_buf = out.stderr.decode("utf-8", errors="replace")
                rec.result = CommandResult(
                    stdout=rec.stdout_buf,
                    stderr=rec.stderr_buf,
                    exit_code=out.exit_code,
                    error=rec.error or (rec.stderr_buf.strip() if out.exit_code != 0 else None),
                )
            except BaseException as exc:
                rec.exc = exc
                rec.error = str(exc)
            finally:
                rec.exited = True
                if rec.timeout_timer is not None:
                    rec.timeout_timer.cancel()
                with self._lock:
                    self._processes.pop(pid, None)
                rec.done.set()

        threading.Thread(target=waiter, daemon=True).start()
        return rec

    def _get_process(self, pid: int) -> _TrackedProcess:
        with self._lock:
            rec = self._processes.get(int(pid))
        if rec is None or rec.exited:
            raise NotFoundException(f"Process not found: {pid}")
        return rec

    def _list_processes(self) -> list[ProcessInfo]:
        with self._lock:
            recs = [r for r in self._processes.values() if not r.exited]
        return [
            ProcessInfo(pid=r.pid, tag=r.tag, cmd=r.cmd, args=[], envs=r.envs, cwd=r.cwd)
            for r in recs
        ]

    def _kill_process(self, pid: int) -> bool:
        with self._lock:
            rec = self._processes.get(int(pid))
        if rec is None or rec.exited:
            return False
        try:
            rec.session.signal("SIGKILL")
        except Exception:
            pass
        rec.done.wait(timeout=2.0)
        return True

    def _schedule_timeout(self, timeout_sec: float) -> None:
        with self._lock:
            self._timeout_epoch += 1
            epoch = self._timeout_epoch
            if self._timeout_timer is not None:
                self._timeout_timer.cancel()
                self._timeout_timer = None
            self._end_at = datetime.now(timezone.utc) + timedelta(seconds=timeout_sec)

            def fire() -> None:
                with self._lock:
                    if self._timeout_epoch != epoch or self._killed:
                        return
                self._kill_self()

            timer = threading.Timer(timeout_sec, fire)
            timer.daemon = True
            timer.start()
            self._timeout_timer = timer

    def set_timeout(self, timeout: float) -> None:
        self._assert_alive()
        if not isinstance(timeout, (int, float)) or timeout <= 0:
            raise InvalidArgumentException(f"timeout must be a positive number of seconds, got {timeout!r}")
        self._schedule_timeout(timeout)
        if self._persistent:
            rec = read_persistent_record(self._env_info["env"], self._sandbox_id)
            if rec is not None:
                rec["endAt"] = self._end_at.isoformat()
                write_persistent_record(self._env_info["env"], rec)

    def get_host(self, port: int) -> str:
        self._assert_alive()
        if not isinstance(port, int) or isinstance(port, bool) or port < 1 or port > 65535:
            raise InvalidArgumentException(f"Invalid port number: {port!r}")
        return f"{self._host_domain}:{port}"

    def _sync_info(self) -> SandboxInfo:
        return SandboxInfo(
            sandbox_id=self._sandbox_id,
            template_id=self._template_id,
            name=self._machine_name,
            metadata=dict(self._metadata),
            started_at=self._started_at,
            end_at=self._end_at,
        )

    def get_info(self) -> SandboxInfo:
        self._assert_alive()
        return self._sync_info()

    def get_metrics(self) -> list[SandboxMetric]:
        """Collect live CPU, memory, and disk utilization metrics from inside the microVM."""
        self._assert_alive()
        res = self._exec_raw(
            ["python3", "-c", GUEST_METRICS_PY, self._default_cwd],
            network="offline",
            timeout_ms=10_000,
        )
        if res.exit_code != 0:
            raise SandboxException(
                f"Failed to read sandbox metrics: {res.stderr.decode(errors='replace').strip() or f'exit {res.exit_code}'}"
            )
        return [SandboxMetric.from_dict(json.loads(res.stdout.decode("utf-8")))]

    def is_running(self) -> bool:
        if self._killed or self._broker is None or getattr(self._broker, "is_closed", False):
            return False
        try:
            self._broker.health()
            return not self._killed
        except Exception:
            return False

    # ── Code Interpreter API ──

    def run_code(
        self,
        code: str,
        *,
        language: str | None = None,
        context: Context | str | None = None,
        envs: Mapping[str, str] | None = None,
        cwd: str | None = None,
        on_stdout: Callable[[OutputMessage], None] | None = None,
        on_stderr: Callable[[OutputMessage], None] | None = None,
        on_result: Callable[[Result], None] | None = None,
        on_error: Callable[[ExecutionError], None] | None = None,
        timeout: float | None = 60.0,
    ) -> Execution:
        return self._code_contexts.run_code(
            code,
            language=language,
            context=context,
            envs=envs,
            cwd=cwd,
            on_stdout=on_stdout,
            on_stderr=on_stderr,
            on_result=on_result,
            on_error=on_error,
            timeout=timeout,
        )

    def create_code_context(self, cwd: str | None = None, language: str = "python") -> Context:
        return self._code_contexts.create_context(cwd=cwd, language=language)

    def list_code_contexts(self) -> list[Context]:
        return self._code_contexts.list_contexts()

    def restart_code_context(self, context: Context | str) -> None:
        self._code_contexts.restart_context(context)

    def remove_code_context(self, context: Context | str) -> None:
        self._code_contexts.remove_context(context)

    def _kill_self(self) -> bool:
        with self._lock:
            if self._killed:
                already_killed = True
            else:
                self._killed = True
                self._timeout_epoch += 1
                if self._timeout_timer is not None:
                    self._timeout_timer.cancel()
                    self._timeout_timer = None
                already_killed = False
        if already_killed:
            self._kill_done.wait(timeout=5.0)
            return False

        with _REGISTRY_LOCK:
            _ACTIVE_SANDBOXES.pop(self._sandbox_id, None)

        try:
            with self._lock:
                watchers = list(self._watchers)
                self._watchers.clear()
            for w in watchers:
                try:
                    w.stop()
                except Exception:
                    pass

            self._code_contexts.dispose_all()

            with self._lock:
                procs = list(self._processes.values())
            for r in procs:
                if r.timeout_timer is not None:
                    r.timeout_timer.cancel()
                try:
                    r.session.signal("SIGKILL")
                except Exception:
                    pass
                r.done.wait(timeout=1.0)
            with self._lock:
                self._processes.clear()

            broker = self._broker
            wsio = self._wsio
            self._broker = None
            self._wsio = None

            if broker is not None:
                try:
                    broker.shutdown(fast=not self._persistent)
                except TypeError:
                    broker.shutdown()
                except Exception:
                    pass
            if wsio is not None:
                try:
                    wsio.close()
                except Exception:
                    pass

            if self._persistent and self._remove_on_kill:
                delete_persistent_record(self._env_info["env"], self._sandbox_id)
                subprocess.run(
                    [self._env_info["krun_vm_bin"], "machine", "stop", "--name", self._machine_name],
                    env=self._env_info["env"],
                    capture_output=True,
                )
                subprocess.run(
                    [
                        self._env_info["krun_vm_bin"],
                        "machine",
                        "delete",
                        "--name",
                        self._machine_name,
                        "--force",
                    ],
                    env=self._env_info["env"],
                    capture_output=True,
                )

            if self._temp_dir:
                shutil.rmtree(self._temp_dir, ignore_errors=True)
                self._temp_dir = None

            try:
                atexit.unregister(self._atexit_cb)
            except Exception:
                pass
        finally:
            self._kill_done.set()
        return True
