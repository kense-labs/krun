"""E2B Sandbox and Code Interpreter data models (Python)."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any


class FileType(str, Enum):
    FILE = "file"
    DIR = "dir"


class FilesystemEventType(str, Enum):
    CREATE = "create"
    WRITE = "write"
    REMOVE = "remove"
    RENAME = "rename"
    CHMOD = "chmod"


@dataclass
class FilesystemEvent:
    type: FilesystemEventType
    name: str


@dataclass
class EntryInfo:
    name: str
    type: FileType | None
    path: str
    size: int = 0
    mode: int = 0
    permissions: str = ""
    owner: str = ""
    group: str = ""
    modified_time: datetime | None = None
    symlink_target: str | None = None

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> EntryInfo:
        raw_t = d.get("type")
        ftype = FileType.DIR if raw_t == "dir" else FileType.FILE if raw_t == "file" else None
        raw_m = d.get("modifiedTime")
        mtime = datetime.fromisoformat(raw_m) if isinstance(raw_m, str) else None
        return cls(
            name=str(d.get("name", "")),
            type=ftype,
            path=str(d.get("path", "")),
            size=int(d.get("size", 0)),
            mode=int(d.get("mode", 0)),
            permissions=str(d.get("permissions", "")),
            owner=str(d.get("owner", "")),
            group=str(d.get("group", "")),
            modified_time=mtime,
            symlink_target=d.get("symlinkTarget"),
        )


@dataclass
class WriteInfo:
    name: str
    type: FileType | None
    path: str


@dataclass
class SandboxInfo:
    sandbox_id: str
    template_id: str
    name: str | None
    metadata: dict[str, str]
    started_at: datetime
    end_at: datetime


@dataclass
class SandboxQuery:
    metadata: dict[str, str] | None = None


@dataclass
class SandboxMetric:
    timestamp: datetime
    cpu_count: int
    cpu_used_pct: float
    mem_used: int
    mem_total: int
    disk_used: int
    disk_total: int

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> SandboxMetric:
        raw_ts = d.get("timestamp")
        ts = datetime.fromisoformat(raw_ts) if isinstance(raw_ts, str) else datetime.now()
        return cls(
            timestamp=ts,
            cpu_count=int(d.get("cpuCount", d.get("cpu_count", 1))),
            cpu_used_pct=float(d.get("cpuUsedPct", d.get("cpu_used_pct", 0.0))),
            mem_used=int(d.get("memUsed", d.get("mem_used", 0))),
            mem_total=int(d.get("memTotal", d.get("mem_total", 0))),
            disk_used=int(d.get("diskUsed", d.get("disk_used", 0))),
            disk_total=int(d.get("diskTotal", d.get("disk_total", 0))),
        )


@dataclass
class PtySize:
    cols: int = 80
    rows: int = 24


@dataclass
class CommandResult:
    stdout: str = ""
    stderr: str = ""
    exit_code: int = 0
    error: str | None = None


@dataclass
class ProcessInfo:
    pid: int
    tag: str | None = None
    cmd: str = ""
    args: list[str] = field(default_factory=list)
    envs: dict[str, str] = field(default_factory=dict)
    cwd: str | None = None


@dataclass
class OutputMessage:
    line: str
    timestamp: int
    error: bool = False


@dataclass
class Logs:
    stdout: list[str] = field(default_factory=list)
    stderr: list[str] = field(default_factory=list)

    def to_json(self) -> dict[str, list[str]]:
        return {"stdout": list(self.stdout), "stderr": list(self.stderr)}


@dataclass
class ExecutionError:
    name: str
    value: str
    traceback: str = ""

    def to_json(self) -> dict[str, str]:
        return {"name": self.name, "value": self.value, "traceback": self.traceback}


@dataclass
class Result:
    text: str | None = None
    html: str | None = None
    markdown: str | None = None
    svg: str | None = None
    png: str | None = None
    jpeg: str | None = None
    pdf: str | None = None
    latex: str | None = None
    json: Any = None
    javascript: str | None = None
    data: Any = None
    chart: Any = None
    is_main_result: bool = False
    extra: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> Result:
        return cls(
            text=d.get("text"),
            html=d.get("html"),
            markdown=d.get("markdown"),
            svg=d.get("svg"),
            png=d.get("png"),
            jpeg=d.get("jpeg"),
            pdf=d.get("pdf"),
            latex=d.get("latex"),
            json=d.get("json"),
            javascript=d.get("javascript"),
            data=d.get("data"),
            chart=d.get("chart"),
            is_main_result=bool(d.get("isMainResult", d.get("is_main_result", False))),
            extra=dict(d.get("extra", {})),
        )

    def formats(self) -> list[str]:
        keys = (
            "text",
            "html",
            "markdown",
            "svg",
            "png",
            "jpeg",
            "pdf",
            "latex",
            "json",
            "javascript",
            "data",
            "chart",
        )
        return [k for k in keys if getattr(self, k) is not None]


@dataclass
class Execution:
    results: list[Result] = field(default_factory=list)
    logs: Logs = field(default_factory=Logs)
    error: ExecutionError | None = None
    execution_count: int | None = None

    @property
    def text(self) -> str | None:
        for r in self.results:
            if r.is_main_result and r.text is not None:
                return r.text
        return None


@dataclass
class Context:
    id: str
    language: str = "python"
    cwd: str = "/home/user"
