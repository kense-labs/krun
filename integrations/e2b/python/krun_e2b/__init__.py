"""E2B Sandbox and Code Interpreter compatible Python SDK backed by `krun` microVMs."""

from .async_sandbox import AsyncCommandHandle, AsyncSandbox, AsyncSandboxPaginator
from .errors import (
    CommandExitException,
    InvalidArgumentException,
    NotFoundException,
    SandboxException,
    TimeoutException,
)
from .interpreter import discover_krun_environment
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
    SandboxQuery,
    WriteInfo,
)
from .sandbox import CommandHandle, Sandbox, SandboxPaginator, WatchHandle

# Alias matching `e2b_code_interpreter.CodeInterpreter`
CodeInterpreter = Sandbox

__all__ = [
    "AsyncCommandHandle",
    "AsyncSandbox",
    "AsyncSandboxPaginator",
    "CodeInterpreter",
    "CommandExitException",
    "CommandHandle",
    "CommandResult",
    "Context",
    "EntryInfo",
    "Execution",
    "ExecutionError",
    "FileType",
    "FilesystemEvent",
    "FilesystemEventType",
    "InvalidArgumentException",
    "Logs",
    "NotFoundException",
    "OutputMessage",
    "ProcessInfo",
    "PtySize",
    "Result",
    "Sandbox",
    "SandboxException",
    "SandboxInfo",
    "SandboxPaginator",
    "SandboxQuery",
    "TimeoutException",
    "WatchHandle",
    "WriteInfo",
    "discover_krun_environment",
]
