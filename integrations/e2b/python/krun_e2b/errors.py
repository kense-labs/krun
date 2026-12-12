"""E2B-compatible exception hierarchy for `krun_e2b`."""

from __future__ import annotations


class SandboxException(Exception):
    """Base exception for E2B sandbox errors."""


class TimeoutException(SandboxException):
    """Raised when a sandbox command, code execution, or operation times out."""


class NotFoundException(SandboxException):
    """Raised when a sandbox, file, process, or code context is not found."""


class InvalidArgumentException(SandboxException):
    """Raised when an invalid path, port, language, or option is supplied."""


class CommandExitException(SandboxException):
    """Raised when a sandbox command exits with a non-zero exit code."""

    def __init__(
        self,
        *,
        stdout: str = "",
        stderr: str = "",
        exit_code: int = 1,
        error: str | None = None,
    ) -> None:
        detail = error or stderr.strip() or f"exit status {exit_code}"
        super().__init__(f"Command exited with status {exit_code}: {detail}")
        self.stdout = stdout
        self.stderr = stderr
        self.exit_code = int(exit_code)
        self.error = error or stderr.strip() or None
