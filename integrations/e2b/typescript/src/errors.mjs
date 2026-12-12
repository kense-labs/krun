/**
 * E2B-compatible error hierarchy for `@kense-labs/e2b`.
 */

export class SandboxError extends Error {
  constructor(message, options) {
    super(message, options);
    this.name = "SandboxError";
  }
}

export class TimeoutError extends SandboxError {
  constructor(message = "Sandbox operation timed out", options) {
    super(message, options);
    this.name = "TimeoutError";
  }
}

export class NotFoundError extends SandboxError {
  constructor(message = "Resource not found", options) {
    super(message, options);
    this.name = "NotFoundError";
  }
}

export class InvalidArgumentError extends SandboxError {
  constructor(message = "Invalid argument", options) {
    super(message, options);
    this.name = "InvalidArgumentError";
  }
}

export class CommandExitError extends SandboxError {
  constructor({ stdout = "", stderr = "", exitCode = 1, error = "" } = {}) {
    const detail = error || stderr.trim() || `exit status ${exitCode}`;
    super(`Command exited with status ${exitCode}: ${detail}`);
    this.name = "CommandExitError";
    this.stdout = stdout;
    this.stderr = stderr;
    this.exitCode = exitCode;
    this.error = error || stderr.trim() || undefined;
  }
}
