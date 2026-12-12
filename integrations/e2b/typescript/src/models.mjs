/**
 * E2B Sandbox and Code Interpreter data models.
 */

export const FileType = Object.freeze({
  FILE: "file",
  DIR: "dir",
});

export const FilesystemEventType = Object.freeze({
  CREATE: "create",
  WRITE: "write",
  REMOVE: "remove",
  RENAME: "rename",
  CHMOD: "chmod",
});

export class EntryInfo {
  constructor({
    name,
    type,
    path,
    size = 0,
    mode = 0,
    permissions = "",
    owner = "",
    group = "",
    modifiedTime = undefined,
    symlinkTarget = undefined,
  }) {
    this.name = name;
    this.type = type;
    this.path = path;
    this.size = Number(size);
    this.mode = Number(mode);
    this.permissions = String(permissions);
    this.owner = String(owner);
    this.group = String(group);
    this.modifiedTime =
      modifiedTime instanceof Date
        ? modifiedTime
        : modifiedTime !== undefined && modifiedTime !== null
          ? new Date(modifiedTime)
          : undefined;
    this.symlinkTarget = symlinkTarget ?? undefined;
  }
}

export class WriteInfo {
  constructor({ name, type = FileType.FILE, path }) {
    this.name = name;
    this.type = type;
    this.path = path;
  }
}

export class SandboxInfo {
  constructor({ sandboxId, templateId = "base", name = undefined, metadata = {}, startedAt, endAt }) {
    this.sandboxId = sandboxId;
    this.templateId = templateId;
    this.name = name;
    this.metadata = { ...metadata };
    this.startedAt = startedAt instanceof Date ? startedAt : new Date(startedAt);
    this.endAt = endAt instanceof Date ? endAt : new Date(endAt);
  }
}

export class SandboxMetric {
  constructor({
    timestamp,
    cpuCount = 1,
    cpuUsedPct = 0,
    memUsed = 0,
    memTotal = 0,
    diskUsed = 0,
    diskTotal = 0,
  }) {
    this.timestamp = timestamp instanceof Date ? timestamp : new Date(timestamp);
    this.cpuCount = Number(cpuCount);
    this.cpuUsedPct = Number(cpuUsedPct);
    this.memUsed = Number(memUsed);
    this.memTotal = Number(memTotal);
    this.diskUsed = Number(diskUsed);
    this.diskTotal = Number(diskTotal);
  }

  toJSON() {
    return {
      timestamp: this.timestamp.toISOString(),
      cpuCount: this.cpuCount,
      cpuUsedPct: this.cpuUsedPct,
      memUsed: this.memUsed,
      memTotal: this.memTotal,
      diskUsed: this.diskUsed,
      diskTotal: this.diskTotal,
    };
  }
}

export class CommandResult {
  constructor({ stdout = "", stderr = "", exitCode = 0, error = undefined } = {}) {
    this.stdout = stdout;
    this.stderr = stderr;
    this.exitCode = Number(exitCode);
    this.error = error;
  }
}

export class ProcessInfo {
  constructor({ pid, tag = undefined, cmd, args = [], envs = {}, cwd = undefined }) {
    this.pid = Number(pid);
    this.tag = tag;
    this.cmd = cmd;
    this.args = [...args];
    this.envs = { ...envs };
    this.cwd = cwd;
  }
}

export class Logs {
  constructor({ stdout = [], stderr = [] } = {}) {
    this.stdout = [...stdout];
    this.stderr = [...stderr];
  }

  toJSON() {
    return { stdout: [...this.stdout], stderr: [...this.stderr] };
  }
}

export class ExecutionError {
  constructor(name, value, traceback = "") {
    this.name = String(name);
    this.value = String(value);
    this.traceback = String(traceback);
  }

  toJSON() {
    return { name: this.name, value: this.value, traceback: this.traceback };
  }
}

export class Result {
  constructor(data = {}, isMainResult = false) {
    this.text = data.text ?? undefined;
    this.html = data.html ?? undefined;
    this.markdown = data.markdown ?? undefined;
    this.svg = data.svg ?? undefined;
    this.png = data.png ?? undefined;
    this.jpeg = data.jpeg ?? undefined;
    this.pdf = data.pdf ?? undefined;
    this.latex = data.latex ?? undefined;
    this.json = data.json ?? undefined;
    this.javascript = data.javascript ?? undefined;
    this.data = data.data ?? undefined;
    this.chart = data.chart ?? undefined;
    this.isMainResult = Boolean(isMainResult ?? data.isMainResult ?? data.is_main_result);
    this.extra = data.extra ?? {};
  }

  formats() {
    const keys = [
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
    ];
    return keys.filter((k) => this[k] !== undefined);
  }

  toJSON() {
    const out = { isMainResult: this.isMainResult };
    for (const k of this.formats()) out[k] = this[k];
    if (this.extra && Object.keys(this.extra).length > 0) out.extra = this.extra;
    return out;
  }
}

export class Execution {
  constructor({ results = [], logs = new Logs(), error = undefined, executionCount = undefined } = {}) {
    this.results = results.map((r) => (r instanceof Result ? r : new Result(r, r.isMainResult)));
    this.logs = logs instanceof Logs ? logs : new Logs(logs);
    this.error =
      error === undefined || error === null
        ? undefined
        : error instanceof ExecutionError
          ? error
          : new ExecutionError(error.name, error.value, error.traceback);
    this.executionCount = executionCount;
  }

  get text() {
    for (const r of this.results) {
      if (r.isMainResult && r.text !== undefined) return r.text;
    }
    return undefined;
  }

  toJSON() {
    return {
      results: this.results.map((r) => r.toJSON()),
      logs: this.logs.toJSON(),
      error: this.error ? this.error.toJSON() : undefined,
      executionCount: this.executionCount,
    };
  }
}

export class Context {
  constructor({ id, language = "python", cwd = "/home/user" }) {
    this.id = String(id);
    this.language = String(language);
    this.cwd = String(cwd);
  }
}
