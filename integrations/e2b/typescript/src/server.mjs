import { randomBytes, timingSafeEqual } from "node:crypto";
import { createServer } from "node:http";

import {
  CommandExitError,
  InvalidArgumentError,
  NotFoundError,
  SandboxError,
  TimeoutError,
} from "./errors.mjs";
import { listTemplates, Sandbox } from "./sandbox.mjs";

const DEFAULT_HOST = "127.0.0.1";
const DEFAULT_MAX_SANDBOXES = 8;
const DEFAULT_MAX_JSON_BYTES = 1 * 1024 * 1024;
const DEFAULT_MAX_UPLOAD_BYTES = 64 * 1024 * 1024;
const ENVD_VERSION = "0.2.0-krun";

function safeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const ab = Buffer.from(a, "utf8");
  const bb = Buffer.from(b, "utf8");
  if (ab.length !== bb.length || ab.length === 0) return false;
  return timingSafeEqual(ab, bb);
}

function safeDecodeSegment(seg) {
  try {
    return decodeURIComponent(seg);
  } catch {
    throw new InvalidArgumentError("Malformed URL path segment");
  }
}

function sendJson(res, status, payload) {
  if (res.writableEnded) return;
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "content-length": Buffer.byteLength(body),
    "cache-control": "no-store",
  });
  res.end(body);
}

function sendEmpty(res, status) {
  if (res.writableEnded) return;
  res.writeHead(status, { "cache-control": "no-store" });
  res.end();
}

async function readBodyBuffer(req, maxBytes) {
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.length;
    if (total > maxBytes) {
      const err = new Error(`Request body exceeds ${maxBytes} bytes`);
      err.statusCode = 413;
      throw err;
    }
    chunks.push(buf);
  }
  return Buffer.concat(chunks);
}

async function readJsonBody(req, maxBytes = DEFAULT_MAX_JSON_BYTES) {
  const buf = await readBodyBuffer(req, maxBytes);
  if (buf.length === 0) return {};
  try {
    const parsed = JSON.parse(buf.toString("utf8"));
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new InvalidArgumentError("JSON body must be an object");
    }
    return parsed;
  } catch (err) {
    if (err instanceof InvalidArgumentError) throw err;
    throw new InvalidArgumentError(`Malformed JSON body: ${err.message}`);
  }
}

function formatSandboxDescriptor(entry) {
  const info = entry.sandbox._syncInfo();
  return {
    sandboxID: info.sandboxId,
    templateID: info.templateId,
    clientID: "krun-local",
    envdVersion: ENVD_VERSION,
    envdAccessToken: entry.accessToken,
    domain: entry.domain,
    cpuCount: entry.cpuCount,
    memoryMB: entry.memoryMB,
    metadata: info.metadata,
    startedAt: info.startedAt.toISOString(),
    endAt: info.endAt.toISOString(),
  };
}

function mapErrorStatus(err) {
  if (typeof err?.statusCode === "number") return err.statusCode;
  if (err instanceof InvalidArgumentError) return 400;
  if (err instanceof NotFoundError) return 404;
  if (err instanceof TimeoutError) return 408;
  if (err instanceof CommandExitError) return 200;
  if (err instanceof SandboxError) return 500;
  return 500;
}

/**
 * Local zero-dependency E2B-compatible HTTP control plane and sandbox gateway.
 *
 * Binds strictly to loopback (`127.0.0.1`) by default, enforces fail-closed
 * `X-API-Key` / per-sandbox `X-Access-Token` authentication, maintains atomic
 * `maxSandboxes` quota reservations across concurrent creates, and drains every
 * in-flight and live microVM on `close()` without leaks.
 */
export class E2bGatewayServer {
  #host;
  #port;
  #apiKey;
  #maxSandboxes;
  #maxJsonBytes;
  #maxUploadBytes;
  #defaultCreateOpts;
  #createSandbox;
  #server = null;
  #closing = false;
  #closed = false;
  #closePromise = null;
  #inflightCreates = new Map();
  #entries = new Map();
  #createSeq = 0;

  constructor(opts = {}) {
    this.#host = opts.host ?? DEFAULT_HOST;
    this.#port = opts.port ?? 0;
    const rawKey = opts.apiKey ?? process.env.E2B_API_KEY;
    this.#apiKey =
      typeof rawKey === "string" && rawKey.trim().length > 0
        ? rawKey.trim()
        : randomBytes(32).toString("hex");
    const maxSbx = opts.maxSandboxes ?? DEFAULT_MAX_SANDBOXES;
    if (!Number.isInteger(maxSbx) || maxSbx < 1) {
      throw new InvalidArgumentError(`maxSandboxes must be a positive integer, got ${maxSbx}`);
    }
    this.#maxSandboxes = maxSbx;
    this.#maxJsonBytes = opts.maxJsonBytes ?? DEFAULT_MAX_JSON_BYTES;
    this.#maxUploadBytes = opts.maxUploadBytes ?? DEFAULT_MAX_UPLOAD_BYTES;
    this.#defaultCreateOpts = opts.defaultCreateOpts ?? {};
    this.#createSandbox = opts._createSandbox ?? ((tpl, createOpts) => Sandbox.create(tpl, createOpts));
  }

  get apiKey() {
    return this.#apiKey;
  }

  get maxSandboxes() {
    return this.#maxSandboxes;
  }

  get isClosing() {
    return this.#closing;
  }

  get isClosed() {
    return this.#closed;
  }

  get activeSandboxCount() {
    let n = 0;
    for (const entry of this.#entries.values()) {
      if (entry.state === "live" && !entry.sandbox.isDisposed) n++;
    }
    return n;
  }

  get inflightCreateCount() {
    return this.#inflightCreates.size;
  }

  get reservedSlotCount() {
    return this.#inflightCreates.size + this.#entries.size;
  }

  get address() {
    const addr = this.#server?.address();
    if (!addr || typeof addr === "string") return null;
    return { host: addr.address, port: addr.port, url: `http://${addr.address}:${addr.port}` };
  }

  get url() {
    return this.address?.url ?? null;
  }

  async start() {
    if (this.#server) return this;
    if (this.#closing || this.#closed) {
      throw new SandboxError("Gateway server is already closed");
    }
    const server = createServer((req, res) => {
      void this.#dispatch(req, res).catch((err) => {
        const status = mapErrorStatus(err);
        sendJson(res, status, { code: status, message: err?.message ?? String(err) });
      });
    });
    await new Promise((resolve, reject) => {
      server.once("error", reject);
      server.listen(this.#port, this.#host, () => {
        server.off("error", reject);
        resolve();
      });
    });
    this.#server = server;
    return this;
  }

  #extractControlKey(req) {
    const xKey = req.headers["x-api-key"];
    if (typeof xKey === "string" && xKey.length > 0) return xKey;
    const auth = req.headers["authorization"];
    if (typeof auth === "string" && auth.startsWith("Bearer ")) {
      return auth.slice(7).trim();
    }
    return null;
  }

  #checkControlAuth(req) {
    const presented = this.#extractControlKey(req);
    return safeEqual(presented, this.#apiKey);
  }

  #checkSandboxAuth(req, entry) {
    if (this.#checkControlAuth(req)) return true;
    const token = req.headers["x-access-token"];
    return typeof token === "string" && safeEqual(token, entry.accessToken);
  }

  #pruneDisposedEntries() {
    for (const [id, entry] of this.#entries.entries()) {
      if (entry.state === "live" && entry.sandbox.isDisposed) {
        this.#entries.delete(id);
      }
    }
  }

  async #dispatch(req, res) {
    const method = (req.method || "GET").toUpperCase();
    let url;
    try {
      url = new URL(req.url || "/", "http://127.0.0.1");
    } catch {
      throw new InvalidArgumentError("Malformed request URL");
    }
    const pathname = url.pathname.replace(/\/+$/, "") || "/";

    // Unauthenticated liveness probe.
    if (method === "GET" && pathname === "/health") {
      this.#pruneDisposedEntries();
      sendJson(res, 200, {
        ok: !this.#closing && !this.#closed,
        status: this.#closing ? "closing" : "ok",
        version: "2.2.0",
        sandboxes: this.activeSandboxCount,
        inflightCreates: this.#inflightCreates.size,
        maxSandboxes: this.#maxSandboxes,
      });
      return;
    }

    if (this.#closing || this.#closed) {
      sendJson(res, 503, { code: 503, message: "Gateway is shutting down" });
      return;
    }

    // Template catalog (control-plane auth).
    if (method === "GET" && pathname === "/templates") {
      if (!this.#checkControlAuth(req)) {
        sendJson(res, 401, { code: 401, message: "Unauthorized" });
        return;
      }
      sendJson(res, 200, listTemplates(this.#defaultCreateOpts.env));
      return;
    }

    // Control plane: POST /sandboxes, GET /sandboxes
    if (pathname === "/sandboxes") {
      if (!this.#checkControlAuth(req)) {
        sendJson(res, 401, { code: 401, message: "Unauthorized" });
        return;
      }
      if (method === "POST") {
        await this.#handleCreate(req, res);
        return;
      }
      if (method === "GET") {
        this.#handleList(url, res);
        return;
      }
      sendJson(res, 405, { code: 405, message: "Method not allowed" });
      return;
    }

    // Per-sandbox routes: /sandboxes/:id[/...]
    const parts = pathname.split("/").filter(Boolean);
    if (parts[0] === "sandboxes" && parts.length >= 2) {
      const sandboxId = safeDecodeSegment(parts[1]);
      const rest = parts.slice(2);

      // Control-plane sandbox lifecycle endpoints require X-API-Key.
      if (
        rest.length === 0 ||
        (rest.length === 1 && (rest[0] === "timeout" || rest[0] === "connect" || rest[0] === "metrics"))
      ) {
        if (!this.#checkControlAuth(req)) {
          sendJson(res, 401, { code: 401, message: "Unauthorized" });
          return;
        }
        if (rest.length === 0 && method === "GET") {
          this.#handleGetSandbox(sandboxId, res);
          return;
        }
        if (rest.length === 0 && method === "DELETE") {
          await this.#handleDeleteSandbox(sandboxId, res);
          return;
        }
        if (rest.length === 1 && rest[0] === "timeout" && method === "POST") {
          await this.#handleSetTimeout(sandboxId, req, res);
          return;
        }
        if (rest.length === 1 && rest[0] === "connect" && method === "POST") {
          await this.#handleConnect(sandboxId, req, res);
          return;
        }
        if (rest.length === 1 && rest[0] === "metrics" && method === "GET") {
          await this.#handleMetrics(sandboxId, res);
          return;
        }
        sendJson(res, 405, { code: 405, message: "Method not allowed" });
        return;
      }

      // Data-plane endpoints accept either X-API-Key or per-sandbox X-Access-Token.
      await this.#handleDataPlane(sandboxId, rest, method, url, req, res);
      return;
    }

    sendJson(res, 404, { code: 404, message: `Route not found: ${method} ${pathname}` });
  }

  async #handleCreate(req, res) {
    const body = await readJsonBody(req, this.#maxJsonBytes);
    this.#pruneDisposedEntries();

    if (this.#closing || this.#closed) {
      sendJson(res, 503, { code: 503, message: "Gateway is shutting down" });
      return;
    }
    if (this.#inflightCreates.size + this.#entries.size >= this.#maxSandboxes) {
      sendJson(res, 429, {
        code: 429,
        message: `Sandbox limit reached (${this.#maxSandboxes})`,
      });
      return;
    }

    const templateId = String(body.templateID ?? body.template ?? "base");
    const timeoutMs =
      typeof body.timeoutMs === "number"
        ? body.timeoutMs
        : typeof body.timeout === "number"
          ? body.timeout * 1000
          : 300_000;
    if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
      throw new InvalidArgumentError(`Invalid timeout: ${body.timeout ?? body.timeoutMs}`);
    }

    const createOpts = {
      ...this.#defaultCreateOpts,
      timeoutMs,
      metadata: body.metadata && typeof body.metadata === "object" ? body.metadata : undefined,
      envs: {
        ...(this.#defaultCreateOpts.envs ?? {}),
        ...(body.envVars && typeof body.envVars === "object" ? body.envVars : {}),
        ...(body.envs && typeof body.envs === "object" ? body.envs : {}),
      },
    };
    if (typeof body.allowInternetAccess === "boolean") {
      createOpts.allowInternetAccess = body.allowInternetAccess;
    }
    if (typeof body.cpuCount === "number" || typeof body.vcpus === "number") {
      createOpts.vcpus = body.cpuCount ?? body.vcpus;
    }
    if (typeof body.memoryMB === "number" || typeof body.vmMemoryMiB === "number") {
      createOpts.vmMemoryMiB = body.memoryMB ?? body.vmMemoryMiB;
    }
    if (typeof body.cwd === "string") createOpts.cwd = body.cwd;
    if (typeof body.persistent === "boolean") createOpts.persistent = body.persistent;
    if (typeof body.sciPack === "string") createOpts.sciPack = body.sciPack;
    if (typeof body.workspaceDir === "string") createOpts.workspaceDir = body.workspaceDir;

    // Atomically reserve a quota slot BEFORE awaiting `Sandbox.create`.
    const createId = ++this.#createSeq;
    let resolveInflight;
    const inflightDone = new Promise((r) => {
      resolveInflight = r;
    });
    this.#inflightCreates.set(createId, { done: inflightDone });

    let sandbox = null;
    try {
      sandbox = await this.#createSandbox(templateId, createOpts);
      if (this.#closing || this.#closed) {
        // Gateway began closing while VM was booting — kill immediately so zero VMs leak.
        this.#inflightCreates.delete(createId);
        await sandbox.kill().catch(() => {});
        sendJson(res, 503, { code: 503, message: "Gateway closed during sandbox creation" });
        return;
      }
      if (this.#entries.has(sandbox.sandboxId)) {
        // Duplicate sandbox ID: never overwrite a live entry (would leak its VM).
        this.#inflightCreates.delete(createId);
        await sandbox.kill().catch(() => {});
        sendJson(res, 409, { code: 409, message: `Sandbox already exists: ${sandbox.sandboxId}` });
        return;
      }

      const entry = {
        sandbox,
        accessToken: randomBytes(24).toString("hex"),
        domain: this.address ? `${this.address.host}:${this.address.port}` : "127.0.0.1",
        cpuCount: createOpts.vcpus ?? 2,
        memoryMB: createOpts.vmMemoryMiB ?? 1024,
        state: "live",
        activeOps: 0,
        deletePromise: null,
      };
      // Atomic slot handoff in one synchronous turn: inflight -> entries.
      this.#inflightCreates.delete(createId);
      this.#entries.set(sandbox.sandboxId, entry);
      sendJson(res, 201, formatSandboxDescriptor(entry));
    } catch (err) {
      this.#inflightCreates.delete(createId);
      if (sandbox) await sandbox.kill().catch(() => {});
      throw err;
    } finally {
      resolveInflight();
    }
  }

  #handleList(url, res) {
    this.#pruneDisposedEntries();
    let filterMeta = null;
    const rawMeta = url.searchParams.get("metadata");
    if (rawMeta) {
      try {
        filterMeta = JSON.parse(rawMeta);
      } catch {
        throw new InvalidArgumentError("Invalid metadata query JSON");
      }
      if (!filterMeta || typeof filterMeta !== "object" || Array.isArray(filterMeta)) {
        throw new InvalidArgumentError("metadata query must be a JSON object");
      }
    }
    const items = [];
    for (const entry of this.#entries.values()) {
      if (entry.state !== "live" || entry.sandbox.isDisposed) continue;
      const desc = formatSandboxDescriptor(entry);
      if (filterMeta) {
        let ok = true;
        for (const [k, v] of Object.entries(filterMeta)) {
          if (!desc.metadata || !Object.hasOwn(desc.metadata, k) || desc.metadata[k] !== String(v)) {
            ok = false;
            break;
          }
        }
        if (!ok) continue;
      }
      items.push(desc);
    }
    sendJson(res, 200, items);
  }

  #getLiveEntry(sandboxId) {
    this.#pruneDisposedEntries();
    const entry = this.#entries.get(sandboxId);
    if (!entry || entry.state !== "live" || entry.sandbox.isDisposed) {
      return null;
    }
    return entry;
  }

  #handleGetSandbox(sandboxId, res) {
    const entry = this.#getLiveEntry(sandboxId);
    if (!entry) {
      sendJson(res, 404, { code: 404, message: `Sandbox not found: ${sandboxId}` });
      return;
    }
    sendJson(res, 200, formatSandboxDescriptor(entry));
  }

  async #deleteSandboxEntry(sandboxId) {
    const entry = this.#entries.get(sandboxId);
    if (!entry) return false;
    if (entry.state === "deleting") {
      if (entry.deletePromise) await entry.deletePromise;
      return false;
    }
    entry.state = "deleting";
    entry.deletePromise = (async () => {
      try {
        await entry.sandbox.kill();
      } catch {
      } finally {
        this.#entries.delete(sandboxId);
      }
    })();
    await entry.deletePromise;
    return true;
  }

  async #handleDeleteSandbox(sandboxId, res) {
    const existed = await this.#deleteSandboxEntry(sandboxId);
    if (!existed) {
      sendJson(res, 404, { code: 404, message: `Sandbox not found: ${sandboxId}` });
      return;
    }
    sendEmpty(res, 204);
  }

  async #handleSetTimeout(sandboxId, req, res) {
    const entry = this.#getLiveEntry(sandboxId);
    if (!entry) {
      sendJson(res, 404, { code: 404, message: `Sandbox not found: ${sandboxId}` });
      return;
    }
    const body = await readJsonBody(req, this.#maxJsonBytes);
    const timeoutMs =
      typeof body.timeoutMs === "number"
        ? body.timeoutMs
        : typeof body.timeout === "number"
          ? body.timeout * 1000
          : NaN;
    await entry.sandbox.setTimeout(timeoutMs);
    sendEmpty(res, 204);
  }

  async #handleConnect(sandboxId, req, res) {
    const entry = this.#getLiveEntry(sandboxId);
    if (!entry) {
      sendJson(res, 404, { code: 404, message: `Sandbox not found: ${sandboxId}` });
      return;
    }
    const body = await readJsonBody(req, this.#maxJsonBytes);
    if (typeof body.timeout === "number") {
      await entry.sandbox.setTimeout(body.timeout * 1000);
    } else if (typeof body.timeoutMs === "number") {
      await entry.sandbox.setTimeout(body.timeoutMs);
    }
    sendJson(res, 200, formatSandboxDescriptor(entry));
  }

  async #handleMetrics(sandboxId, res) {
    const entry = this.#getLiveEntry(sandboxId);
    if (!entry) {
      sendJson(res, 404, { code: 404, message: `Sandbox not found: ${sandboxId}` });
      return;
    }
    entry.activeOps += 1;
    try {
      const metrics = await entry.sandbox.getMetrics();
      sendJson(
        res,
        200,
        metrics.map((m) => (typeof m.toJSON === "function" ? m.toJSON() : m)),
      );
    } finally {
      entry.activeOps -= 1;
    }
  }

  async #handleDataPlane(sandboxId, rest, method, url, req, res) {
    const entry = this.#getLiveEntry(sandboxId);
    if (!entry) {
      // Fail-closed: check control key first so unknown sandbox IDs cannot be probed without auth.
      if (!this.#checkControlAuth(req)) {
        sendJson(res, 401, { code: 401, message: "Unauthorized" });
        return;
      }
      sendJson(res, 404, { code: 404, message: `Sandbox not found: ${sandboxId}` });
      return;
    }
    if (!this.#checkSandboxAuth(req, entry)) {
      sendJson(res, 401, { code: 401, message: "Unauthorized" });
      return;
    }

    entry.activeOps += 1;
    try {
      const sbx = entry.sandbox;

      // Filesystem: /files, /files/list
      if (rest[0] === "files" && rest.length === 1) {
        const guestPath = url.searchParams.get("path") || "";
        const user = url.searchParams.get("user") || undefined;
        if (!guestPath) throw new InvalidArgumentError("Missing query parameter: path");
        if (method === "GET") {
          const stream = await sbx.files.read(guestPath, { format: "stream", user });
          const reader = stream.getReader();
          try {
            const first = await reader.read();
            res.writeHead(200, {
              "content-type": "application/octet-stream",
              "cache-control": "no-store",
            });
            if (!first.done && first.value) {
              res.write(Buffer.from(first.value));
            }
            while (true) {
              const { done, value } = await reader.read();
              if (done) break;
              if (value) res.write(Buffer.from(value));
            }
            res.end();
          } finally {
            await reader.cancel().catch(() => {});
          }
          return;
        }
        if (method === "POST" || method === "PUT") {
          const data = await readBodyBuffer(req, this.#maxUploadBytes);
          const info = await sbx.files.write(guestPath, data, { user });
          sendJson(res, 200, info);
          return;
        }
        if (method === "DELETE") {
          await sbx.files.remove(guestPath, { user });
          sendEmpty(res, 204);
          return;
        }
        sendJson(res, 405, { code: 405, message: "Method not allowed" });
        return;
      }

      if (rest[0] === "files" && rest[1] === "list" && rest.length === 2 && method === "GET") {
        const guestPath = url.searchParams.get("path") || sbx.defaultCwd;
        const depth = Number(url.searchParams.get("depth") || "1");
        const user = url.searchParams.get("user") || undefined;
        const entries = await sbx.files.list(guestPath, { depth, user });
        sendJson(res, 200, entries);
        return;
      }

      // Commands: POST/GET /commands, DELETE /commands/:pid
      if (rest[0] === "commands" && rest.length === 1) {
        if (method === "GET") {
          const procs = await sbx.commands.list();
          sendJson(res, 200, procs);
          return;
        }
        if (method === "POST") {
          const body = await readJsonBody(req, this.#maxJsonBytes);
          if (typeof body.cmd !== "string" || body.cmd.length === 0) {
            throw new InvalidArgumentError("cmd must be a non-empty string");
          }
          if (body.background) {
            const handle = await sbx.commands.run(body.cmd, {
              background: true,
              cwd: body.cwd,
              envs: body.envs,
              user: body.user,
              timeoutMs: body.timeoutMs,
              tag: body.tag,
            });
            sendJson(res, 201, { pid: handle.pid, background: true });
            return;
          }
          try {
            const result = await sbx.commands.run(body.cmd, {
              cwd: body.cwd,
              envs: body.envs,
              user: body.user,
              timeoutMs: body.timeoutMs,
              stdin: body.stdin,
            });
            sendJson(res, 200, result);
          } catch (err) {
            if (err instanceof CommandExitError) {
              sendJson(res, 200, {
                stdout: err.stdout,
                stderr: err.stderr,
                exitCode: err.exitCode,
                error: err.error,
              });
              return;
            }
            throw err;
          }
          return;
        }
        sendJson(res, 405, { code: 405, message: "Method not allowed" });
        return;
      }

      if (rest[0] === "commands" && rest.length === 2 && method === "DELETE") {
        const pid = Number(rest[1]);
        if (!Number.isInteger(pid) || pid <= 0) {
          throw new InvalidArgumentError(`Invalid pid: ${rest[1]}`);
        }
        const killed = await sbx.commands.kill(pid);
        if (!killed) {
          sendJson(res, 404, { code: 404, message: `Process not found: ${pid}` });
          return;
        }
        sendEmpty(res, 204);
        return;
      }

      // Code Interpreter: /code/run, /code/contexts[/:ctxId[/restart]]
      if (rest[0] === "code" && rest[1] === "run" && rest.length === 2 && method === "POST") {
        const body = await readJsonBody(req, this.#maxJsonBytes);
        if (typeof body.code !== "string") {
          throw new InvalidArgumentError("code must be a string");
        }
        const exec = await sbx.runCode(body.code, {
          language: body.language,
          context: body.contextId ?? body.context,
          envs: body.envs,
          timeoutMs: body.timeoutMs,
        });
        sendJson(res, 200, exec.toJSON());
        return;
      }

      if (rest[0] === "code" && rest[1] === "contexts" && rest.length === 2) {
        if (method === "GET") {
          sendJson(res, 200, await sbx.listCodeContexts());
          return;
        }
        if (method === "POST") {
          const body = await readJsonBody(req, this.#maxJsonBytes);
          const ctx = await sbx.createCodeContext({ cwd: body.cwd, language: body.language });
          sendJson(res, 201, ctx);
          return;
        }
        sendJson(res, 405, { code: 405, message: "Method not allowed" });
        return;
      }

      if (rest[0] === "code" && rest[1] === "contexts" && rest.length === 3 && method === "DELETE") {
        await sbx.removeCodeContext(safeDecodeSegment(rest[2]));
        sendEmpty(res, 204);
        return;
      }

      if (
        rest[0] === "code" &&
        rest[1] === "contexts" &&
        rest.length === 4 &&
        rest[3] === "restart" &&
        method === "POST"
      ) {
        await sbx.restartCodeContext(safeDecodeSegment(rest[2]));
        sendEmpty(res, 204);
        return;
      }

      // Host port lookup: GET /host/:port
      if (rest[0] === "host" && rest.length === 2 && method === "GET") {
        const port = Number(rest[1]);
        if (!Number.isInteger(port) || port < 1 || port > 65535) {
          throw new InvalidArgumentError(`Invalid port: ${rest[1]}`);
        }
        const host = sbx.getHost(port);
        sendJson(res, 200, { host, url: `http://${host}` });
        return;
      }

      sendJson(res, 404, { code: 404, message: `Unknown sandbox route: /${rest.join("/")}` });
    } finally {
      entry.activeOps -= 1;
    }
  }

  /**
   * Idempotently stop the HTTP listener, drain every in-flight create, and kill
   * every active sandbox so zero `krun-vm` processes remain after `close()`.
   */
  async close() {
    if (this.#closePromise) return this.#closePromise;
    this.#closing = true;
    this.#closePromise = (async () => {
      const srv = this.#server;
      this.#server = null;
      if (srv) {
        srv.closeIdleConnections?.();
        await new Promise((resolve) => srv.close(() => resolve()));
      }

      // Wait for all in-flight creates (each checks `#closing` and kills any newly booted VM).
      const inflight = Array.from(this.#inflightCreates.values()).map((x) => x.done);
      if (inflight.length > 0) {
        await Promise.allSettled(inflight);
      }

      // Kill every active or deleting sandbox entry.
      const ids = Array.from(this.#entries.keys());
      await Promise.allSettled(ids.map((id) => this.#deleteSandboxEntry(id)));
      this.#closed = true;
    })();
    return this.#closePromise;
  }
}

export async function startE2bGateway(opts = {}) {
  const srv = new E2bGatewayServer(opts);
  await srv.start();
  return srv;
}
