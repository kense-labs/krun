import { execFile, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  statSync,
  renameSync,
  rmSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { homedir, tmpdir } from "node:os";
import { basename, dirname, isAbsolute, join, posix, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

import { CodeContextManager } from "./code-interpreter.mjs";
import {
  CommandExitError,
  InvalidArgumentError,
  NotFoundError,
  SandboxError,
  TimeoutError,
} from "./errors.mjs";
import {
  CommandResult,
  EntryInfo,
  FilesystemEventType,
  FileType,
  ProcessInfo,
  SandboxInfo,
  SandboxMetric,
  WriteInfo,
} from "./models.mjs";

const { BrokerClient, WsIoLeaseServer } = await import("@kense-labs/krun-client").catch(
  () => import("../../../../sdks/typescript/src/index.mjs"),
);

const execFileAsync = promisify(execFile);
const PACKAGE_DIR = dirname(dirname(fileURLToPath(import.meta.url)));
const REPO_ROOT_GUESS = resolve(PACKAGE_DIR, "../../..");

const DEFAULT_TIMEOUT_MS = 300_000;
const DEFAULT_USER_CWD = "/home/user";
const DEFAULT_WORKSPACE_MOUNT = "/mnt/workspace";
const MAX_SINGLE_WRITE_BYTES = 8 * 1024 * 1024;

// Process-wide live sandbox registry for `Sandbox.list()`, `Sandbox.connect()`, and `Sandbox.kill()`.
const ACTIVE_SANDBOXES = new Map();

function isWindows() {
  return process.platform === "win32";
}

function krunVmBinName() {
  return isWindows() ? "krun-vm.exe" : "krun-vm";
}

function defaultStateDir(env = process.env) {
  if (env.KRUN_VM_STATE_DIR?.trim()) return resolve(env.KRUN_VM_STATE_DIR);
  if (isWindows()) {
    const base = env.LOCALAPPDATA || join(homedir(), "AppData", "Local");
    return join(base, "krun-vm");
  }
  const base = env.XDG_STATE_HOME || join(homedir(), ".local", "state");
  return join(base, "krun-vm");
}

function persistentRegistryDir(env = process.env) {
  return join(defaultStateDir(env), "e2b-sandboxes");
}

function templateRegistryDir(env = process.env) {
  return join(defaultStateDir(env), "e2b-templates");
}

/**
 * Look up a registered E2B template manifest built by `scripts/build-e2b-template.py`
 * or `registerTemplate()`.
 */
export function resolveTemplate(templateId, env = process.env) {
  if (!templateId || templateId === "base" || templateId === "code-interpreter-v1") {
    return null;
  }
  if (!/^[A-Za-z0-9._-]{1,64}$/.test(templateId) || templateId.includes("..")) {
    return null;
  }
  const file = join(templateRegistryDir(env), `${templateId}.json`);
  if (!existsSync(file)) return null;
  try {
    return JSON.parse(readFileSync(file, "utf8"));
  } catch {
    return null;
  }
}

export function registerTemplate(name, manifest, env = process.env) {
  if (!/^[A-Za-z0-9._-]{1,64}$/.test(name) || name.includes("..")) {
    throw new InvalidArgumentError(`Invalid template name: ${name}`);
  }
  const dir = templateRegistryDir(env);
  mkdirSync(dir, { recursive: true });
  const target = join(dir, `${name}.json`);
  const payload = { templateId: name, ...manifest, updatedAt: new Date().toISOString() };
  const tmp = `${target}.tmp-${process.pid}-${randomBytes(4).toString("hex")}`;
  writeFileSync(tmp, JSON.stringify(payload, null, 2), "utf8");
  renameSync(tmp, target);
  return payload;
}

export function listTemplates(env = process.env) {
  const dir = templateRegistryDir(env);
  if (!existsSync(dir)) return [];
  const out = [];
  for (const f of readdirSync(dir)) {
    if (!f.endsWith(".json")) continue;
    try {
      out.push(JSON.parse(readFileSync(join(dir, f), "utf8")));
    } catch {}
  }
  return out;
}

function isValidSandboxId(id) {
  return typeof id === "string" && /^[A-Za-z0-9._-]{1,64}$/.test(id) && !id.includes("..");
}

function writePersistentRecord(env, record) {
  if (!isValidSandboxId(record?.sandboxId)) {
    throw new InvalidArgumentError(`Invalid sandboxId: ${record?.sandboxId}`);
  }
  const dir = persistentRegistryDir(env);
  mkdirSync(dir, { recursive: true });
  const target = join(dir, `${record.sandboxId}.json`);
  const tmp = `${target}.tmp-${process.pid}-${randomBytes(4).toString("hex")}`;
  writeFileSync(tmp, JSON.stringify(record, null, 2), "utf8");
  renameSync(tmp, target);
}

function readPersistentRecord(env, sandboxId) {
  if (!isValidSandboxId(sandboxId)) return null;
  const file = join(persistentRegistryDir(env), `${sandboxId}.json`);
  if (!existsSync(file)) return null;
  try {
    return JSON.parse(readFileSync(file, "utf8"));
  } catch {
    return null;
  }
}

function deletePersistentRecord(env, sandboxId) {
  if (!isValidSandboxId(sandboxId)) return;
  const file = join(persistentRegistryDir(env), `${sandboxId}.json`);
  try {
    if (existsSync(file)) unlinkSync(file);
  } catch {}
}

function listPersistentRecords(env) {
  const dir = persistentRegistryDir(env);
  if (!existsSync(dir)) return [];
  const out = [];
  for (const name of readdirSync(dir)) {
    if (!name.endsWith(".json")) continue;
    try {
      out.push(JSON.parse(readFileSync(join(dir, name), "utf8")));
    } catch {}
  }
  return out;
}

/**
 * Discover host `krun-vm`, runtime bundle directory, and rootfs image automatically.
 */
export function discoverKrunEnvironment(config = {}, env = process.env) {
  const binName = krunVmBinName();
  const runtimeCandidates = [];
  if (config.runtimeDir) runtimeCandidates.push(resolve(config.runtimeDir));
  if (env.KRUN_VM_RUNTIME_DIR?.trim()) runtimeCandidates.push(resolve(env.KRUN_VM_RUNTIME_DIR));
  runtimeCandidates.push(join(REPO_ROOT_GUESS, "target", "native-runtime"));

  let runtimeDir = runtimeCandidates.find((d) => existsSync(d));

  let krunVmBin = config.krunVmBin || env.KRUN_VM_BIN?.trim() || undefined;
  if (!krunVmBin) {
    const binCandidates = [
      ...(process.platform === "linux" ? [join(REPO_ROOT_GUESS, "build", process.arch === "arm64" ? "linux-arm64" : "linux-x86_64", binName)] : []),
      ...(isWindows() ? [join(REPO_ROOT_GUESS, "build", "windows-x64", binName)] : []),
      join(REPO_ROOT_GUESS, "build", binName),
      ...(runtimeDir ? [join(runtimeDir, "bin", binName), join(runtimeDir, binName)] : []),
    ];
    krunVmBin = binCandidates.find((p) => existsSync(p)) ?? binName;
  }

  if (!runtimeDir && krunVmBin !== binName && isAbsolute(krunVmBin)) {
    const parent = dirname(krunVmBin);
    const grand = dirname(parent);
    if (existsSync(join(grand, "bundle.json"))) runtimeDir = grand;
    else if (existsSync(join(parent, "bundle.json"))) runtimeDir = parent;
  }

  let image = config.image || env.KRUN_VM_IMAGE?.trim() || undefined;
  if (!image && runtimeDir) {
    for (const candidate of ["rootfs.ext4", "rootfs.tar.gz"]) {
      const full = join(runtimeDir, candidate);
      if (existsSync(full)) {
        image = full;
        break;
      }
    }
  }

  const childEnv = { ...env };
  if (runtimeDir && !childEnv.KRUN_VM_RUNTIME_DIR) {
    childEnv.KRUN_VM_RUNTIME_DIR = runtimeDir;
  }
  if (config.stateDir) {
    childEnv.KRUN_VM_STATE_DIR = resolve(config.stateDir);
  }

  return { krunVmBin, runtimeDir, image, env: childEnv };
}

function resolveUserIds(user) {
  if (user === undefined || user === null || user === "" || user === "user") {
    return { uid: 2000, gid: 2000 };
  }
  if (user === "root" || user === 0 || user === "0") {
    return { uid: 0, gid: 0 };
  }
  if (typeof user === "number" && Number.isInteger(user) && user >= 0) {
    return { uid: user, gid: user };
  }
  if (/^\d+$/.test(String(user))) {
    const n = Number(user);
    return { uid: n, gid: n };
  }
  return { uid: 2000, gid: 2000 };
}

function validateGuestPath(rawPath, defaultCwd) {
  if (typeof rawPath !== "string" || rawPath.length === 0 || rawPath.includes("\0")) {
    throw new InvalidArgumentError(`Invalid guest path: ${JSON.stringify(rawPath)}`);
  }
  return rawPath.startsWith("/") ? posix.normalize(rawPath) : posix.resolve(defaultCwd, rawPath);
}

async function toBuffer(data) {
  if (Buffer.isBuffer(data)) return data;
  if (typeof data === "string") return Buffer.from(data, "utf8");
  if (data instanceof Uint8Array) return Buffer.from(data.buffer, data.byteOffset, data.byteLength);
  if (data instanceof ArrayBuffer) return Buffer.from(data);
  if (typeof Blob !== "undefined" && data instanceof Blob) {
    return Buffer.from(await data.arrayBuffer());
  }
  if (data && typeof data.getReader === "function") {
    const reader = data.getReader();
    const chunks = [];
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      chunks.push(Buffer.from(value));
    }
    return Buffer.concat(chunks);
  }
  throw new InvalidArgumentError("Unsupported write data type");
}

// Pure-stdlib Python helper executed with path/depth in sys.argv (zero shell interpolation).
const GUEST_STAT_AND_LIST_PY = [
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
].join("\n");

// Pure-stdlib Linux kernel telemetry collector for `sandbox.getMetrics()`.
const GUEST_METRICS_PY = [
  "import datetime, json, os, sys, time",
  "disk_path = sys.argv[1] if len(sys.argv) > 1 else '/home/user'",
  "def read_cpu():",
  "    try:",
  "        with open('/proc/stat', 'r') as f:",
  "            parts = [int(x) for x in f.readline().split()[1:8]]",
  "        idle = parts[3] + (parts[4] if len(parts) > 4 else 0)",
  "        return sum(parts), idle",
  "    except Exception:",
  "        return 0, 0",
  "t1, i1 = read_cpu()",
  "time.sleep(0.02)",
  "t2, i2 = read_cpu()",
  "dt = max(1, t2 - t1)",
  "cpu_pct = round(max(0.0, min(100.0, 100.0 * (dt - (i2 - i1)) / dt)), 2)",
  "mem_total = mem_avail = 0",
  "try:",
  "    with open('/proc/meminfo', 'r') as f:",
  "        for line in f:",
  "            if line.startswith('MemTotal:'):",
  "                mem_total = int(line.split()[1]) * 1024",
  "            elif line.startswith('MemAvailable:'):",
  "                mem_avail = int(line.split()[1]) * 1024",
  "except Exception:",
  "    pass",
  "if mem_total == 0:",
  "    try:",
  "        mem_total = os.sysconf('SC_PHYS_PAGES') * os.sysconf('SC_PAGE_SIZE')",
  "        mem_avail = mem_total // 2",
  "    except Exception:",
  "        mem_total = 2 * 1024 * 1024 * 1024",
  "        mem_avail = 1024 * 1024 * 1024",
  "disk_total = disk_used = 0",
  "try:",
  "    st = os.statvfs(disk_path if os.path.exists(disk_path) else '/')",
  "    disk_total = st.f_frsize * st.f_blocks",
  "    disk_used = st.f_frsize * (st.f_blocks - st.f_bfree)",
  "except Exception:",
  "    pass",
  "print(json.dumps({",
  "    'timestamp': datetime.datetime.now(datetime.timezone.utc).isoformat(),",
  "    'cpuCount': os.cpu_count() or 1,",
  "    'cpuUsedPct': cpu_pct,",
  "    'memUsed': max(0, mem_total - mem_avail),",
  "    'memTotal': mem_total,",
  "    'diskUsed': max(0, disk_used),",
  "    'diskTotal': disk_total,",
  "}))",
].join("\n");

// Pure-stdlib Linux kernel `inotify` watcher (zero third-party guest packages).
const GUEST_INOTIFY_WATCH_PY = [
  "import ctypes, json, os, select, struct, sys",
  "root = sys.argv[1]",
  "recursive = sys.argv[2] == '1'",
  "libc = ctypes.CDLL(None, use_errno=True)",
  "IN_MODIFY = 0x00000002",
  "IN_ATTRIB = 0x00000004",
  "IN_CLOSE_WRITE = 0x00000008",
  "IN_MOVED_FROM = 0x00000040",
  "IN_MOVED_TO = 0x00000080",
  "IN_CREATE = 0x00000100",
  "IN_DELETE = 0x00000200",
  "IN_ISDIR = 0x40000000",
  "MASK = IN_CREATE | IN_CLOSE_WRITE | IN_MODIFY | IN_DELETE | IN_MOVED_FROM | IN_MOVED_TO | IN_ATTRIB",
  "ifd = libc.inotify_init1(0x80000)",
  "if ifd < 0:",
  "    sys.exit(2)",
  "wd_to_dir = {}",
  "def add_watch(d):",
  "    wd = libc.inotify_add_watch(ifd, os.fsencode(d), ctypes.c_uint32(MASK))",
  "    if wd >= 0:",
  "        wd_to_dir[wd] = d",
  "add_watch(root)",
  "if recursive:",
  "    for cur, dirs, _ in os.walk(root):",
  "        for dn in dirs:",
  "            add_watch(os.path.join(cur, dn))",
  "sys.stdout.write('INOTIFY_READY\\n')",
  "sys.stdout.flush()",
  "stdin_fd = sys.stdin.fileno()",
  "while True:",
  "    r, _, _ = select.select([ifd, stdin_fd], [], [], 0.25)",
  "    if stdin_fd in r:",
  "        data = os.read(stdin_fd, 64)",
  "        if not data:",
  "            break",
  "    if ifd in r:",
  "        buf = os.read(ifd, 16384)",
  "        off = 0",
  "        while off + 16 <= len(buf):",
  "            wd, mask, cookie, name_len = struct.unpack_from('<iIII', buf, off)",
  "            off += 16",
  "            raw_name = buf[off:off + name_len].split(b'\\x00', 1)[0]",
  "            off += name_len",
  "            if not raw_name:",
  "                continue",
  "            base = wd_to_dir.get(wd, root)",
  "            full = os.path.join(base, os.fsdecode(raw_name))",
  "            rel = os.path.relpath(full, root).replace(os.sep, '/')",
  "            if recursive and (mask & IN_ISDIR) and (mask & (IN_CREATE | IN_MOVED_TO)):",
  "                add_watch(full)",
  "            ev_type = None",
  "            if mask & (IN_CREATE | IN_MOVED_TO):",
  "                ev_type = 'create'",
  "            elif mask & (IN_CLOSE_WRITE | IN_MODIFY):",
  "                ev_type = 'write'",
  "            elif mask & (IN_DELETE | IN_MOVED_FROM):",
  "                ev_type = 'remove'",
  "            elif mask & IN_ATTRIB:",
  "                ev_type = 'chmod'",
  "            if ev_type:",
  "                sys.stdout.write(json.dumps({'type': ev_type, 'name': rel}) + '\\n')",
  "                sys.stdout.flush()",
  "os.close(ifd)",
].join("\n");

/**
 * Handle to a running background command or interactive PTY session.
 */
export class CommandHandle {
  #sandbox;
  #record;
  #stdoutCb;
  #stderrCb;
  #dataCb;
  #disconnected = false;

  constructor(sandbox, record, { onStdout, onStderr, onData } = {}) {
    this.#sandbox = sandbox;
    this.#record = record;
    this.#stdoutCb = null;
    this.#stderrCb = null;
    this.#dataCb = null;

    if (onStdout) {
      this.#stdoutCb = (chunk) => onStdout(chunk.toString("utf8"));
      record.session.onStdout(this.#stdoutCb);
    }
    if (onStderr) {
      this.#stderrCb = (chunk) => onStderr(chunk.toString("utf8"));
      record.session.onStderr(this.#stderrCb);
    }
    if (onData) {
      this.#dataCb = (chunk) => onData(new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength));
      record.session.onStdout(this.#dataCb);
    }
  }

  get pid() {
    return this.#record.pid;
  }

  get stdout() {
    return this.#record.stdoutBuf;
  }

  get stderr() {
    return this.#record.stderrBuf;
  }

  get exitCode() {
    return this.#record.exitCode;
  }

  get error() {
    return this.#record.error;
  }

  async wait() {
    const res = await this.#record.exitPromise;
    if (res.exitCode !== 0) {
      throw new CommandExitError(res);
    }
    return res;
  }

  async sendStdin(data) {
    return this.#sandbox.commands.sendStdin(this.pid, data);
  }

  async sendInput(data) {
    return this.#sandbox.pty.sendInput(this.pid, data);
  }

  async resize(size) {
    return this.#sandbox.pty.resize(this.pid, size);
  }

  async kill() {
    return this.#sandbox.commands.kill(this.pid);
  }

  async disconnect() {
    if (this.#disconnected) return;
    this.#disconnected = true;
    if (this.#stdoutCb) this.#record.session.offStdout(this.#stdoutCb);
    if (this.#stderrCb) this.#record.session.offStderr(this.#stderrCb);
    if (this.#dataCb) this.#record.session.offStdout(this.#dataCb);
  }
}

/**
 * E2B `sandbox.files` filesystem API backed by isolated `krun` microVM execution.
 */
class SandboxFilesystem {
  #sandbox;

  constructor(sandbox) {
    this.#sandbox = sandbox;
  }

  async read(path, opts = {}) {
    this.#sandbox._assertAlive();
    const format = opts.format ?? "text";
    if (!["text", "bytes", "blob", "stream"].includes(format)) {
      throw new InvalidArgumentError(`Unsupported read format: ${format}`);
    }
    const guestPath = this.#sandbox._resolveGuestPath(path);
    const { uid, gid } = resolveUserIds(opts.user);
    if (format === "stream") {
      // True O(1)-memory chunked streaming directly from broker_exec stdout frames.
      const sandbox = this.#sandbox;
      const timeoutMs = opts.requestTimeoutMs ?? 60_000;
      const ac = new AbortController();
      return new ReadableStream({
        start(controller) {
          let streamedBytes = 0;
          let stderrText = "";
          sandbox
            ._execRaw({
              argv: ["/bin/cat", "--", guestPath],
              uid,
              gid,
              network: "offline",
              timeoutMs,
              signal: ac.signal,
              collectOutput: false,
              onStdout: (chunk) => {
                if (chunk.length > 0) {
                  streamedBytes += chunk.length;
                  controller.enqueue(new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength));
                }
              },
              onStderr: (chunk) => {
                if (stderrText.length < 4096) stderrText += chunk.toString("utf8");
              },
            })
            .then(
              (res) => {
                if (res.exitCode !== 0) {
                  const msg = (stderrText || res.stderr.toString("utf8")).trim();
                  const err = /No such file|not found/i.test(msg)
                    ? new NotFoundError(`File not found: ${guestPath}`)
                    : new SandboxError(`Failed to read ${guestPath}: ${msg || `exit ${res.exitCode}`}`);
                  controller.error(err);
                  return;
                }
                if (streamedBytes === 0 && res.stdout?.length > 0) {
                  controller.enqueue(
                    new Uint8Array(res.stdout.buffer, res.stdout.byteOffset, res.stdout.byteLength),
                  );
                }
                controller.close();
              },
              (err) => controller.error(err),
            );
        },
        cancel() {
          ac.abort();
        },
      });
    }

    const res = await this.#sandbox._execRaw({
      argv: ["/bin/cat", "--", guestPath],
      uid,
      gid,
      network: "offline",
      timeoutMs: opts.requestTimeoutMs ?? 30_000,
    });
    if (res.exitCode !== 0) {
      const msg = res.stderr.toString("utf8").trim();
      if (/No such file|not found/i.test(msg)) {
        throw new NotFoundError(`File not found: ${guestPath}`);
      }
      throw new SandboxError(`Failed to read ${guestPath}: ${msg || `exit ${res.exitCode}`}`);
    }
    if (format === "text") return res.stdout.toString("utf8");
    if (format === "bytes") {
      return new Uint8Array(res.stdout.buffer, res.stdout.byteOffset, res.stdout.byteLength);
    }
    return new Blob([res.stdout]);
  }

  async write(path, data, opts = {}) {
    this.#sandbox._assertAlive();
    const guestPath = this.#sandbox._resolveGuestPath(path);
    const buf = await toBuffer(data);
    const { uid, gid } = resolveUserIds(opts.user);
    const timeoutMs = opts.requestTimeoutMs ?? 60_000;

    if (buf.length <= MAX_SINGLE_WRITE_BYTES) {
      const res = await this.#sandbox._execRaw({
        argv: ["/bin/sh", "-c", 'mkdir -p -- "$(dirname -- "$1")" && exec cat > "$1"', "sh", guestPath],
        stdin: buf,
        uid,
        gid,
        network: "offline",
        timeoutMs,
      });
      if (res.exitCode !== 0) {
        throw new SandboxError(
          `Failed to write ${guestPath}: ${res.stderr.toString("utf8").trim() || `exit ${res.exitCode}`}`,
        );
      }
    } else {
      for (let off = 0; off < buf.length; off += MAX_SINGLE_WRITE_BYTES) {
        const slice = buf.subarray(off, Math.min(off + MAX_SINGLE_WRITE_BYTES, buf.length));
        const script =
          off === 0
            ? 'mkdir -p -- "$(dirname -- "$1")" && exec cat > "$1"'
            : 'exec cat >> "$1"';
        const res = await this.#sandbox._execRaw({
          argv: ["/bin/sh", "-c", script, "sh", guestPath],
          stdin: slice,
          uid,
          gid,
          network: "offline",
          timeoutMs,
        });
        if (res.exitCode !== 0) {
          throw new SandboxError(
            `Failed to write chunk to ${guestPath}: ${res.stderr.toString("utf8").trim() || `exit ${res.exitCode}`}`,
          );
        }
      }
    }

    return new WriteInfo({
      name: posix.basename(guestPath),
      type: FileType.FILE,
      path: guestPath,
    });
  }

  async writeFiles(files, opts = {}) {
    this.#sandbox._assertAlive();
    if (!Array.isArray(files)) {
      throw new InvalidArgumentError("writeFiles expects an array of { path, data }");
    }
    const results = [];
    for (const item of files) {
      results.push(await this.write(item.path, item.data, opts));
    }
    return results;
  }

  async getInfo(path, opts = {}) {
    this.#sandbox._assertAlive();
    const guestPath = this.#sandbox._resolveGuestPath(path);
    const { uid, gid } = resolveUserIds(opts.user);
    const res = await this.#sandbox._execRaw({
      argv: ["python3", "-c", GUEST_STAT_AND_LIST_PY, "info", guestPath],
      uid,
      gid,
      network: "offline",
      timeoutMs: opts.requestTimeoutMs ?? 15_000,
    });
    if (res.exitCode === 44) {
      throw new NotFoundError(`Path not found: ${guestPath}`);
    }
    if (res.exitCode !== 0) {
      // Minimal-image POSIX fallback when python3 is unavailable.
      const fb = await this.#sandbox._execRaw({
        argv: [
          "/bin/sh",
          "-c",
          'if [ -d "$1" ]; then printf "dir"; elif [ -e "$1" ] || [ -L "$1" ]; then printf "file"; else exit 44; fi',
          "sh",
          guestPath,
        ],
        uid,
        gid,
        network: "offline",
        timeoutMs: opts.requestTimeoutMs ?? 15_000,
      });
      if (fb.exitCode === 44) throw new NotFoundError(`Path not found: ${guestPath}`);
      if (fb.exitCode !== 0) {
        throw new SandboxError(`Failed to inspect ${guestPath}: ${res.stderr.toString("utf8").trim()}`);
      }
      return new EntryInfo({
        name: posix.basename(guestPath) || "/",
        type: fb.stdout.toString("utf8").trim() === "dir" ? FileType.DIR : FileType.FILE,
        path: guestPath,
      });
    }
    return new EntryInfo(JSON.parse(res.stdout.toString("utf8")));
  }

  async list(path, opts = {}) {
    this.#sandbox._assertAlive();
    const guestPath = this.#sandbox._resolveGuestPath(path);
    const depth = Math.max(1, Math.floor(opts.depth ?? 1));
    const { uid, gid } = resolveUserIds(opts.user);
    const res = await this.#sandbox._execRaw({
      argv: ["python3", "-c", GUEST_STAT_AND_LIST_PY, "list", guestPath, String(depth)],
      uid,
      gid,
      network: "offline",
      timeoutMs: opts.requestTimeoutMs ?? 20_000,
    });
    if (res.exitCode === 44) {
      throw new NotFoundError(`Directory not found: ${guestPath}`);
    }
    if (res.exitCode === 45) {
      throw new InvalidArgumentError(`Path is not a directory: ${guestPath}`);
    }
    if (res.exitCode !== 0) {
      throw new SandboxError(
        `Failed to list ${guestPath}: ${res.stderr.toString("utf8").trim() || `exit ${res.exitCode}`}`,
      );
    }
    const items = JSON.parse(res.stdout.toString("utf8"));
    return items.map((e) => new EntryInfo(e));
  }

  async exists(path, opts = {}) {
    this.#sandbox._assertAlive();
    const guestPath = this.#sandbox._resolveGuestPath(path);
    const { uid, gid } = resolveUserIds(opts.user);
    const res = await this.#sandbox._execRaw({
      argv: ["/bin/sh", "-c", '[ -e "$1" ] || [ -L "$1" ]', "sh", guestPath],
      uid,
      gid,
      network: "offline",
      timeoutMs: opts.requestTimeoutMs ?? 15_000,
    });
    return res.exitCode === 0;
  }

  async makeDir(path, opts = {}) {
    this.#sandbox._assertAlive();
    const guestPath = this.#sandbox._resolveGuestPath(path);
    const { uid, gid } = resolveUserIds(opts.user);
    const res = await this.#sandbox._execRaw({
      argv: [
        "/bin/sh",
        "-c",
        'if [ -d "$1" ]; then printf "0"; else mkdir -p -- "$1" && printf "1"; fi',
        "sh",
        guestPath,
      ],
      uid,
      gid,
      network: "offline",
      timeoutMs: opts.requestTimeoutMs ?? 15_000,
    });
    if (res.exitCode !== 0) {
      throw new SandboxError(
        `Failed to makeDir ${guestPath}: ${res.stderr.toString("utf8").trim() || `exit ${res.exitCode}`}`,
      );
    }
    return res.stdout.toString("utf8").trim() === "1";
  }

  async rename(oldPath, newPath, opts = {}) {
    this.#sandbox._assertAlive();
    const src = this.#sandbox._resolveGuestPath(oldPath);
    const dst = this.#sandbox._resolveGuestPath(newPath);
    const { uid, gid } = resolveUserIds(opts.user);
    const res = await this.#sandbox._execRaw({
      argv: [
        "/bin/sh",
        "-c",
        'if [ ! -e "$1" ] && [ ! -L "$1" ]; then exit 44; fi; mkdir -p -- "$(dirname -- "$2")" && mv -f -- "$1" "$2"',
        "sh",
        src,
        dst,
      ],
      uid,
      gid,
      network: "offline",
      timeoutMs: opts.requestTimeoutMs ?? 15_000,
    });
    if (res.exitCode === 44) throw new NotFoundError(`Path not found: ${src}`);
    if (res.exitCode !== 0) {
      throw new SandboxError(
        `Failed to rename ${src} -> ${dst}: ${res.stderr.toString("utf8").trim() || `exit ${res.exitCode}`}`,
      );
    }
    return this.getInfo(dst, opts);
  }

  async remove(path, opts = {}) {
    this.#sandbox._assertAlive();
    const guestPath = this.#sandbox._resolveGuestPath(path);
    const { uid, gid } = resolveUserIds(opts.user);
    const res = await this.#sandbox._execRaw({
      argv: ["/bin/rm", "-rf", "--", guestPath],
      uid,
      gid,
      network: "offline",
      timeoutMs: opts.requestTimeoutMs ?? 15_000,
    });
    if (res.exitCode !== 0) {
      throw new SandboxError(
        `Failed to remove ${guestPath}: ${res.stderr.toString("utf8").trim() || `exit ${res.exitCode}`}`,
      );
    }
  }

  async watchDir(path, onEvent, opts = {}) {
    this.#sandbox._assertAlive();
    const guestPath = this.#sandbox._resolveGuestPath(path);
    const recursive = Boolean(opts.recursive);
    const { uid, gid } = resolveUserIds(opts.user);

    // Prefer event-driven Linux kernel `inotify` (<2 ms latency) over polling when available.
    if (opts.useInotify !== false && this.#sandbox._canUseInotify()) {
      const broker = this.#sandbox._requireBroker();
      const sessionId = `e2b-watch-${Date.now().toString(36)}-${randomBytes(3).toString("hex")}`;
      const session = broker.openSession({
        timeoutMs: 0,
        sessionId,
        argv: ["python3", "-u", "-c", GUEST_INOTIFY_WATCH_PY, guestPath, recursive ? "1" : "0"],
        uid,
        gid,
        network: "offline",
        mounts: this.#sandbox._defaultMounts,
        pty: false,
        collectOutput: false,
      });

      let lineBuf = "";
      let ready = false;
      let stopped = false;
      let resolveReady;
      let rejectReady;
      const readyPromise = new Promise((res, rej) => {
        resolveReady = res;
        rejectReady = rej;
      });

      session.onStdout((chunk) => {
        if (stopped) return;
        lineBuf += chunk.toString("utf8");
        let nl = lineBuf.indexOf("\n");
        while (nl !== -1) {
          const line = lineBuf.slice(0, nl).trim();
          lineBuf = lineBuf.slice(nl + 1);
          if (!ready) {
            if (line === "INOTIFY_READY") {
              ready = true;
              resolveReady();
            }
          } else if (line.startsWith("{")) {
            try {
              const ev = JSON.parse(line);
              void Promise.resolve(onEvent(ev)).catch((err) => opts.onExit?.(err));
            } catch {}
          }
          nl = lineBuf.indexOf("\n");
        }
      });

      session.waitExit().then(
        () => {
          if (!ready) rejectReady(new Error("inotify watcher exited before ready"));
        },
        (err) => {
          if (!ready) rejectReady(err);
        },
      );

      let inotifyOk = false;
      try {
        await Promise.race([
          readyPromise,
          new Promise((_, rej) => {
            const t = setTimeout(() => rej(new Error("inotify ready timeout")), 1500);
            t.unref?.();
          }),
        ]);
        inotifyOk = true;
      } catch {
        stopped = true;
        try {
          await session.endStdin();
          session.signal("SIGKILL");
        } catch {}
        await Promise.race([
          session.waitExit().catch(() => {}),
          new Promise((r) => setTimeout(r, 200)),
        ]);
      }

      if (inotifyOk) {
        let timeoutTimer = null;
        const handle = {
          backend: "inotify",
          stop: async () => {
            if (stopped) return;
            stopped = true;
            if (timeoutTimer) clearTimeout(timeoutTimer);
            this.#sandbox._unregisterWatcher(handle);
            try {
              await session.endStdin();
            } catch {}
            await Promise.race([
              session.waitExit().catch(() => {}),
              new Promise((r) => {
                const t = setTimeout(() => {
                  try {
                    session.signal("SIGKILL");
                  } catch {}
                  r();
                }, 400);
                t.unref?.();
              }),
            ]);
            opts.onExit?.();
          },
        };
        if (typeof opts.timeoutMs === "number" && opts.timeoutMs > 0) {
          timeoutTimer = setTimeout(() => {
            void handle.stop();
          }, opts.timeoutMs);
          timeoutTimer.unref?.();
        }
        this.#sandbox._registerWatcher(handle);
        return handle;
      }
    }

    // Fallback polling watcher (used in mock unit tests or minimal images without python3/inotify).
    const depth = recursive ? 8 : 1;
    const intervalMs = Math.max(50, Math.floor(opts.intervalMs ?? 200));
    const snapshot = async () => {
      const entries = await this.list(guestPath, { depth, user: opts.user });
      const map = new Map();
      for (const e of entries) {
        const rel = posix.relative(guestPath, e.path);
        map.set(rel, `${e.type}:${e.size}:${e.modifiedTime?.getTime?.() ?? 0}`);
      }
      return map;
    };

    let prev = await snapshot();
    let stopped = false;
    let polling = false;

    const timer = setInterval(async () => {
      if (stopped || polling || this.#sandbox.isDisposed) return;
      polling = true;
      try {
        const cur = await snapshot();
        for (const [rel, sig] of cur.entries()) {
          if (!prev.has(rel)) {
            await onEvent({ type: FilesystemEventType.CREATE, name: rel });
          } else if (prev.get(rel) !== sig) {
            await onEvent({ type: FilesystemEventType.WRITE, name: rel });
          }
        }
        for (const rel of prev.keys()) {
          if (!cur.has(rel)) {
            await onEvent({ type: FilesystemEventType.REMOVE, name: rel });
          }
        }
        prev = cur;
      } catch (err) {
        opts.onExit?.(err);
      } finally {
        polling = false;
      }
    }, intervalMs);
    timer.unref?.();

    let timeoutTimer = null;
    const handle = {
      backend: "poll",
      stop: async () => {
        if (stopped) return;
        stopped = true;
        clearInterval(timer);
        if (timeoutTimer) clearTimeout(timeoutTimer);
        this.#sandbox._unregisterWatcher(handle);
        opts.onExit?.();
      },
    };

    if (typeof opts.timeoutMs === "number" && opts.timeoutMs > 0) {
      timeoutTimer = setTimeout(() => {
        void handle.stop();
      }, opts.timeoutMs);
      timeoutTimer.unref?.();
    }

    this.#sandbox._registerWatcher(handle);
    return handle;
  }
}

/**
 * E2B `sandbox.commands` execution API (foreground `broker_exec` + background `session_open`).
 */
class SandboxCommands {
  #sandbox;

  constructor(sandbox) {
    this.#sandbox = sandbox;
  }

  async run(cmd, opts = {}) {
    this.#sandbox._assertAlive();
    if (typeof cmd !== "string" || cmd.length === 0) {
      throw new InvalidArgumentError("commands.run requires a non-empty command string");
    }
    if (opts.background) {
      return this.start(cmd, opts);
    }

    const cwd = opts.cwd ? this.#sandbox._resolveGuestPath(opts.cwd) : this.#sandbox.defaultCwd;
    const { uid, gid } = resolveUserIds(opts.user);
    const env = this.#sandbox._buildJobEnv(opts.envs);
    const timeoutMs = opts.timeoutMs ?? 60_000;

    const res = await this.#sandbox._execRaw({
      argv: [this.#sandbox._guestShell, "-c", cmd],
      cwd,
      env,
      uid,
      gid,
      stdin: opts.stdin,
      network: opts.network ?? this.#sandbox._defaultNetwork,
      timeoutMs,
      onStdout: opts.onStdout ? (chunk) => opts.onStdout(chunk.toString("utf8")) : undefined,
      onStderr: opts.onStderr ? (chunk) => opts.onStderr(chunk.toString("utf8")) : undefined,
    });

    if (res.timedOut) {
      throw new TimeoutError(`Command timed out after ${timeoutMs}ms: ${cmd}`);
    }

    const stdout = res.stdout.toString("utf8");
    const stderr = res.stderr.toString("utf8");
    const result = new CommandResult({
      stdout,
      stderr,
      exitCode: res.exitCode,
      error: res.exitCode !== 0 ? stderr.trim() || `exit status ${res.exitCode}` : undefined,
    });
    if (res.exitCode !== 0) {
      throw new CommandExitError(result);
    }
    return result;
  }

  async start(cmd, opts = {}) {
    this.#sandbox._assertAlive();
    if (typeof cmd !== "string" || cmd.length === 0) {
      throw new InvalidArgumentError("commands.start requires a non-empty command string");
    }
    const cwd = opts.cwd ? this.#sandbox._resolveGuestPath(opts.cwd) : this.#sandbox.defaultCwd;
    const { uid, gid } = resolveUserIds(opts.user);
    const env = this.#sandbox._buildJobEnv(opts.envs);
    const record = this.#sandbox._spawnTrackedSession({
      argv: [this.#sandbox._guestShell, "-c", cmd],
      cmd,
      cwd,
      env,
      uid,
      gid,
      pty: false,
      tag: opts.tag,
      network: opts.network ?? this.#sandbox._defaultNetwork,
      timeoutMs: opts.timeoutMs,
    });
    if (opts.stdin !== undefined) {
      record.session.writeStdin(opts.stdin);
    }
    return new CommandHandle(this.#sandbox, record, {
      onStdout: opts.onStdout,
      onStderr: opts.onStderr,
    });
  }

  async list() {
    this.#sandbox._assertAlive();
    return this.#sandbox._listProcesses();
  }

  async connect(pid, opts = {}) {
    this.#sandbox._assertAlive();
    const record = this.#sandbox._getProcess(pid);
    return new CommandHandle(this.#sandbox, record, {
      onStdout: opts.onStdout,
      onStderr: opts.onStderr,
    });
  }

  async sendStdin(pid, data) {
    this.#sandbox._assertAlive();
    const record = this.#sandbox._getProcess(pid);
    record.session.writeStdin(data);
  }

  async kill(pid) {
    return this.#sandbox._killProcess(pid);
  }
}

/**
 * E2B `sandbox.pty` interactive pseudo-terminal API backed by Linux `/dev/ptmx`.
 */
class SandboxPty {
  #sandbox;

  constructor(sandbox) {
    this.#sandbox = sandbox;
  }

  async create(opts = {}) {
    this.#sandbox._assertAlive();
    const cols = Math.max(10, Math.min(500, Math.floor(opts.cols ?? 80)));
    const rows = Math.max(4, Math.min(200, Math.floor(opts.rows ?? 24)));
    const cwd = opts.cwd ? this.#sandbox._resolveGuestPath(opts.cwd) : this.#sandbox.defaultCwd;
    const { uid, gid } = resolveUserIds(opts.user);
    const env = this.#sandbox._buildJobEnv({ TERM: "xterm-256color", ...(opts.envs ?? {}) });
    const shell = this.#sandbox._guestShell;
    const record = this.#sandbox._spawnTrackedSession({
      argv: [shell, "-i"],
      cmd: `${shell} -i`,
      cwd,
      env,
      uid,
      gid,
      pty: true,
      cols,
      rows,
      network: opts.network ?? this.#sandbox._defaultNetwork,
      timeoutMs: opts.timeoutMs,
    });
    return new CommandHandle(this.#sandbox, record, { onData: opts.onData });
  }

  async connect(pid, opts = {}) {
    this.#sandbox._assertAlive();
    const record = this.#sandbox._getProcess(pid);
    return new CommandHandle(this.#sandbox, record, { onData: opts.onData });
  }

  async sendInput(pid, data) {
    this.#sandbox._assertAlive();
    const record = this.#sandbox._getProcess(pid);
    const buf =
      typeof data === "string"
        ? Buffer.from(data, "utf8")
        : Buffer.isBuffer(data)
          ? data
          : Buffer.from(data.buffer, data.byteOffset, data.byteLength);
    record.session.writeStdin(buf);
  }

  async resize(pid, size) {
    this.#sandbox._assertAlive();
    const record = this.#sandbox._getProcess(pid);
    const cols = Math.max(10, Math.min(500, Math.floor(size?.cols ?? 80)));
    const rows = Math.max(4, Math.min(200, Math.floor(size?.rows ?? 24)));
    await record.session.resize(cols, rows);
  }

  async kill(pid) {
    return this.#sandbox._killProcess(pid);
  }
}

/**
 * E2B-compatible sandbox paginator returned by `Sandbox.list()`.
 */
export class SandboxPaginator {
  #items;
  #offset = 0;
  #limit;

  constructor(items, limit = 100) {
    this.#items = [...items];
    this.#limit = Math.max(1, Math.floor(limit));
  }

  get hasNext() {
    return this.#offset < this.#items.length;
  }

  async nextItems() {
    if (!this.hasNext) return [];
    const slice = this.#items.slice(this.#offset, this.#offset + this.#limit);
    this.#offset += slice.length;
    return slice;
  }
}

function matchesMetadataQuery(metadata, queryMetadata) {
  if (!queryMetadata || typeof queryMetadata !== "object") return true;
  for (const [k, v] of Object.entries(queryMetadata)) {
    if (metadata?.[k] !== v) return false;
  }
  return true;
}

/**
 * E2B-compatible Sandbox and Code Interpreter backed by a hardware-isolated
 * `krun` Linux microVM (Windows WHP, macOS Apple Silicon HVF, Linux KVM).
 */
export class Sandbox {
  #sandboxId;
  #templateId;
  #machineName;
  #persistent;
  #removeOnKill;
  #envInfo;
  #broker;
  #wsio;
  #tempDir;
  #metadata;
  #envs;
  #startedAt;
  #endAt;
  #hostDomain;
  #defaultCwd;
  #defaultNetwork;
  #defaultMounts;
  #guestShell;
  #isMock;
  #killed = false;
  #killPromise = null;
  #timeoutTimer = null;
  #timeoutEpoch = 0;
  #procSeq = 0;
  #processes = new Map();
  #watchers = new Set();
  #codeContexts;
  #exitHook = null;

  constructor(init) {
    this.#sandboxId = init.sandboxId;
    this.#templateId = init.templateId ?? "base";
    this.#machineName = init.machineName;
    this.#persistent = Boolean(init.persistent);
    this.#removeOnKill = init.removeOnKill !== false;
    this.#envInfo = init.envInfo;
    this.#broker = init.broker;
    this.#wsio = init.wsio ?? null;
    this.#tempDir = init.tempDir ?? null;
    this.#metadata = { ...(init.metadata ?? {}) };
    this.#envs = { ...(init.envs ?? {}) };
    this.#startedAt = init.startedAt ?? new Date();
    this.#endAt = init.endAt ?? new Date(Date.now() + (init.timeoutMs ?? DEFAULT_TIMEOUT_MS));
    this.#hostDomain = init.hostDomain ?? "127.0.0.1";
    this.#defaultCwd = init.defaultCwd ?? DEFAULT_USER_CWD;
    this.#defaultNetwork = init.defaultNetwork ?? "online";
    this.#defaultMounts = init.defaultMounts ?? [];
    this.#guestShell = init.guestShell ?? "/bin/sh";
    this.#isMock = Boolean(init.isMock);

    this.files = new SandboxFilesystem(this);
    this.commands = new SandboxCommands(this);
    this.pty = new SandboxPty(this);
    this.#codeContexts = new CodeContextManager(this);

    ACTIVE_SANDBOXES.set(this.#sandboxId, this);
    if (init.timeoutMs !== null && init.timeoutMs !== undefined) {
      this.#scheduleTimeout(init.timeoutMs);
    }

    this.#exitHook = () => {
      if (this.#killed) return;
      this.#killed = true;
      ACTIVE_SANDBOXES.delete(this.#sandboxId);
      if (this.#persistent && this.#removeOnKill) {
        try {
          spawnSync(this.#envInfo.krunVmBin, ["machine", "stop", "--name", this.#machineName], {
            env: this.#envInfo.env,
            timeout: 3000,
            stdio: "ignore",
          });
        } catch {}
      }
      if (this.#tempDir) {
        try {
          rmSync(this.#tempDir, { recursive: true, force: true });
        } catch {}
        this.#tempDir = null;
      }
    };
    process.once("exit", this.#exitHook);
  }

  /**
   * Create and boot a new hardware-isolated `krun` microVM sandbox.
   * Accepts `Sandbox.create(opts)` or `Sandbox.create(template, opts)`.
   */
  static async create(templateOrOpts, maybeOpts) {
    let templateId = "base";
    let opts = {};
    if (typeof templateOrOpts === "string") {
      templateId = templateOrOpts;
      opts = maybeOpts ?? {};
    } else if (templateOrOpts && typeof templateOrOpts === "object") {
      opts = templateOrOpts;
      if (opts.template) templateId = String(opts.template);
    }

    const timeoutMs = opts.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    if (typeof timeoutMs !== "number" || !Number.isFinite(timeoutMs) || timeoutMs <= 0) {
      throw new InvalidArgumentError(`timeoutMs must be a positive number, got ${timeoutMs}`);
    }

    const sandboxId =
      opts.sandboxId || `sbx-${process.pid.toString(36)}-${randomBytes(5).toString("hex")}`;
    const machineName = opts.machineName || `krun-${sandboxId}`;
    const persistent = Boolean(opts.persistent || opts.machineName);
    const envInfo = discoverKrunEnvironment(opts);
    const tpl = resolveTemplate(templateId, envInfo.env);
    if (tpl) {
      opts = {
        ...tpl,
        ...opts,
        envs: { ...(tpl.envs ?? {}), ...(opts.envs ?? {}) },
        roBlocks: [...(tpl.roBlocks ?? []), ...(opts.roBlocks ?? [])],
      };
    }
    const effectiveEnvInfo = tpl && opts.image ? discoverKrunEnvironment(opts) : envInfo;

    if (opts._broker) {
      // Dependency-injection path for deterministic unit tests and formal replay harnesses.
      return new Sandbox({
        sandboxId,
        templateId,
        machineName,
        persistent: false,
        envInfo: effectiveEnvInfo,
        broker: opts._broker,
        metadata: opts.metadata,
        envs: opts.envs,
        timeoutMs,
        hostDomain: opts.hostDomain,
        defaultCwd: opts.cwd ?? DEFAULT_USER_CWD,
        defaultNetwork: opts.allowInternetAccess === false ? "offline" : (opts.network ?? "online"),
        guestShell: opts._guestShell ?? "/bin/sh",
        isMock: true,
      });
    }

    const { krunVmBin, image, env } = effectiveEnvInfo;

    const sciPackPath = opts.sciPack || env.KRUN_SCI_PACK?.trim() || undefined;
    let resolvedSciPack;
    if (sciPackPath) {
      resolvedSciPack = resolve(sciPackPath);
      if (!existsSync(resolvedSciPack)) {
        throw new InvalidArgumentError(`sciPack image not found: ${resolvedSciPack}`);
      }
    }

    const enableNet = opts.allowInternetAccess !== false && opts.enableNet !== false;
    const commonArgs = image ? ["--image", image] : [];
    if (enableNet) commonArgs.push("--net");
    if (opts.blockPrivate !== false) commonArgs.push("--block-private");
    if (Array.isArray(opts.egressAllowDomains) && opts.egressAllowDomains.length > 0) {
      commonArgs.push("--egress-allow-domains", opts.egressAllowDomains.join(","));
    }
    if (Array.isArray(opts.egressDenyDomains) && opts.egressDenyDomains.length > 0) {
      commonArgs.push("--egress-deny-domains", opts.egressDenyDomains.join(","));
    }
    const roBlocks = Array.isArray(opts.roBlocks) ? [...opts.roBlocks] : [];
    if (resolvedSciPack) {
      const sciSpec = `${resolvedSciPack}:/opt/krun/sci:ext4`;
      if (!roBlocks.includes(sciSpec)) roBlocks.push(sciSpec);
    }
    for (const spec of roBlocks) commonArgs.push("--ro-block", spec);
    if (Array.isArray(opts.cacheBlocks)) {
      for (const spec of opts.cacheBlocks) commonArgs.push("--cache-block", spec);
    }

    const connectEnv = { ...env };
    if (typeof opts.vcpus === "number" && opts.vcpus > 0) {
      connectEnv.KRUN_VM_SMP = String(Math.floor(opts.vcpus));
    } else if (resolvedSciPack) {
      connectEnv.KRUN_VM_SMP = "4";
    }
    if (typeof opts.vmMemoryMiB === "number" && opts.vmMemoryMiB > 0) {
      connectEnv.KRUN_VM_MEMORY_MIB = String(Math.floor(opts.vmMemoryMiB));
    } else if (resolvedSciPack) {
      connectEnv.KRUN_VM_MEMORY_MIB = "2048";
    }

    let broker;
    let wsio = null;
    let tempDir = null;
    let defaultMounts = [];
    let defaultCwd = opts.cwd ?? DEFAULT_USER_CWD;

    const canonical = opts.workspaceDir ? realpathSync(resolve(opts.workspaceDir)) : null;
    if (canonical && !statSync(canonical).isDirectory()) {
      throw new SandboxError(`Not a directory: ${canonical}`);
    }
    let created = false;
    try {
      if (!persistent) {
        // Single-process fused ephemeral boot (153 ms macOS / 221 ms Linux / 376 ms Windows+EDR).
        if (isWindows() && !connectEnv.KRUN_VM_STATE_DIR) {
          tempDir = mkdtempSync(join(tmpdir(), "ke2b-"));
          connectEnv.KRUN_VM_STATE_DIR = tempDir;
        }
        broker = await BrokerClient.connect({
          krunVmBin,
          machineName,
          autoStart: true,
          ephemeral: true,
          inlineWorkspaceIo: Boolean(opts.workspaceDir),
          createArgs: commonArgs,
          env: connectEnv,
        });

        if (opts.workspaceDir) {
          const leaseId = "e2b-ws";
          await broker.mountWorkspace(leaseId, DEFAULT_WORKSPACE_MOUNT, {
            fuseToken: randomBytes(32).toString("hex"),
            hostPath: canonical,
            readOnly: Boolean(opts.workspaceReadOnly),
          });
          defaultMounts = [
            { leaseId, guestPath: DEFAULT_WORKSPACE_MOUNT, readOnly: Boolean(opts.workspaceReadOnly) },
          ];
          if (!opts.cwd) defaultCwd = DEFAULT_WORKSPACE_MOUNT;
        }
      } else {
        // Persistent named microVM supporting cross-process `Sandbox.connect(sandboxId)`.
        if (opts.workspaceDir) {
          tempDir = mkdtempSync(join(tmpdir(), "ke2b-"));
          wsio = await WsIoLeaseServer.start({
            krunVmBin,
            endpoint: join(tempDir, "w.sock"),
            env: connectEnv,
          });
        }
        const createArgs = ["machine", "create", "--name", machineName, ...commonArgs];
        if (wsio) createArgs.push("--host-tools-endpoint", wsio.endpoint);
        await execFileAsync(krunVmBin, createArgs, { env: connectEnv });
        created = true;

        broker = await BrokerClient.connect({
          krunVmBin,
          machineName,
          autoStart: true,
          env: connectEnv,
        });

        if (opts.workspaceDir && wsio) {
          const token = randomBytes(32).toString("hex");
          await wsio.addLease(token, canonical, { readOnly: Boolean(opts.workspaceReadOnly) });
          const leaseId = "e2b-ws";
          await broker.mountWorkspace(leaseId, DEFAULT_WORKSPACE_MOUNT, {
            fuseToken: token,
            readOnly: Boolean(opts.workspaceReadOnly),
          });
          defaultMounts = [
            { leaseId, guestPath: DEFAULT_WORKSPACE_MOUNT, readOnly: Boolean(opts.workspaceReadOnly) },
          ];
          if (!opts.cwd) defaultCwd = DEFAULT_WORKSPACE_MOUNT;
        }
      }

      const readyTools = broker.readyInfo?.guestTools;
      const guestShell =
        typeof readyTools?.shell === "string" && readyTools.shell.startsWith("/")
          ? readyTools.shell
          : "/bin/sh";

      // Bootstrap standard E2B `/home/user` owned by uid 2000:2000 on overlayfs (~1 ms).
      await broker
        .exec({
          argv: ["/bin/sh", "-c", "mkdir -p /home/user && chown 2000:2000 /home/user && chmod 0755 /home/user"],
          uid: 0,
          gid: 0,
          network: "offline",
          timeoutMs: 5_000,
        })
        .catch(() => {});

      const startedAt = new Date();
      const endAt = new Date(startedAt.getTime() + timeoutMs);
      const defaultNetwork = enableNet ? (opts.network ?? "online") : "offline";

      if (persistent) {
        writePersistentRecord(connectEnv, {
          sandboxId,
          machineName,
          templateId,
          metadata: opts.metadata ?? {},
          envs: opts.envs ?? {},
          startedAt: startedAt.toISOString(),
          endAt: endAt.toISOString(),
          defaultCwd,
          defaultNetwork,
          hostDomain: opts.hostDomain ?? "127.0.0.1",
        });
      }

      return new Sandbox({
        sandboxId,
        templateId,
        machineName,
        persistent,
        removeOnKill: opts.removeOnKill !== false,
        envInfo: { ...envInfo, env: connectEnv },
        broker,
        wsio,
        tempDir,
        metadata: opts.metadata,
        envs: opts.envs,
        startedAt,
        endAt,
        timeoutMs,
        hostDomain: opts.hostDomain,
        defaultCwd,
        defaultNetwork,
        defaultMounts,
        guestShell,
      });
    } catch (error) {
      if (broker) await broker.shutdown({ fast: true }).catch(() => {});
      if (created) {
        await execFileAsync(krunVmBin, ["machine", "delete", "--name", machineName, "--force"],
          { env: connectEnv }).catch(() => {});
      }
      if (wsio) await wsio.close().catch(() => {});
      if (tempDir) {
        try { rmSync(tempDir, { recursive: true, force: true }); } catch {}
      }
      throw error;
    }
  }

  /**
   * Reconnect to an active in-process or persistent sandbox by ID.
   */
  static async connect(sandboxId, opts = {}) {
    if (typeof sandboxId !== "string" || sandboxId.length === 0) {
      throw new InvalidArgumentError("sandboxId must be a non-empty string");
    }
    const live = ACTIVE_SANDBOXES.get(sandboxId);
    if (live && !live.isDisposed) {
      if (typeof opts.timeoutMs === "number") {
        await live.setTimeout(opts.timeoutMs);
      }
      return live;
    }

    const envInfo = discoverKrunEnvironment(opts);
    const rec = readPersistentRecord(envInfo.env, sandboxId);
    if (!rec) {
      throw new NotFoundError(`Sandbox not found: ${sandboxId}`);
    }

    let status;
    try {
      const { stdout } = await execFileAsync(
        envInfo.krunVmBin,
        ["machine", "status", "--name", rec.machineName, "--json"],
        { env: envInfo.env },
      );
      status = JSON.parse(stdout);
    } catch {
      deletePersistentRecord(envInfo.env, sandboxId);
      throw new NotFoundError(`Sandbox not found: ${sandboxId}`);
    }

    if (status.state !== "running" && opts.autoStart === false) {
      throw new NotFoundError(`Sandbox ${sandboxId} is not running`);
    }

    const broker = await BrokerClient.connect({
      krunVmBin: envInfo.krunVmBin,
      machineName: rec.machineName,
      autoStart: true,
      env: envInfo.env,
    });
    const readyTools = broker.readyInfo?.guestTools;
    const guestShell =
      typeof readyTools?.shell === "string" && readyTools.shell.startsWith("/")
        ? readyTools.shell
        : "/bin/sh";

    const timeoutMs =
      typeof opts.timeoutMs === "number"
        ? opts.timeoutMs
        : Math.max(1000, new Date(rec.endAt).getTime() - Date.now());

    return new Sandbox({
      sandboxId: rec.sandboxId,
      templateId: rec.templateId,
      machineName: rec.machineName,
      persistent: true,
      removeOnKill: opts.removeOnKill !== false,
      envInfo,
      broker,
      metadata: rec.metadata,
      envs: rec.envs,
      startedAt: new Date(rec.startedAt),
      endAt: new Date(Date.now() + timeoutMs),
      timeoutMs,
      hostDomain: rec.hostDomain ?? "127.0.0.1",
      defaultCwd: rec.defaultCwd ?? DEFAULT_USER_CWD,
      defaultNetwork: rec.defaultNetwork ?? "online",
      guestShell,
    });
  }

  /**
   * List running sandboxes (returns an E2B `SandboxPaginator`).
   */
  static list(opts = {}) {
    const queryMeta = opts.query?.metadata;
    const seen = new Set();
    const items = [];

    for (const sbx of ACTIVE_SANDBOXES.values()) {
      if (sbx.isDisposed) continue;
      seen.add(sbx.sandboxId);
      const info = sbx._syncInfo();
      if (matchesMetadataQuery(info.metadata, queryMeta)) {
        items.push(info);
      }
    }

    const envInfo = discoverKrunEnvironment(opts);
    for (const rec of listPersistentRecords(envInfo.env)) {
      if (seen.has(rec.sandboxId)) continue;
      if (matchesMetadataQuery(rec.metadata, queryMeta)) {
        items.push(
          new SandboxInfo({
            sandboxId: rec.sandboxId,
            templateId: rec.templateId,
            name: rec.machineName,
            metadata: rec.metadata,
            startedAt: rec.startedAt,
            endAt: rec.endAt,
          }),
        );
      }
    }

    return new SandboxPaginator(items, opts.limit ?? 100);
  }

  /**
   * Kill a sandbox by ID (returns `true` if killed, `false` if not found).
   */
  static async kill(sandboxId, opts = {}) {
    const live = ACTIVE_SANDBOXES.get(sandboxId);
    if (live) {
      return live.kill();
    }
    const envInfo = discoverKrunEnvironment(opts);
    const rec = readPersistentRecord(envInfo.env, sandboxId);
    if (!rec) return false;
    deletePersistentRecord(envInfo.env, sandboxId);
    await execFileAsync(envInfo.krunVmBin, ["machine", "stop", "--name", rec.machineName], {
      env: envInfo.env,
    }).catch(() => {});
    await execFileAsync(
      envInfo.krunVmBin,
      ["machine", "delete", "--name", rec.machineName, "--force"],
      { env: envInfo.env },
    ).catch(() => {});
    return true;
  }

  get sandboxId() {
    return this.#sandboxId;
  }

  get defaultCwd() {
    return this.#defaultCwd;
  }

  get isDisposed() {
    return this.#killed;
  }

  get _guestShell() {
    return this.#guestShell;
  }

  get _defaultNetwork() {
    return this.#defaultNetwork;
  }

  get _defaultMounts() {
    return this.#defaultMounts;
  }

  get _activeProcessCount() {
    return this.#processes.size;
  }

  get _activeCodeSessionCount() {
    return this.#codeContexts.activeSessionCount;
  }

  _canUseInotify() {
    return !this.#isMock;
  }

  _assertAlive() {
    if (this.#killed || this.#broker?.isClosed) {
      throw new SandboxError(`Sandbox "${this.#sandboxId}" is not running`);
    }
  }

  _requireBroker() {
    this._assertAlive();
    return this.#broker;
  }

  _resolveGuestPath(rawPath) {
    return validateGuestPath(rawPath, this.#defaultCwd);
  }

  _buildJobEnv(extraEnvs) {
    const merged = { HOME: this.#defaultCwd, ...this.#envs };
    if (extraEnvs && typeof extraEnvs === "object") {
      for (const [k, v] of Object.entries(extraEnvs)) {
        if (v !== undefined && v !== null) merged[k] = String(v);
      }
    }
    return merged;
  }

  _execRaw(opts) {
    const broker = this._requireBroker();
    return broker.exec({
      ...opts,
      mounts: opts.mounts ?? this.#defaultMounts,
    });
  }

  _registerWatcher(handle) {
    this.#watchers.add(handle);
  }

  _unregisterWatcher(handle) {
    this.#watchers.delete(handle);
  }

  _spawnTrackedSession({ argv, cmd, cwd, env, uid, gid, pty, cols, rows, tag, network, timeoutMs }) {
    const broker = this._requireBroker();
    const pid = ++this.#procSeq;
    const sessionId = `e2b-${pty ? "pty" : "cmd"}-${pid}`;
    const started = performance.now();
    const session = broker.openSession({
      timeoutMs: timeoutMs ?? 0,
      sessionId,
      argv,
      cwd,
      env,
      uid,
      gid,
      pty,
      cols,
      rows,
      network,
      mounts: this.#defaultMounts,
      collectOutput: true,
    });

    const record = {
      pid,
      sessionId,
      session,
      cmd,
      cwd,
      envs: env ?? {},
      tag,
      pty,
      stdoutBuf: "",
      stderrBuf: "",
      exitCode: undefined,
      error: undefined,
      exited: false,
      timeoutTimer: null,
      exitPromise: null,
    };

    session.onStdout((chunk) => {
      record.stdoutBuf += chunk.toString("utf8");
    });
    session.onStderr((chunk) => {
      record.stderrBuf += chunk.toString("utf8");
    });

    if (typeof timeoutMs === "number" && Number.isFinite(timeoutMs) && timeoutMs > 0) {
      record.timeoutTimer = setTimeout(() => {
        if (!record.exited) {
          record.error = `Process timed out after ${timeoutMs}ms`;
          try {
            session.signal("SIGKILL");
          } catch {}
        }
      }, Math.max(0, timeoutMs - (performance.now() - started)));
      record.timeoutTimer.unref?.();
    }

    record.exitPromise = session.waitExit().then(
      (res) => {
        record.exited = true;
        if (record.timeoutTimer) clearTimeout(record.timeoutTimer);
        this.#processes.delete(pid);
        record.exitCode = res.exitCode;
        const stdout = res.stdout.toString("utf8");
        const stderr = res.stderr.toString("utf8");
        record.stdoutBuf = stdout;
        record.stderrBuf = stderr;
        return new CommandResult({
          stdout,
          stderr,
          exitCode: res.exitCode,
          error: record.error || (res.exitCode !== 0 ? stderr.trim() || `exit status ${res.exitCode}` : undefined),
        });
      },
      (err) => {
        record.exited = true;
        if (record.timeoutTimer) clearTimeout(record.timeoutTimer);
        this.#processes.delete(pid);
        record.error = err?.message ?? String(err);
        throw err;
      },
    );
    // Avoid unhandled rejection warnings when callers don't immediately await wait().
    record.exitPromise.catch(() => {});

    this.#processes.set(pid, record);
    return record;
  }

  _getProcess(pid) {
    const record = this.#processes.get(Number(pid));
    if (!record || record.exited) {
      throw new NotFoundError(`Process not found: ${pid}`);
    }
    return record;
  }

  _listProcesses() {
    return Array.from(this.#processes.values())
      .filter((r) => !r.exited)
      .map(
        (r) =>
          new ProcessInfo({
            pid: r.pid,
            tag: r.tag,
            cmd: r.cmd,
            args: [],
            envs: r.envs,
            cwd: r.cwd,
          }),
      );
  }

  async _killProcess(pid) {
    const record = this.#processes.get(Number(pid));
    if (!record || record.exited) return false;
    try {
      record.session.signal("SIGKILL");
    } catch {}
    await Promise.race([
      record.exitPromise.catch(() => {}),
      new Promise((res) => {
        const t = setTimeout(res, 2000);
        t.unref?.();
      }),
    ]);
    return true;
  }

  #scheduleTimeout(timeoutMs) {
    const epoch = ++this.#timeoutEpoch;
    if (this.#timeoutTimer) {
      clearTimeout(this.#timeoutTimer);
      this.#timeoutTimer = null;
    }
    this.#endAt = new Date(Date.now() + timeoutMs);
    this.#timeoutTimer = setTimeout(() => {
      // Stale-timer guard: only kill if this epoch is still active and sandbox is alive.
      if (this.#timeoutEpoch !== epoch || this.#killed) return;
      void this.kill();
    }, timeoutMs);
    this.#timeoutTimer.unref?.();
  }

  /**
   * Extend or update the sandbox's auto-termination timeout from now.
   */
  async setTimeout(timeoutMs) {
    this._assertAlive();
    if (typeof timeoutMs !== "number" || !Number.isFinite(timeoutMs) || timeoutMs <= 0) {
      throw new InvalidArgumentError(`timeoutMs must be a positive number, got ${timeoutMs}`);
    }
    this.#scheduleTimeout(timeoutMs);
    if (this.#persistent) {
      const rec = readPersistentRecord(this.#envInfo.env, this.#sandboxId);
      if (rec) {
        rec.endAt = this.#endAt.toISOString();
        writePersistentRecord(this.#envInfo.env, rec);
      }
    }
  }

  /**
   * Return the host-accessible `host:port` endpoint for a TCP port listening inside the sandbox.
   * `krun` automatically forwards guest loopback ports to host `127.0.0.1:<port>` & `[::1]:<port>`.
   */
  getHost(port) {
    this._assertAlive();
    const n = Number(port);
    if (!Number.isInteger(n) || n < 1 || n > 65535) {
      throw new InvalidArgumentError(`Invalid port number: ${port}`);
    }
    return `${this.#hostDomain}:${n}`;
  }

  _syncInfo() {
    return new SandboxInfo({
      sandboxId: this.#sandboxId,
      templateId: this.#templateId,
      name: this.#machineName,
      metadata: this.#metadata,
      startedAt: this.#startedAt,
      endAt: this.#endAt,
    });
  }

  async getInfo() {
    this._assertAlive();
    return this._syncInfo();
  }

  /**
   * Collect live CPU, memory, and disk utilization metrics from inside the microVM.
   */
  async getMetrics() {
    this._assertAlive();
    const res = await this._execRaw({
      argv: ["python3", "-c", GUEST_METRICS_PY, this.#defaultCwd],
      network: "offline",
      timeoutMs: 10_000,
    });
    if (res.exitCode !== 0) {
      throw new SandboxError(
        `Failed to read sandbox metrics: ${res.stderr.toString("utf8").trim() || `exit ${res.exitCode}`}`,
      );
    }
    return [new SandboxMetric(JSON.parse(res.stdout.toString("utf8")))];
  }

  async isRunning() {
    if (this.#killed || !this.#broker || this.#broker.isClosed) return false;
    try {
      await this.#broker.health();
      return !this.#killed;
    } catch {
      return false;
    }
  }

  // ── Code Interpreter API (`@e2b/code-interpreter` compatible) ──

  async runCode(code, opts = {}) {
    return this.#codeContexts.runCode(code, opts);
  }

  async createCodeContext(opts = {}) {
    return this.#codeContexts.createContext(opts);
  }

  async listCodeContexts() {
    return this.#codeContexts.listContexts();
  }

  async restartCodeContext(context) {
    return this.#codeContexts.restartContext(context);
  }

  async removeCodeContext(context) {
    return this.#codeContexts.removeContext(context);
  }

  /**
   * Terminate the sandbox and release all guest contexts, processes, timers, and VM resources.
   * Idempotent: returns `true` on the call that killed it, `false` if already killed.
   */
  async kill() {
    if (this.#killed) {
      if (this.#killPromise) await this.#killPromise;
      return false;
    }
    this.#killed = true;
    this.#timeoutEpoch += 1;
    if (this.#timeoutTimer) {
      clearTimeout(this.#timeoutTimer);
      this.#timeoutTimer = null;
    }
    ACTIVE_SANDBOXES.delete(this.#sandboxId);

    this.#killPromise = (async () => {
      // Stop all directory watchers.
      for (const w of Array.from(this.#watchers)) {
        await w.stop().catch(() => {});
      }
      this.#watchers.clear();

      // Drain and close all code interpreter contexts.
      await this.#codeContexts.disposeAll().catch(() => {});

      // Terminate all running background commands and PTYs.
      const procs = Array.from(this.#processes.values());
      await Promise.allSettled(
        procs.map(async (r) => {
          if (r.timeoutTimer) clearTimeout(r.timeoutTimer);
          try {
            r.session.signal("SIGKILL");
          } catch {}
          await Promise.race([
            r.exitPromise.catch(() => {}),
            new Promise((res) => {
              const t = setTimeout(res, 1000);
              t.unref?.();
            }),
          ]);
        }),
      );
      this.#processes.clear();

      const broker = this.#broker;
      const wsio = this.#wsio;
      this.#broker = null;
      this.#wsio = null;

      if (broker) {
        await broker.shutdown({ fast: !this.#persistent }).catch(() => {});
      }
      if (wsio) {
        await wsio.close().catch(() => {});
      }

      if (this.#persistent && this.#removeOnKill) {
        deletePersistentRecord(this.#envInfo.env, this.#sandboxId);
        await execFileAsync(
          this.#envInfo.krunVmBin,
          ["machine", "stop", "--name", this.#machineName],
          { env: this.#envInfo.env },
        ).catch(() => {});
        await execFileAsync(
          this.#envInfo.krunVmBin,
          ["machine", "delete", "--name", this.#machineName, "--force"],
          { env: this.#envInfo.env },
        ).catch(() => {});
      }

      if (this.#tempDir) {
        try {
          rmSync(this.#tempDir, { recursive: true, force: true });
        } catch {}
        this.#tempDir = null;
      }

      if (this.#exitHook) {
        process.off("exit", this.#exitHook);
        this.#exitHook = null;
      }
    })();

    await this.#killPromise;
    return true;
  }

  async [Symbol.asyncDispose]() {
    await this.kill();
  }
}

/** Alias matching `@e2b/code-interpreter` `CodeInterpreter` import style. */
export const CodeInterpreter = Sandbox;
