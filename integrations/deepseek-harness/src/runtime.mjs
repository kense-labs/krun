import { execFile, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { existsSync, lstatSync, mkdtempSync, realpathSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const { BrokerClient, WsIoLeaseServer } = await import("@kense-labs/krun-client").catch(
  () => import("../../../sdks/typescript/src/index.mjs"),
);

const execFileAsync = promisify(execFile);
const PACKAGE_DIR = dirname(dirname(fileURLToPath(import.meta.url)));
const REPO_ROOT_GUESS = resolve(PACKAGE_DIR, "../..");
const DEFAULT_GUEST_WORKSPACE = "/mnt/workspace";

function isWindows() {
  return process.platform === "win32";
}

function krunVmBinName() {
  return isWindows() ? "krun-vm.exe" : "krun-vm";
}

/**
 * Resolve host `krun-vm`, runtime directory, and guest rootfs image automatically
 * from explicit config, environment variables, or a local krun checkout.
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

/**
 * Canonicalize an existing host directory, optionally rejecting symlinks.
 */
export function resolveHostDirectory(dirPath, { rejectSymlink = false, label = "directory" } = {}) {
  if (typeof dirPath !== "string" || dirPath.length === 0 || dirPath.includes("\0")) {
    throw new Error(`krun-shell: invalid ${label}: ${JSON.stringify(dirPath)}`);
  }
  if (!isAbsolute(dirPath)) {
    throw new Error(`krun-shell: ${label} must be an absolute path: ${dirPath}`);
  }
  let lstat;
  try {
    lstat = lstatSync(dirPath);
  } catch (err) {
    throw new Error(`krun-shell: ${label} does not exist (${dirPath}): ${err.message}`);
  }
  if (rejectSymlink && lstat.isSymbolicLink()) {
    throw new Error(`krun-shell: ${label} must not be a symlink: ${dirPath}`);
  }
  const st = statSync(dirPath);
  if (!st.isDirectory()) {
    throw new Error(`krun-shell: ${label} is not a directory: ${dirPath}`);
  }
  return realpathSync(dirPath);
}

/**
 * Map a host working directory inside `workspaceRoot` into the guest mount path.
 * Returns `null` if `targetPath` lies outside `workspaceRoot`.
 */
export function mapHostPathToGuest(
  workspaceRoot,
  targetPath,
  guestMountRoot = DEFAULT_GUEST_WORKSPACE,
) {
  const normRoot = existsSync(workspaceRoot) ? realpathSync(workspaceRoot) : resolve(workspaceRoot);
  const normTarget = existsSync(targetPath) ? realpathSync(targetPath) : resolve(targetPath);
  const rel = relative(normRoot, normTarget);
  if (rel === "") return guestMountRoot;
  if (rel === ".." || rel.startsWith(`..${sep}`) || isAbsolute(rel)) {
    return null;
  }
  const posixRel = rel.split(sep).filter(Boolean).join("/");
  return `${guestMountRoot}/${posixRel}`;
}

/**
 * Persistent krun microVM runtime manager for DeepSeek Harness (`ctx.shell`).
 * Lazily boots a single warm microVM + dynamic FUSE-over-vsock lease server on
 * first command, deduplicates concurrent per-(workspace, readOnly) mounts via
 * single-flight promises, and tears down cleanly without leaking leases or VMs.
 */
export class KrunMicroVmRuntime {
  #config;
  #envInfo;
  #machineName;
  #managedMachine;
  #ephemeralBroker = false;
  #inlineWsIo = false;
  #guestWorkspacePath;
  #tempDir = null;
  #wsio = null;
  #broker = null;
  #guestShell = "/bin/sh";
  #guestTools = {
    bash: false,
    python3: false,
    node: false,
    npm: false,
    git: false,
    uv: false,
    sci: [],
  };
  #startPromise = null;
  #disposed = false;
  #vmStopped = false;
  #leases = new Map();
  #leaseInflight = new Map();
  #leaseSeq = 0;
  #exitHook = null;

  constructor(config = {}) {
    this.#config = config;
    this.#envInfo = discoverKrunEnvironment(config);
    this.#managedMachine = !config.connectExisting;
    const suffix = randomBytes(4).toString("hex");
    if (config.machineName !== undefined) {
      if (
        typeof config.machineName !== "string" ||
        !/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(config.machineName) ||
        config.machineName.includes("..")
      ) {
        throw new Error(`krun-shell: invalid machineName: ${JSON.stringify(config.machineName)}`);
      }
    }
    this.#machineName = config.machineName || `dsh-krun-${process.pid}-${suffix}`;
    this.#guestWorkspacePath = config.guestWorkspacePath || DEFAULT_GUEST_WORKSPACE;
    if (
      typeof this.#guestWorkspacePath !== "string" ||
      !this.#guestWorkspacePath.startsWith("/mnt/") ||
      this.#guestWorkspacePath.includes("\0") ||
      this.#guestWorkspacePath.includes("\\") ||
      this.#guestWorkspacePath.includes("//") ||
      this.#guestWorkspacePath.split("/").includes("..") ||
      this.#guestWorkspacePath.split("/").includes(".")
    ) {
      throw new Error(
        `krun-shell: guestWorkspacePath must be a clean path under "/mnt/", got ${this.#guestWorkspacePath}`,
      );
    }
  }

  get machineName() {
    return this.#machineName;
  }

  get guestShell() {
    return this.#guestShell;
  }

  get guestTools() {
    return { ...this.#guestTools, sci: [...this.#guestTools.sci] };
  }

  get guestWorkspacePath() {
    return this.#guestWorkspacePath;
  }

  get activeLeaseCount() {
    return this.#leases.size;
  }

  async ensureStarted() {
    if (this.#disposed) {
      throw new Error("krun-shell: runtime has been disposed");
    }
    if (this.#broker) return;
    if (!this.#startPromise) {
      this.#startPromise = this.#startInternal().catch((err) => {
        this.#startPromise = null;
        throw err;
      });
    }
    await this.#startPromise;
    if (this.#disposed) {
      throw new Error("krun-shell: runtime was disposed during startup");
    }
  }

  async #startInternal() {
    const { krunVmBin, image, env } = this.#envInfo;
    const useFusedEphemeral =
      this.#managedMachine &&
      !this.#config.machineName &&
      this.#config.stopVmOnDispose !== false &&
      this.#config.removeVmOnDispose !== false;

    let connectEnv = env;
    let inlineCreateArgs;

    if (this.#managedMachine) {
      const sciPackPath = this.#config.sciPack || env.KRUN_SCI_PACK?.trim() || undefined;
      let resolvedSciPack;
      if (sciPackPath) {
        resolvedSciPack = resolve(sciPackPath);
        if (!existsSync(resolvedSciPack)) {
          throw new Error(`krun-shell: sciPack image not found: ${resolvedSciPack}`);
        }
      }

      const commonArgs = image ? ["--image", image] : [];
      if (this.#config.enableNet !== false) {
        commonArgs.push("--net");
      }
      if (this.#config.blockPrivate !== false) {
        commonArgs.push("--block-private");
      }
      if (Array.isArray(this.#config.egressAllowDomains) && this.#config.egressAllowDomains.length > 0) {
        commonArgs.push("--egress-allow-domains", this.#config.egressAllowDomains.join(","));
      }
      if (Array.isArray(this.#config.egressDenyDomains) && this.#config.egressDenyDomains.length > 0) {
        commonArgs.push("--egress-deny-domains", this.#config.egressDenyDomains.join(","));
      }
      const roBlocks = [];
      if (Array.isArray(this.#config.roBlocks)) {
        for (const spec of this.#config.roBlocks) {
          if (typeof spec === "string" && spec.trim().length > 0) roBlocks.push(spec.trim());
        }
      }
      if (resolvedSciPack) {
        const sciSpec = `${resolvedSciPack}:/opt/krun/sci:ext4`;
        if (!roBlocks.includes(sciSpec)) roBlocks.push(sciSpec);
      }
      for (const spec of roBlocks) {
        commonArgs.push("--ro-block", spec);
      }

      if (Array.isArray(this.#config.cacheBlocks)) {
        for (const spec of this.#config.cacheBlocks) {
          if (typeof spec === "string" && spec.trim().length > 0) {
            commonArgs.push("--cache-block", spec.trim());
          }
        }
      }

      // Default to generous compute headroom when a scientific pack is attached.
      // krun-vm reads VM vCPU & RAM sizing from KRUN_VM_SMP and KRUN_VM_MEMORY_MIB.
      const effectiveVcpus =
        typeof this.#config.vcpus === "number" && this.#config.vcpus > 0
          ? Math.floor(this.#config.vcpus)
          : sciPackPath
            ? 4
            : undefined;
      const effectiveMemoryMiB =
        typeof this.#config.vmMemoryMiB === "number" && this.#config.vmMemoryMiB > 0
          ? Math.floor(this.#config.vmMemoryMiB)
          : sciPackPath
            ? 2048
            : undefined;

      const createEnv = { ...env };
      if (effectiveVcpus !== undefined) {
        createEnv.KRUN_VM_SMP = String(effectiveVcpus);
      }
      if (effectiveMemoryMiB !== undefined) {
        createEnv.KRUN_VM_MEMORY_MIB = String(effectiveMemoryMiB);
      }

      if (useFusedEphemeral) {
        // Single-process fused boot: in-process workspace-io + zero-copy root overlay +
        // in-process VMM (Windows/Linux) eliminates 3 serial krun-vm spawns!
        this.#ephemeralBroker = true;
        this.#inlineWsIo = true;
        // On Windows, isolate ephemeral state inside a short temp dir so dispose() deletes
        // root-overlay.qcow2 + boot.log in 0.5ms with zero extra krun-vm.exe calls (Unix
        // keeps shared KRUN_VM_STATE_DIR so rootfs-templates/<digest> stays warm across sessions).
        if (isWindows() && !createEnv.KRUN_VM_STATE_DIR) {
          this.#tempDir = mkdtempSync(join(tmpdir(), "kr-"));
          createEnv.KRUN_VM_STATE_DIR = this.#tempDir;
        }
        connectEnv = createEnv;
        inlineCreateArgs = commonArgs;
      } else {
        // Persistent / named machine path: standalone WsIoLeaseServer + machine create.
        this.#tempDir = mkdtempSync(join(tmpdir(), "kr-"));
        const endpoint = join(this.#tempDir, "w.sock");
        this.#wsio = await WsIoLeaseServer.start({ krunVmBin, endpoint, env });

        if (this.#config.machineName) {
          await execFileAsync(krunVmBin, ["machine", "stop", "--name", this.#machineName], { env }).catch(() => {});
          await execFileAsync(krunVmBin, ["machine", "remove", "--name", this.#machineName], { env }).catch(() => {});
        }

        const createArgs = [
          "machine",
          "create",
          "--name",
          this.#machineName,
          "--host-tools-endpoint",
          this.#wsio.endpoint,
          ...commonArgs,
        ];
        try {
          await execFileAsync(krunVmBin, createArgs, { env: createEnv });
        } catch (err) {
          const detail = err?.stderr?.toString?.().trim() || err?.message || String(err);
          throw new Error(`krun-shell: failed to create microVM "${this.#machineName}": ${detail}`);
        }
      }
    }

    this.#broker = await BrokerClient.connect({
      krunVmBin,
      machineName: this.#machineName,
      autoStart: true,
      ephemeral: this.#ephemeralBroker,
      inlineWorkspaceIo: this.#inlineWsIo,
      createArgs: inlineCreateArgs,
      env: connectEnv,
    });

    // OpenBroker already fuses clock_sync; read zero-fork guestTools from the ready frame
    // when available, falling back to a pure-POSIX shell probe (no python3 spawn) on older guests.
    const readyTools = this.#broker.readyInfo?.guestTools;
    if (readyTools && typeof readyTools === "object") {
      this.#guestShell =
        typeof readyTools.shell === "string" && readyTools.shell.startsWith("/")
          ? readyTools.shell
          : "/bin/sh";
      this.#guestTools = {
        bash: Boolean(readyTools.bash),
        python3: Boolean(readyTools.python3),
        node: Boolean(readyTools.node),
        npm: Boolean(readyTools.npm),
        git: Boolean(readyTools.git),
        uv: Boolean(readyTools.uv),
        sci: Array.isArray(readyTools.sci) ? readyTools.sci.filter((s) => typeof s === "string") : [],
      };
    } else {
      try {
        const probeScript = [
          'for b in bash python3 node npm git uv; do p=$(command -v "$b" 2>/dev/null || true); printf "%s=%s\\n" "$b" "$p"; done',
          'sci=""',
          'for pkg in numpy scipy pandas matplotlib sklearn sympy statsmodels h5py openpyxl networkx; do',
          '  for sp in /opt/krun/sci/site-packages /usr/lib/python3*/site-packages /usr/lib/python3/dist-packages; do',
          '    if [ -d "$sp/$pkg" ] || [ -f "$sp/$pkg.py" ]; then sci="${sci:+$sci,}$pkg"; break; fi',
          '  done',
          'done',
          'printf "sci=%s\\n" "$sci"',
        ].join("\n");
        const probe = await this.#broker.exec({
          argv: ["/bin/sh", "-c", probeScript],
          network: "offline",
          timeoutMs: 5_000,
        });
        const found = {};
        for (const line of probe.stdout.toString("utf8").split(/\r?\n/)) {
          const idx = line.indexOf("=");
          if (idx > 0) found[line.slice(0, idx)] = line.slice(idx + 1).trim();
        }
        this.#guestShell = found.bash && found.bash.startsWith("/") ? found.bash : "/bin/sh";
        const sciList = found.sci ? found.sci.split(",").filter(Boolean) : [];
        this.#guestTools = {
          bash: Boolean(found.bash),
          python3: Boolean(found.python3),
          node: Boolean(found.node),
          npm: Boolean(found.npm),
          git: Boolean(found.git),
          uv: Boolean(found.uv),
          sci: sciList,
        };
      } catch {
        this.#guestShell = "/bin/sh";
      }
    }

    this.#exitHook = () => {
      if (this.#vmStopped) return;
      this.#vmStopped = true;
      if (this.#managedMachine && !this.#ephemeralBroker) {
        const { krunVmBin, env } = this.#envInfo;
        if (this.#config.stopVmOnDispose !== false) {
          try {
            spawnSync(krunVmBin, ["machine", "stop", "--name", this.#machineName], {
              env,
              timeout: 3_000,
              stdio: "ignore",
            });
          } catch {}
        }
        if (this.#config.removeVmOnDispose !== false && !this.#config.machineName) {
          try {
            spawnSync(krunVmBin, ["machine", "remove", "--name", this.#machineName], {
              env,
              timeout: 3_000,
              stdio: "ignore",
            });
          } catch {}
        }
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
   * Single-flight per-(canonicalHostPath, readOnly, guestPath) FUSE lease mount.
   * Prevents duplicate mounts under concurrent jobs and cleans up if dispose()
   * races while a mount is in flight.
   */
  async #getOrMountLease(canonicalHostPath, readOnly, guestPath) {
    if (this.#disposed) {
      throw new Error("krun-shell: runtime has been disposed");
    }
    const key = `${readOnly ? "ro" : "rw"}:${guestPath}:${canonicalHostPath}`;
    const existing = this.#leases.get(key);
    if (existing) return existing;

    const inflight = this.#leaseInflight.get(key);
    if (inflight) return inflight;

    const promise = (async () => {
      if (!this.#broker || (!this.#inlineWsIo && !this.#wsio)) {
        throw new Error("krun-shell: dynamic workspace FUSE requires a managed WsIoLeaseServer");
      }
      this.#leaseSeq += 1;
      const leaseId = `dsh-${readOnly ? "ro" : "rw"}-${this.#leaseSeq}`;
      const token = randomBytes(32).toString("hex");
      if (this.#inlineWsIo) {
        // Single-round-trip inline lease registration + guest FUSE mount.
        await this.#broker.mountWorkspace(leaseId, guestPath, {
          fuseToken: token,
          hostPath: canonicalHostPath,
          readOnly,
        });
      } else {
        await this.#wsio.addLease(token, canonicalHostPath, { readOnly });
        if (this.#disposed) {
          await this.#wsio?.removeLease(token).catch(() => {});
          throw new Error("krun-shell: runtime disposed while registering lease");
        }
        try {
          await this.#broker.mountWorkspace(leaseId, guestPath, {
            fuseToken: token,
            readOnly,
          });
        } catch (err) {
          await this.#wsio?.removeLease(token).catch(() => {});
          throw err;
        }
      }

      const entry = { leaseId, token, guestPath, readOnly, hostPath: canonicalHostPath };
      if (this.#disposed) {
        if (!this.#ephemeralBroker) {
          await this.#broker?.unmountWorkspace(leaseId).catch(() => {});
        }
        if (this.#wsio) await this.#wsio.removeLease(token).catch(() => {});
        throw new Error("krun-shell: runtime disposed while mounting lease");
      }
      this.#leases.set(key, entry);
      return entry;
    })().finally(() => {
      this.#leaseInflight.delete(key);
    });

    this.#leaseInflight.set(key, promise);
    return promise;
  }

  /**
   * Prepare FUSE workspace mount(s) and map the host working directory into the guest.
   */
  async prepareMounts({ workspaceRoot, workdir, readOnly, additionalWritableRoots = [] }) {
    await this.ensureStarted();
    const canonicalRoot = resolveHostDirectory(workspaceRoot, { label: "workspaceRoot" });
    const primary = await this.#getOrMountLease(canonicalRoot, readOnly, this.#guestWorkspacePath);
    const mounts = [{ leaseId: primary.leaseId, guestPath: this.#guestWorkspacePath, readOnly }];

    let guestCwd = mapHostPathToGuest(canonicalRoot, workdir, this.#guestWorkspacePath);
    if (guestCwd === null) {
      // Workdir is outside workspaceRoot (e.g. agentless call); mount it directly as an isolated lease.
      const canonicalWorkdir = resolveHostDirectory(workdir, { label: "workdir" });
      const wdGuest = "/mnt/workdir";
      const wdLease = await this.#getOrMountLease(canonicalWorkdir, readOnly, wdGuest);
      mounts.push({ leaseId: wdLease.leaseId, guestPath: wdGuest, readOnly });
      guestCwd = wdGuest;
    }

    const extraGuestRoots = [];
    if (!readOnly && Array.isArray(additionalWritableRoots) && additionalWritableRoots.length > 0) {
      for (let i = 0; i < additionalWritableRoots.length; i += 1) {
        const extraCanonical = resolveHostDirectory(additionalWritableRoots[i], {
          rejectSymlink: true,
          label: `additionalWritableRoots[${i}]`,
        });
        const extraGuest = `/mnt/extra-${i}`;
        const lease = await this.#getOrMountLease(extraCanonical, false, extraGuest);
        mounts.push({ leaseId: lease.leaseId, guestPath: extraGuest, readOnly: false });
        extraGuestRoots.push(extraGuest);
      }
    }

    return { mounts, guestCwd, extraGuestRoots };
  }

  async exec(opts) {
    await this.ensureStarted();
    return this.#broker.exec(opts);
  }

  async openSession(opts) {
    await this.ensureStarted();
    return this.#broker.openSession(opts);
  }

  cancel(jobId) {
    if (!this.#broker) return;
    try {
      this.#broker.cancel(jobId);
    } catch {
      // Ignore cancellation race after broker close.
    }
  }

  async dispose() {
    if (this.#disposed) return;
    this.#disposed = true;

    if (this.#startPromise) {
      await this.#startPromise.catch(() => {});
    }

    if (this.#leaseInflight.size > 0) {
      await Promise.allSettled(Array.from(this.#leaseInflight.values()));
    }

    const broker = this.#broker;
    const wsio = this.#wsio;
    this.#broker = null;
    this.#wsio = null;

    if (broker) {
      if (this.#ephemeralBroker) {
        // Ephemeral VM teardown destroys guest mounts and inline leases atomically;
        // skip per-lease unmountWorkspace RPCs since all FUSE writes are synchronous.
        await broker.shutdown({ fast: true }).catch(() => {});
      } else {
        for (const entry of this.#leases.values()) {
          await broker.unmountWorkspace(entry.leaseId).catch(() => {});
          if (wsio) await wsio.removeLease(entry.token).catch(() => {});
        }
        await broker.shutdown().catch(() => {});
      }
    }
    this.#leases.clear();

    if (wsio) {
      await wsio.close().catch(() => {});
    }

    if (this.#managedMachine && !this.#vmStopped) {
      this.#vmStopped = true;
      if (!this.#ephemeralBroker) {
        const { krunVmBin, env } = this.#envInfo;
        if (this.#config.stopVmOnDispose !== false) {
          await execFileAsync(krunVmBin, ["machine", "stop", "--name", this.#machineName], { env }).catch(() => {});
        }
        if (this.#config.removeVmOnDispose !== false && !this.#config.machineName) {
          await execFileAsync(krunVmBin, ["machine", "remove", "--name", this.#machineName], { env }).catch(() => {});
        }
      }
    }

    if (this.#tempDir) {
      rmSync(this.#tempDir, { recursive: true, force: true });
      this.#tempDir = null;
    }

    if (this.#exitHook) {
      process.off("exit", this.#exitHook);
      this.#exitHook = null;
    }
  }
}
