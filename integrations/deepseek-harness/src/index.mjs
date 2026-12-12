import { createKrunShellExecutor, ENV_OVERRIDES, KrunShellExecutor } from "./executor.mjs";
import {
  BoundedStreamBuffer,
  DEFAULT_MAX_SPILL_BYTES,
  formatShellDelta,
  makeSpillFileFactory,
} from "./output.mjs";
import { createKrunPythonWorker, KrunPythonWorker } from "./python-worker.mjs";
import {
  discoverKrunEnvironment,
  KrunMicroVmRuntime,
  mapHostPathToGuest,
  resolveHostDirectory,
} from "./runtime.mjs";

/** Cordis plugin identity for DeepSeek Harness (`dsh`). */
export const name = "krun-shell";

/** Wait for `ctx.sandboxPolicy` so `sandboxMode` and per-call policies stay in sync. */
export const inject = ["sandboxPolicy"];

function renderMicroVmContext(executor) {
  const mount = executor.runtime.guestWorkspacePath;
  const tools = executor.runtime.guestTools;
  const available = Object.entries(tools)
    .filter(([k, ok]) => k !== "sci" && Boolean(ok))
    .map(([k]) => k);
  const sci = Array.isArray(tools.sci) ? tools.sci : [];
  const toolsNote = available.length > 0 ? ` Detected guest tools: ${available.join(", ")}.` : "";
  const sciNote =
    sci.length > 0
      ? ` Preinstalled scientific Python libraries: ${sci.join(", ")} (headless MPLBACKEND=Agg, private /dev/shm per job).`
      : "";
  return [
    `Shell commands run inside a hardware-isolated krun Linux microVM (unprivileged uid=2000, cgroup2, seccomp-bpf).`,
    `The session workspace is live-mounted over FUSE at ${mount} (the default working directory) and stays synchronized with host file tools; use relative paths or ${mount} paths inside shell commands.`,
    `In read-only mode, ${mount} is mounted read-only (EROFS) and outbound network defaults to offline; top-level .git/.codex/.agents/.discovery under ${mount} remain protected against host-escape tampering, while subdirectories and /tmp are writable.${toolsNote}${sciNote}`,
  ].join(" ");
}

/**
 * Cordis plugin entry point: registers `KrunShellExecutor` as `ctx.shell`,
 * contributes an optional `krun:microvm` systemPrompt context section when
 * `ctx.systemPrompt` is available, and binds clean microVM teardown to the
 * owning Cordis fiber.
 *
 * @param {any} ctx - DeepSeek Harness Cordis Context.
 * @param {import('./index.d.ts').KrunShellConfig} [config]
 */
export function apply(ctx, config = {}) {
  const sandboxPolicy = typeof ctx.get === "function" ? ctx.get("sandboxPolicy") : ctx.sandboxPolicy;
  const executor = createKrunShellExecutor(config, { sandboxPolicy });

  if (ctx.reflect && typeof ctx.reflect.provide === "function") {
    ctx.reflect.provide("shell", executor);
  } else {
    ctx.shell = executor;
  }

  if (typeof ctx.inject === "function") {
    ctx.inject(["systemPrompt"], (scope) => {
      if (scope.systemPrompt && typeof scope.systemPrompt.context === "function") {
        const order =
          typeof scope.systemPrompt.getContextOrder === "function"
            ? scope.systemPrompt.getContextOrder("SANDBOX_POLICY") + 1
            : 50;
        scope.systemPrompt.context({
          name: "krun:microvm",
          order,
          text: () => renderMicroVmContext(executor),
        });
      }
    });
  }

  if (typeof ctx.effect === "function") {
    ctx.effect(
      () => () => executor.dispose(),
      "krun-shell microVM teardown",
    );
  } else if (typeof ctx.on === "function") {
    ctx.on("dispose", () => executor.dispose());
  }

  if (config?.prewarm) {
    // Non-blocking background warmup; errors surface naturally on the first shell call.
    executor.warmup().catch(() => {});
  }

  return executor;
}

export {
  BoundedStreamBuffer,
  createKrunPythonWorker,
  createKrunShellExecutor,
  DEFAULT_MAX_SPILL_BYTES,
  discoverKrunEnvironment,
  ENV_OVERRIDES,
  formatShellDelta,
  KrunMicroVmRuntime,
  KrunPythonWorker,
  KrunShellExecutor,
  makeSpillFileFactory,
  mapHostPathToGuest,
  resolveHostDirectory,
};

export default {
  name,
  inject,
  apply,
};
