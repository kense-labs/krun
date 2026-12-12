import { createKrunShellExecutor, ENV_OVERRIDES, KrunShellExecutor } from "./executor.mjs";
import { BoundedStreamBuffer, formatShellDelta } from "./output.mjs";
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

/**
 * Cordis plugin entry point: registers `KrunShellExecutor` as `ctx.shell` and
 * binds clean microVM teardown to the owning Cordis fiber.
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

  if (typeof ctx.effect === "function") {
    ctx.effect(
      () => () => executor.dispose(),
      "krun-shell microVM teardown",
    );
  } else if (typeof ctx.on === "function") {
    ctx.on("dispose", () => executor.dispose());
  }

  return executor;
}

export {
  BoundedStreamBuffer,
  createKrunShellExecutor,
  discoverKrunEnvironment,
  ENV_OVERRIDES,
  formatShellDelta,
  KrunMicroVmRuntime,
  KrunShellExecutor,
  mapHostPathToGuest,
  resolveHostDirectory,
};

export default {
  name,
  inject,
  apply,
};
