import { closeSync, openSync, writeSync } from "node:fs";
import { join } from "node:path";

/** Default per-stream spill-file ceiling (64 MiB, matching `@deepseek-ai/dsh-bash-local`). */
export const DEFAULT_MAX_SPILL_BYTES = 64 * 1024 * 1024;

/**
 * Bounded UTF-8 output buffer implementing DeepSeek Harness's
 * SubprocessOutputReader (`readFrom(fromByte)`), lazy overflow spill files,
 * and incremental `ShellProcess.readOutput()` formatting.
 */
export class BoundedStreamBuffer {
  #maxBytes;
  #maxSpillBytes;
  #spillFactory;
  #buf = Buffer.alloc(0);
  #baseOffset = 0;
  #totalBytes = 0;
  #truncated = false;
  #spillFd = null;
  #spillPath = undefined;
  #spillBytes = 0;
  #spillDisabled = false;

  /**
   * @param {number} [maxBytes=64000]
   * @param {{ maxSpillBytes?: number, createSpillFile?: () => string }} [opts]
   */
  constructor(maxBytes = 64_000, opts = {}) {
    if (!Number.isFinite(maxBytes) || maxBytes <= 0) {
      throw new RangeError(`maxBytes must be a positive finite number, got ${maxBytes}`);
    }
    this.#maxBytes = Math.floor(maxBytes);
    const maxSpill = opts.maxSpillBytes ?? DEFAULT_MAX_SPILL_BYTES;
    if (!Number.isFinite(maxSpill) || maxSpill <= 0) {
      throw new RangeError(`maxSpillBytes must be a positive finite number, got ${maxSpill}`);
    }
    this.#maxSpillBytes = Math.floor(maxSpill);
    this.#spillFactory = typeof opts.createSpillFile === "function" ? opts.createSpillFile : null;
  }

  get totalBytes() {
    return this.#totalBytes;
  }

  get truncated() {
    return this.#truncated;
  }

  get spillPath() {
    return this.#spillDisabled ? undefined : this.#spillPath;
  }

  #openSpill(initialBytes) {
    if (!this.#spillFactory || this.#spillDisabled || this.#spillFd !== null) return;
    if (initialBytes.length > this.#maxSpillBytes) {
      this.#spillDisabled = true;
      return;
    }
    try {
      const path = this.#spillFactory();
      const fd = openSync(path, "w", 0o600);
      if (initialBytes.length > 0) {
        writeSync(fd, initialBytes);
      }
      this.#spillFd = fd;
      this.#spillPath = path;
      this.#spillBytes = initialBytes.length;
    } catch {
      this.#spillDisabled = true;
      this.#spillPath = undefined;
    }
  }

  #writeSpill(chunk) {
    if (this.#spillDisabled || this.#spillFd === null) return;
    if (this.#spillBytes + chunk.length > this.#maxSpillBytes) {
      this.#closeSpillFd();
      this.#spillDisabled = true;
      this.#spillPath = undefined;
      return;
    }
    try {
      writeSync(this.#spillFd, chunk);
      this.#spillBytes += chunk.length;
    } catch {
      this.#closeSpillFd();
      this.#spillDisabled = true;
      this.#spillPath = undefined;
    }
  }

  #closeSpillFd() {
    if (this.#spillFd !== null) {
      try {
        closeSync(this.#spillFd);
      } catch {}
      this.#spillFd = null;
    }
  }

  push(chunk) {
    const data = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk), "utf8");
    if (data.length === 0) return;
    this.#totalBytes += data.length;

    if (this.#spillFd !== null) {
      this.#writeSpill(data);
    }

    const combined = this.#buf.length === 0 ? data : Buffer.concat([this.#buf, data]);
    if (combined.length > this.#maxBytes) {
      if (!this.#truncated) {
        this.#truncated = true;
        // Lazily create spill file on first overflow, flushing the complete prefix + chunk.
        this.#openSpill(combined);
      }
      const drop = combined.length - this.#maxBytes;
      this.#buf = Buffer.from(combined.subarray(drop));
      this.#baseOffset += drop;
    } else {
      this.#buf = combined;
    }
  }

  close() {
    this.#closeSpillFd();
  }

  /**
   * Non-consuming offset read matching `@deepseek-ai/dsh-subprocess` SubprocessOutputReader.
   * @param {number} fromByte
   */
  readFrom(fromByte = 0) {
    const start = Math.max(0, Math.floor(fromByte));
    const spill = this.spillPath;
    if (start >= this.#totalBytes) {
      return {
        text: "",
        lossy: false,
        nextOffset: this.#totalBytes,
        ...(spill !== undefined ? { spillPath: spill } : {}),
      };
    }
    const lossy = start < this.#baseOffset;
    const sliceStart = lossy ? 0 : start - this.#baseOffset;
    return {
      text: this.#buf.subarray(sliceStart).toString("utf8"),
      lossy,
      nextOffset: this.#totalBytes,
      ...(spill !== undefined ? { spillPath: spill } : {}),
    };
  }

  toCollectedOutput() {
    const spill = this.spillPath;
    return {
      text: this.#buf.toString("utf8"),
      truncated: this.#truncated,
      ...(spill !== undefined ? { spillPath: spill } : {}),
    };
  }
}

/** Helper constructing deterministic per-stream spill filenames inside a spill directory. */
export function makeSpillFileFactory(ensureDir, prefix) {
  let seq = 0;
  return () => {
    seq += 1;
    return join(ensureDir(), `${prefix}-${seq}.log`);
  };
}

/**
 * Format incremental stdout + stderr delta matching `@deepseek-ai/dsh-bash-local`.
 */
export function formatShellDelta(outRead, errRead, extraStderrNote = "") {
  const failureSep = errRead.text.length > 0 && !errRead.text.endsWith("\n") ? "\n" : "";
  const errText =
    errRead.text + (extraStderrNote.length > 0 ? `${failureSep}${extraStderrNote}` : "");
  const sep = outRead.text.length > 0 && !outRead.text.endsWith("\n") ? "\n" : "";
  const delta = outRead.text + (errText.length > 0 ? `${sep}[stderr]\n${errText}` : "");
  return {
    delta,
    lossy: Boolean(outRead.lossy || errRead.lossy),
    ...(outRead.spillPath !== undefined ? { stdoutSpillPath: outRead.spillPath } : {}),
    ...(errRead.spillPath !== undefined ? { stderrSpillPath: errRead.spillPath } : {}),
  };
}
