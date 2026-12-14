import { closeSync, openSync, writeSync } from "node:fs";
import { join } from "node:path";

/** Default per-stream spill-file ceiling (64 MiB, matching `@deepseek-ai/dsh-bash-local`). */
export const DEFAULT_MAX_SPILL_BYTES = 64 * 1024 * 1024;
const SPILL_FLUSH_THRESHOLD_BYTES = 64 * 1024;

/**
 * Bounded UTF-8 output buffer implementing DeepSeek Harness's
 * SubprocessOutputReader (`readFrom(fromByte)`), lazy overflow spill files,
 * and incremental `ShellProcess.readOutput()` formatting.
 *
 * Uses a chunk deque for O(1) tail retention (avoiding repeated 64 KiB `Buffer.concat`
 * copies on every streaming chunk) and batches spill-file writes while flushing
 * synchronously before any caller observes `spillPath` or `close()`.
 */
function writeAllSync(fd, buf) {
  let off = 0;
  while (off < buf.length) {
    const n = writeSync(fd, buf, off, buf.length - off);
    if (n <= 0) throw new Error("short write on spill file");
    off += n;
  }
}

export class BoundedStreamBuffer {
  #maxBytes;
  #maxSpillBytes;
  #spillFactory;
  #chunks = [];
  #headOffset = 0;
  #bufferedBytes = 0;
  #baseOffset = 0;
  #totalBytes = 0;
  #truncated = false;
  #spillFd = null;
  #spillPath = undefined;
  #spillBytes = 0;
  #spillDisabled = false;
  #spillPending = [];
  #spillPendingBytes = 0;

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

  #materializeRange(skipBytes = 0) {
    if (this.#bufferedBytes <= skipBytes) return Buffer.alloc(0);
    const need = this.#bufferedBytes - skipBytes;
    if (this.#chunks.length === 1) {
      const start = this.#headOffset + skipBytes;
      return this.#chunks[0].subarray(start, start + need);
    }
    const out = Buffer.allocUnsafe(need);
    let toSkip = skipBytes;
    let dst = 0;
    for (let i = 0; i < this.#chunks.length && dst < need; i += 1) {
      const chunk = this.#chunks[i];
      const start = i === 0 ? this.#headOffset : 0;
      const avail = chunk.length - start;
      if (toSkip >= avail) {
        toSkip -= avail;
        continue;
      }
      const copyStart = start + toSkip;
      const copyLen = Math.min(avail - toSkip, need - dst);
      chunk.copy(out, dst, copyStart, copyStart + copyLen);
      dst += copyLen;
      toSkip = 0;
    }
    return out;
  }

  #evictFromHead(drop) {
    let rem = drop;
    while (rem > 0 && this.#chunks.length > 0) {
      const first = this.#chunks[0];
      const avail = first.length - this.#headOffset;
      if (avail <= rem) {
        this.#chunks.shift();
        this.#headOffset = 0;
        rem -= avail;
      } else {
        this.#headOffset += rem;
        rem = 0;
      }
    }
    this.#bufferedBytes -= drop;
    this.#baseOffset += drop;
  }

  #flushSpill() {
    if (this.#spillDisabled || this.#spillFd === null || this.#spillPendingBytes === 0) return;
    try {
      const payload =
        this.#spillPending.length === 1
          ? this.#spillPending[0]
          : Buffer.concat(this.#spillPending, this.#spillPendingBytes);
      writeAllSync(this.#spillFd, payload);
      this.#spillPending.length = 0;
      this.#spillPendingBytes = 0;
    } catch {
      this.#spillPending.length = 0;
      this.#spillPendingBytes = 0;
      this.#closeSpillFd();
      this.#spillDisabled = true;
      this.#spillPath = undefined;
    }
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
        writeAllSync(fd, initialBytes);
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
      this.#spillPending.length = 0;
      this.#spillPendingBytes = 0;
      this.#closeSpillFd();
      this.#spillDisabled = true;
      this.#spillPath = undefined;
      return;
    }
    this.#spillBytes += chunk.length;
    this.#spillPending.push(chunk);
    this.#spillPendingBytes += chunk.length;
    if (this.#spillPendingBytes >= SPILL_FLUSH_THRESHOLD_BYTES) {
      this.#flushSpill();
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

    this.#chunks.push(data);
    this.#bufferedBytes += data.length;

    if (this.#bufferedBytes > this.#maxBytes) {
      if (!this.#truncated) {
        this.#truncated = true;
        // Lazily create spill file on first overflow, flushing the complete prefix + chunk.
        this.#openSpill(this.#materializeRange(0));
      }
      this.#evictFromHead(this.#bufferedBytes - this.#maxBytes);
    }
  }

  close() {
    this.#flushSpill();
    this.#closeSpillFd();
  }

  /**
   * Non-consuming offset read matching `@deepseek-ai/dsh-subprocess` SubprocessOutputReader.
   * @param {number} fromByte
   */
  readFrom(fromByte = 0) {
    this.#flushSpill();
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
      text: this.#materializeRange(sliceStart).toString("utf8"),
      lossy,
      nextOffset: this.#totalBytes,
      ...(spill !== undefined ? { spillPath: spill } : {}),
    };
  }

  toCollectedOutput() {
    this.#flushSpill();
    const spill = this.spillPath;
    return {
      text: this.#materializeRange(0).toString("utf8"),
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
