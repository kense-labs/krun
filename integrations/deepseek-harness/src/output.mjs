/**
 * Bounded UTF-8 output buffer implementing DeepSeek Harness's
 * SubprocessOutputReader (`readFrom(fromByte)`) and incremental
 * `ShellProcess.readOutput()` formatting.
 */

export class BoundedStreamBuffer {
  #maxBytes;
  #buf = Buffer.alloc(0);
  #baseOffset = 0;
  #totalBytes = 0;
  #truncated = false;

  constructor(maxBytes = 64_000) {
    if (!Number.isFinite(maxBytes) || maxBytes <= 0) {
      throw new RangeError(`maxBytes must be a positive finite number, got ${maxBytes}`);
    }
    this.#maxBytes = Math.floor(maxBytes);
  }

  get totalBytes() {
    return this.#totalBytes;
  }

  get truncated() {
    return this.#truncated;
  }

  push(chunk) {
    const data = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk), "utf8");
    if (data.length === 0) return;
    this.#totalBytes += data.length;
    const combined = this.#buf.length === 0 ? data : Buffer.concat([this.#buf, data]);
    if (combined.length > this.#maxBytes) {
      const drop = combined.length - this.#maxBytes;
      this.#buf = Buffer.from(combined.subarray(drop));
      this.#baseOffset += drop;
      this.#truncated = true;
    } else {
      this.#buf = combined;
    }
  }

  /**
   * Non-consuming offset read matching `@deepseek-ai/dsh-subprocess` SubprocessOutputReader.
   * @param {number} fromByte
   */
  readFrom(fromByte = 0) {
    const start = Math.max(0, Math.floor(fromByte));
    if (start >= this.#totalBytes) {
      return { text: "", lossy: false, nextOffset: this.#totalBytes };
    }
    const lossy = start < this.#baseOffset;
    const sliceStart = lossy ? 0 : start - this.#baseOffset;
    return {
      text: this.#buf.subarray(sliceStart).toString("utf8"),
      lossy,
      nextOffset: this.#totalBytes,
    };
  }

  toCollectedOutput() {
    return {
      text: this.#buf.toString("utf8"),
      truncated: this.#truncated,
    };
  }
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
  };
}
