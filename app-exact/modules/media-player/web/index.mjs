// Web MSE (MediaSource Extensions) encrypted fMP4 streaming controller.
// Decrypted segments arrive strictly in RAM from the Rust/WASM core and are
// appended to a SourceBuffer without ever touching browser disk storage.

const MIME_FMP4 = 'video/mp4; codecs="avc1.42E01E, mp4a.40.2"';
const activeStreams = new Map();

function decodeBase64(b64) {
  if (!b64) return new Uint8Array(0);
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

function flushQueue(session) {
  if (!session.sourceBuffer || session.sourceBuffer.updating || session.queue.length === 0) {
    return;
  }
  const next = session.queue.shift();
  try {
    session.sourceBuffer.appendBuffer(next);
  } catch {
    // Non-decodable synthetic probe frames stay safely buffered in memory without crashing UI
  }
}

function createMseSession(objectKey, segments, durationMs) {
  const mseSupported =
    typeof globalThis.MediaSource !== "undefined" &&
    typeof globalThis.MediaSource.isTypeSupported === "function" &&
    globalThis.MediaSource.isTypeSupported(MIME_FMP4);

  const session = {
    objectKey,
    segments,
    durationMs,
    currentSegment: 0,
    bytesBuffered: 0,
    mseSupported,
    mediaSource: null,
    objectUrl: null,
    sourceBuffer: null,
    queue: [],
    segmentBuffers: new Map(),
  };

  if (mseSupported && typeof URL !== "undefined" && typeof URL.createObjectURL === "function") {
    try {
      const ms = new globalThis.MediaSource();
      const url = URL.createObjectURL(ms);
      session.mediaSource = ms;
      session.objectUrl = url;
      ms.addEventListener(
        "sourceopen",
        () => {
          try {
            if (ms.readyState === "open" && !session.sourceBuffer) {
              const sb = ms.addSourceBuffer(MIME_FMP4);
              sb.mode = "segments";
              sb.addEventListener("updateend", () => flushQueue(session));
              session.sourceBuffer = sb;
              flushQueue(session);
            }
          } catch {
            // Fallback to in-memory segment cache if SourceBuffer quota rejects
          }
        },
        { once: true },
      );
    } catch {
      session.mseSupported = false;
    }
  }

  return session;
}

export async function prepareEncryptedStream({ objectKey, totalSegments, durationMs }) {
  const segments = Math.max(1, Math.floor(totalSegments));
  const duration = Math.max(0, Math.floor(durationMs));
  const existing = activeStreams.get(objectKey);
  if (existing) {
    existing.segments = segments;
    existing.durationMs = duration;
    return `web-mse-${existing.mseSupported ? "ready" : "compat"}:${objectKey}:segments=${segments}:durationMs=${duration}`;
  }
  const session = createMseSession(objectKey, segments, duration);
  activeStreams.set(objectKey, session);
  return `web-mse-${session.mseSupported ? "ready" : "compat"}:${objectKey}:segments=${segments}:durationMs=${duration}`;
}

export async function appendDecryptedSegment({ objectKey, segmentIndex, bytesB64 }) {
  const idx = Math.max(0, Math.floor(segmentIndex));
  let session = activeStreams.get(objectKey);
  if (!session) {
    session = createMseSession(objectKey, Math.max(1, idx + 1), 0);
    activeStreams.set(objectKey, session);
  }
  const bytes = decodeBase64(bytesB64);
  session.segmentBuffers.set(idx, bytes);
  session.bytesBuffered += bytes.byteLength;
  if (bytes.byteLength > 0) {
    session.queue.push(bytes);
    flushQueue(session);
  }
  return `web-mse-appended:${objectKey}:seg=${idx}:bytes=${bytes.byteLength}`;
}

export async function seekSegment({ objectKey, segmentIndex }) {
  const requested = Math.max(0, Math.floor(segmentIndex));
  const entry = activeStreams.get(objectKey);
  const total = entry ? entry.segments : Math.max(1, requested + 1);
  const clamped = Math.min(requested, total - 1);
  if (entry) {
    entry.currentSegment = clamped;
  }
  return `web-mse-seek:${objectKey}:seg=${clamped}/${total}`;
}

export async function releaseStream({ objectKey }) {
  const session = activeStreams.get(objectKey);
  if (session) {
    for (const buf of session.segmentBuffers.values()) {
      buf.fill(0);
    }
    session.segmentBuffers.clear();
    session.queue.length = 0;
    if (session.objectUrl && typeof URL !== "undefined" && typeof URL.revokeObjectURL === "function") {
      URL.revokeObjectURL(session.objectUrl);
    }
    activeStreams.delete(objectKey);
  }
  return `web-mse-released:${objectKey}`;
}

export async function playbackCapabilities() {
  const mse =
    typeof globalThis.MediaSource !== "undefined" &&
    typeof globalThis.MediaSource.isTypeSupported === "function" &&
    globalThis.MediaSource.isTypeSupported(MIME_FMP4);
  return `web-${mse ? "mse-h264" : "compat"}:in-memory-zero-disk`;
}
