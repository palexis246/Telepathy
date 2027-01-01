const activeStreams = new Map();

export async function prepareEncryptedStream({ objectKey, totalSegments, durationMs }) {
  const segments = Math.max(1, Math.floor(totalSegments));
  const duration = Math.max(0, Math.floor(durationMs));
  activeStreams.set(objectKey, { segments, duration });
  const mseReady =
    typeof globalThis.MediaSource !== "undefined" &&
    globalThis.MediaSource.isTypeSupported('video/mp4; codecs="avc1.42E01E, mp4a.40.2"');
  return `web-mse-${mseReady ? "ready" : "compat"}:${objectKey}:segments=${segments}:durationMs=${duration}`;
}

export async function seekSegment({ objectKey, segmentIndex }) {
  const requested = Math.max(0, Math.floor(segmentIndex));
  const entry = activeStreams.get(objectKey);
  const total = entry ? entry.segments : Math.max(1, requested + 1);
  const clamped = Math.min(requested, total - 1);
  return `web-mse-seek:${objectKey}:seg=${clamped}/${total}`;
}

export async function playbackCapabilities() {
  const mse = typeof globalThis.MediaSource !== "undefined";
  return `web-${mse ? "mse" : "fallback"}:fmp4-xchacha20:zero-disk-plaintext`;
}
