let activeCallId = null;

export async function startCallSession({ callId, provider, sframeKeyFingerprint, withVideo }) {
  activeCallId = callId;
  const sframeNative =
    typeof globalThis.RTCRtpScriptTransform !== "undefined" ||
    (typeof globalThis.RTCRtpSender !== "undefined" &&
      "createEncodedStreams" in globalThis.RTCRtpSender.prototype);
  const mode = withVideo ? "video" : "audio";
  return `web-rtc-${sframeNative ? "sframe-native" : "sframe-worker"}:${callId}:${provider}:${mode}:fp=${sframeKeyFingerprint}`;
}

export async function rotateSFrameKey({ callId, nextEpoch, sframeKeyFingerprint }) {
  const epoch = Math.max(0, Math.floor(nextEpoch));
  return `web-sframe-rotated:${callId}:ep=${epoch}:fp=${sframeKeyFingerprint}`;
}

export async function setCallControls({ callId, muted, cameraOn }) {
  return `web-rtc-controls:${callId}:muted=${Boolean(muted)}:cam=${Boolean(cameraOn)}`;
}

export async function endCallSession({ callId }) {
  activeCallId = null;
  return `web-rtc-ended:${callId}`;
}
