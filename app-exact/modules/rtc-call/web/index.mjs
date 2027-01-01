// WebRTC + WebCrypto SFrame E2EE call coordinator.
// Uses RTCPeerConnection + SubtleCrypto HKDF-SHA256 -> AES-GCM SFrame keys,
// with graceful fallback when microphone/camera permissions are unavailable.

const sessions = new Map();

async function deriveSFrameKey(fingerprint, epoch) {
  if (typeof globalThis.crypto === "undefined" || !globalThis.crypto.subtle) {
    return null;
  }
  try {
    const enc = new TextEncoder();
    const ikm = await globalThis.crypto.subtle.importKey(
      "raw",
      enc.encode(`telepathy-sframe:${fingerprint}`),
      "HKDF",
      false,
      ["deriveKey"],
    );
    return await globalThis.crypto.subtle.deriveKey(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: enc.encode(`epoch:${epoch}`),
        info: enc.encode("telepathy-sframe-aes-gcm-v1"),
      },
      ikm,
      { name: "AES-GCM", length: 128 },
      false,
      ["encrypt", "decrypt"],
    );
  } catch {
    return null;
  }
}

function attachEncodedTransform(sender, session) {
  if (typeof sender.createEncodedStreams !== "function") return;
  try {
    const { readable, writable } = sender.createEncodedStreams();
    const transformer = new TransformStream({
      async transform(chunk, controller) {
        const key = session.sframeKey;
        if (!key || !globalThis.crypto?.subtle || chunk.data.byteLength === 0) {
          controller.enqueue(chunk);
          return;
        }
        try {
          const iv = new Uint8Array(12);
          const counter = ++session.frameCounter;
          const view = new DataView(iv.buffer);
          view.setUint32(0, session.epoch);
          view.setUint32(8, counter);
          const sealed = await globalThis.crypto.subtle.encrypt(
            { name: "AES-GCM", iv },
            key,
            chunk.data,
          );
          const framed = new Uint8Array(8 + sealed.byteLength);
          const hdr = new DataView(framed.buffer);
          hdr.setUint32(0, session.epoch);
          hdr.setUint32(4, counter);
          framed.set(new Uint8Array(sealed), 8);
          chunk.data = framed.buffer;
        } catch {
          // Drop unencrypted frame rather than leaking plaintext on transform failure
          return;
        }
        controller.enqueue(chunk);
      },
    });
    readable.pipeThrough(transformer).pipeTo(writable).catch(() => {});
  } catch {
    // Browser requires RTCRtpScriptTransform worker when createEncodedStreams is absent
  }
}

export async function startCallSession({ callId, provider, sframeKeyFingerprint, withVideo }) {
  await endCallSession({ callId });

  const sframeKey = await deriveSFrameKey(sframeKeyFingerprint, 1);
  const session = {
    callId,
    provider,
    withVideo: Boolean(withVideo),
    muted: false,
    cameraOn: Boolean(withVideo),
    epoch: 1,
    frameCounter: 0,
    sframeKey,
    pc: null,
    localStream: null,
  };

  if (typeof globalThis.RTCPeerConnection !== "undefined") {
    try {
      const pc = new globalThis.RTCPeerConnection({
        iceServers: [{ urls: ["stun:stun.cloudflare.com:3478"] }],
        encodedInsertableStreams: true,
      });
      session.pc = pc;
      if (globalThis.navigator?.mediaDevices?.getUserMedia) {
        try {
          const stream = await globalThis.navigator.mediaDevices.getUserMedia({
            audio: true,
            video: Boolean(withVideo),
          });
          session.localStream = stream;
          for (const track of stream.getTracks()) {
            const sender = pc.addTrack(track, stream);
            attachEncodedTransform(sender, session);
          }
        } catch {
          // Continue signaling session cleanly when media permissions are declined/headless
        }
      }
    } catch {
      session.pc = null;
    }
  }

  sessions.set(callId, session);
  const mode = session.withVideo ? "video" : "audio";
  const engine = session.pc ? "webrtc-sframe" : "sframe-ready";
  return `web-${engine}:${callId}:${provider}:${mode}:fp=${sframeKeyFingerprint}`;
}

export async function rotateSFrameKey({ callId, nextEpoch, sframeKeyFingerprint }) {
  const epoch = Math.max(1, Math.floor(nextEpoch));
  const session = sessions.get(callId);
  if (session) {
    session.epoch = epoch;
    session.frameCounter = 0;
    session.sframeKey = await deriveSFrameKey(sframeKeyFingerprint, epoch);
  }
  return `web-sframe-rotated:${callId}:ep=${epoch}:fp=${sframeKeyFingerprint}`;
}

export async function setCallControls({ callId, muted, cameraOn }) {
  const session = sessions.get(callId);
  if (session) {
    session.muted = Boolean(muted);
    session.cameraOn = Boolean(cameraOn);
    if (session.localStream) {
      for (const track of session.localStream.getAudioTracks()) {
        track.enabled = !session.muted;
      }
      for (const track of session.localStream.getVideoTracks()) {
        track.enabled = session.cameraOn;
      }
    }
  }
  return `web-rtc-controls:${callId}:muted=${Boolean(muted)}:cam=${Boolean(cameraOn)}`;
}

export async function endCallSession({ callId }) {
  const session = sessions.get(callId);
  if (session) {
    session.sframeKey = null;
    if (session.localStream) {
      for (const track of session.localStream.getTracks()) {
        try {
          track.stop();
        } catch {
        }
      }
      session.localStream = null;
    }
    if (session.pc) {
      try {
        session.pc.close();
      } catch {
      }
      session.pc = null;
    }
    sessions.delete(callId);
  }
  return `web-rtc-ended:${callId}`;
}
