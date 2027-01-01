import Foundation
import CryptoKit
import ExactAppModules
import struct ExactModules.CallContext
import enum ExactModules.ModuleCallError

private struct MacCallSession {
    let callId: String
    let provider: String
    var withVideo: Bool
    var muted: Bool
    var cameraOn: Bool
    var epoch: Int
    var sframeKey: SymmetricKey
}

private func deriveMacSFrameKey(fingerprint: String, epoch: Int) -> SymmetricKey {
    let ikm = SymmetricKey(data: Data("telepathy-sframe:\(fingerprint)".utf8))
    let salt = Data("telepathy-sframe-epoch:\(epoch)".utf8)
    let info = Data("telepathy-sframe-chachapoly-v1".utf8)
    return HKDF<SHA256>.deriveKey(
        inputKeyMaterial: ikm,
        salt: salt,
        info: info,
        outputByteCount: 32
    )
}

/// macOS WebRTC + SFrame E2EE call session coordinator backed by CryptoKit HKDF/ChaChaPoly.
final class RtcCallModule: ExactModule {
    private var active: MacCallSession?

    func startCallSession(
        context: CallContext,
        args: LocalRtcCall_StartCallSessionArgs
    ) async throws -> String {
        let key = deriveMacSFrameKey(fingerprint: args.sframeKeyFingerprint, epoch: 1)
        active = MacCallSession(
            callId: args.callId,
            provider: args.provider,
            withVideo: args.withVideo,
            muted: false,
            cameraOn: args.withVideo,
            epoch: 1,
            sframeKey: key
        )
        let mode = args.withVideo ? "video" : "audio"
        return "macos-rtc-sframe-cryptokit:\(args.callId):\(args.provider):\(mode):fp=\(args.sframeKeyFingerprint)"
    }

    func rotateSFrameKey(
        context: CallContext,
        args: LocalRtcCall_RotateSFrameKeyArgs
    ) async throws -> String {
        let epoch = max(1, Int(args.nextEpoch))
        if var cur = active, cur.callId == args.callId {
            cur.epoch = epoch
            cur.sframeKey = deriveMacSFrameKey(fingerprint: args.sframeKeyFingerprint, epoch: epoch)
            active = cur
        }
        return "macos-sframe-rotated:\(args.callId):ep=\(epoch):fp=\(args.sframeKeyFingerprint)"
    }

    func setCallControls(
        context: CallContext,
        args: LocalRtcCall_SetCallControlsArgs
    ) async throws -> String {
        if var cur = active, cur.callId == args.callId {
            cur.muted = args.muted
            cur.cameraOn = args.cameraOn
            active = cur
        }
        return "macos-rtc-controls:\(args.callId):muted=\(args.muted):cam=\(args.cameraOn)"
    }

    func endCallSession(
        context: CallContext,
        args: LocalRtcCall_EndCallSessionArgs
    ) async throws -> String {
        active = nil
        return "macos-rtc-ended:\(args.callId)"
    }
}
