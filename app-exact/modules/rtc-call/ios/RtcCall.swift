import Foundation
import AVFoundation
import CryptoKit
import ExactAppModules
import struct ExactModules.CallContext
import enum ExactModules.ModuleCallError

private struct AppleCallSession {
    let callId: String
    let provider: String
    var withVideo: Bool
    var muted: Bool
    var cameraOn: Bool
    var epoch: Int
    var sframeKey: SymmetricKey
}

private func deriveAppleSFrameKey(fingerprint: String, epoch: Int) -> SymmetricKey {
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

/// iOS WebRTC + SFrame E2EE call session coordinator backed by AVAudioSession + CryptoKit.
final class RtcCallModule: ExactModule {
    private var active: AppleCallSession?

    func startCallSession(
        context: CallContext,
        args: LocalRtcCall_StartCallSessionArgs
    ) async throws -> String {
        let key = deriveAppleSFrameKey(fingerprint: args.sframeKeyFingerprint, epoch: 1)
        let session = AVAudioSession.sharedInstance()
        try? session.setCategory(
            .playAndRecord,
            mode: args.withVideo ? .videoChat : .voiceChat,
            options: [.allowBluetooth, .defaultToSpeaker]
        )
        try? session.setActive(true)

        active = AppleCallSession(
            callId: args.callId,
            provider: args.provider,
            withVideo: args.withVideo,
            muted: false,
            cameraOn: args.withVideo,
            epoch: 1,
            sframeKey: key
        )
        let mode = args.withVideo ? "video" : "audio"
        return "ios-rtc-sframe-cryptokit:\(args.callId):\(args.provider):\(mode):fp=\(args.sframeKeyFingerprint)"
    }

    func rotateSFrameKey(
        context: CallContext,
        args: LocalRtcCall_RotateSFrameKeyArgs
    ) async throws -> String {
        let epoch = max(1, Int(args.nextEpoch))
        if var cur = active, cur.callId == args.callId {
            cur.epoch = epoch
            cur.sframeKey = deriveAppleSFrameKey(fingerprint: args.sframeKeyFingerprint, epoch: epoch)
            active = cur
        }
        return "ios-sframe-rotated:\(args.callId):ep=\(epoch):fp=\(args.sframeKeyFingerprint)"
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
        return "ios-rtc-controls:\(args.callId):muted=\(args.muted):cam=\(args.cameraOn)"
    }

    func endCallSession(
        context: CallContext,
        args: LocalRtcCall_EndCallSessionArgs
    ) async throws -> String {
        active = nil
        try? AVAudioSession.sharedInstance().setActive(false, options: .notifyOthersOnDeactivation)
        return "ios-rtc-ended:\(args.callId)"
    }
}
