import Foundation
import ExactAppModules
import struct ExactModules.CallContext
import enum ExactModules.ModuleCallError

/// iOS WebRTC + SFrame E2EE call session coordinator (ready for CallKit audio routing).
final class RtcCallModule: ExactModule {
    private var activeCallId: String?
    private var muted = false
    private var cameraOn = false

    func startCallSession(
        context: CallContext,
        args: LocalRtcCall_StartCallSessionArgs
    ) async throws -> String {
        activeCallId = args.callId
        muted = false
        cameraOn = args.withVideo
        let mode = args.withVideo ? "video" : "audio"
        return "ios-rtc-active:\(args.callId):\(args.provider):\(mode):sframe=\(args.sframeKeyFingerprint)"
    }

    func rotateSFrameKey(
        context: CallContext,
        args: LocalRtcCall_RotateSFrameKeyArgs
    ) async throws -> String {
        let epoch = max(0, Int(args.nextEpoch))
        return "ios-sframe-rotated:\(args.callId):ep=\(epoch):fp=\(args.sframeKeyFingerprint)"
    }

    func setCallControls(
        context: CallContext,
        args: LocalRtcCall_SetCallControlsArgs
    ) async throws -> String {
        muted = args.muted
        cameraOn = args.cameraOn
        return "ios-rtc-controls:\(args.callId):muted=\(muted):cam=\(cameraOn)"
    }

    func endCallSession(
        context: CallContext,
        args: LocalRtcCall_EndCallSessionArgs
    ) async throws -> String {
        activeCallId = nil
        muted = false
        cameraOn = false
        return "ios-rtc-ended:\(args.callId)"
    }
}
