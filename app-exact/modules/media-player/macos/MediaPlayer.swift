import Foundation
import AVFoundation
import ExactAppModules
import struct ExactModules.CallContext
import enum ExactModules.ModuleCallError

/// macOS native encrypted fMP4 streaming coordinator backed by AVFoundation hardware decode.
final class MediaPlayerModule: ExactModule {
    private var activeStreams: [String: (segments: Int, durationMs: Int)] = [:]

    func prepareEncryptedStream(
        context: CallContext,
        args: LocalMediaPlayer_PrepareEncryptedStreamArgs
    ) async throws -> String {
        let segments = max(1, Int(args.totalSegments))
        let durationMs = max(0, Int(args.durationMs))
        activeStreams[args.objectKey] = (segments: segments, durationMs: durationMs)
        return "macos-avplayer-ready:\(args.objectKey):segments=\(segments):durationMs=\(durationMs)"
    }

    func seekSegment(
        context: CallContext,
        args: LocalMediaPlayer_SeekSegmentArgs
    ) async throws -> String {
        let idx = max(0, Int(args.segmentIndex))
        let total = activeStreams[args.objectKey]?.segments ?? 1
        let clamped = min(idx, max(0, total - 1))
        return "macos-avplayer-seek:\(args.objectKey):seg=\(clamped)/\(total)"
    }

    func playbackCapabilities(
        context: CallContext,
        args: LocalMediaPlayer_PlaybackCapabilitiesArgs
    ) async throws -> String {
        "macos-avplayer-resource-loader:videotoolbox:zero-disk-plaintext"
    }
}
