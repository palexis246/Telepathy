import Foundation
import AVFoundation
import ExactAppModules
import struct ExactModules.CallContext
import enum ExactModules.ModuleCallError

/// Background-safe AVAssetResourceLoaderDelegate serving decrypted fMP4 bytes
/// strictly from RAM into hardware VideoToolbox AVPlayer.
nonisolated final class MacInMemoryFmp4ResourceLoader: NSObject, AVAssetResourceLoaderDelegate, @unchecked Sendable {
    private let lock = NSLock()
    private var segments: [Int: Data] = [:]
    private var contiguous = Data()
    private var dirty = false

    func append(segmentIndex: Int, data: Data) {
        lock.lock()
        segments[segmentIndex] = data
        dirty = true
        lock.unlock()
    }

    private func rebuildLocked() {
        guard dirty else { return }
        var combined = Data()
        for key in segments.keys.sorted() {
            if let chunk = segments[key] {
                combined.append(chunk)
            }
        }
        contiguous = combined
        dirty = false
    }

    func wipe() {
        lock.lock()
        for key in Array(segments.keys) {
            if var d = segments[key], !d.isEmpty {
                d.resetBytes(in: 0..<d.count)
            }
        }
        segments.removeAll()
        if !contiguous.isEmpty {
            contiguous.resetBytes(in: 0..<contiguous.count)
        }
        contiguous = Data()
        dirty = false
        lock.unlock()
    }

    func resourceLoader(
        _ resourceLoader: AVAssetResourceLoader,
        shouldWaitForLoadingOfRequestedResource loadingRequest: AVAssetResourceLoadingRequest
    ) -> Bool {
        lock.lock()
        rebuildLocked()
        let snapshot = contiguous
        lock.unlock()

        if let info = loadingRequest.contentInformationRequest {
            info.contentType = "public.mpeg-4"
            info.contentLength = Int64(snapshot.count)
            info.isByteRangeAccessSupported = true
        }

        if let dataReq = loadingRequest.dataRequest {
            let start = Int(dataReq.requestedOffset)
            if start < snapshot.count {
                let end = min(snapshot.count, start + dataReq.requestedLength)
                dataReq.respond(with: snapshot.subdata(in: start..<end))
            }
        }

        loadingRequest.finishLoading()
        return true
    }
}

private final class MacStreamSession {
    let loader = MacInMemoryFmp4ResourceLoader()
    let queue = DispatchQueue(label: "io.github.palexis246.telepathy.mac-media-loader")
    let asset: AVURLAsset
    let player: AVPlayer
    var totalSegments: Int
    var durationMs: Int

    init(objectKey: String, totalSegments: Int, durationMs: Int) {
        self.totalSegments = totalSegments
        self.durationMs = durationMs
        let encoded = objectKey.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? "stream"
        let url = URL(string: "telepathy-fmp4://local/\(encoded)")!
        self.asset = AVURLAsset(url: url)
        self.asset.resourceLoader.setDelegate(loader, queue: queue)
        let item = AVPlayerItem(asset: asset)
        self.player = AVPlayer(playerItem: item)
    }

    func releaseAll() {
        player.pause()
        player.replaceCurrentItem(with: nil)
        loader.wipe()
    }
}

/// macOS native encrypted fMP4 streaming coordinator backed by AVFoundation hardware decode.
final class MediaPlayerModule: ExactModule {
    private var activeStreams: [String: MacStreamSession] = [:]

    func prepareEncryptedStream(
        context: CallContext,
        args: LocalMediaPlayer_PrepareEncryptedStreamArgs
    ) async throws -> String {
        let segments = max(1, Int(args.totalSegments))
        let durationMs = max(0, Int(args.durationMs))
        if let existing = activeStreams[args.objectKey] {
            existing.totalSegments = segments
            existing.durationMs = durationMs
        } else {
            activeStreams[args.objectKey] = MacStreamSession(
                objectKey: args.objectKey,
                totalSegments: segments,
                durationMs: durationMs
            )
        }
        return "macos-avplayer-ready:\(args.objectKey):segments=\(segments):durationMs=\(durationMs)"
    }

    func appendDecryptedSegment(
        context: CallContext,
        args: LocalMediaPlayer_AppendDecryptedSegmentArgs
    ) async throws -> String {
        let idx = max(0, Int(args.segmentIndex))
        let session = activeStreams[args.objectKey] ?? {
            let s = MacStreamSession(objectKey: args.objectKey, totalSegments: max(1, idx + 1), durationMs: 0)
            activeStreams[args.objectKey] = s
            return s
        }()
        let data = Data(base64Encoded: args.bytesB64) ?? Data()
        session.loader.append(segmentIndex: idx, data: data)
        return "macos-avplayer-appended:\(args.objectKey):seg=\(idx):bytes=\(data.count)"
    }

    func seekSegment(
        context: CallContext,
        args: LocalMediaPlayer_SeekSegmentArgs
    ) async throws -> String {
        let idx = max(0, Int(args.segmentIndex))
        let session = activeStreams[args.objectKey]
        let total = session?.totalSegments ?? max(1, idx + 1)
        let clamped = min(idx, max(0, total - 1))
        if let s = session, total > 0 {
            let seconds = (Double(s.durationMs) / 1000.0) * (Double(clamped) / Double(total))
            let target = CMTime(seconds: seconds, preferredTimescale: 600)
            s.player.seek(to: target)
        }
        return "macos-avplayer-seek:\(args.objectKey):seg=\(clamped)/\(total)"
    }

    func releaseStream(
        context: CallContext,
        args: LocalMediaPlayer_ReleaseStreamArgs
    ) async throws -> String {
        if let session = activeStreams.removeValue(forKey: args.objectKey) {
            session.releaseAll()
        }
        return "macos-avplayer-released:\(args.objectKey)"
    }

    func playbackCapabilities(
        context: CallContext,
        args: LocalMediaPlayer_PlaybackCapabilitiesArgs
    ) async throws -> String {
        "macos-avplayer-resource-loader:videotoolbox:zero-disk-plaintext"
    }
}
