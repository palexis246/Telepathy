package exact.local.media_player

import android.media.AudioAttributes
import android.media.MediaCodecList
import android.media.MediaDataSource
import android.media.MediaPlayer
import android.util.Base64
import exact.android.ExactModule
import exact.android.ExactModuleContext
import java.util.Arrays
import java.util.TreeMap
import java.util.concurrent.ConcurrentHashMap

/**
 * Zero-disk-plaintext in-memory MediaDataSource backing Android hardware MediaPlayer
 * (compatible with Media3 custom DataSource architecture without external AAR bloat).
 * Decrypted fMP4 segments live strictly in RAM and are zeroized on release.
 */
private class InMemoryEncryptedMediaDataSource : MediaDataSource() {
    private val lock = Any()
    private val segments = TreeMap<Int, ByteArray>()
    private var contiguous = ByteArray(0)
    private var dirty = false

    fun putSegment(index: Int, bytes: ByteArray) {
        synchronized(lock) {
            segments[index]?.let { Arrays.fill(it, 0.toByte()) }
            segments[index] = bytes
            dirty = true
        }
    }

    private fun rebuildLocked() {
        if (!dirty) return
        var total = 0
        for (chunk in segments.values) {
            total += chunk.size
        }
        val merged = ByteArray(total)
        var cursor = 0
        for (chunk in segments.values) {
            System.arraycopy(chunk, 0, merged, cursor, chunk.size)
            cursor += chunk.size
        }
        Arrays.fill(contiguous, 0.toByte())
        contiguous = merged
        dirty = false
    }

    override fun readAt(position: Long, buffer: ByteArray, offset: Int, size: Int): Int {
        synchronized(lock) {
            rebuildLocked()
            if (position < 0 || position >= contiguous.size.toLong()) {
                return -1
            }
            val avail = (contiguous.size.toLong() - position).toInt()
            val count = minOf(size, avail)
            System.arraycopy(contiguous, position.toInt(), buffer, offset, count)
            return count
        }
    }

    override fun getSize(): Long {
        synchronized(lock) {
            rebuildLocked()
            return contiguous.size.toLong()
        }
    }

    override fun close() {
        synchronized(lock) {
            for (chunk in segments.values) {
                Arrays.fill(chunk, 0.toByte())
            }
            segments.clear()
            Arrays.fill(contiguous, 0.toByte())
            contiguous = ByteArray(0)
            dirty = false
        }
    }
}

private data class StreamSession(
    val objectKey: String,
    var totalSegments: Int,
    var durationMs: Int,
    var currentSegment: Int = 0,
    val dataSource: InMemoryEncryptedMediaDataSource = InMemoryEncryptedMediaDataSource(),
    var player: MediaPlayer? = null,
)

private val activeStreams = ConcurrentHashMap<String, StreamSession>()

fun exactModule(context: ExactModuleContext): ExactModule = object : ExactModule(context) {}

suspend fun prepareEncryptedStream(
    context: ExactModuleContext,
    objectKey: String,
    totalSegments: Double,
    durationMs: Double,
): String {
    val segments = maxOf(1, totalSegments.toInt())
    val duration = maxOf(0, durationMs.toInt())
    val session = activeStreams.compute(objectKey) { _, existing ->
        if (existing != null) {
            existing.totalSegments = segments
            existing.durationMs = duration
            existing
        } else {
            StreamSession(objectKey, segments, duration)
        }
    }!!
    if (session.player == null) {
        val mp = MediaPlayer().apply {
            setAudioAttributes(
                AudioAttributes.Builder()
                    .setContentType(AudioAttributes.CONTENT_TYPE_MOVIE)
                    .setUsage(AudioAttributes.USAGE_MEDIA)
                    .build()
            )
        }
        session.player = mp
    }
    return "android-mediadatasource-ready:$objectKey:segments=$segments:durationMs=$duration"
}

suspend fun appendDecryptedSegment(
    context: ExactModuleContext,
    objectKey: String,
    segmentIndex: Double,
    bytesB64: String,
): String {
    val idx = maxOf(0, segmentIndex.toInt())
    val session = activeStreams.computeIfAbsent(objectKey) {
        StreamSession(objectKey, maxOf(1, idx + 1), 0)
    }
    val decoded = if (bytesB64.isEmpty()) {
        ByteArray(0)
    } else {
        Base64.decode(bytesB64, Base64.DEFAULT)
    }
    session.dataSource.putSegment(idx, decoded)
    try {
        val mp = session.player
        if (mp != null && idx == 0 && decoded.size > 32) {
            mp.reset()
            mp.setDataSource(session.dataSource)
        }
    } catch (_: Throwable) {
        // Synthetic or partial init probe segments remain safely buffered in RAM
    }
    return "android-mediadatasource-appended:$objectKey:seg=$idx:bytes=${decoded.size}"
}

suspend fun seekSegment(
    context: ExactModuleContext,
    objectKey: String,
    segmentIndex: Double,
): String {
    val requested = maxOf(0, segmentIndex.toInt())
    val session = activeStreams[objectKey]
    val total = session?.totalSegments ?: maxOf(1, requested + 1)
    val clamped = requested.coerceIn(0, maxOf(0, total - 1))
    if (session != null) {
        session.currentSegment = clamped
        val targetMs = if (total > 0) (session.durationMs * clamped) / total else 0
        try {
            session.player?.seekTo(targetMs)
        } catch (_: Throwable) {
            // Ignore seek before player reaches Prepared state
        }
    }
    return "android-mediadatasource-seek:$objectKey:seg=$clamped/$total"
}

suspend fun releaseStream(
    context: ExactModuleContext,
    objectKey: String,
): String {
    val session = activeStreams.remove(objectKey)
    if (session != null) {
        try {
            session.player?.release()
        } catch (_: Throwable) {
        }
        session.player = null
        session.dataSource.close()
    }
    return "android-mediadatasource-released:$objectKey"
}

suspend fun playbackCapabilities(context: ExactModuleContext): String {
    val codecList = MediaCodecList(MediaCodecList.REGULAR_CODECS)
    var hasAvc = false
    var hasHevc = false
    for (info in codecList.codecInfos) {
        if (info.isEncoder) continue
        for (mime in info.supportedTypes) {
            if (mime.equals("video/avc", ignoreCase = true)) hasAvc = true
            if (mime.equals("video/hevc", ignoreCase = true)) hasHevc = true
        }
    }
    val codecs = buildString {
        append(if (hasAvc) "h264" else "sw")
        if (hasHevc) append("+hevc")
    }
    return "android-hardware-mediadatasource:$codecs:zero-disk-plaintext"
}
