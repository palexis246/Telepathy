package exact.local.media_player

import exact.android.ExactModule
import exact.android.ExactModuleContext
import java.util.concurrent.ConcurrentHashMap

private val activeStreams = ConcurrentHashMap<String, Pair<Int, Int>>()

fun exactModule(context: ExactModuleContext): ExactModule = object : ExactModule(context) {}

suspend fun prepareEncryptedStream(
    context: ExactModuleContext,
    objectKey: String,
    totalSegments: Double,
    durationMs: Double,
): String {
    val segments = maxOf(1, totalSegments.toInt())
    val duration = maxOf(0, durationMs.toInt())
    activeStreams[objectKey] = Pair(segments, duration)
    return "media3-ready:$objectKey:segments=$segments:durationMs=$duration"
}

suspend fun seekSegment(
    context: ExactModuleContext,
    objectKey: String,
    segmentIndex: Double,
): String {
    val total = activeStreams[objectKey]?.first ?: 1
    val clamped = segmentIndex.toInt().coerceIn(0, maxOf(0, total - 1))
    return "media3-seek:$objectKey:seg=$clamped/$total"
}

suspend fun playbackCapabilities(context: ExactModuleContext): String =
    "android-media3-custom-datasource:h264+hevc:zero-disk-plaintext"
