package exact.local.rtc_call

import exact.android.ExactModule
import exact.android.ExactModuleContext
import java.util.concurrent.atomic.AtomicReference

private val activeCall = AtomicReference<String?>(null)

fun exactModule(context: ExactModuleContext): ExactModule = object : ExactModule(context) {}

suspend fun startCallSession(
    context: ExactModuleContext,
    callId: String,
    provider: String,
    sframeKeyFingerprint: String,
    withVideo: Boolean,
): String {
    activeCall.set(callId)
    val mode = if (withVideo) "video" else "audio"
    return "android-rtc-active:$callId:$provider:$mode:sframe=$sframeKeyFingerprint"
}

suspend fun rotateSFrameKey(
    context: ExactModuleContext,
    callId: String,
    nextEpoch: Double,
    sframeKeyFingerprint: String,
): String {
    val epoch = maxOf(0, nextEpoch.toInt())
    return "android-sframe-rotated:$callId:ep=$epoch:fp=$sframeKeyFingerprint"
}

suspend fun setCallControls(
    context: ExactModuleContext,
    callId: String,
    muted: Boolean,
    cameraOn: Boolean,
): String = "android-rtc-controls:$callId:muted=$muted:cam=$cameraOn"

suspend fun endCallSession(
    context: ExactModuleContext,
    callId: String,
): String {
    activeCall.set(null)
    return "android-rtc-ended:$callId"
}
