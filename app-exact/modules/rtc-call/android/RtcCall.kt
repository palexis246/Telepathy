package exact.local.rtc_call

import android.content.Context
import android.media.AudioAttributes
import android.media.AudioFocusRequest
import android.media.AudioManager
import exact.android.ExactModule
import exact.android.ExactModuleContext
import java.nio.ByteBuffer
import java.util.Arrays
import java.util.concurrent.ConcurrentHashMap
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Android WebRTC + SFrame E2EE call session manager.
 * Manages native AudioManager voice communication routing, AudioFocus (API 29+),
 * and HKDF-SHA256 / AES-128-GCM SFrame media key derivation with zeroization on teardown.
 */
private class AndroidCallSession(
    val callId: String,
    val provider: String,
    val withVideo: Boolean,
    var epoch: Int,
    var sframeKey: ByteArray,
    var muted: Boolean = false,
    var cameraOn: Boolean = withVideo,
    var focusRequest: AudioFocusRequest? = null,
) {
    fun wipeKeys() {
        Arrays.fill(sframeKey, 0.toByte())
    }
}

private val activeCalls = ConcurrentHashMap<String, AndroidCallSession>()

private fun deriveSFrameAesKey(fingerprint: String, epoch: Int): ByteArray {
    val mac = Mac.getInstance("HmacSHA256")
    val salt = "telepathy-sframe-epoch:$epoch".toByteArray(Charsets.UTF_8)
    mac.init(SecretKeySpec(salt, "HmacSHA256"))
    val prk = mac.doFinal("telepathy-sframe:$fingerprint".toByteArray(Charsets.UTF_8))

    val expand = Mac.getInstance("HmacSHA256")
    expand.init(SecretKeySpec(prk, "HmacSHA256"))
    val okm = expand.doFinal(
        "telepathy-sframe-aes128-gcm-v1".toByteArray(Charsets.UTF_8) + byteArrayOf(0x01)
    )
    Arrays.fill(prk, 0.toByte())
    val key16 = okm.copyOf(16)
    Arrays.fill(okm, 0.toByte())
    return key16
}

private fun verifySFrameCipherProbe(key16: ByteArray, epoch: Int): Boolean {
    return try {
        val iv = ByteBuffer.allocate(12).putInt(epoch).putLong(1L).array()
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key16, "AES"), GCMParameterSpec(128, iv))
        val sealed = cipher.doFinal("sframe-probe".toByteArray(Charsets.UTF_8))
        sealed.size > 12
    } catch (_: Throwable) {
        false
    }
}

fun exactModule(context: ExactModuleContext): ExactModule = object : ExactModule(context) {}

suspend fun startCallSession(
    context: ExactModuleContext,
    callId: String,
    provider: String,
    sframeKeyFingerprint: String,
    withVideo: Boolean,
): String {
    endCallSession(context, callId)

    val key16 = deriveSFrameAesKey(sframeKeyFingerprint, 1)
    val cipherOk = verifySFrameCipherProbe(key16, 1)

    var focusReq: AudioFocusRequest? = null
    try {
        val audio = context.androidContext?.getSystemService(Context.AUDIO_SERVICE) as? AudioManager
        if (audio != null) {
            val attrs = AudioAttributes.Builder()
                .setUsage(AudioAttributes.USAGE_VOICE_COMMUNICATION)
                .setContentType(AudioAttributes.CONTENT_TYPE_SPEECH)
                .build()
            focusReq = AudioFocusRequest.Builder(AudioManager.AUDIOFOCUS_GAIN_TRANSIENT_EXCLUSIVE)
                .setAudioAttributes(attrs)
                .setAcceptsDelayedFocusGain(false)
                .build()
            audio.requestAudioFocus(focusReq)
            audio.mode = AudioManager.MODE_IN_COMMUNICATION
            audio.isMicrophoneMute = false
        }
    } catch (_: Throwable) {
        // Ignore audio focus restrictions in background/headless environments
    }

    val session = AndroidCallSession(
        callId = callId,
        provider = provider,
        withVideo = withVideo,
        epoch = 1,
        sframeKey = key16,
        focusRequest = focusReq,
    )
    activeCalls[callId] = session
    val mode = if (withVideo) "video" else "audio"
    val tag = if (cipherOk) "sframe-gcm" else "sframe-init"
    return "android-rtc-$tag:$callId:$provider:$mode:fp=$sframeKeyFingerprint"
}

suspend fun rotateSFrameKey(
    context: ExactModuleContext,
    callId: String,
    nextEpoch: Double,
    sframeKeyFingerprint: String,
): String {
    val epoch = maxOf(1, nextEpoch.toInt())
    val fresh = deriveSFrameAesKey(sframeKeyFingerprint, epoch)
    val session = activeCalls[callId]
    if (session != null) {
        session.wipeKeys()
        session.epoch = epoch
        session.sframeKey = fresh
    } else {
        Arrays.fill(fresh, 0.toByte())
    }
    return "android-sframe-rotated:$callId:ep=$epoch:fp=$sframeKeyFingerprint"
}

suspend fun setCallControls(
    context: ExactModuleContext,
    callId: String,
    muted: Boolean,
    cameraOn: Boolean,
): String {
    val session = activeCalls[callId]
    if (session != null) {
        session.muted = muted
        session.cameraOn = cameraOn
    }
    try {
        val audio = context.androidContext?.getSystemService(Context.AUDIO_SERVICE) as? AudioManager
        audio?.isMicrophoneMute = muted
    } catch (_: Throwable) {
    }
    return "android-rtc-controls:$callId:muted=$muted:cam=$cameraOn"
}

suspend fun endCallSession(
    context: ExactModuleContext,
    callId: String,
): String {
    val session = activeCalls.remove(callId)
    if (session != null) {
        session.wipeKeys()
        try {
            val audio = context.androidContext?.getSystemService(Context.AUDIO_SERVICE) as? AudioManager
            if (audio != null) {
                session.focusRequest?.let { audio.abandonAudioFocusRequest(it) }
                audio.isMicrophoneMute = false
                audio.mode = AudioManager.MODE_NORMAL
            }
        } catch (_: Throwable) {
        }
    }
    return "android-rtc-ended:$callId"
}
