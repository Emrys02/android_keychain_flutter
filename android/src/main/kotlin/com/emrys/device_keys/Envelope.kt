package com.emrys.device_keys

import java.security.GeneralSecurityException
import java.security.KeyFactory
import java.security.PublicKey
import java.security.spec.X509EncodedKeySpec
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/** Opens the format documented on DeviceEnvelope in Dart. */
internal class Envelope(private val bytes: ByteArray) {
    init {
        if (bytes.size < HEADER + TAG || bytes[0] != VERSION) throw error("decryptionFailed", "Not a version 1 envelope")
    }

    private val ephemeralPoint = bytes.copyOfRange(1, 1 + POINT)

    val ephemeralKey: PublicKey = try {
        KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(SPKI_PREFIX + ephemeralPoint))
    } catch (e: GeneralSecurityException) {
        throw error("decryptionFailed", "The envelope holds an invalid public key", e)
    }

    fun open(sharedSecret: ByteArray, deviceKey: PublicKey, associatedData: ByteArray): ByteArray {
        val devicePoint = deviceKey.encoded.let { it.copyOfRange(it.size - POINT, it.size) }
        val key = hkdf(sharedSecret, INFO + ephemeralPoint + devicePoint)
        try {
            return Cipher.getInstance("AES/GCM/NoPadding").run {
                init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(TAG * 8, bytes, 1 + POINT, IV))
                updateAAD(associatedData)
                doFinal(bytes, HEADER, bytes.size - HEADER)
            }
        } catch (e: GeneralSecurityException) {
            throw error("decryptionFailed", "The envelope was altered or made for another key", e)
        } finally {
            key.fill(0)
            sharedSecret.fill(0)
        }
    }

    /** HKDF-SHA256 with an empty salt. One block is exactly the 32 bytes needed. */
    private fun hkdf(secret: ByteArray, info: ByteArray): ByteArray {
        fun hmac(key: ByteArray, data: ByteArray) =
            Mac.getInstance("HmacSHA256").run { init(SecretKeySpec(key, "HmacSHA256")); doFinal(data) }
        return hmac(hmac(ByteArray(32), secret), info + 1)
    }

    private companion object {
        const val VERSION: Byte = 1
        const val POINT = 65
        const val IV = 12
        const val TAG = 16
        const val HEADER = 1 + POINT + IV
        val INFO = "device_keys/envelope/v1".toByteArray()

        /** The fixed DER prefix of every uncompressed P-256 SubjectPublicKeyInfo. */
        val SPKI_PREFIX: ByteArray =
            android.util.Base64.decode("MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgA=", android.util.Base64.DEFAULT)
    }
}
