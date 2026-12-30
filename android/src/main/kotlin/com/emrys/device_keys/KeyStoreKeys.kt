package com.emrys.device_keys

import android.os.Build
import android.os.Build.VERSION.SDK_INT
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.ProviderException
import java.security.cert.Certificate
import java.security.spec.ECGenParameterSpec
import java.util.UUID
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory

/** Everything that touches the Android key store. Blocking: call it off the main thread. */
internal class KeyStoreKeys {
    private val store: KeyStore by lazy { KeyStore.getInstance(PROVIDER).apply { load(null) } }

    fun generatePair(request: KeyRequest): DeviceKey {
        val alias = entryName(request.alias, request.purpose)
        if (!request.replaceExisting && store.containsAlias(alias)) {
            throw error("keyExists", "There is a key named ${request.alias} already")
        }
        // Android 12 and later keep the old entry until the new key exists. Earlier versions delete it first.
        when (request.strongBox) {
            StrongBoxPolicy.NEVER -> createPair(alias, request, strongBox = false)
            StrongBoxPolicy.REQUIRED -> createPair(alias, request, strongBox = true)
            StrongBoxPolicy.PREFERRED -> createPairPreferringStrongBox(alias, request)
        }
        val key = find(request.alias, request.purpose) ?: throw error("hardwareUnavailable", "The new key is missing")
        // Only a chain made for this challenge attests anything; other keys have a self-signed placeholder.
        val chain = if (request.challenge == null) emptyList() else store.getCertificateChain(alias).map { it.encoded }
        return key.copy(certificateChain = chain)
    }

    private fun createPairPreferringStrongBox(alias: String, request: KeyRequest) {
        if (SDK_INT < Build.VERSION_CODES.P) return createPair(alias, request, strongBox = false)
        try {
            createPair(alias, request, strongBox = true)
        } catch (_: StrongBoxUnavailableException) {
            createPair(alias, request, strongBox = false)
        }
    }

    private fun createPair(alias: String, request: KeyRequest, strongBox: Boolean) {
        val purpose = when (request.purpose) {
            KeyPurpose.SIGNING -> KeyProperties.PURPOSE_SIGN
            KeyPurpose.AGREEMENT -> KeyProperties.PURPOSE_AGREE_KEY
        }
        val spec = KeyGenParameterSpec.Builder(alias, purpose)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .protect(request.protection)
        if (request.purpose == KeyPurpose.SIGNING) spec.setDigests(KeyProperties.DIGEST_SHA256)
        request.challenge?.let(spec::setAttestationChallenge)
        if (strongBox && SDK_INT >= Build.VERSION_CODES.P) spec.setIsStrongBoxBacked(true)

        try {
            KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, PROVIDER).run {
                initialize(spec.build())
                generateKeyPair()
            }
        } catch (e: ProviderException) {
            // StrongBoxUnavailableException does not exist before Android 9, where strongBox is never true.
            if (request.challenge == null || (strongBox && e is StrongBoxUnavailableException)) throw e
            throw error("attestationFailed", e.message, e)
        }
    }

    fun find(alias: String, purpose: KeyPurpose): DeviceKey? {
        val certificate = store.getCertificate(entryName(alias, purpose)) ?: return null
        val info = info(privateKey(alias, purpose))
        return DeviceKey(alias, purpose, certificate.publicKey.encoded, protectionOf(info), levelOf(info), emptyList())
    }

    fun privateKey(alias: String, purpose: KeyPurpose): PrivateKey =
        store.getKey(entryName(alias, purpose), null) as PrivateKey?
            ?: throw error("keyNotFound", "There is no ${purpose.name.lowercase()} key named $alias")

    fun certificate(alias: String, purpose: KeyPurpose): Certificate =
        store.getCertificate(entryName(alias, purpose))
            ?: throw error("keyNotFound", "There is no ${purpose.name.lowercase()} key named $alias")

    fun delete(alias: String, purpose: KeyPurpose) = store.deleteEntry(entryName(alias, purpose))

    fun generateStorageKey(entry: String, protection: KeyProtection): SecretKey {
        val spec = KeyGenParameterSpec.Builder(entry, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .protect(protection)
            .build()
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, PROVIDER).run {
            init(spec)
            generateKey()
        }
    }

    fun storageKey(entry: String): SecretKey? = store.getKey(entry, null) as SecretKey?

    fun protectionOf(key: PrivateKey): KeyProtection = protectionOf(info(key))

    fun protectionOf(key: SecretKey): KeyProtection =
        protectionOf(SecretKeyFactory.getInstance(key.algorithm, PROVIDER).getKeySpec(key, KeyInfo::class.java) as KeyInfo)

    fun deleteStorageKeys(prefix: String, except: String? = null) =
        store.aliases().toList().filter { it.startsWith(prefix) && it != except }.forEach(store::deleteEntry)

    /** Where this device puts an ordinary key. */
    fun probeSecurityLevel(): SecurityLevel = keyStoreCall {
        val alias = "$PREFIX.probe.${UUID.randomUUID()}"
        val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .build()
        val pair = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, PROVIDER).run {
            initialize(spec)
            generateKeyPair()
        }
        try {
            levelOf(info(pair.private))
        } finally {
            store.deleteEntry(alias)
        }
    }

    private fun info(key: PrivateKey): KeyInfo =
        KeyFactory.getInstance(key.algorithm, PROVIDER).getKeySpec(key, KeyInfo::class.java)

    private fun levelOf(info: KeyInfo): SecurityLevel {
        if (SDK_INT < Build.VERSION_CODES.S) {
            @Suppress("DEPRECATION")
            return if (info.isInsideSecureHardware) SecurityLevel.TRUSTED_ENVIRONMENT else SecurityLevel.SOFTWARE
        }
        return when (info.securityLevel) {
            KeyProperties.SECURITY_LEVEL_STRONGBOX -> SecurityLevel.STRONG_BOX
            KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT, KeyProperties.SECURITY_LEVEL_UNKNOWN_SECURE ->
                SecurityLevel.TRUSTED_ENVIRONMENT
            else -> SecurityLevel.SOFTWARE
        }
    }

    private fun protectionOf(info: KeyInfo): KeyProtection = when {
        !info.isUserAuthenticationRequired -> KeyProtection.NONE
        SDK_INT >= Build.VERSION_CODES.R &&
            info.userAuthenticationType and KeyProperties.AUTH_DEVICE_CREDENTIAL != 0 ->
            KeyProtection.BIOMETRIC_OR_DEVICE_CREDENTIAL
        else -> KeyProtection.BIOMETRIC
    }

    /** Asks for approval of every single use, never for a period of time. */
    private fun KeyGenParameterSpec.Builder.protect(protection: KeyProtection): KeyGenParameterSpec.Builder {
        if (protection == KeyProtection.NONE) return this
        setUserAuthenticationRequired(true)
        // Before Android 11 the default is already a strong biometric for every use.
        if (SDK_INT >= Build.VERSION_CODES.R) {
            val credential = if (protection == KeyProtection.BIOMETRIC) 0 else KeyProperties.AUTH_DEVICE_CREDENTIAL
            setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG or credential)
        }
        return this
    }

    companion object {
        const val PREFIX = "device_keys"
        private const val PROVIDER = "AndroidKeyStore"

        private fun entryName(alias: String, purpose: KeyPurpose) = "$PREFIX.${purpose.name.lowercase()}.$alias"
    }
}
