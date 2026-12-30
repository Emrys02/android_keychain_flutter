package com.emrys.device_keys

import android.app.Activity
import android.content.Context
import android.os.Build
import android.os.Build.VERSION.SDK_INT
import android.security.keystore.StrongBoxUnavailableException
import io.flutter.embedding.engine.plugins.FlutterPlugin
import io.flutter.embedding.engine.plugins.activity.ActivityAware
import io.flutter.embedding.engine.plugins.activity.ActivityPluginBinding
import java.security.Signature
import javax.crypto.KeyAgreement
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.withContext

class DeviceKeysPlugin : FlutterPlugin, ActivityAware {
    private var activity: Activity? = null

    override fun onAttachedToEngine(binding: FlutterPlugin.FlutterPluginBinding) =
        DeviceKeysHostApi.setUp(binding.binaryMessenger, DeviceKeysApi(binding.applicationContext) { activity })

    override fun onDetachedFromEngine(binding: FlutterPlugin.FlutterPluginBinding) =
        DeviceKeysHostApi.setUp(binding.binaryMessenger, null)

    override fun onAttachedToActivity(binding: ActivityPluginBinding) {
        activity = binding.activity
    }

    override fun onReattachedToActivityForConfigChanges(binding: ActivityPluginBinding) = onAttachedToActivity(binding)

    override fun onDetachedFromActivity() {
        activity = null
    }

    override fun onDetachedFromActivityForConfigChanges() = onDetachedFromActivity()
}

internal class DeviceKeysApi(context: Context, activity: () -> Activity?) : DeviceKeysHostApi {
    private val keys = KeyStoreKeys()
    private val support = Support(context, keys)
    private val prompts = Prompts(activity)
    private val values = ValueStore(context, keys, prompts)

    /** Key store work runs one call at a time, off the main thread. A prompt does not hold it up. */
    @OptIn(ExperimentalCoroutinesApi::class)
    private val worker = Dispatchers.IO.limitedParallelism(1)

    override suspend fun support(feature: DeviceKeyFeature): FeatureSupport = withContext(worker) { support.of(feature) }

    override suspend fun generateKey(request: KeyRequest): DeviceKey = withContext(worker) {
        if ((request.challenge?.size ?: 0) > MAX_CHALLENGE) {
            throw error("invalidArgument", "Android accepts a challenge of at most $MAX_CHALLENGE bytes")
        }
        support.require(featureOf(request.purpose, request.protection), request.allowSoftware)
        if (request.strongBox == StrongBoxPolicy.REQUIRED) support.require(DeviceKeyFeature.STRONG_BOX, false)
        keyStoreCall {
            try {
                keys.generatePair(request)
            } catch (e: Exception) {
                if (SDK_INT < Build.VERSION_CODES.P || e !is StrongBoxUnavailableException) throw e
                throw unsupported(DeviceKeyFeature.STRONG_BOX, FeatureSupport.UNAVAILABLE)
            }
        }
    }

    override suspend fun findKey(alias: String, purpose: KeyPurpose): DeviceKey? =
        withContext(worker) { keyStoreCall { keys.find(alias, purpose) } }

    override suspend fun deleteKey(alias: String, purpose: KeyPurpose) =
        withContext(worker) { keyStoreCall { keys.delete(alias, purpose) } }

    override suspend fun sign(alias: String, data: ByteArray, prompt: PromptText): ByteArray = withContext(worker) {
        val (signature, protection) = keyStoreCall {
            val key = keys.privateKey(alias, KeyPurpose.SIGNING)
            Signature.getInstance("SHA256withECDSA").apply { initSign(key) } to keys.protectionOf(key)
        }
        if (protection != KeyProtection.NONE) prompts.approve(signature, protection, prompt)
        keyStoreCall {
            signature.update(data)
            signature.sign()
        }
    }

    override suspend fun decrypt(
        alias: String,
        envelope: ByteArray,
        associatedData: ByteArray,
        prompt: PromptText,
    ): ByteArray = withContext(worker) {
        if (SDK_INT < Build.VERSION_CODES.S) throw unsupported(DeviceKeyFeature.AGREEMENT, FeatureSupport.OS_TOO_OLD)
        val parsed = Envelope(envelope)
        val deviceKey = keyStoreCall { keys.certificate(alias, KeyPurpose.AGREEMENT).publicKey }
        val (agreement, protection) = keyStoreCall {
            val key = keys.privateKey(alias, KeyPurpose.AGREEMENT)
            KeyAgreement.getInstance("ECDH", "AndroidKeyStore").apply { init(key) } to keys.protectionOf(key)
        }
        if (protection != KeyProtection.NONE) prompts.approve(agreement, protection, prompt)
        val secret = keyStoreCall {
            agreement.doPhase(parsed.ephemeralKey, true)
            agreement.generateSecret()
        }
        parsed.open(secret, deviceKey, associatedData)
    }

    override suspend fun attestApp(clientDataHash: ByteArray): AppAttestation =
        throw unsupported(DeviceKeyFeature.APP_ATTESTATION, FeatureSupport.UNAVAILABLE)

    override suspend fun writeValue(
        key: String,
        value: ByteArray,
        protection: KeyProtection,
        allowSoftware: Boolean,
        prompt: PromptText,
    ) = withContext(worker) {
        support.require(storageFeatureOf(protection), allowSoftware)
        values.write(key, value, protection, prompt)
    }

    override suspend fun readValue(key: String, prompt: PromptText): ByteArray? =
        withContext(worker) { values.read(key, prompt) }

    override suspend fun containsValue(key: String): Boolean = withContext(worker) { values.contains(key) }

    override suspend fun deleteValue(key: String) = withContext(worker) { keyStoreCall { values.delete(key) } }

    private fun featureOf(purpose: KeyPurpose, protection: KeyProtection) = when (purpose) {
        KeyPurpose.SIGNING -> when (protection) {
            KeyProtection.NONE -> DeviceKeyFeature.SIGNING
            KeyProtection.BIOMETRIC -> DeviceKeyFeature.BIOMETRIC_SIGNING
            KeyProtection.BIOMETRIC_OR_DEVICE_CREDENTIAL -> DeviceKeyFeature.CREDENTIAL_SIGNING
        }
        KeyPurpose.AGREEMENT -> when (protection) {
            KeyProtection.NONE -> DeviceKeyFeature.AGREEMENT
            KeyProtection.BIOMETRIC -> DeviceKeyFeature.BIOMETRIC_AGREEMENT
            KeyProtection.BIOMETRIC_OR_DEVICE_CREDENTIAL -> DeviceKeyFeature.CREDENTIAL_AGREEMENT
        }
    }

    private fun storageFeatureOf(protection: KeyProtection) = when (protection) {
        KeyProtection.NONE -> DeviceKeyFeature.SECURE_STORAGE
        KeyProtection.BIOMETRIC -> DeviceKeyFeature.BIOMETRIC_STORAGE
        KeyProtection.BIOMETRIC_OR_DEVICE_CREDENTIAL -> DeviceKeyFeature.CREDENTIAL_STORAGE
    }

    private companion object {
        const val MAX_CHALLENGE = 128
    }
}
