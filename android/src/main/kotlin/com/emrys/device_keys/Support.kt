package com.emrys.device_keys

import android.app.KeyguardManager
import android.content.Context
import android.content.pm.PackageManager
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricManager.Authenticators.BIOMETRIC_STRONG
import android.hardware.biometrics.BiometricManager.Authenticators.DEVICE_CREDENTIAL
import android.os.Build
import android.os.Build.VERSION.SDK_INT

/** The single place that decides what this device can do. [require] guards every real call with it. */
internal class Support(private val context: Context, private val keys: KeyStoreKeys) {
    /** Creating a key is the only reliable way to learn this on every Android version. */
    private val hardware: FeatureSupport by lazy {
        if (keys.probeSecurityLevel() == SecurityLevel.SOFTWARE) FeatureSupport.SOFTWARE_ONLY else FeatureSupport.SUPPORTED
    }

    fun of(feature: DeviceKeyFeature): FeatureSupport = when (feature) {
        DeviceKeyFeature.SIGNING, DeviceKeyFeature.SECURE_STORAGE, DeviceKeyFeature.KEY_ATTESTATION -> hardware
        DeviceKeyFeature.BIOMETRIC_SIGNING, DeviceKeyFeature.BIOMETRIC_STORAGE -> biometric(Build.VERSION_CODES.P)
        DeviceKeyFeature.CREDENTIAL_SIGNING, DeviceKeyFeature.CREDENTIAL_STORAGE -> credential(Build.VERSION_CODES.R)
        DeviceKeyFeature.AGREEMENT -> if (SDK_INT < Build.VERSION_CODES.S) FeatureSupport.OS_TOO_OLD else hardware
        DeviceKeyFeature.BIOMETRIC_AGREEMENT -> biometric(PROMPTED_AGREEMENT_SDK)
        DeviceKeyFeature.CREDENTIAL_AGREEMENT -> credential(PROMPTED_AGREEMENT_SDK)
        DeviceKeyFeature.STRONG_BOX -> when {
            SDK_INT < Build.VERSION_CODES.P -> FeatureSupport.OS_TOO_OLD
            context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE) -> FeatureSupport.SUPPORTED
            else -> FeatureSupport.UNAVAILABLE
        }
        DeviceKeyFeature.APP_ATTESTATION -> FeatureSupport.UNAVAILABLE
    }

    fun require(feature: DeviceKeyFeature, allowSoftware: Boolean) {
        val support = of(feature)
        val usable = support == FeatureSupport.SUPPORTED || (support == FeatureSupport.SOFTWARE_ONLY && allowSoftware)
        if (!usable) throw unsupported(feature, support)
    }

    private fun biometric(minSdk: Int): FeatureSupport {
        if (SDK_INT < minSdk) return FeatureSupport.OS_TOO_OLD
        return when {
            SDK_INT >= Build.VERSION_CODES.R -> fromManager(BIOMETRIC_STRONG)
            SDK_INT >= Build.VERSION_CODES.Q -> fromStatus(
                @Suppress("DEPRECATION") context.getSystemService(BiometricManager::class.java).canAuthenticate(),
            )
            else -> fingerprint()
        }
    }

    private fun credential(minSdk: Int): FeatureSupport {
        if (SDK_INT < minSdk) return FeatureSupport.OS_TOO_OLD
        // Without this check a phone that has no biometric hardware and no screen lock reads as unavailable.
        val secured = context.getSystemService(KeyguardManager::class.java).isDeviceSecure
        return if (secured) fromManager(BIOMETRIC_STRONG or DEVICE_CREDENTIAL) else FeatureSupport.SETUP_REQUIRED
    }

    @androidx.annotation.RequiresApi(Build.VERSION_CODES.R)
    private fun fromManager(authenticators: Int): FeatureSupport =
        fromStatus(context.getSystemService(BiometricManager::class.java).canAuthenticate(authenticators))

    private fun fromStatus(status: Int): FeatureSupport = when (status) {
        BiometricManager.BIOMETRIC_SUCCESS -> hardware
        BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED -> FeatureSupport.SETUP_REQUIRED
        else -> FeatureSupport.UNAVAILABLE
    }

    /** Android 9 has a biometric prompt but no BiometricManager. */
    @Suppress("DEPRECATION")
    private fun fingerprint(): FeatureSupport {
        val manager = context.getSystemService(android.hardware.fingerprint.FingerprintManager::class.java)
        return when {
            manager == null || !manager.isHardwareDetected -> FeatureSupport.UNAVAILABLE
            !manager.hasEnrolledFingerprints() -> FeatureSupport.SETUP_REQUIRED
            else -> hardware
        }
    }

    companion object {
        /** The first version whose prompt accepts a KeyAgreement. */
        const val PROMPTED_AGREEMENT_SDK = 37
    }
}
