package com.emrys.device_keys

import android.app.Activity
import android.hardware.biometrics.BiometricManager.Authenticators.BIOMETRIC_STRONG
import android.hardware.biometrics.BiometricManager.Authenticators.DEVICE_CREDENTIAL
import android.hardware.biometrics.BiometricPrompt
import android.os.Build
import android.os.Build.VERSION.SDK_INT
import android.os.CancellationSignal
import androidx.annotation.RequiresApi
import java.security.Signature
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext

/** Shows the system prompt that unlocks one use of one key. */
internal class Prompts(private val activity: () -> Activity?) {
    private var open = false

    /** Returns once the user has approved [operation], which is then ready to finish. */
    suspend fun approve(operation: Any, protection: KeyProtection, text: PromptText) = withContext(Dispatchers.Main) {
        if (SDK_INT < Build.VERSION_CODES.P) throw error("biometricUnavailable", "Prompts need Android 9")
        val host = activity() ?: throw error("biometricUnavailable", "The app is not on screen")
        if (open) throw error("promptInProgress", "Another prompt is open")
        open = true
        try {
            show(host, cryptoObject(operation), protection, text)
        } finally {
            open = false
        }
    }

    @RequiresApi(Build.VERSION_CODES.P)
    private suspend fun show(
        host: Activity,
        crypto: BiometricPrompt.CryptoObject,
        protection: KeyProtection,
        text: PromptText,
    ) = suspendCancellableCoroutine { continuation ->
        val builder = BiometricPrompt.Builder(host).setTitle(text.title)
        text.subtitle?.let(builder::setSubtitle)
        if (protection == KeyProtection.BIOMETRIC_OR_DEVICE_CREDENTIAL && SDK_INT >= Build.VERSION_CODES.R) {
            // The system supplies its own way out when the screen lock is allowed.
            builder.setAllowedAuthenticators(BIOMETRIC_STRONG or DEVICE_CREDENTIAL)
        } else {
            if (SDK_INT >= Build.VERSION_CODES.R) builder.setAllowedAuthenticators(BIOMETRIC_STRONG)
            builder.setNegativeButton(text.cancelLabel, host.mainExecutor) { _, _ ->
                if (continuation.isActive) continuation.resumeWithException(error("userCancelled", "Prompt cancelled"))
            }
        }
        val callback = object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                if (continuation.isActive) continuation.resume(Unit)
            }

            override fun onAuthenticationError(code: Int, message: CharSequence) {
                if (continuation.isActive) continuation.resumeWithException(error(codeOf(code), message.toString()))
            }
        }
        val cancellation = CancellationSignal()
        continuation.invokeOnCancellation { cancellation.cancel() }
        builder.build().authenticate(crypto, cancellation, host.mainExecutor, callback)
    }

    @RequiresApi(Build.VERSION_CODES.P)
    private fun cryptoObject(operation: Any): BiometricPrompt.CryptoObject = when (operation) {
        is Signature -> BiometricPrompt.CryptoObject(operation)
        is Cipher -> BiometricPrompt.CryptoObject(operation)
        // Public from API 37. Reflection spares apps from having to compile against that version.
        is KeyAgreement -> BiometricPrompt.CryptoObject::class.java
            .getConstructor(KeyAgreement::class.java)
            .newInstance(operation)
        else -> throw IllegalArgumentException("Cannot approve ${operation.javaClass}")
    }

    @RequiresApi(Build.VERSION_CODES.P)
    private fun codeOf(code: Int): String = when (code) {
        BiometricPrompt.BIOMETRIC_ERROR_USER_CANCELED,
        BiometricPrompt.BIOMETRIC_ERROR_CANCELED,
        BiometricPrompt.BIOMETRIC_ERROR_TIMEOUT,
        -> "userCancelled"
        BiometricPrompt.BIOMETRIC_ERROR_LOCKOUT, BiometricPrompt.BIOMETRIC_ERROR_LOCKOUT_PERMANENT -> "lockedOut"
        else -> "biometricUnavailable"
    }
}
