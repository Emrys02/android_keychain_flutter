package com.emrys.device_keys

import android.security.keystore.KeyPermanentlyInvalidatedException
import java.security.GeneralSecurityException
import java.security.ProviderException
import java.security.UnrecoverableKeyException

/** Names match DeviceKeysErrorCode in Dart. */
internal fun error(code: String, message: String?, cause: Throwable? = null): DeviceKeysError =
    DeviceKeysError(code, message).apply { cause?.let(::initCause) }

/** The support level travels as `details`, by its Dart name. */
internal fun unsupported(feature: DeviceKeyFeature, support: FeatureSupport): DeviceKeysError =
    DeviceKeysError("unsupported", "${feature.dartName()} is ${support.dartName()}", support.dartName())

/** SOME_NAME to someName. */
private fun Enum<*>.dartName(): String =
    name.split('_').joinToString("") { part -> part.lowercase().replaceFirstChar(Char::uppercase) }
        .replaceFirstChar(Char::lowercase)

/** Runs key store work and reports its exceptions under a code the Dart side knows. */
internal inline fun <T> keyStoreCall(block: () -> T): T = try {
    block()
} catch (e: DeviceKeysError) {
    throw e
} catch (e: KeyPermanentlyInvalidatedException) {
    throw error("keyInvalidated", e.message, e)
} catch (e: UnrecoverableKeyException) {
    throw error("keyInvalidated", e.message, e)
} catch (e: GeneralSecurityException) {
    throw error("hardwareUnavailable", e.message, e)
} catch (e: ProviderException) {
    throw error("hardwareUnavailable", e.message, e)
}
