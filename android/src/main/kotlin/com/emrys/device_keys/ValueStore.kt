package com.emrys.device_keys

import android.content.Context
import android.util.AtomicFile
import java.io.File
import java.io.FileNotFoundException
import java.security.MessageDigest
import java.util.UUID
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec

/**
 * One file per value, each under its own key. Files stay out of backups, because a restored value
 * could never be decrypted: its key does not leave the device.
 *
 * File: version (1) | key ID (36, ASCII UUID) | IV (12) | ciphertext and tag
 */
internal class ValueStore(context: Context, private val keys: KeyStoreKeys, private val prompts: Prompts) {
    private val directory = File(context.noBackupFilesDir, KeyStoreKeys.PREFIX)

    suspend fun write(key: String, value: ByteArray, protection: KeyProtection, text: PromptText) {
        // A fresh key for every write, so the old value survives until the new one is complete.
        val id = UUID.randomUUID().toString()
        val entry = entryPrefix(key) + id
        try {
            val cipher = keyStoreCall {
                Cipher.getInstance(TRANSFORMATION).apply { init(Cipher.ENCRYPT_MODE, keys.generateStorageKey(entry, protection)) }
            }
            if (protection != KeyProtection.NONE) prompts.approve(cipher, protection, text)
            val sealed = keyStoreCall {
                // The prompt lets other calls through, and one of them may have deleted this value.
                keys.storageKey(entry) ?: throw error("keyInvalidated", "The value was changed while the prompt was open")
                cipher.updateAAD(key.toByteArray())
                cipher.doFinal(value)
            }
            save(key, byteArrayOf(VERSION) + id.toByteArray() + cipher.iv + sealed)
        } catch (e: Throwable) {
            runCatching { keys.deleteStorageKeys(entry) }
            throw e
        }
        // The value is stored. A key left behind is harmless and the next write removes it.
        runCatching { keys.deleteStorageKeys(entryPrefix(key), except = entry) }
    }

    suspend fun read(key: String, text: PromptText): ByteArray? {
        val bytes = try {
            file(key).readFully()
        } catch (_: FileNotFoundException) {
            return null
        }
        if (bytes.size < HEADER || bytes[0] != VERSION) throw error("decryptionFailed", "The stored value is damaged")
        val id = String(bytes, 1, ID)
        val (cipher, protection) = keyStoreCall {
            val secret = keys.storageKey(entryPrefix(key) + id)
                ?: throw error("keyInvalidated", "The key of this value no longer exists")
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, secret, GCMParameterSpec(128, bytes, 1 + ID, IV))
            cipher to keys.protectionOf(secret)
        }
        if (protection != KeyProtection.NONE) prompts.approve(cipher, protection, text)
        return keyStoreCall {
            try {
                cipher.updateAAD(key.toByteArray())
                cipher.doFinal(bytes, HEADER, bytes.size - HEADER)
            } catch (e: AEADBadTagException) {
                throw error("decryptionFailed", "The stored value was altered", e)
            }
        }
    }

    /** Opening also restores the previous value after a write that was cut short. */
    fun contains(key: String): Boolean = try {
        file(key).openRead().close()
        true
    } catch (_: FileNotFoundException) {
        false
    }

    fun delete(key: String) {
        file(key).delete()
        keys.deleteStorageKeys(entryPrefix(key))
    }

    private fun save(key: String, bytes: ByteArray) {
        directory.mkdirs()
        val file = file(key)
        val stream = file.startWrite()
        try {
            stream.write(bytes)
            file.finishWrite(stream)
        } catch (e: Throwable) {
            file.failWrite(stream)
            throw e
        }
    }

    private fun file(key: String) = AtomicFile(File(directory, digest(key)))

    private fun entryPrefix(key: String) = "${KeyStoreKeys.PREFIX}.store.${digest(key)}."

    /** Keys may hold characters that file names may not. */
    private fun digest(key: String): String =
        MessageDigest.getInstance("SHA-256").digest(key.toByteArray()).joinToString("") { "%02x".format(it) }

    private companion object {
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val VERSION: Byte = 1
        const val ID = 36
        const val IV = 12
        const val HEADER = 1 + ID + IV
    }
}
