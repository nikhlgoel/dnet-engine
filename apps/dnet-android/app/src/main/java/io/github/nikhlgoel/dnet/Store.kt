package io.github.nikhlgoel.dnet

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import org.json.JSONObject
import java.io.File
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Everything the app keeps, in one file sealed with a key that lives in the Android Keystore and cannot leave this
 * phone. A second copy of the last file that read well is kept beside it (as the computer does, T259).
 */
class Store(context: Context) {
    private val file = File(context.filesDir, "state.bin")
    private val copy = File(context.filesDir, "state.bak")

    fun load(): JSONObject = read(file) ?: read(copy) ?: JSONObject()

    @Synchronized
    fun save(state: JSONObject) {
        if (read(file) != null) file.copyTo(copy, overwrite = true)
        val cipher = Cipher.getInstance(TRANSFORM).apply { init(Cipher.ENCRYPT_MODE, key()) }
        val sealed = cipher.doFinal(state.toString().toByteArray())
        val part = File(file.path + ".part")
        part.outputStream().use {
            it.write(cipher.iv)
            it.write(sealed)
            it.fd.sync()
        }
        check(part.renameTo(file)) { "the settings could not be saved" }
    }

    fun clear() {
        file.delete()
        copy.delete()
    }

    private fun read(from: File): JSONObject? = runCatching {
        val bytes = from.readBytes()
        val cipher = Cipher.getInstance(TRANSFORM)
        cipher.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, bytes, 0, IV))
        JSONObject(String(cipher.doFinal(bytes, IV, bytes.size - IV)))
    }.getOrNull()

    private fun key(): SecretKey {
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (store.getKey(ALIAS, null) as? SecretKey)?.let { return it }
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").run {
            init(
                KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setKeySize(256)
                    .build(),
            )
            generateKey()
        }
    }

    private companion object {
        const val ALIAS = "dnet-state"
        const val TRANSFORM = "AES/GCM/NoPadding"
        const val IV = 12
    }
}
