package com.fadlurahmanfdev.example

import com.fadlurahmanfdev.markauthenticator.config.RSAKeyConfig
import com.fadlurahmanfdev.markauthenticator.config.PromptConfig
import android.os.Build
import android.util.Base64
import com.fadlurahmanfdev.example.data.FeatureModel
import com.fadlurahmanfdev.example.presentation.FeatureListActivity
import com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticator
import com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorKeyStoreManager
import com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorRSAOAEP
import com.fadlurahmanfdev.markauthenticator.callback.DecryptAuthenticationCallback
import com.fadlurahmanfdev.markauthenticator.exception.MarkAuthenticatorException
import kotlin.concurrent.thread

/** The RSA-OAEP feature (Android 15 or newer): generate a key, encrypt, then decrypt. */
class RsaOaepFeatureActivity : FeatureListActivity() {
    private val keyStoreManager = MarkAuthenticatorKeyStoreManager.create()
    private val keyStoreAlias = "example_rsa_oaep_key"
    private var encryptedBytes: ByteArray? = null
    private val plainText = "Passw0rd!"

    override val screenTitle = "RSA OAEP"
    override val items = listOf(
        FeatureModel("Generate Key", "Create a decryption key that needs a biometric for every use.") { generateKey() },
        FeatureModel("Encrypt", "Encrypt the sample text with the public key. No prompt.") { encrypt() },
        FeatureModel("Decrypt", "Decrypt the result of Encrypt after authentication.", showsPrompt = true) { decrypt() },
        FeatureModel("Is Biometric Changed", "Check whether the key was invalidated.") { isBiometricChanged() },
    )

    /** Creates the sample key and logs the result. */
    private fun generateKey() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.VANILLA_ICE_CREAM) {
            return log("RSA-OAEP needs Android 15 or newer")
        }
        val isStrongBoxSupported = MarkAuthenticator.create(this).isSupportStrongBox()
        log("isSupportStrongBox() = $isStrongBoxSupported")

        log("generateKey(keyStoreAlias = $keyStoreAlias, strongBoxBacked = $isStrongBoxSupported)")
        // RSA key generation takes seconds, so keep it off the main thread.
        thread {
            try {
                val publicKey = MarkAuthenticatorRSAOAEP.create(this).generateKey(
                    keyStoreAlias = keyStoreAlias,
                    config =
                        RSAKeyConfig(
                            userAuthenticationValiditySeconds = 0, // authenticate on every use
                            allowDeviceCredential = false, // biometric only, no PIN/pattern/password
                            invalidatedByBiometricEnrollment = true, // a new biometric kills the key
                            strongBoxBacked = isStrongBoxSupported, // StrongBox only makes 2048-bit keys
                        ),
                )
                log("success: public key = ${publicKey.toBase64()}")
                log("getKeyProtectionLevel() = ${keyStoreManager.getKeyProtectionLevel(keyStoreAlias)}")
            } catch (e: MarkAuthenticatorException) {
                log("error: ${e.code} (${e.message})")
            }
        }
    }

    /** Encrypts the sample text. */
    private fun encrypt() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.VANILLA_ICE_CREAM) {
            return log("RSA-OAEP needs Android 15 or newer")
        }
        log("encrypt(keyStoreAlias = $keyStoreAlias, plainText = $plainText)")
        try {
            // Uses the public key, so there is no prompt.
            val result = MarkAuthenticatorRSAOAEP.create(this).encrypt(keyStoreAlias, plainText)
            encryptedBytes = result
            log("success: ${result.toBase64()}")
        } catch (e: MarkAuthenticatorException) {
            log("error: ${e.code} (${e.message})")
        }
    }

    /** Decrypts the last payload. */
    private fun decrypt() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.VANILLA_ICE_CREAM) {
            return logResult("RSA-OAEP needs Android 15 or newer")
        }
        val encryptedBytes = encryptedBytes ?: return logResult("decrypt: nothing to decrypt, tap Encrypt first")
        log("decrypt(keyStoreAlias = $keyStoreAlias)")
        MarkAuthenticatorRSAOAEP.create(this).decrypt(
            activity = this,
            keyStoreAlias = keyStoreAlias,
            encryptedBytes = encryptedBytes,
            prompt =
                PromptConfig(
                    title = "Decrypt",
                    description = "Authenticate to decrypt the sample text.",
                    negativeText = "Cancel",
                ),
            callback = object : DecryptAuthenticationCallback {
                override fun onSuccessAuthenticate(plainText: String) {
                    logResult("success: $plainText")
                }

                override fun onFailedAuthenticate() {
                    log("failed: biometric not recognized")
                }

                override fun onErrorAuthenticate(exception: MarkAuthenticatorException) {
                    logResult("error: ${exception.code} (${exception.message})")
                }

                override fun onCanceled() {
                    logResult("canceled")
                }
            },
        )
    }

    /** Logs whether the key was invalidated. */
    private fun isBiometricChanged() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.VANILLA_ICE_CREAM) {
            return log("RSA-OAEP needs Android 15 or newer")
        }
        log("isBiometricChanged(keyStoreAlias = $keyStoreAlias)")
        try {
            log("success: ${MarkAuthenticatorRSAOAEP.create(this).isBiometricChanged(keyStoreAlias)}")
        } catch (e: MarkAuthenticatorException) {
            log("error: ${e.code} (${e.message})")
        }
    }

    /** Base64 text for the log. */
    private fun ByteArray.toBase64() = Base64.encodeToString(this, Base64.NO_WRAP)
}
