package com.fadlurahmanfdev.example

import com.fadlurahmanfdev.markauthenticator.config.PromptConfig
import com.fadlurahmanfdev.markauthenticator.config.AESKeyConfig
import com.fadlurahmanfdev.markauthenticator.config.AESEncryptRequest
import com.fadlurahmanfdev.markauthenticator.config.AESDecryptRequest
import android.util.Base64
import com.fadlurahmanfdev.example.data.FeatureModel
import com.fadlurahmanfdev.example.presentation.FeatureListActivity
import com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticator
import com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorAES
import com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorKeyStoreManager
import com.fadlurahmanfdev.markauthenticator.callback.DecryptAuthenticationCallback
import com.fadlurahmanfdev.markauthenticator.callback.EncryptAuthenticationCallback
import com.fadlurahmanfdev.markauthenticator.exception.MarkAuthenticatorException

/** The AES feature: generate a key, encrypt, then decrypt with [MarkAuthenticatorAES]. */
class AesFeatureActivity : FeatureListActivity() {
    private val markAuthenticatorAES by lazy { MarkAuthenticatorAES.create(this) }
    private val keyStoreManager = MarkAuthenticatorKeyStoreManager.create()
    private val keyStoreAlias = "example_aes_key"
    private var encryptedBytes: ByteArray? = null

    // The app decides what aad holds; encrypt and decrypt must get the same bytes.
    private val aad = "example/v1/aes"

    override val screenTitle = "AES"
    override val items = listOf(
        FeatureModel("Generate Key", "Create a key that needs a biometric for every use.") { generateKey() },
        FeatureModel("Encrypt", "Encrypt the sample text after authentication.", showsPrompt = true) { encrypt() },
        FeatureModel("Decrypt", "Decrypt the result of Encrypt after authentication.", showsPrompt = true) { decrypt() },
        FeatureModel("Is Biometric Changed", "Check whether the key was invalidated.") { isBiometricChanged() },
    )

    /** Creates the sample key and logs the result. */
    private fun generateKey() {
        val isStrongBoxSupported = MarkAuthenticator.create(this).isSupportStrongBox()
        log("isSupportStrongBox() = $isStrongBoxSupported")

        log("generateKey(keyStoreAlias = $keyStoreAlias, strongBoxBacked = $isStrongBoxSupported)")
        try {
            markAuthenticatorAES.generateKey(
                keyStoreAlias = keyStoreAlias,
                config =
                    AESKeyConfig(
                        userAuthenticationValiditySeconds = 0, // authenticate on every use
                        allowDeviceCredential = false, // biometric only, no PIN/pattern/password
                        invalidatedByBiometricEnrollment = true, // a new biometric kills the key
                        strongBoxBacked = isStrongBoxSupported,
                    ),
            )
            log("success: key generated")
        } catch (e: MarkAuthenticatorException) {
            log("error: ${e.code} (${e.message})")
        }

        try {
            // STRONG_BOX or TRUSTED_ENVIRONMENT; below Android 12 only SECURE_HARDWARE.
            log("getKeyProtectionLevel() = ${keyStoreManager.getKeyProtectionLevel(keyStoreAlias)}")
        } catch (e: MarkAuthenticatorException) {
            log("error: ${e.code} (${e.message})")
        }
    }

    /** Encrypts the sample text. */
    private fun encrypt() {
        val plainText = "Passw0rd!"
        log("encrypt(keyStoreAlias = $keyStoreAlias, plainText = $plainText, aad = $aad)")
        markAuthenticatorAES.encrypt(
            activity = this,
            request =
                AESEncryptRequest(
                    keyStoreAlias = keyStoreAlias,
                    plainText = plainText,
                    aad = aad.toByteArray(),
                ),
            prompt =
                PromptConfig(
                    title = "Encrypt",
                    description = "Authenticate to encrypt the sample text.",
                    negativeText = "Cancel",
                ),
            callback = object : EncryptAuthenticationCallback {
                override fun onSuccessAuthenticate(encryptedBytes: ByteArray) {
                    this@AesFeatureActivity.encryptedBytes = encryptedBytes
                    logResult("success: ${Base64.encodeToString(encryptedBytes, Base64.NO_WRAP)}")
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

    /** Decrypts the last payload. */
    private fun decrypt() {
        val encryptedBytes = encryptedBytes ?: return logResult("decrypt: nothing to decrypt, tap Encrypt first")
        log("decrypt(keyStoreAlias = $keyStoreAlias, aad = $aad)")
        markAuthenticatorAES.decrypt(
            activity = this,
            request =
                AESDecryptRequest(
                    keyStoreAlias = keyStoreAlias,
                    encryptedBytes = encryptedBytes,
                    aad = aad.toByteArray(),
                ),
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
        log("isBiometricChanged(keyStoreAlias = $keyStoreAlias)")
        try {
            log("success: ${markAuthenticatorAES.isBiometricChanged(keyStoreAlias)}")
        } catch (e: MarkAuthenticatorException) {
            log("error: ${e.code} (${e.message})")
        }
    }
}
