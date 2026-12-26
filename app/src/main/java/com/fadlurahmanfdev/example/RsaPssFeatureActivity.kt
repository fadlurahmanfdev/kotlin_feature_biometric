package com.fadlurahmanfdev.example

import com.fadlurahmanfdev.markauthenticator.config.RSAKeyConfig
import com.fadlurahmanfdev.markauthenticator.config.PromptConfig
import android.util.Base64
import com.fadlurahmanfdev.example.data.FeatureModel
import com.fadlurahmanfdev.example.presentation.FeatureListActivity
import com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticator
import com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorKeyStoreManager
import com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorRSAPSS
import com.fadlurahmanfdev.markauthenticator.callback.SigningAuthenticationCallback
import com.fadlurahmanfdev.markauthenticator.exception.MarkAuthenticatorException
import kotlin.concurrent.thread

/** The RSA-PSS feature: generate a key, sign, then verify. */
class RsaPssFeatureActivity : FeatureListActivity() {
    private val markAuthenticatorRSAPSS by lazy { MarkAuthenticatorRSAPSS.create(this) }
    private val keyStoreManager = MarkAuthenticatorKeyStoreManager.create()
    private val keyStoreAlias = "example_rsa_pss_key"
    private var signatureBytes: ByteArray? = null

    // The app decides what gets signed; verify must get the same bytes.
    private val message = "example/v1/rsa-pss|Passw0rd!"

    override val screenTitle = "RSA PSS"
    override val items = listOf(
        FeatureModel("Generate Key", "Create a signing key that needs a biometric for every use.") { generateKey() },
        FeatureModel("Sign", "Sign the sample message after authentication.", showsPrompt = true) { sign() },
        FeatureModel("Verify", "Verify the result of Sign. No prompt.") { verify() },
        FeatureModel("Is Biometric Changed", "Check whether the key was invalidated.") { isBiometricChanged() },
    )

    /** Creates the sample key and logs the result. */
    private fun generateKey() {
        val isStrongBoxSupported = MarkAuthenticator.create(this).isSupportStrongBox()
        log("isSupportStrongBox() = $isStrongBoxSupported")

        log("generateKey(keyStoreAlias = $keyStoreAlias, strongBoxBacked = $isStrongBoxSupported)")
        // RSA key generation takes seconds, so keep it off the main thread.
        thread {
            try {
                val publicKey = markAuthenticatorRSAPSS.generateKey(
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

    /** Signs the sample message. */
    private fun sign() {
        log("sign(keyStoreAlias = $keyStoreAlias, message = $message)")
        markAuthenticatorRSAPSS.sign(
            activity = this,
            keyStoreAlias = keyStoreAlias,
            data = message.toByteArray(),
            prompt =
                PromptConfig(
                    title = "Sign",
                    description = "Authenticate to sign the sample message.",
                    negativeText = "Cancel",
                ),
            callback = object : SigningAuthenticationCallback {
                override fun onSuccessAuthenticate(signatureBytes: ByteArray) {
                    this@RsaPssFeatureActivity.signatureBytes = signatureBytes
                    logResult("success: ${signatureBytes.toBase64()}")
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

    /** Verifies the last signature. */
    private fun verify() {
        val signatureBytes = signatureBytes ?: return log("verify: nothing to verify, tap Sign first")
        log("verify(keyStoreAlias = $keyStoreAlias, message = $message)")
        try {
            val isValid = markAuthenticatorRSAPSS.verify(keyStoreAlias, message.toByteArray(), signatureBytes)
            log("success: isValid = $isValid")
        } catch (e: MarkAuthenticatorException) {
            log("error: ${e.code} (${e.message})")
        }
    }

    /** Logs whether the key was invalidated. */
    private fun isBiometricChanged() {
        log("isBiometricChanged(keyStoreAlias = $keyStoreAlias)")
        try {
            log("success: ${markAuthenticatorRSAPSS.isBiometricChanged(keyStoreAlias)}")
        } catch (e: MarkAuthenticatorException) {
            log("error: ${e.code} (${e.message})")
        }
    }

    /** Base64 text for the log. */
    private fun ByteArray.toBase64() = Base64.encodeToString(this, Base64.NO_WRAP)
}
