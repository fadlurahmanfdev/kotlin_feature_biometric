package com.fadlurahmanfdev.example

import com.fadlurahmanfdev.markauthenticator.config.PromptConfig
import com.fadlurahmanfdev.markauthenticator.config.ED25519KeyConfig
import android.os.Build
import android.util.Base64
import androidx.annotation.RequiresApi
import com.fadlurahmanfdev.example.data.FeatureModel
import com.fadlurahmanfdev.example.presentation.FeatureListActivity
import com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorED25519
import com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorKeyStoreManager
import com.fadlurahmanfdev.markauthenticator.callback.SigningAuthenticationCallback
import com.fadlurahmanfdev.markauthenticator.exception.MarkAuthenticatorException

/** The Ed25519 feature (Android 13 or newer): generate a key, sign, then verify. */
class Ed25519FeatureActivity : FeatureListActivity() {
    private val markAuthenticatorED25519 by lazy @RequiresApi(Build.VERSION_CODES.TIRAMISU) { MarkAuthenticatorED25519.create(this) }
    private val keyStoreManager = MarkAuthenticatorKeyStoreManager.create()
    private val keyStoreAlias = "example_ed25519_key"
    private var signatureBytes: ByteArray? = null

    // The app decides what gets signed; verify must get the same bytes.
    private val message = "example/v1/ed25519|Passw0rd!"

    override val screenTitle = "Ed25519"
    override val items = listOf(
        FeatureModel("Generate Key", "Create a signing key that needs a biometric for every use.") { generateKey() },
        FeatureModel("Sign", "Sign the sample message after authentication.", showsPrompt = true) { sign() },
        FeatureModel("Verify", "Verify the result of Sign. No prompt.") { verify() },
        FeatureModel("Is Biometric Changed", "Check whether the key was invalidated.") { isBiometricChanged() },
    )

    /** Creates the sample key and logs the result. */
    private fun generateKey() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return log("Ed25519 needs Android 13 or newer")
        log("generateKey(keyStoreAlias = $keyStoreAlias)")
        try {
            val publicKey = markAuthenticatorED25519.generateKey(
                keyStoreAlias = keyStoreAlias,
                config =
                    ED25519KeyConfig(
                        userAuthenticationValiditySeconds = 0, // authenticate on every use
                        allowDeviceCredential = false, // biometric only, no PIN/pattern/password
                        invalidatedByBiometricEnrollment = true, // a new biometric kills the key
                    ),
            )
            log("success: public key = ${publicKey.toBase64()}")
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

    /** Signs the sample message. */
    private fun sign() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return logResult("Ed25519 needs Android 13 or newer")
        log("sign(keyStoreAlias = $keyStoreAlias, message = $message)")
        markAuthenticatorED25519.sign(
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
                    this@Ed25519FeatureActivity.signatureBytes = signatureBytes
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
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return log("Ed25519 needs Android 13 or newer")
        val signatureBytes = signatureBytes ?: return log("verify: nothing to verify, tap Sign first")
        log("verify(keyStoreAlias = $keyStoreAlias, message = $message)")
        try {
            val isValid = markAuthenticatorED25519.verify(keyStoreAlias, message.toByteArray(), signatureBytes)
            log("success: isValid = $isValid")
        } catch (e: MarkAuthenticatorException) {
            log("error: ${e.code} (${e.message})")
        }
    }

    /** Logs whether the key was invalidated. */
    private fun isBiometricChanged() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return log("Ed25519 needs Android 13 or newer")
        log("isBiometricChanged(keyStoreAlias = $keyStoreAlias)")
        try {
            log("success: ${markAuthenticatorED25519.isBiometricChanged(keyStoreAlias)}")
        } catch (e: MarkAuthenticatorException) {
            log("error: ${e.code} (${e.message})")
        }
    }

    /** Base64 text for the log. */
    private fun ByteArray.toBase64() = Base64.encodeToString(this, Base64.NO_WRAP)
}
