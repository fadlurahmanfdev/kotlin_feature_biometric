package com.fadlurahmanfdev.example

import android.util.Base64
import com.fadlurahmanfdev.example.data.FeatureModel
import com.fadlurahmanfdev.example.presentation.FeatureListActivity
import com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticator
import com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorECDSAV2
import com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorKeyStoreManager
import com.fadlurahmanfdev.markauthenticator.callback.SigningAuthenticationCallback
import com.fadlurahmanfdev.markauthenticator.exception.MarkAuthenticatorException

/** The ECDSA feature: generate a key, sign, then verify. */
class EcdsaFeatureActivity : FeatureListActivity() {
    private val markAuthenticatorECDSA by lazy { MarkAuthenticatorECDSAV2.create(this) }
    private val keyStoreManager = MarkAuthenticatorKeyStoreManager.create()
    private val keyStoreAlias = "example_ecdsa_v2_key"
    private var signatureBytes: ByteArray? = null

    // The app decides what gets signed; verify must get the same bytes.
    private val message = "example/v1/ecdsa|Passw0rd!"

    override val screenTitle = "ECDSA"
    override val items = listOf(
        FeatureModel("Generate Key", "Create a signing key that needs a biometric for every use.") { generateKey() },
        FeatureModel("Sign", "Sign the sample message after authentication.", showsPrompt = true) { sign() },
        FeatureModel("Verify", "Verify the result of Sign. No prompt.") { verify() },
        FeatureModel("Is Biometric Changed", "Check whether the key was invalidated.") { isBiometricChanged() },
    )

    private fun generateKey() {
        val isStrongBoxSupported = MarkAuthenticator.create(this).isSupportStrongBox()
        log("isSupportStrongBox() = $isStrongBoxSupported")

        log("generateKey(keyStoreAlias = $keyStoreAlias, strongBoxBacked = $isStrongBoxSupported)")
        try {
            val publicKey = markAuthenticatorECDSA.generateKey(
                keyStoreAlias = keyStoreAlias,
                userAuthenticationValiditySeconds = 0, // authenticate on every use
                allowDeviceCredential = false, // biometric only, no PIN/pattern/password
                invalidatedByBiometricEnrollment = true, // a new biometric kills the key
                strongBoxBacked = isStrongBoxSupported,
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

    private fun sign() {
        log("sign(keyStoreAlias = $keyStoreAlias, message = $message)")
        markAuthenticatorECDSA.sign(
            activity = this,
            keyStoreAlias = keyStoreAlias,
            data = message.toByteArray(),
            title = "Sign",
            subTitle = null,
            description = "Authenticate to sign the sample message.",
            negativeText = "Cancel",
            callback = object : SigningAuthenticationCallback {
                override fun onSuccessAuthenticate(signatureBytes: ByteArray) {
                    this@EcdsaFeatureActivity.signatureBytes = signatureBytes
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

    private fun verify() {
        val signatureBytes = signatureBytes ?: return log("verify: nothing to verify, tap Sign first")
        log("verify(keyStoreAlias = $keyStoreAlias, message = $message)")
        try {
            val isValid = markAuthenticatorECDSA.verify(keyStoreAlias, message.toByteArray(), signatureBytes)
            log("success: isValid = $isValid")
        } catch (e: MarkAuthenticatorException) {
            log("error: ${e.code} (${e.message})")
        }
    }

    private fun isBiometricChanged() {
        log("isBiometricChanged(keyStoreAlias = $keyStoreAlias)")
        try {
            log("success: ${markAuthenticatorECDSA.isBiometricChanged(keyStoreAlias)}")
        } catch (e: MarkAuthenticatorException) {
            log("error: ${e.code} (${e.message})")
        }
    }

    private fun ByteArray.toBase64() = Base64.encodeToString(this, Base64.NO_WRAP)
}
