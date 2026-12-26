package com.fadlurahmanfdev.example

import com.fadlurahmanfdev.markauthenticator.config.PromptConfig
import com.fadlurahmanfdev.example.data.FeatureModel
import com.fadlurahmanfdev.example.presentation.FeatureListActivity
import com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticator
import com.fadlurahmanfdev.markauthenticator.callback.WeakAuthenticationCallback
import com.fadlurahmanfdev.markauthenticator.exception.MarkAuthenticatorException

/** The weak authenticator feature: prompts that only prove user presence, without crypto. */
class WeakAuthenticatorFeatureActivity : FeatureListActivity() {
    private val markAuthenticator by lazy { MarkAuthenticator.create(this) }

    override val screenTitle = "Weak Authenticator"
    override val items = listOf(
        FeatureModel("Prompt Weak Biometric", "Shows a biometric prompt without crypto.", showsPrompt = true) {
            authenticateBiometric()
        },
        FeatureModel("Prompt Device Credential", "Shows a PIN/pattern/password prompt.", showsPrompt = true) {
            authenticateDeviceCredential()
        },
    )

    /** Shows the weak biometric prompt. */
    private fun authenticateBiometric() {
        markAuthenticator.authenticateBiometric(
            activity = this,
            prompt =
                PromptConfig(
                    title = "Weak Biometric Authentication",
                    description = "Authenticate to simulate weak biometric flow.",
                    negativeText = "Cancel",
                    subTitle = "Sample Demo",
                ),
            callback = callback("Weak biometric"),
        )
    }

    /** Shows the device credential prompt. */
    private fun authenticateDeviceCredential() {
        markAuthenticator.authenticateDeviceCredential(
            activity = this,
            prompt =
                PromptConfig(
                    title = "Device Credential Authentication",
                    description = "Authenticate to simulate device credential flow.",
                    negativeText = "Cancel",
                    subTitle = "Sample Demo",
                ),
            callback = callback("Device credential"),
        )
    }

    /** Logs every outcome of a prompt, labelled with [name]. */
    private fun callback(name: String) = object : WeakAuthenticationCallback {
        override fun onSuccessAuthenticate() {
            logResult("$name authentication succeeded.")
        }

        override fun onErrorAuthenticate(exception: MarkAuthenticatorException) {
            logResult("$name error: ${exception.code} (${exception.message})")
        }

        override fun onFailedAuthenticate() {
            log("$name failed. Try again.")
        }

        override fun onCanceled() {
            logResult("$name canceled by user.")
        }
    }
}
