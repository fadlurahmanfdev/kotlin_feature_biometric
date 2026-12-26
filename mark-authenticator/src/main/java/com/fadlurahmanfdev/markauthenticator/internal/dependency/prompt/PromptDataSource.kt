package com.fadlurahmanfdev.markauthenticator.internal.dependency.prompt

import androidx.biometric.BiometricPrompt
import androidx.fragment.app.FragmentActivity

/** Shows the system biometric prompt. An interface so tests can fake it. */
internal interface PromptDataSource {
    /** Shows the prompt described by [request]. */
    fun authenticate(request: PromptRequest)

    /** Shows the prompt for a key operation. Pass [cryptoObject] to bind the authentication to a key. */
    fun authenticate(
        activity: FragmentActivity,
        authenticator: Int,
        callback: BiometricPrompt.AuthenticationCallback,
        confirmationRequired: Boolean = false,
        cryptoObject: BiometricPrompt.CryptoObject? = null,
        description: String,
        negativeText: String,
        subTitle: String?,
        title: String,
    )
}
