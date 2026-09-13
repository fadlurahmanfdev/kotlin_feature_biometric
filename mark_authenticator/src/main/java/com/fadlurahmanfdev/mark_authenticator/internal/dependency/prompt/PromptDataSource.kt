package com.fadlurahmanfdev.mark_authenticator.internal.dependency.prompt

import androidx.biometric.BiometricPrompt
import androidx.fragment.app.FragmentActivity

internal interface PromptDataSource {
    fun authenticate(request: PromptRequest)
    fun authenticateV2(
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
