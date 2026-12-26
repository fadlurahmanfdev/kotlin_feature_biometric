package com.fadlurahmanfdev.markauthenticator.internal.dependency.prompt

import android.content.Context
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import androidx.biometric.BiometricManager as AndroidXBiometricManager

/** [PromptDataSource] backed by AndroidX BiometricPrompt. */
internal class AndroidPromptDataSource(
    private val context: Context,
) : PromptDataSource {
    override fun authenticate(request: PromptRequest) {
        val executor = ContextCompat.getMainExecutor(context)
        val promptBuilder =
            BiometricPrompt.PromptInfo.Builder()
                .setTitle(request.title)
                .setDescription(request.description)
                .setAllowedAuthenticators(request.authenticator)
                .setConfirmationRequired(request.confirmationRequired)

        if (!request.subTitle.isNullOrBlank()) {
            promptBuilder.setSubtitle(request.subTitle)
        }

        if (request.authenticator and AndroidXBiometricManager.Authenticators.DEVICE_CREDENTIAL == 0) {
            promptBuilder.setNegativeButtonText(request.negativeText)
        }

        val prompt = BiometricPrompt(request.activity, executor, request.callback)
        val promptInfo = promptBuilder.build()
        if (request.cryptoObject == null) {
            prompt.authenticate(promptInfo)
        } else {
            prompt.authenticate(promptInfo, request.cryptoObject)
        }
    }

    override fun authenticate(
        activity: FragmentActivity,
        authenticator: Int,
        callback: BiometricPrompt.AuthenticationCallback,
        confirmationRequired: Boolean,
        cryptoObject: BiometricPrompt.CryptoObject?,
        description: String,
        negativeText: String,
        subTitle: String?,
        title: String,
    ) {
        val executor = ContextCompat.getMainExecutor(context)
        val promptBuilder =
            BiometricPrompt.PromptInfo.Builder()
                .setTitle(title)
                .setDescription(description)
                .setAllowedAuthenticators(authenticator)
                .setConfirmationRequired(confirmationRequired)

        if (!subTitle.isNullOrBlank()) {
            promptBuilder.setSubtitle(subTitle)
        }

        if (authenticator and AndroidXBiometricManager.Authenticators.DEVICE_CREDENTIAL == 0) {
            promptBuilder.setNegativeButtonText(negativeText)
        }

        val prompt = BiometricPrompt(activity, executor, callback)

        val promptInfo = promptBuilder.build()

        if (cryptoObject != null) {
            prompt.authenticate(promptInfo, cryptoObject)
        } else {
            prompt.authenticate(promptInfo)
        }
    }
}
