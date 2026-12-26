package com.fadlurahmanfdev.markauthenticator.internal

import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.fragment.app.FragmentActivity
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.markauthenticator.callback.MarkAuthenticationCallback
import com.fadlurahmanfdev.markauthenticator.internal.dependency.prompt.PromptDataSource

/** A started key operation that waits for the user: [cryptoObject] goes to the prompt, then call [finish]. */
internal class PendingKeyOperation(
    val cryptoObject: BiometricPrompt.CryptoObject,
    val finish: () -> ByteArray,
)

/**
 * Runs [direct] straight away when the key allows it (a timed key that is still valid). Otherwise prompts:
 * bound to the [CryptoObject][BiometricPrompt.CryptoObject] from [start] for a per-use key,
 * or plain followed by [direct] for a timed key.
 */
internal fun PromptDataSource.authenticateKey(
    activity: FragmentActivity,
    title: String,
    subTitle: String?,
    description: String,
    negativeText: String,
    callback: MarkAuthenticationCallback,
    keyMissingCode: String,
    allowDeviceCredential: Boolean,
    confirmationRequired: Boolean,
    direct: () -> ByteArray,
    start: () -> PendingKeyOperation,
    onSuccess: (ByteArray) -> Unit,
) {
    fun fail(e: Exception) = callback.onErrorAuthenticate(e.toMarkAuthenticatorException(keyMissingCode))

    try {
        val ready = nullIfNotAuthenticated(direct)
        if (ready != null) {
            onSuccess(ready)
            return
        }
        // A per-use key can start an operation before authentication; a timed key cannot.
        val operation = nullIfNotAuthenticated(start)
        authenticate(
            activity = activity,
            authenticator =
                if (allowDeviceCredential) {
                    BiometricManager.Authenticators.BIOMETRIC_STRONG or
                        BiometricManager.Authenticators.DEVICE_CREDENTIAL
                } else {
                    BiometricManager.Authenticators.BIOMETRIC_STRONG
                },
            confirmationRequired = confirmationRequired,
            cryptoObject = operation?.cryptoObject,
            title = title,
            subTitle = subTitle,
            description = description,
            negativeText = negativeText,
            callback =
                object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        val output =
                            try {
                                if (operation != null) operation.finish() else direct()
                            } catch (e: CryptoVaultException) {
                                fail(e)
                                return
                            }
                        onSuccess(output)
                    }

                    override fun onAuthenticationFailed() {
                        callback.onFailedAuthenticate()
                    }

                    override fun onAuthenticationError(
                        errorCode: Int,
                        errString: CharSequence,
                    ) {
                        dispatchAuthenticationError(errorCode, errString, callback)
                    }
                },
        )
    } catch (e: Exception) {
        fail(e)
    }
}

/** Runs [block], returning `null` when the key needs authentication first. */
private fun <T> nullIfNotAuthenticated(block: () -> T): T? =
    try {
        block()
    } catch (e: CryptoVaultException) {
        if (e.code != CryptoVaultErrorCode.USER_NOT_AUTHENTICATED) throw e
        null
    }

/** Starting an operation needs no authentication to tell that Android invalidated the key. */
internal fun isKeyInvalidated(
    keyMissingCode: String,
    start: () -> Unit,
): Boolean =
    try {
        nullIfNotAuthenticated(start)
        false
    } catch (e: CryptoVaultException) {
        if (e.code != CryptoVaultErrorCode.KEY_PERMANENTLY_INVALIDATED) {
            throw e.toMarkAuthenticatorException(keyMissingCode)
        }
        true
    }
