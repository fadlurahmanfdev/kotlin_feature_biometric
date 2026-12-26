package com.fadlurahmanfdev.markauthenticator.internal

import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.fragment.app.FragmentActivity
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.markauthenticator.callback.MarkAuthenticationCallback
import com.fadlurahmanfdev.markauthenticator.config.PromptConfig
import com.fadlurahmanfdev.markauthenticator.internal.dependency.prompt.PromptDataSource
import com.fadlurahmanfdev.markauthenticator.internal.dependency.prompt.PromptRequest

/** A started key operation that waits for the user: [cryptoObject] goes to the prompt, then call [finish]. */
internal class PendingKeyOperation(
    val cryptoObject: BiometricPrompt.CryptoObject,
    val finish: () -> ByteArray,
)

/** How to run one key operation: [direct] without a prompt, or [start] to bind the prompt to the key. */
internal class KeyOperation(
    val keyMissingCode: String,
    val direct: () -> ByteArray,
    val start: () -> PendingKeyOperation,
    val onSuccess: (ByteArray) -> Unit,
)

/**
 * Runs [KeyOperation.direct] straight away when the key allows it (a timed key that is still valid). Otherwise prompts:
 * bound to the [CryptoObject][BiometricPrompt.CryptoObject] from [KeyOperation.start] for a per-use key,
 * or plain followed by [KeyOperation.direct] for a timed key.
 */
internal fun PromptDataSource.authenticateKey(
    activity: FragmentActivity,
    prompt: PromptConfig,
    callback: MarkAuthenticationCallback,
    operation: KeyOperation,
) {
    fun fail(e: Exception) = callback.onErrorAuthenticate(e.toMarkAuthenticatorException(operation.keyMissingCode))

    try {
        val ready = nullIfNotAuthenticated(operation.direct)
        if (ready != null) {
            operation.onSuccess(ready)
            return
        }
        // A per-use key can start an operation before authentication; a timed key cannot.
        val pending = nullIfNotAuthenticated(operation.start)
        authenticate(
            PromptRequest(
                activity = activity,
                authenticator =
                    if (prompt.allowDeviceCredential) {
                        BiometricManager.Authenticators.BIOMETRIC_STRONG or
                            BiometricManager.Authenticators.DEVICE_CREDENTIAL
                    } else {
                        BiometricManager.Authenticators.BIOMETRIC_STRONG
                    },
                confirmationRequired = prompt.confirmationRequired,
                cryptoObject = pending?.cryptoObject,
                title = prompt.title,
                subTitle = prompt.subTitle,
                description = prompt.description,
                negativeText = prompt.negativeText,
                callback =
                    object : BiometricPrompt.AuthenticationCallback() {
                        override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                            val output =
                                try {
                                    if (pending != null) pending.finish() else operation.direct()
                                } catch (e: CryptoVaultException) {
                                    fail(e)
                                    return
                                }
                            operation.onSuccess(output)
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
            ),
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
