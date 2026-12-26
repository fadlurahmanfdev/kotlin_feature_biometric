package com.fadlurahmanfdev.markauthenticator.internal

import androidx.biometric.BiometricPrompt
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.markauthenticator.callback.MarkAuthenticationCallback
import com.fadlurahmanfdev.markauthenticator.exception.MarkAuthenticatorException
import com.fadlurahmanfdev.markauthenticator.internal.constant.ErrorConstant

/** Maps any failure thrown while using crypto_vault to a [MarkAuthenticatorException]. */
internal fun Throwable.toMarkAuthenticatorException(keyMissingCode: String): MarkAuthenticatorException {
    if (this is MarkAuthenticatorException) return this
    val code =
        if (this is CryptoVaultException) {
            when (this.code) {
                CryptoVaultErrorCode.KEY_PERMANENTLY_INVALIDATED -> ErrorConstant.KEY_PERMANENTLY_INVALIDATED
                CryptoVaultErrorCode.KEY_NOT_FOUND -> keyMissingCode
                CryptoVaultErrorCode.INTEGRITY_CHECK_FAILED -> ErrorConstant.BAD_PADDING
                else -> ErrorConstant.UNABLE_SECURE_AUTHENTICATE
            }
        } else {
            ErrorConstant.UNABLE_SECURE_AUTHENTICATE
        }
    return MarkAuthenticatorException(code = code, message = message, cause = this)
}

/** Forwards a BiometricPrompt error: cancellations go to `onCanceled`, everything else to `onErrorAuthenticate`. */
internal fun dispatchAuthenticationError(
    errorCode: Int,
    errString: CharSequence,
    callback: MarkAuthenticationCallback,
) {
    if (errorCode == BiometricPrompt.ERROR_USER_CANCELED ||
        errorCode == BiometricPrompt.ERROR_NEGATIVE_BUTTON ||
        errorCode == BiometricPrompt.ERROR_CANCELED
    ) {
        callback.onCanceled()
        return
    }
    callback.onErrorAuthenticate(
        MarkAuthenticatorException(code = errorCode.toString(), message = errString.toString()),
    )
}
