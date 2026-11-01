package com.fadlurahmanfdev.mark_authenticator.api.callback

import androidx.biometric.BiometricPrompt
import com.fadlurahmanfdev.mark_authenticator.domain.exception.MarkAuthenticatorException

/**
 * Base callback for all authentication flows.
 */
interface MarkAuthenticationCallback {
    /**
     * Called when authentication input is provided but does not match.
     */
    fun onFailedAuthenticate()

    /**
     * Called when authentication flow fails with a concrete error code and message.
     *
     * @param exception includes machine-readable [MarkAuthenticatorException.code] and message.
     */
    fun onErrorAuthenticate(exception: MarkAuthenticatorException)

    /**
     * Called when user cancels the prompt.
     */
    fun onCanceled() {}
}

/**
 * Callback for weak biometric and device credential authentication.
 */
interface WeakAuthenticationCallback : MarkAuthenticationCallback {
    /**
     * Called when authentication succeeds.
     */
    fun onSuccessAuthenticate()
}

/**
 * Callback for secure biometric auth in encrypt mode.
 */
interface EncryptAuthenticationCallback : MarkAuthenticationCallback {
    /**
     * Called when authentication succeeds and encryption has completed.
     *
     * @param cryptoObject [BiometricPrompt.CryptoObject] returned by biometric result.
     * @param encodedEncryptedText Base64 encoded encryptedBytes payload.
     * @param encodedIVKey Base64 encoded IV required for decrypt flow.
     */
    fun onSuccessAuthenticate(
        cryptoObject: BiometricPrompt.CryptoObject,
        encryptedBytes: ByteArray,
        ivKeyBytes: ByteArray
    )
}

/**
 * Callback for secure biometric auth in decrypt mode.
 */
interface DecryptAuthenticationCallback : MarkAuthenticationCallback {
    /**
     * Called when authentication succeeds and decryption has completed.
     *
     * @param cryptoObject [BiometricPrompt.CryptoObject] returned by biometric result.
     * @param plainText decoded plain text after successful decryption.
     */
    fun onSuccessAuthenticate(cryptoObject: BiometricPrompt.CryptoObject, plainText: String)
}

/**
 * Callback for secure biometric auth in signing mode.
 */
interface SigningAuthenticationCallback : MarkAuthenticationCallback {
    /**
     * Called when authentication succeeds and signing has completed.
     *
     * @param cryptoObject [BiometricPrompt.CryptoObject] returned by biometric result.
     * @param signatureBytes Base64 encoded signature generated from input text.
     */
    fun onSuccessAuthenticate(cryptoObject: BiometricPrompt.CryptoObject, signatureBytes: ByteArray)
}

/**
 * Callback for signature verification.
 *
 * Verification uses the public key and does not require an AndroidKeyStore-backed
 * [BiometricPrompt.CryptoObject] (unlike signing with the private key).
 */
interface VerifySigningAuthenticationCallback : MarkAuthenticationCallback {
    /**
     * Called when biometric gate (if any) succeeds and signature verification has completed.
     *
     * @param isVerify `true` when [signatureBytes] is valid for the given text and public key.
     */
    fun onSuccessAuthenticate(isVerify: Boolean)
}
