package com.fadlurahmanfdev.mark_authenticator.callback

import androidx.biometric.BiometricPrompt
import com.fadlurahmanfdev.mark_authenticator.exception.MarkAuthenticatorException

/**
 * Base callback for all Mark Authenticator prompt flows.
 *
 * Possible outcomes shared by all prompt APIs:
 * - [onFailedAuthenticate] — retryable mismatch
 * - [onErrorAuthenticate] — terminal error with [MarkAuthenticatorException.code]
 * - [onCanceled] — user/system canceled the prompt
 */
interface MarkAuthenticationCallback {
    /**
     * Called when authentication input is recognized as incorrect but the flow can continue
     * (for example wrong fingerprint attempt).
     */
    fun onFailedAuthenticate()

    /**
     * Called when authentication fails with a concrete error.
     *
     * @param exception machine-readable [MarkAuthenticatorException.code], optional message/cause.
     */
    fun onErrorAuthenticate(exception: MarkAuthenticatorException)

    /**
     * Called when the user or system cancels the prompt.
     *
     * Default is no-op so callers may omit it.
     */
    fun onCanceled() {}
}

/**
 * Callback for weak biometric and device-credential authentication
 * ([com.fadlurahmanfdev.mark_authenticator.api.MarkAuthenticator]).
 *
 * Possible outcomes:
 * - [onSuccessAuthenticate]
 * - [onFailedAuthenticate]
 * - [onCanceled]
 * - [onErrorAuthenticate]
 */
interface WeakAuthenticationCallback : MarkAuthenticationCallback {
    /**
     * Called when authentication succeeds (presence check only; no crypto payload).
     */
    fun onSuccessAuthenticate()
}

/**
 * Callback for AES encrypt flows
 * ([com.fadlurahmanfdev.mark_authenticator.api.MarkAuthenticatorAES.encrypt]).
 *
 * Possible outcomes:
 * - [onSuccessAuthenticate] with ciphertext + IV
 * - [onFailedAuthenticate] / [onCanceled] / [onErrorAuthenticate]
 */
interface EncryptAuthenticationCallback : MarkAuthenticationCallback {
    /**
     * Called when strong biometric succeeds and encryption completed.
     *
     * @param cryptoObject platform crypto object from biometric result.
     * @param encryptedBytes raw ciphertext bytes (persist for decrypt).
     * @param ivKeyBytes raw IV bytes required by [DecryptAuthenticationCallback] / decrypt.
     */
    fun onSuccessAuthenticate(
        cryptoObject: BiometricPrompt.CryptoObject,
        encryptedBytes: ByteArray,
        ivKeyBytes: ByteArray,
    )
}

/**
 * Callback for AES decrypt flows
 * ([com.fadlurahmanfdev.mark_authenticator.api.MarkAuthenticatorAES.decrypt]).
 *
 * Possible outcomes:
 * - [onSuccessAuthenticate] with plaintext
 * - [onFailedAuthenticate] / [onCanceled] / [onErrorAuthenticate]
 */
interface DecryptAuthenticationCallback : MarkAuthenticationCallback {
    /**
     * Called when strong biometric succeeds and decryption completed.
     *
     * @param cryptoObject platform crypto object from biometric result.
     * @param plainText decrypted UTF-8 text.
     */
    fun onSuccessAuthenticate(
        cryptoObject: BiometricPrompt.CryptoObject,
        plainText: String,
    )
}

/**
 * Callback for EC signing flows
 * ([com.fadlurahmanfdev.mark_authenticator.api.MarkAuthenticatorEC.signing]).
 *
 * Possible outcomes:
 * - [onSuccessAuthenticate] with signature bytes
 * - [onFailedAuthenticate] / [onCanceled] / [onErrorAuthenticate]
 */
interface SigningAuthenticationCallback : MarkAuthenticationCallback {
    /**
     * Called when strong biometric succeeds and signing completed.
     *
     * @param cryptoObject platform crypto object from biometric result.
     * @param signatureBytes raw ECDSA signature bytes (encode for transport if needed).
     */
    fun onSuccessAuthenticate(
        cryptoObject: BiometricPrompt.CryptoObject,
        signatureBytes: ByteArray,
    )
}

/**
 * Callback for EC signature verification
 * ([com.fadlurahmanfdev.mark_authenticator.api.MarkAuthenticatorEC.verify]).
 *
 * Verification uses the public key (not an AndroidKeyStore CryptoObject).
 *
 * Possible outcomes:
 * - [onSuccessAuthenticate] with `isVerify = true|false`
 * - [onFailedAuthenticate] / [onCanceled] / [onErrorAuthenticate]
 */
interface VerifySigningAuthenticationCallback : MarkAuthenticationCallback {
    /**
     * Called after biometric gate (if shown) and public-key verification.
     *
     * Possible [isVerify] values:
     * - `true` — signature is valid for the given text and public key
     * - `false` — signature is invalid
     */
    fun onSuccessAuthenticate(isVerify: Boolean)
}
