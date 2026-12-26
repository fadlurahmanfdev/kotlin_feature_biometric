package com.fadlurahmanfdev.markauthenticator.callback

import com.fadlurahmanfdev.markauthenticator.exception.MarkAuthenticatorException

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
 * ([com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticator]).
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
 * Callback for [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorAESV2.encrypt].
 */
interface EncryptV2AuthenticationCallback : MarkAuthenticationCallback {
    /**
     * Called when authentication succeeds and encryption completed.
     *
     * @param encryptedBytes `nonce (12) | cipher text | tag (16)`: keep it as is for decryption.
     */
    fun onSuccessAuthenticate(encryptedBytes: ByteArray)
}

/**
 * Callback for AES decrypt flows
 * ([com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorAESV2.decrypt]).
 *
 * Possible outcomes:
 * - [onSuccessAuthenticate] with plaintext
 * - [onFailedAuthenticate] / [onCanceled] / [onErrorAuthenticate]
 */
interface DecryptAuthenticationCallback : MarkAuthenticationCallback {
    /**
     * Called when strong biometric succeeds and decryption completed.
     *
     * @param plainText decrypted UTF-8 text.
     */
    fun onSuccessAuthenticate(
        plainText: String,
    )
}

/**
 * Callback for EC signing flows
 * ([com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorEC.signing]).
 *
 * Possible outcomes:
 * - [onSuccessAuthenticate] with signature bytes
 * - [onFailedAuthenticate] / [onCanceled] / [onErrorAuthenticate]
 */
interface SigningAuthenticationCallback : MarkAuthenticationCallback {
    /**
     * Called when strong biometric succeeds and signing completed.
     *
     * @param signatureBytes signature bytes as the algorithm produces them (encode for transport if needed).
     */
    fun onSuccessAuthenticate(
        signatureBytes: ByteArray,
    )
}

/**
 * Callback for EC signature verification
 * ([com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorEC.verify]).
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
