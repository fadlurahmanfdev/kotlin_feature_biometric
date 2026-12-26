package com.fadlurahmanfdev.markauthenticator.callback

import com.fadlurahmanfdev.markauthenticator.exception.MarkAuthenticatorException

/**
 * What every biometric prompt can report back. You implement one of the interfaces below, each of which adds its
 * own success function.
 */
interface MarkAuthenticationCallback {
    /**
     * The biometric was not recognized, for example the wrong finger. The prompt stays open and the user can try
     * again.
     */
    fun onFailedAuthenticate()

    /**
     * The operation failed and the prompt is closed.
     *
     * @param exception Says what went wrong. Branch on [MarkAuthenticatorException.code].
     */
    fun onErrorAuthenticate(exception: MarkAuthenticatorException)

    /** The user or the system closed the prompt. Does nothing unless you override it. */
    fun onCanceled() {}
}

/**
 * Result of [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticator.authenticateBiometric] and
 * [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticator.authenticateDeviceCredential].
 */
interface WeakAuthenticationCallback : MarkAuthenticationCallback {
    /** The user authenticated. This only shows that they are present: no key was used. */
    fun onSuccessAuthenticate()
}

/** Result of [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorAES.encrypt]. */
interface EncryptAuthenticationCallback : MarkAuthenticationCallback {
    /**
     * The text was encrypted.
     *
     * @param encryptedBytes The payload: a 12 byte nonce, the cipher text, then a 16 byte tag. Store it as it is
     *   and pass it to `decrypt`.
     */
    fun onSuccessAuthenticate(encryptedBytes: ByteArray)
}

/**
 * Result of [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorAES.decrypt] and
 * [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorRSAOAEP.decrypt].
 */
interface DecryptAuthenticationCallback : MarkAuthenticationCallback {
    /**
     * The payload was decrypted.
     *
     * @param plainText The decrypted text, read as UTF-8.
     */
    fun onSuccessAuthenticate(
        plainText: String,
    )
}

/**
 * Result of the `sign` function of [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorECDSA],
 * [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorED25519] and
 * [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorRSAPSS].
 */
interface SigningAuthenticationCallback : MarkAuthenticationCallback {
    /**
     * The data was signed.
     *
     * @param signatureBytes The raw signature. Its format depends on the algorithm; see `sign`. Encode it if you
     *   send it as text.
     */
    fun onSuccessAuthenticate(
        signatureBytes: ByteArray,
    )
}
