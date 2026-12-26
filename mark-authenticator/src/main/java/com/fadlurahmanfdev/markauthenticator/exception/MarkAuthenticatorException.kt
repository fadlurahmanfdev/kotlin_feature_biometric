package com.fadlurahmanfdev.markauthenticator.exception

/**
 * The error this library reports. Functions that show a prompt pass it to
 * [com.fadlurahmanfdev.markauthenticator.callback.MarkAuthenticationCallback.onErrorAuthenticate]; the others
 * throw it.
 *
 * Codes from the library:
 * - `KEY_PAIR_MISSING`, `SECRET_KEY_MISSING`: there is no key under the alias. Generate one.
 * - `KEY_PAIR_ALREADY_EXIST`, `SECRET_KEY_ALREADY_EXIST`: the alias is taken.
 * - `KEY_PERMANENTLY_INVALIDATED`: delete the key and generate a new one.
 * - `BAD_PADDING`: the payload cannot be decrypted with this key and input.
 * - `UNABLE_FETCH_GET_SECRET_KEY`: KeyStore cannot be read.
 * - `UNABLE_TO_DELETE_SECRET_KEY`: the key could not be deleted.
 * - `UNABLE_SECURE_AUTHENTICATE`: any other failure. See [cause].
 *
 * A code that is a number comes from `BiometricPrompt`, such as a lockout after too many attempts.
 *
 * @property code Stable value to branch on.
 * @property message Explanation for logs. Do not branch on it.
 * @property cause The underlying error, when there is one.
 */
data class MarkAuthenticatorException(
    val code: String,
    override val message: String? = null,
    override val cause: Throwable? = null,
) : Exception()
