package com.fadlurahmanfdev.mark_authenticator.exception

/**
 * Domain exception exposed to consumer applications.
 *
 * Public APIs surface failures via callbacks ([com.fadlurahmanfdev.mark_authenticator.callback.MarkAuthenticationCallback.onErrorAuthenticate])
 * or by throwing this type from synchronous helpers (for example key generation).
 *
 * Use [code] for deterministic branching; use [message]/[cause] for logging/UI.
 *
 * Possible [code] values (library-defined):
 * - `CRYPTO_OBJECT_MISSING`
 * - `CRYPTO_OBJECT_SIGNATURE_MISSING`
 * - `CIPHER_MISSING`
 * - `KEY_PAIR_MISSING`
 * - `KEY_PAIR_ALREADY_EXIST`
 * - `UNABLE_FETCH_GET_SECRET_KEY`
 * - `SECRET_KEY_MISSING`
 * - `SECRET_KEY_ALREADY_EXIST`
 * - `UNABLE_SECURE_AUTHENTICATE`
 * - `KEY_PERMANENTLY_INVALIDATED`
 * - `UNABLE_TO_DELETE_SECRET_KEY`
 * - `UNABLE_TO_DELETE_KEY_PAIR`
 * - `UNABLE_TO_DETECT_BIOMETRIC_CHANGE`
 * - `BAD_PADDING`
 * - platform biometric error codes as decimal strings (from `BiometricPrompt` errorCode)
 * - other implementation-specific strings (for example missing-key detection helpers)
 *
 * @property code machine-readable error code
 * @property message human-readable description from platform or library
 * @property cause underlying throwable when available
 */
data class MarkAuthenticatorException(
    val code: String,
    override val message: String? = null,
    override val cause: Throwable? = null,
) : Exception()
