package com.fadlurahmanfdev.mark_authenticator.internal.constant

/**
 * Human-readable fallback messages for [ErrorConstant] codes.
 */
internal object ErrorMessageConstant {
    const val CIPHER_MISSING = "Authentication succeeded, but cipher was missing from CryptoObject."
    const val CRYPTO_OBJECT_MISSING = "Authentication succeeded, but CryptoObject was missing."
    const val CRYPTO_OBJECT_SIGNATURE_MISSING =
        "Authentication succeeded, but signature was missing from CryptoObject."
    const val KEY_PAIR_ALREADY_EXIST = "Key pair already exists for alias."
    const val KEY_PAIR_MISSING = "Signing key pair is missing. Generate it first."
    const val UNABLE_TO_DELETE_KEY_PAIR = "Unable to delete signing key pair from Android KeyStore."
    const val SECRET_KEY_ALREADY_EXIST = "Secret key already exists for alias."
    const val SECRET_KEY_MISSING = "Secret key is missing. Generate it first."
}
