package com.fadlurahmanfdev.mark_authenticator.internal.constant

/**
 * Error codes returned by [com.fadlurahmanfdev.mark_authenticator.exception.MarkAuthenticatorException].
 */
internal object ErrorConstant {
    /** Authentication succeeded but platform callback did not return crypto object. */
    const val CRYPTO_OBJECT_MISSING = "CRYPTO_OBJECT_MISSING"

    /** Authentication succeeded but crypto object did not contain signature. */
    const val CRYPTO_OBJECT_SIGNATURE_MISSING = "CRYPTO_OBJECT_SIGNATURE_MISSING"

    /** Authentication succeeded but platform callback did not return cipher. */
    const val CIPHER_MISSING = "CIPHER_MISSING"

    /** Signing key pair for requested alias is not found. */
    const val KEY_PAIR_MISSING = "KEY_PAIR_MISSING"

    /** Key pair generation failed because alias is already used by existing key pair. */
    const val KEY_PAIR_ALREADY_EXIST = "KEY_PAIR_ALREADY_EXIST"

    /** Failed to read secret key from Android KeyStore. */
    const val UNABLE_FETCH_GET_SECRET_KEY = "UNABLE_FETCH_GET_SECRET_KEY"

    /** Secret key for requested alias is not found. */
    const val SECRET_KEY_MISSING = "SECRET_KEY_MISSING"

    /** Generic failure while preparing secure biometric flow. */
    const val UNABLE_SECURE_AUTHENTICATE = "UNABLE_SECURE_AUTHENTICATE"

    /** Secret key is invalid because biometric enrollment changed. */
    const val KEY_PERMANENTLY_INVALIDATED = "KEY_PERMANENTLY_INVALIDATED"

    /** Failed to delete secret key from Android KeyStore. */
    const val UNABLE_TO_DELETE_SECRET_KEY = "UNABLE_TO_DELETE_SECRET_KEY"

    /** Failed to delete signing key pair from Android KeyStore. */
    const val UNABLE_TO_DELETE_KEY_PAIR = "UNABLE_TO_DELETE_KEY_PAIR"

    /** Failed while checking biometric enrollment changes for key alias. */
    const val UNABLE_TO_DETECT_BIOMETRIC_CHANGE = "UNABLE_TO_DETECT_BIOMETRIC_CHANGE"

    /** Decryption failed because ciphertext or IV does not match. */
    const val BAD_PADDING = "BAD_PADDING"

    /** Key generation failed because alias is already used by existing key. */
    const val SECRET_KEY_ALREADY_EXIST = "SECRET_KEY_ALREADY_EXIST"
}
