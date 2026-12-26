package com.fadlurahmanfdev.markauthenticator.enums

/**
 * The method to ask about in [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticator.checkAuthenticatorStatus]
 * and [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticator.canAuthenticate].
 */
enum class MarkAuthenticatorMethod {
    /** A biometric such as fingerprint or face, including weak ones. */
    BIOMETRIC,

    /** The screen lock PIN, pattern or password. */
    DEVICE_CREDENTIAL,
}
