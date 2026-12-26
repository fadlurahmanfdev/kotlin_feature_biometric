package com.fadlurahmanfdev.markauthenticator.enums

/**
 * Authentication methods accepted by checker APIs such as
 * [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorChecker.checkAuthenticatorStatus]
 * and [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorChecker.canAuthenticate].
 *
 * Possible values:
 * - [BIOMETRIC]
 * - [DEVICE_CREDENTIAL]
 */
enum class MarkAuthenticatorMethod {
    /**
     * Weak biometric authentication (fingerprint, face, and equivalent weak classes).
     *
     * Related prompts: [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticator.authenticateBiometric]
     */
    BIOMETRIC,

    /**
     * Device credential authentication (PIN, pattern, or password).
     *
     * Related prompts: [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticator.authenticateDeviceCredential]
     */
    DEVICE_CREDENTIAL,
}
