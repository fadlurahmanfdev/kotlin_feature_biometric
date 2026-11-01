package com.fadlurahmanfdev.mark_authenticator.enums

/**
 * Authentication methods accepted by checker APIs such as
 * [com.fadlurahmanfdev.mark_authenticator.api.MarkAuthenticatorChecker.checkAuthenticatorStatus]
 * and [com.fadlurahmanfdev.mark_authenticator.api.MarkAuthenticatorChecker.canAuthenticate].
 *
 * Possible values:
 * - [BIOMETRIC]
 * - [DEVICE_CREDENTIAL]
 */
enum class MarkAuthenticatorMethod {
    /**
     * Weak biometric authentication (fingerprint, face, and equivalent weak classes).
     *
     * Related prompts: [com.fadlurahmanfdev.mark_authenticator.api.MarkAuthenticator.authenticateBiometric]
     */
    BIOMETRIC,

    /**
     * Device credential authentication (PIN, pattern, or password).
     *
     * Related prompts: [com.fadlurahmanfdev.mark_authenticator.api.MarkAuthenticator.authenticateDeviceCredential]
     */
    DEVICE_CREDENTIAL,
}
