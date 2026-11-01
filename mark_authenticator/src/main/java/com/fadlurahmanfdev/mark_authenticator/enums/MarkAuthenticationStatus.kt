package com.fadlurahmanfdev.mark_authenticator.enums

/**
 * Normalized authentication capability states returned by
 * [com.fadlurahmanfdev.mark_authenticator.api.MarkAuthenticatorChecker].
 *
 * Possible values:
 * - [SUCCESS]
 * - [NO_HARDWARE]
 * - [UNAVAILABLE]
 * - [NONE_ENROLLED]
 * - [SECURITY_UPDATE_REQUIRED]
 * - [UNKNOWN]
 * - [UNSUPPORTED_OS_VERSION] (deprecated; not returned with library minSdk 24)
 */
enum class MarkAuthenticationStatus {
    /**
     * Authentication can be performed right now.
     */
    SUCCESS,

    /**
     * Required hardware is not available on the device.
     */
    NO_HARDWARE,

    /**
     * Hardware exists but is temporarily unavailable.
     */
    UNAVAILABLE,

    /**
     * Hardware exists but no credential/biometric is enrolled.
     */
    NONE_ENROLLED,

    /**
     * Security patch/update is required before authentication is allowed.
     */
    SECURITY_UPDATE_REQUIRED,

    /**
     * Current OS/API level does not support this operation.
     *
     * Retained for API compatibility. With library minSdk 24 this value is no longer returned
     * by checker flows that previously gated on API &lt; 23.
     */
    @Deprecated("Unused with minSdk 24; kept for binary/API compatibility")
    UNSUPPORTED_OS_VERSION,

    /**
     * Unknown or unmapped platform status.
     */
    UNKNOWN,
}
