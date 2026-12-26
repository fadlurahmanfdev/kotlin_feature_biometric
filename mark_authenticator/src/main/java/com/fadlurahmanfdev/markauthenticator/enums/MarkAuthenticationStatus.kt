package com.fadlurahmanfdev.markauthenticator.enums

/**
 * Normalized authentication capability states returned by
 * [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticator].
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
     * Unknown or unmapped platform status.
     */
    UNKNOWN,
}
