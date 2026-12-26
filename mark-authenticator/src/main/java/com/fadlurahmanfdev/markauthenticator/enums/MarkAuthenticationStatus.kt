package com.fadlurahmanfdev.markauthenticator.enums

/**
 * Whether an authentication method can be used now, as returned by
 * [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticator].
 */
enum class MarkAuthenticationStatus {
    /** The method can be used now. */
    SUCCESS,

    /** The device has no hardware for this method. */
    NO_HARDWARE,

    /** The hardware exists but cannot be used at the moment. Try again later. */
    UNAVAILABLE,

    /** The user has not enrolled a biometric or set a screen lock. Ask them to do it in Settings. */
    NONE_ENROLLED,

    /** Android needs a security update before the method can be used. */
    SECURITY_UPDATE_REQUIRED,

    /** Android returned a status the library does not recognize, or none at all. */
    UNKNOWN,
}
