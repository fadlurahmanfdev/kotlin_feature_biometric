package com.fadlurahmanfdev.markauthenticator.contracts

import com.fadlurahmanfdev.markauthenticator.enums.MarkAuthenticationStatus
import com.fadlurahmanfdev.markauthenticator.enums.MarkAuthenticatorMethod

/**
 * Internal/public operation contract for [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorChecker].
 *
 * Prefer the API class for app code. Method order mirrors consumer grouping:
 * hardware support → enrollment → status helpers.
 */
interface MarkAuthenticatorCheckerOperation {
    /** See [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorChecker.isDeviceSupportFingerprint]. */
    fun isDeviceSupportFingerprint(): Boolean

    /** See [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorChecker.isDeviceSupportFaceAuth]. */
    fun isDeviceSupportFaceAuth(): Boolean

    /** See [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorChecker.isDeviceSupportBiometric]. */
    fun isDeviceSupportBiometric(): Boolean

    /** See [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorChecker.isBiometricEnrolled]. */
    fun isBiometricEnrolled(): Boolean

    /** See [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorChecker.isDeviceCredentialEnrolled]. */
    fun isDeviceCredentialEnrolled(): Boolean

    /** See [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorChecker.checkAuthenticatorStatus]. */
    fun checkAuthenticatorStatus(method: MarkAuthenticatorMethod): MarkAuthenticationStatus

    /** See [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorChecker.checkSecureAuthentication]. */
    fun checkSecureAuthentication(): MarkAuthenticationStatus

    /** See [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorChecker.canAuthenticate]. */
    fun canAuthenticate(method: MarkAuthenticatorMethod): Boolean
}
