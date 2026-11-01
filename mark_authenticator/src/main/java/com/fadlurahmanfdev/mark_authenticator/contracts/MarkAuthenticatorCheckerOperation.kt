package com.fadlurahmanfdev.mark_authenticator.contracts

import com.fadlurahmanfdev.mark_authenticator.enums.MarkAuthenticationStatus
import com.fadlurahmanfdev.mark_authenticator.enums.MarkAuthenticatorMethod

/**
 * Internal/public operation contract for [com.fadlurahmanfdev.mark_authenticator.api.MarkAuthenticatorChecker].
 *
 * Prefer the API class for app code. Method order mirrors consumer grouping:
 * hardware support → enrollment → status helpers.
 */
interface MarkAuthenticatorCheckerOperation {
    /** See [com.fadlurahmanfdev.mark_authenticator.api.MarkAuthenticatorChecker.isDeviceSupportFingerprint]. */
    fun isDeviceSupportFingerprint(): Boolean

    /** See [com.fadlurahmanfdev.mark_authenticator.api.MarkAuthenticatorChecker.isDeviceSupportFaceAuth]. */
    fun isDeviceSupportFaceAuth(): Boolean

    /** See [com.fadlurahmanfdev.mark_authenticator.api.MarkAuthenticatorChecker.isDeviceSupportBiometric]. */
    fun isDeviceSupportBiometric(): Boolean

    /** See [com.fadlurahmanfdev.mark_authenticator.api.MarkAuthenticatorChecker.isBiometricEnrolled]. */
    fun isBiometricEnrolled(): Boolean

    /** See [com.fadlurahmanfdev.mark_authenticator.api.MarkAuthenticatorChecker.isDeviceCredentialEnrolled]. */
    fun isDeviceCredentialEnrolled(): Boolean

    /** See [com.fadlurahmanfdev.mark_authenticator.api.MarkAuthenticatorChecker.checkAuthenticatorStatus]. */
    fun checkAuthenticatorStatus(method: MarkAuthenticatorMethod): MarkAuthenticationStatus

    /** See [com.fadlurahmanfdev.mark_authenticator.api.MarkAuthenticatorChecker.checkSecureAuthentication]. */
    fun checkSecureAuthentication(): MarkAuthenticationStatus

    /** See [com.fadlurahmanfdev.mark_authenticator.api.MarkAuthenticatorChecker.canAuthenticate]. */
    fun canAuthenticate(method: MarkAuthenticatorMethod): Boolean
}
