package com.fadlurahmanfdev.markauthenticator.contracts

import androidx.fragment.app.FragmentActivity
import com.fadlurahmanfdev.markauthenticator.callback.WeakAuthenticationCallback
import com.fadlurahmanfdev.markauthenticator.enums.MarkAuthenticationStatus
import com.fadlurahmanfdev.markauthenticator.enums.MarkAuthenticatorMethod

/**
 * Operation contract for [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticator]
 * capability checks and weak biometric / device-credential prompts.
 */
interface MarkAuthenticatorOperation {
    /** See [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticator.authenticateBiometric]. */
    fun authenticateBiometric(
        activity: FragmentActivity,
        title: String,
        subTitle: String?,
        description: String,
        negativeText: String,
        confirmationRequired: Boolean,
        callback: WeakAuthenticationCallback,
    )

    /** See [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticator.authenticateDeviceCredential]. */
    fun authenticateDeviceCredential(
        activity: FragmentActivity,
        title: String,
        subTitle: String?,
        description: String,
        negativeText: String,
        confirmationRequired: Boolean,
        callback: WeakAuthenticationCallback,
    )

    /** See [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticator.isSupportStrongBox]. */
    fun isSupportStrongBox(): Boolean

    /** See [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticator.isDeviceSupportFingerprint]. */
    fun isDeviceSupportFingerprint(): Boolean

    /** See [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticator.isDeviceSupportFaceAuth]. */
    fun isDeviceSupportFaceAuth(): Boolean

    /** See [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticator.isDeviceSupportBiometric]. */
    fun isDeviceSupportBiometric(): Boolean

    /** See [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticator.isBiometricEnrolled]. */
    fun isBiometricEnrolled(): Boolean

    /** See [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticator.isDeviceCredentialEnrolled]. */
    fun isDeviceCredentialEnrolled(): Boolean

    /** See [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticator.checkAuthenticatorStatus]. */
    fun checkAuthenticatorStatus(method: MarkAuthenticatorMethod): MarkAuthenticationStatus

    /** See [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticator.checkSecureAuthentication]. */
    fun checkSecureAuthentication(): MarkAuthenticationStatus

    /** See [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticator.canAuthenticate]. */
    fun canAuthenticate(method: MarkAuthenticatorMethod): Boolean
}
