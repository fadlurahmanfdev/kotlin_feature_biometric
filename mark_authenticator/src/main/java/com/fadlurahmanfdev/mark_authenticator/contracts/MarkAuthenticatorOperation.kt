package com.fadlurahmanfdev.mark_authenticator.contracts

import androidx.fragment.app.FragmentActivity
import com.fadlurahmanfdev.mark_authenticator.callback.WeakAuthenticationCallback

/**
 * Operation contract for [com.fadlurahmanfdev.mark_authenticator.api.MarkAuthenticator]
 * weak biometric / device-credential prompts.
 */
interface MarkAuthenticatorOperation {
    /** See [com.fadlurahmanfdev.mark_authenticator.api.MarkAuthenticator.authenticateBiometric]. */
    fun authenticateBiometric(
        activity: FragmentActivity,
        title: String,
        subTitle: String?,
        description: String,
        negativeText: String,
        confirmationRequired: Boolean,
        callback: WeakAuthenticationCallback,
    )

    /** See [com.fadlurahmanfdev.mark_authenticator.api.MarkAuthenticator.authenticateDeviceCredential]. */
    fun authenticateDeviceCredential(
        activity: FragmentActivity,
        title: String,
        subTitle: String?,
        description: String,
        negativeText: String,
        confirmationRequired: Boolean,
        callback: WeakAuthenticationCallback,
    )
}
