package com.fadlurahmanfdev.markauthenticator.contracts

import androidx.fragment.app.FragmentActivity
import com.fadlurahmanfdev.markauthenticator.callback.WeakAuthenticationCallback

/**
 * Operation contract for [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticator]
 * weak biometric / device-credential prompts.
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
}
