package com.fadlurahmanfdev.mark_authenticator.api

import android.content.Context
import androidx.fragment.app.FragmentActivity
import com.fadlurahmanfdev.mark_authenticator.callback.WeakAuthenticationCallback
import com.fadlurahmanfdev.mark_authenticator.contracts.MarkAuthenticatorOperation
import com.fadlurahmanfdev.mark_authenticator.internal.DefaultMarkAuthenticatorOperation
import com.fadlurahmanfdev.mark_authenticator.internal.dependency.capability.AndroidDeviceCapabilityDataSource
import com.fadlurahmanfdev.mark_authenticator.internal.dependency.capability.DeviceCapabilityDataSource

/**
 * Public entry point for Mark Authenticator.
 *
 * This class delegates all operations to the internal implementation while keeping a stable,
 * consumer-friendly API.
 */
class MarkAuthenticator internal constructor(
    private val context: Context,
    private val operation: MarkAuthenticatorOperation
) {

    private val deviceCapabilityDataSource: DeviceCapabilityDataSource =
        AndroidDeviceCapabilityDataSource(context)

    companion object {
        fun create(context: Context) : MarkAuthenticator {
            return MarkAuthenticator(
                context = context,
                operation = DefaultMarkAuthenticatorOperation.create(context)
            )
        }
    }

    /**
     * Shows device credential authentication prompt.
     */
    fun authenticateDeviceCredential(
        activity: FragmentActivity,
        title: String,
        subTitle: String?,
        description: String,
        negativeText: String,
        confirmationRequired: Boolean,
        callback: WeakAuthenticationCallback,
    ) = operation.authenticateDeviceCredential(
        activity = activity,
        title = title,
        subTitle = subTitle,
        description = description,
        negativeText = negativeText,
        confirmationRequired = confirmationRequired,
        callback = callback,
    )

    /**
     * Shows weak biometric authentication prompt.
     */
    fun authenticateBiometric(
        activity: FragmentActivity,
        title: String,
        subTitle: String?,
        description: String,
        negativeText: String,
        confirmationRequired: Boolean,
        callback: WeakAuthenticationCallback,
    ) = operation.authenticateBiometric(
        activity = activity,
        title = title,
        subTitle = subTitle,
        description = description,
        negativeText = negativeText,
        confirmationRequired = confirmationRequired,
        callback = callback,
    )


    /**
     * Returns whether the current device supports StrongBox.
     *
     * You can use this result for your own hardware capability telemetry.
     */
    fun isSupportStrongBox(): Boolean = deviceCapabilityDataSource.isSupportStrongBox()
}
