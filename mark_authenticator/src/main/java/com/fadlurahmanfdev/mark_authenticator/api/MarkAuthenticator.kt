package com.fadlurahmanfdev.mark_authenticator.api

import android.content.Context
import androidx.fragment.app.FragmentActivity
import com.fadlurahmanfdev.mark_authenticator.callback.WeakAuthenticationCallback
import com.fadlurahmanfdev.mark_authenticator.contracts.MarkAuthenticatorOperation
import com.fadlurahmanfdev.mark_authenticator.enums.MarkAuthenticationStatus
import com.fadlurahmanfdev.mark_authenticator.exception.MarkAuthenticatorException
import com.fadlurahmanfdev.mark_authenticator.internal.DefaultMarkAuthenticatorOperation
import com.fadlurahmanfdev.mark_authenticator.internal.dependency.capability.AndroidDeviceCapabilityDataSource
import com.fadlurahmanfdev.mark_authenticator.internal.dependency.capability.DeviceCapabilityDataSource

/**
 * Prompt-only authentication entry point for Mark Authenticator.
 *
 * Use this class for **weak biometric** and **device credential** prompts that only prove
 * local user presence (boolean success). It does **not** bind authentication to KeyStore crypto.
 *
 * Grouped APIs:
 * 1. Prompt authentication — [authenticateBiometric], [authenticateDeviceCredential]
 * 2. Hardware helper — [isSupportStrongBox]
 *
 * Related entry points:
 * - [MarkAuthenticatorChecker] to check hardware/enrollment before prompting
 * - [MarkAuthenticatorAES] / [MarkAuthenticatorEC] for crypto-bound strong biometric flows
 */
class MarkAuthenticator internal constructor(
    private val context: Context,
    private val operation: MarkAuthenticatorOperation,
) {

    private val deviceCapabilityDataSource: DeviceCapabilityDataSource =
        AndroidDeviceCapabilityDataSource(context)

    companion object {
        /**
         * Creates a [MarkAuthenticator] bound to [context].
         *
         * @param context application or activity context used for prompts and capability checks.
         */
        fun create(context: Context): MarkAuthenticator {
            return MarkAuthenticator(
                context = context,
                operation = DefaultMarkAuthenticatorOperation.create(context),
            )
        }
    }


    /**
     * Shows a weak biometric authentication prompt (fingerprint / face / equivalent).
     *
     * Possible [confirmationRequired] values:
     * - `true` — request extra confirmation when supported by the device
     * - `false` — skip extra confirmation when allowed
     *
     * Possible [callback] outcomes ([WeakAuthenticationCallback]):
     * - [WeakAuthenticationCallback.onSuccessAuthenticate] — user authenticated
     * - [WeakAuthenticationCallback.onFailedAuthenticate] — biometric mismatch / retryable fail
     * - [WeakAuthenticationCallback.onCanceled] — user/system canceled
     * - [WeakAuthenticationCallback.onErrorAuthenticate] — fatal error with [MarkAuthenticatorException]
     *
     * Related:
     * - Prerequisite: [MarkAuthenticatorChecker.canAuthenticate] / [MarkAuthenticatorChecker.isBiometricEnrolled]
     * - Strong crypto alternatives: [MarkAuthenticatorAES.encrypt], [MarkAuthenticatorEC.signing]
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
     * Shows a device credential authentication prompt (PIN / pattern / password).
     *
     * Possible [confirmationRequired] values:
     * - `true` — request extra confirmation when supported
     * - `false` — skip extra confirmation when allowed
     *
     * Possible [callback] outcomes: same as [authenticateBiometric]
     * ([WeakAuthenticationCallback] success / failed / canceled / error).
     *
     * Related:
     * - Prerequisite: [MarkAuthenticatorChecker.isDeviceCredentialEnrolled] /
     *   [MarkAuthenticatorChecker.canAuthenticate]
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
     * Returns whether the device supports StrongBox-backed KeyStore keys.
     *
     * Possible values:
     * - `true` — StrongBox feature is present (typically pass to AES/EC `strongBoxBacked`)
     * - `false` — StrongBox is unavailable; use software/TEE KeyStore instead
     *
     * Related: [MarkAuthenticatorAES.generateKey], [MarkAuthenticatorEC.generateKey]
     *
     * Also useful with [MarkAuthenticatorChecker.checkSecureAuthentication] when planning
     * crypto-bound flows that may return [MarkAuthenticationStatus] values.
     */
    fun isSupportStrongBox(): Boolean = deviceCapabilityDataSource.isSupportStrongBox()

}
