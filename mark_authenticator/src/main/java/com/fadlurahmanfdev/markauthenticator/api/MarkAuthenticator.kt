package com.fadlurahmanfdev.markauthenticator.api

import android.content.Context
import androidx.fragment.app.FragmentActivity
import com.fadlurahmanfdev.markauthenticator.callback.WeakAuthenticationCallback
import com.fadlurahmanfdev.markauthenticator.contracts.MarkAuthenticatorOperation
import com.fadlurahmanfdev.markauthenticator.enums.MarkAuthenticationStatus
import com.fadlurahmanfdev.markauthenticator.enums.MarkAuthenticatorMethod
import com.fadlurahmanfdev.markauthenticator.exception.MarkAuthenticatorException
import com.fadlurahmanfdev.markauthenticator.internal.DefaultMarkAuthenticatorOperation

/**
 * Capability checks and prompt-only authentication for Mark Authenticator.
 *
 * Check what the device supports and the user has enrolled, then show **weak biometric** or **device
 * credential** prompts that only prove local user presence. The prompts do **not** bind authentication to
 * KeyStore crypto.
 *
 * Grouped APIs:
 * 1. Hardware support — [isDeviceSupportFingerprint], [isDeviceSupportFaceAuth], [isDeviceSupportBiometric],
 *    [isSupportStrongBox]
 * 2. Enrollment — [isBiometricEnrolled], [isDeviceCredentialEnrolled]
 * 3. Status helpers — [checkAuthenticatorStatus], [checkSecureAuthentication], [canAuthenticate]
 * 4. Prompt authentication — [authenticateBiometric], [authenticateDeviceCredential]
 *
 * Related entry points:
 * - [MarkAuthenticatorAESV2] / [MarkAuthenticatorECDSAV2] for crypto-bound strong biometric flows
 */
class MarkAuthenticator internal constructor(
    private val operation: MarkAuthenticatorOperation,
) {

    companion object {
        /**
         * Creates a [MarkAuthenticator] bound to [context].
         *
         * @param context application or activity context used for prompts and capability checks.
         */
        fun create(context: Context): MarkAuthenticator {
            return MarkAuthenticator(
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
     * - Prerequisite: [canAuthenticate] / [isBiometricEnrolled]
     * - Strong crypto alternatives: [MarkAuthenticatorAESV2.encrypt], [MarkAuthenticatorECDSAV2.sign]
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
     * - Prerequisite: [isDeviceCredentialEnrolled] /
     *   [canAuthenticate]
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
     * Related: [MarkAuthenticatorAESV2.generateKey], [MarkAuthenticatorECDSAV2.generateKey]
     *
     * Also useful with [checkSecureAuthentication] when planning
     * crypto-bound flows that may return [MarkAuthenticationStatus] values.
     */
    fun isSupportStrongBox(): Boolean = operation.isSupportStrongBox()

    /**
     * Returns whether fingerprint hardware is available.
     *
     * Possible values:
     * - `true` — fingerprint hardware/feature is present
     * - `false` — no fingerprint hardware/feature
     *
     * Related: [isDeviceSupportFaceAuth], [isDeviceSupportBiometric], [isBiometricEnrolled]
     */
    fun isDeviceSupportFingerprint(): Boolean = operation.isDeviceSupportFingerprint()

    /**
     * Returns whether face authentication hardware/feature is available.
     *
     * Possible values:
     * - `true` — face auth feature is present (including some OEM face features)
     * - `false` — face auth is not available
     *
     * Related: [isDeviceSupportFingerprint], [isDeviceSupportBiometric], [isBiometricEnrolled]
     */
    fun isDeviceSupportFaceAuth(): Boolean = operation.isDeviceSupportFaceAuth()

    /**
     * Returns whether at least one biometric modality is supported
     * (fingerprint and/or face).
     *
     * Possible values:
     * - `true` — [isDeviceSupportFingerprint] or [isDeviceSupportFaceAuth] is `true`
     * - `false` — no supported biometric modality
     *
     * Related: [isBiometricEnrolled], [canAuthenticate], [authenticateBiometric]
     */
    fun isDeviceSupportBiometric(): Boolean = operation.isDeviceSupportBiometric()

    /**
     * Returns whether at least one biometric credential is enrolled and usable
     * for weak biometric authentication.
     *
     * Possible values:
     * - `true` — [checkAuthenticatorStatus] for [MarkAuthenticatorMethod.BIOMETRIC] is [MarkAuthenticationStatus.SUCCESS]
     * - `false` — biometric cannot be used right now (no hardware, none enrolled, etc.)
     *
     * Related: [isDeviceSupportBiometric], [canAuthenticate], [authenticateBiometric]
     */
    fun isBiometricEnrolled(): Boolean = operation.isBiometricEnrolled()

    /**
     * Returns whether a device credential (PIN, pattern, or password) is enrolled.
     *
     * Possible values:
     * - `true` — device is secure with an enrolled credential
     * - `false` — no device credential enrolled
     *
     * Related: [canAuthenticate], [authenticateDeviceCredential]
     */
    fun isDeviceCredentialEnrolled(): Boolean = operation.isDeviceCredentialEnrolled()

    /**
     * Returns normalized capability status for [method].
     *
     * Possible [method] values:
     * - [MarkAuthenticatorMethod.BIOMETRIC]
     * - [MarkAuthenticatorMethod.DEVICE_CREDENTIAL]
     *
     * Possible return values ([MarkAuthenticationStatus]):
     * - [MarkAuthenticationStatus.SUCCESS]
     * - [MarkAuthenticationStatus.NO_HARDWARE]
     * - [MarkAuthenticationStatus.UNAVAILABLE]
     * - [MarkAuthenticationStatus.NONE_ENROLLED]
     * - [MarkAuthenticationStatus.SECURITY_UPDATE_REQUIRED]
     * - [MarkAuthenticationStatus.UNKNOWN]
     * - [MarkAuthenticationStatus.UNSUPPORTED_OS_VERSION] (deprecated; not returned with minSdk 24)
     *
     * Related: [canAuthenticate], [checkSecureAuthentication], [isBiometricEnrolled], [isDeviceCredentialEnrolled]
     */
    fun checkAuthenticatorStatus(method: MarkAuthenticatorMethod): MarkAuthenticationStatus =
        operation.checkAuthenticatorStatus(method)

    /**
     * Returns normalized status for **strong** biometric authentication
     * (required by encrypt / decrypt / signing crypto flows).
     *
     * Possible return values: same as [checkAuthenticatorStatus].
     *
     * Related: [MarkAuthenticatorAESV2.encrypt], [MarkAuthenticatorAESV2.decrypt], [MarkAuthenticatorECDSAV2.sign]
     */
    fun checkSecureAuthentication(): MarkAuthenticationStatus =
        operation.checkSecureAuthentication()

    /**
     * Shortcut for `checkAuthenticatorStatus(method) == MarkAuthenticationStatus.SUCCESS`.
     *
     * Possible [method] values:
     * - [MarkAuthenticatorMethod.BIOMETRIC]
     * - [MarkAuthenticatorMethod.DEVICE_CREDENTIAL]
     *
     * Possible return values:
     * - `true` — authentication can be performed now
     * - `false` — cannot authenticate (see [checkAuthenticatorStatus] for why)
     *
     * Related: [checkAuthenticatorStatus], [authenticateBiometric],
     * [authenticateDeviceCredential]
     */
    fun canAuthenticate(method: MarkAuthenticatorMethod): Boolean =
        operation.canAuthenticate(method)
}
