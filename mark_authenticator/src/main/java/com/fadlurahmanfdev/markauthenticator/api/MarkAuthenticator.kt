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
 * Checks what the device supports and what the user has enrolled, and shows prompts that confirm the user is
 * present.
 *
 * These prompts are not tied to a KeyStore key. To protect data or sign it, use [MarkAuthenticatorAES],
 * [MarkAuthenticatorECDSA] or one of the other key classes.
 */
class MarkAuthenticator internal constructor(
    private val operation: MarkAuthenticatorOperation,
) {

    companion object {
        /**
         * Creates a [MarkAuthenticator].
         *
         * @param context Context used to show prompts.
         * @return A new [MarkAuthenticator].
         */
        fun create(context: Context): MarkAuthenticator {
            return MarkAuthenticator(
                operation = DefaultMarkAuthenticatorOperation.create(context),
            )
        }
    }

    /**
     * Shows a biometric prompt that accepts weak biometrics, such as some face unlock implementations.
     *
     * Check [canAuthenticate] with [MarkAuthenticatorMethod.BIOMETRIC] first.
     *
     * @param activity Activity that hosts the biometric prompt.
     * @param title Title of the prompt.
     * @param subTitle Subtitle of the prompt. `null` or blank shows none.
     * @param description Text that tells the user why they are asked to authenticate.
     * @param negativeText Label of the cancel button.
     * @param confirmationRequired Asks for a confirm tap after a passive biometric such as face. The system may
     *   ignore it.
     * @param callback Receives success, a failed attempt, a cancellation or an error.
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
     * Shows a prompt for the screen lock PIN, pattern or password.
     *
     * Needs Android 11 or newer. On older versions AndroidX rejects a prompt that offers only the device credential
     * and this function throws `IllegalArgumentException`.
     *
     * @param activity Activity that hosts the biometric prompt.
     * @param title Title of the prompt.
     * @param subTitle Subtitle of the prompt. `null` or blank shows none.
     * @param description Text that tells the user why they are asked to authenticate.
     * @param negativeText Not shown, because a device credential prompt has no cancel button label of its own.
     * @param confirmationRequired Asks for a confirm tap after a passive biometric such as face. The system may
     *   ignore it.
     * @param callback Receives success, a failed attempt, a cancellation or an error.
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
     * Checks whether the device has StrongBox, a separate secure chip for keys.
     *
     * @return `true` when `strongBoxBacked` can be used to generate a key.
     */
    fun isSupportStrongBox(): Boolean = operation.isSupportStrongBox()

    /**
     * Checks for fingerprint hardware. It does not check whether a fingerprint is enrolled.
     *
     * @return `true` when the device has it.
     */
    fun isDeviceSupportFingerprint(): Boolean = operation.isDeviceSupportFingerprint()

    /**
     * Checks for face authentication hardware. Before Android 10 only Samsung's face feature is detected.
     *
     * @return `true` when the device has it.
     */
    fun isDeviceSupportFaceAuth(): Boolean = operation.isDeviceSupportFaceAuth()

    /**
     * Checks for fingerprint or face hardware.
     *
     * @return `true` when the device has either.
     */
    fun isDeviceSupportBiometric(): Boolean = operation.isDeviceSupportBiometric()

    /**
     * Checks whether a weak biometric prompt can be used now. Before Android 11 only enrolled fingerprints are
     * counted.
     *
     * @return `true` when [checkAuthenticatorStatus] for biometric is [MarkAuthenticationStatus.SUCCESS].
     */
    fun isBiometricEnrolled(): Boolean = operation.isBiometricEnrolled()

    /**
     * Checks whether the user has set a screen lock PIN, pattern or password.
     *
     * @return `true` when one is set.
     */
    fun isDeviceCredentialEnrolled(): Boolean = operation.isDeviceCredentialEnrolled()

    /**
     * Tells whether a method can be used now, and if not, why. Before Android 11 the biometric answer only counts
     * enrolled fingerprints.
     *
     * @param method [MarkAuthenticatorMethod.BIOMETRIC] (weak biometric) or
     *   [MarkAuthenticatorMethod.DEVICE_CREDENTIAL].
     * @return The status of [method].
     */
    fun checkAuthenticatorStatus(method: MarkAuthenticatorMethod): MarkAuthenticationStatus =
        operation.checkAuthenticatorStatus(method)

    /**
     * Tells whether a strong biometric can be used now. The key classes need one unless the key allows the device
     * credential.
     *
     * @return The strong biometric status.
     */
    fun checkSecureAuthentication(): MarkAuthenticationStatus =
        operation.checkSecureAuthentication()

    /**
     * Shortcut for checking that [checkAuthenticatorStatus] returns [MarkAuthenticationStatus.SUCCESS].
     *
     * @param method [MarkAuthenticatorMethod.BIOMETRIC] (weak biometric) or
     *   [MarkAuthenticatorMethod.DEVICE_CREDENTIAL].
     * @return `true` when [method] can be used now.
     */
    fun canAuthenticate(method: MarkAuthenticatorMethod): Boolean =
        operation.canAuthenticate(method)
}
