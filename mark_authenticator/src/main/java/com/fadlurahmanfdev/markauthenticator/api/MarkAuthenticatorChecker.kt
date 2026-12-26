package com.fadlurahmanfdev.markauthenticator.api

import android.content.Context
import com.fadlurahmanfdev.markauthenticator.contracts.MarkAuthenticatorCheckerOperation
import com.fadlurahmanfdev.markauthenticator.enums.MarkAuthenticationStatus
import com.fadlurahmanfdev.markauthenticator.enums.MarkAuthenticatorMethod
import com.fadlurahmanfdev.markauthenticator.internal.DefaultMarkAuthenticatorCheckerOperation

/**
 * Capability and enrollment checker for Mark Authenticator.
 *
 * Use this class **before** showing prompts or running crypto flows to decide whether
 * biometric / device-credential authentication is available on the current device.
 *
 * Grouped APIs:
 * 1. Hardware support — [isDeviceSupportFingerprint], [isDeviceSupportFaceAuth], [isDeviceSupportBiometric]
 * 2. Enrollment — [isBiometricEnrolled], [isDeviceCredentialEnrolled]
 * 3. Status helpers — [checkAuthenticatorStatus], [checkSecureAuthentication], [canAuthenticate]
 *
 * Related entry points:
 * - [MarkAuthenticator] for weak biometric / device-credential prompts
 * - [MarkAuthenticatorAESV2] for encrypt/decrypt (requires strong biometric)
 * - [MarkAuthenticatorECDSAV2] for signing/verify (requires strong biometric for signing)
 */
class MarkAuthenticatorChecker internal constructor(
    private val operation: MarkAuthenticatorCheckerOperation,
) {

    companion object {
        /**
         * Creates a [MarkAuthenticatorChecker] bound to [context].
         *
         * @param context application or activity context used for system service lookups.
         */
        fun create(context: Context): MarkAuthenticatorChecker {
            return MarkAuthenticatorChecker(
                operation = DefaultMarkAuthenticatorCheckerOperation.create(context),
            )
        }
    }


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
     * Related: [isBiometricEnrolled], [canAuthenticate], [MarkAuthenticator.authenticateBiometric]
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
     * Related: [isDeviceSupportBiometric], [canAuthenticate], [MarkAuthenticator.authenticateBiometric]
     */
    fun isBiometricEnrolled(): Boolean = operation.isBiometricEnrolled()

    /**
     * Returns whether a device credential (PIN, pattern, or password) is enrolled.
     *
     * Possible values:
     * - `true` — device is secure with an enrolled credential
     * - `false` — no device credential enrolled
     *
     * Related: [canAuthenticate], [MarkAuthenticator.authenticateDeviceCredential]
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
     * Related: [checkAuthenticatorStatus], [MarkAuthenticator.authenticateBiometric],
     * [MarkAuthenticator.authenticateDeviceCredential]
     */
    fun canAuthenticate(method: MarkAuthenticatorMethod): Boolean =
        operation.canAuthenticate(method)

}
