package com.fadlurahmanfdev.markauthenticator.internal

import android.content.Context
import android.content.pm.PackageManager
import android.hardware.biometrics.BiometricManager as PlatformBiometricManager
import android.os.Build
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.fragment.app.FragmentActivity
import com.fadlurahmanfdev.markauthenticator.callback.MarkAuthenticationCallback
import com.fadlurahmanfdev.markauthenticator.callback.WeakAuthenticationCallback
import com.fadlurahmanfdev.markauthenticator.contracts.MarkAuthenticatorOperation
import com.fadlurahmanfdev.markauthenticator.enums.MarkAuthenticationStatus
import com.fadlurahmanfdev.markauthenticator.enums.MarkAuthenticationType
import com.fadlurahmanfdev.markauthenticator.enums.MarkAuthenticatorMethod
import com.fadlurahmanfdev.markauthenticator.exception.MarkAuthenticatorException
import com.fadlurahmanfdev.markauthenticator.internal.dependency.capability.AndroidDeviceCapabilityDataSource
import com.fadlurahmanfdev.markauthenticator.internal.dependency.capability.DeviceCapabilityDataSource
import com.fadlurahmanfdev.markauthenticator.internal.dependency.prompt.AndroidPromptDataSource
import com.fadlurahmanfdev.markauthenticator.internal.dependency.prompt.PromptDataSource
import com.fadlurahmanfdev.markauthenticator.internal.dependency.prompt.PromptRequest

internal class DefaultMarkAuthenticatorOperation internal constructor(
    private val promptDataSource: PromptDataSource,
    private val capabilityDataSource: DeviceCapabilityDataSource,
) : MarkAuthenticatorOperation {
    companion object {
        fun create(context: Context): MarkAuthenticatorOperation {
            return DefaultMarkAuthenticatorOperation(
                promptDataSource = AndroidPromptDataSource(context),
                capabilityDataSource = AndroidDeviceCapabilityDataSource(context),
            )
        }
    }

    override fun authenticateDeviceCredential(
        activity: FragmentActivity,
        title: String,
        subTitle: String?,
        description: String,
        negativeText: String,
        confirmationRequired: Boolean,
        callback: WeakAuthenticationCallback,
    ) {
        promptDataSource.authenticate(
            PromptRequest(
                activity = activity,
                title = title,
                subTitle = subTitle,
                description = description,
                negativeText = negativeText,
                confirmationRequired = confirmationRequired,
                authenticator = BiometricManager.Authenticators.DEVICE_CREDENTIAL,
                cryptoObject = null,
                callback = object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        callback.onSuccessAuthenticate()
                    }

                    override fun onAuthenticationFailed() {
                        callback.onFailedAuthenticate()
                    }

                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                        dispatchAuthenticationError(errorCode, errString, callback)
                    }
                },
            ),
        )
    }

    override fun authenticateBiometric(
        activity: FragmentActivity,
        title: String,
        subTitle: String?,
        description: String,
        negativeText: String,
        confirmationRequired: Boolean,
        callback: WeakAuthenticationCallback,
    ) {
        promptDataSource.authenticate(
            PromptRequest(
                activity = activity,
                title = title,
                subTitle = subTitle,
                description = description,
                negativeText = negativeText,
                confirmationRequired = confirmationRequired,
                authenticator = BiometricManager.Authenticators.BIOMETRIC_WEAK,
                cryptoObject = null,
                callback = object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        callback.onSuccessAuthenticate()
                    }

                    override fun onAuthenticationFailed() {
                        callback.onFailedAuthenticate()
                    }

                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                        dispatchAuthenticationError(errorCode, errString, callback)
                    }
                },
            ),
        )
    }

    private fun dispatchAuthenticationError(
        errorCode: Int,
        errString: CharSequence,
        callback: MarkAuthenticationCallback,
    ) {
        if (errorCode == BiometricPrompt.ERROR_USER_CANCELED ||
            errorCode == BiometricPrompt.ERROR_NEGATIVE_BUTTON ||
            errorCode == BiometricPrompt.ERROR_CANCELED
        ) {
            callback.onCanceled()
            return
        }

        callback.onErrorAuthenticate(
            MarkAuthenticatorException(
                code = errorCode.toString(),
                message = errString.toString(),
            ),
        )
    }

    override fun isSupportStrongBox(): Boolean = capabilityDataSource.isSupportStrongBox()

    override fun isDeviceSupportFingerprint(): Boolean {
        return if (capabilityDataSource.sdkInt >= Build.VERSION_CODES.Q) {
            capabilityDataSource.hasSystemFeature(PackageManager.FEATURE_FINGERPRINT)
        } else {
            capabilityDataSource.isFingerprintHardwareDetected()
        }
    }

    override fun isDeviceSupportFaceAuth(): Boolean {
        return if (capabilityDataSource.sdkInt >= Build.VERSION_CODES.Q) {
            capabilityDataSource.hasSystemFeature(PackageManager.FEATURE_FACE) ||
                    capabilityDataSource.hasSystemFeature("com.samsung.android.bio.face")
        } else {
            capabilityDataSource.hasSystemFeature("com.samsung.android.bio.face")
        }
    }

    override fun isDeviceSupportBiometric(): Boolean {
        return isDeviceSupportFingerprint() || isDeviceSupportFaceAuth()
    }

    override fun isBiometricEnrolled(): Boolean {
        return checkAuthenticatorStatus(MarkAuthenticatorMethod.BIOMETRIC) == MarkAuthenticationStatus.SUCCESS
    }

    override fun isDeviceCredentialEnrolled(): Boolean {
        return capabilityDataSource.isDeviceSecure()
    }

    private fun checkAuthenticatorStatusByType(type: MarkAuthenticationType): MarkAuthenticationStatus {
        if (capabilityDataSource.sdkInt >= Build.VERSION_CODES.R) {
            val androidAuthenticator = when (type) {
                MarkAuthenticationType.BIOMETRIC_WEAK ->
                    PlatformBiometricManager.Authenticators.BIOMETRIC_WEAK

                MarkAuthenticationType.BIOMETRIC_STRONG ->
                    PlatformBiometricManager.Authenticators.BIOMETRIC_STRONG

                MarkAuthenticationType.DEVICE_CREDENTIAL ->
                    PlatformBiometricManager.Authenticators.DEVICE_CREDENTIAL
            }

            val status = capabilityDataSource.canAuthenticate(androidAuthenticator)
                ?: return MarkAuthenticationStatus.UNKNOWN

            return when (status) {
                PlatformBiometricManager.BIOMETRIC_SUCCESS -> MarkAuthenticationStatus.SUCCESS
                PlatformBiometricManager.BIOMETRIC_ERROR_NO_HARDWARE -> MarkAuthenticationStatus.NO_HARDWARE
                PlatformBiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE -> MarkAuthenticationStatus.UNAVAILABLE
                PlatformBiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED -> MarkAuthenticationStatus.NONE_ENROLLED
                PlatformBiometricManager.BIOMETRIC_ERROR_SECURITY_UPDATE_REQUIRED ->
                    MarkAuthenticationStatus.SECURITY_UPDATE_REQUIRED

                else -> MarkAuthenticationStatus.UNKNOWN
            }
        }

        // minSdk is 24 (N); pre-M UNSUPPORTED_OS_VERSION path is unreachable.
        return when (type) {
            MarkAuthenticationType.BIOMETRIC_WEAK ->
                when {
                    !isDeviceSupportBiometric() -> MarkAuthenticationStatus.NO_HARDWARE
                    capabilityDataSource.hasEnrolledFingerprints() -> MarkAuthenticationStatus.SUCCESS
                    else -> MarkAuthenticationStatus.NONE_ENROLLED
                }

            MarkAuthenticationType.BIOMETRIC_STRONG ->
                when {
                    !isDeviceSupportBiometric() -> MarkAuthenticationStatus.NO_HARDWARE
                    capabilityDataSource.hasEnrolledFingerprints() -> MarkAuthenticationStatus.SUCCESS
                    else -> MarkAuthenticationStatus.NONE_ENROLLED
                }

            MarkAuthenticationType.DEVICE_CREDENTIAL ->
                if (capabilityDataSource.isDeviceSecure()) {
                    MarkAuthenticationStatus.SUCCESS
                } else {
                    MarkAuthenticationStatus.NONE_ENROLLED
                }
        }
    }

    override fun checkAuthenticatorStatus(method: MarkAuthenticatorMethod): MarkAuthenticationStatus {
        return when (method) {
            MarkAuthenticatorMethod.BIOMETRIC ->
                checkAuthenticatorStatusByType(MarkAuthenticationType.BIOMETRIC_WEAK)

            MarkAuthenticatorMethod.DEVICE_CREDENTIAL ->
                checkAuthenticatorStatusByType(MarkAuthenticationType.DEVICE_CREDENTIAL)
        }
    }

    override fun checkSecureAuthentication(): MarkAuthenticationStatus {
        return checkAuthenticatorStatusByType(MarkAuthenticationType.BIOMETRIC_STRONG)
    }

    override fun canAuthenticate(method: MarkAuthenticatorMethod): Boolean {
        return checkAuthenticatorStatus(method) == MarkAuthenticationStatus.SUCCESS
    }
}
