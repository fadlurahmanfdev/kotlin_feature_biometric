package com.fadlurahmanfdev.mark_authenticator.internal

import android.content.Context
import android.content.pm.PackageManager
import android.hardware.biometrics.BiometricManager
import android.os.Build
import com.fadlurahmanfdev.mark_authenticator.domain.contracts.MarkAuthenticatorCheckerOperation
import com.fadlurahmanfdev.mark_authenticator.domain.enums.MarkAuthenticationStatus
import com.fadlurahmanfdev.mark_authenticator.domain.enums.MarkAuthenticationType
import com.fadlurahmanfdev.mark_authenticator.domain.enums.MarkAuthenticatorMethod
import com.fadlurahmanfdev.mark_authenticator.internal.dependency.capability.AndroidDeviceCapabilityDataSource
import com.fadlurahmanfdev.mark_authenticator.internal.dependency.capability.DeviceCapabilityDataSource

internal class DefaultMarkAuthenticatorCheckerOperation (
    private val capabilityDataSource: DeviceCapabilityDataSource,
) : MarkAuthenticatorCheckerOperation {
    companion object {
        fun create(context: Context) : MarkAuthenticatorCheckerOperation {
            return DefaultMarkAuthenticatorCheckerOperation(
                capabilityDataSource = AndroidDeviceCapabilityDataSource(context)
            )
        }
    }

    override fun isDeviceSupportFingerprint(): Boolean {
        return when {
            capabilityDataSource.sdkInt >= Build.VERSION_CODES.Q ->
                capabilityDataSource.hasSystemFeature(PackageManager.FEATURE_FINGERPRINT)

            capabilityDataSource.sdkInt >= Build.VERSION_CODES.M ->
                capabilityDataSource.isFingerprintHardwareDetected()

            else -> false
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
        return if (capabilityDataSource.sdkInt >= Build.VERSION_CODES.M) {
            capabilityDataSource.isDeviceSecure()
        } else {
            false
        }
    }

    private fun checkAuthenticatorStatusByType(type: MarkAuthenticationType): MarkAuthenticationStatus {
        if (capabilityDataSource.sdkInt >= Build.VERSION_CODES.R) {
            val androidAuthenticator = when (type) {
                MarkAuthenticationType.BIOMETRIC_WEAK ->
                    BiometricManager.Authenticators.BIOMETRIC_WEAK

                MarkAuthenticationType.BIOMETRIC_STRONG ->
                    BiometricManager.Authenticators.BIOMETRIC_STRONG

                MarkAuthenticationType.DEVICE_CREDENTIAL ->
                    BiometricManager.Authenticators.DEVICE_CREDENTIAL
            }

            val status = capabilityDataSource.canAuthenticate(androidAuthenticator)
                ?: return MarkAuthenticationStatus.UNKNOWN

            return when (status) {
                BiometricManager.BIOMETRIC_SUCCESS -> MarkAuthenticationStatus.SUCCESS
                BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE -> MarkAuthenticationStatus.NO_HARDWARE
                BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE -> MarkAuthenticationStatus.UNAVAILABLE
                BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED -> MarkAuthenticationStatus.NONE_ENROLLED
                BiometricManager.BIOMETRIC_ERROR_SECURITY_UPDATE_REQUIRED ->
                    MarkAuthenticationStatus.SECURITY_UPDATE_REQUIRED

                else -> MarkAuthenticationStatus.UNKNOWN
            }
        }

        if (capabilityDataSource.sdkInt >= Build.VERSION_CODES.M) {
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

        return MarkAuthenticationStatus.UNSUPPORTED_OS_VERSION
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