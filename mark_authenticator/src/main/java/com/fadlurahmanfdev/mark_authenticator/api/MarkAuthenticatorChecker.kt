package com.fadlurahmanfdev.mark_authenticator.api

import android.content.Context
import android.content.pm.PackageManager
import android.hardware.biometrics.BiometricManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import androidx.annotation.RequiresApi
import androidx.fragment.app.FragmentActivity
import com.fadlurahmanfdev.mark_authenticator.api.callback.DecryptAuthenticationCallback
import com.fadlurahmanfdev.mark_authenticator.api.callback.EncryptAuthenticationCallback
import com.fadlurahmanfdev.mark_authenticator.api.callback.SigningAuthenticationCallback
import com.fadlurahmanfdev.mark_authenticator.api.callback.WeakAuthenticationCallback
import com.fadlurahmanfdev.mark_authenticator.domain.contracts.MarkAuthenticatorCheckerOperation
import com.fadlurahmanfdev.mark_authenticator.domain.contracts.MarkAuthenticatorOperation
import com.fadlurahmanfdev.mark_authenticator.domain.enums.MarkAuthenticationStatus
import com.fadlurahmanfdev.mark_authenticator.domain.enums.MarkAuthenticationType
import com.fadlurahmanfdev.mark_authenticator.domain.enums.MarkAuthenticatorMethod
import com.fadlurahmanfdev.mark_authenticator.internal.DefaultMarkAuthenticatorCheckerOperation
import com.fadlurahmanfdev.mark_authenticator.internal.DefaultMarkAuthenticatorOperation
import com.fadlurahmanfdev.mark_authenticator.internal.composition.MarkAuthenticatorCompositionRoot
import com.fadlurahmanfdev.mark_authenticator.internal.dependency.capability.AndroidDeviceCapabilityDataSource
import com.fadlurahmanfdev.mark_authenticator.internal.dependency.capability.DeviceCapabilityDataSource
import java.security.KeyPair
import java.security.cert.Certificate
import javax.crypto.SecretKey

/**
 * Public entry point for Mark Authenticator.
 *
 * This class delegates all operations to the internal implementation while keeping a stable,
 * consumer-friendly API.
 */
class MarkAuthenticatorChecker internal constructor(
    private val context: Context,
    private val operation: MarkAuthenticatorCheckerOperation
) {
    private val delegate: MarkAuthenticatorApi = MarkAuthenticatorCompositionRoot.create(context)

    private val deviceCapabilityDataSource: DeviceCapabilityDataSource =
        AndroidDeviceCapabilityDataSource(context)

    companion object {
        fun create(context: Context) : MarkAuthenticatorChecker {
            return MarkAuthenticatorChecker(
                context = context,
                operation = DefaultMarkAuthenticatorCheckerOperation.create(context)
            )
        }
    }

    fun isDeviceSupportFingerprint(): Boolean = operation.isDeviceSupportFingerprint()

    fun isDeviceSupportFaceAuth(): Boolean = operation.isDeviceSupportFaceAuth()

    fun isDeviceSupportBiometric(): Boolean = operation.isDeviceSupportBiometric()

    fun isBiometricEnrolled(): Boolean = operation.isBiometricEnrolled()

    fun isDeviceCredentialEnrolled(): Boolean = operation.isBiometricEnrolled()

    fun checkAuthenticatorStatus(method: MarkAuthenticatorMethod): MarkAuthenticationStatus = operation.checkAuthenticatorStatus(method)

    fun checkSecureAuthentication(): MarkAuthenticationStatus = operation.checkSecureAuthentication()

    fun canAuthenticate(method: MarkAuthenticatorMethod): Boolean = operation.canAuthenticate(method)
}
