package com.fadlurahmanfdev.mark_authenticator.api

import android.content.Context
import com.fadlurahmanfdev.mark_authenticator.contracts.MarkAuthenticatorCheckerOperation
import com.fadlurahmanfdev.mark_authenticator.enums.MarkAuthenticationStatus
import com.fadlurahmanfdev.mark_authenticator.enums.MarkAuthenticatorMethod
import com.fadlurahmanfdev.mark_authenticator.internal.DefaultMarkAuthenticatorCheckerOperation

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
