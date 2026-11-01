package com.fadlurahmanfdev.mark_authenticator.domain.contracts

import android.security.keystore.KeyGenParameterSpec
import androidx.fragment.app.FragmentActivity
import com.fadlurahmanfdev.mark_authenticator.api.callback.DecryptAuthenticationCallback
import com.fadlurahmanfdev.mark_authenticator.api.callback.EncryptAuthenticationCallback
import com.fadlurahmanfdev.mark_authenticator.domain.enums.MarkAuthenticationStatus
import com.fadlurahmanfdev.mark_authenticator.domain.enums.MarkAuthenticatorMethod
import com.fadlurahmanfdev.mark_authenticator.domain.enums.MarkAuthenticatorMethod.BIOMETRIC
import com.fadlurahmanfdev.mark_authenticator.domain.enums.MarkAuthenticatorMethod.DEVICE_CREDENTIAL
import java.security.cert.Certificate
import javax.crypto.SecretKey

/**
 * Public contract exposed by Mark Authenticator.
 *
 * It groups capability checks, prompt-based authentication, and secure cryptography helpers
 * (encrypt, decrypt, and signing).
 */
interface MarkAuthenticatorCheckerOperation {
    /**
     * Checks whether fingerprint hardware is available on the current device.
     */
    fun isDeviceSupportFingerprint(): Boolean

    /**
     * Checks whether face biometric hardware is available on the current device.
     */
    fun isDeviceSupportFaceAuth(): Boolean

    /**
     * Checks whether the device supports at least one biometric method.
     */
    fun isDeviceSupportBiometric(): Boolean

    /**
     * Checks whether at least one biometric credential is enrolled.
     */
    fun isBiometricEnrolled(): Boolean

    /**
     * Checks whether a device credential (PIN, pattern, or password) is enrolled.
     */
    fun isDeviceCredentialEnrolled(): Boolean

    /**
     * Returns normalized capability status for the provided authentication [method].
     *
     * @param method authentication type to check:
     * [MarkAuthenticatorMethod.BIOMETRIC] or [MarkAuthenticatorMethod.DEVICE_CREDENTIAL].
     */
    fun checkAuthenticatorStatus(method: MarkAuthenticatorMethod): MarkAuthenticationStatus

    /**
     * Returns normalized capability status for secure authentication (strong biometric).
     */
    fun checkSecureAuthentication(): MarkAuthenticationStatus

    /**
     * Returns `true` when [method] can authenticate right now.
     *
     * @param method authentication type to check immediately.
     */
    fun canAuthenticate(method: MarkAuthenticatorMethod): Boolean
}
