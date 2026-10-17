package com.fadlurahmanfdev.mark_authenticator.api

import android.content.Context
import android.os.Build
import androidx.annotation.RequiresApi
import androidx.fragment.app.FragmentActivity
import com.fadlurahmanfdev.mark_authenticator.api.callback.DecryptAuthenticationCallback
import com.fadlurahmanfdev.mark_authenticator.api.callback.EncryptAuthenticationCallback
import com.fadlurahmanfdev.mark_authenticator.api.callback.SigningAuthenticationCallback
import com.fadlurahmanfdev.mark_authenticator.api.callback.WeakAuthenticationCallback
import com.fadlurahmanfdev.mark_authenticator.domain.enums.MarkAuthenticationStatus
import com.fadlurahmanfdev.mark_authenticator.domain.enums.MarkAuthenticatorMethod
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
class MarkAuthenticator(context: Context) : MarkAuthenticatorApi {
    private val delegate: MarkAuthenticatorApi = MarkAuthenticatorCompositionRoot.create(context)

    private val deviceCapabilityDataSource: DeviceCapabilityDataSource =
        AndroidDeviceCapabilityDataSource(context)

    /**
     * Generates a new Android KeyStore secret key for [alias].
     *
     * @param alias key identifier in Android KeyStore, for example `login_aes_key`.
     * @param invalidatedByBiometricEnrollment if `true`, biometric enrollment changes invalidate key.
     * @param isStrongBoxBacked when `true`, requests StrongBox-backed key storage.
     * @param userAuthenticationRequired when `true`, key usage requires user authentication.
     */
    override fun generateSecretKey(
        alias: String,
        attestationChallenge: ByteArray?,
        invalidatedByBiometricEnrollment: Boolean,
        isStrongBoxBacked: Boolean,
        userAuthenticationRequired: Boolean,
    ): SecretKey = delegate.generateSecretKey(
        alias = alias,
        attestationChallenge = attestationChallenge,
        invalidatedByBiometricEnrollment = invalidatedByBiometricEnrollment,
        isStrongBoxBacked = isStrongBoxBacked,
        userAuthenticationRequired = userAuthenticationRequired
    )

    /**
     * Generates an EC key pair for signing and returns [KeyPair].
     *
     * @param alias key-pair identifier in Android KeyStore.
     * Developers should keep this value stable to reuse the same private key for signing.
     * @param invalidatedByBiometricEnrollment when `true`, key pair becomes invalid after biometric
     * enrollment changes.
     * @param isStrongBoxBacked when `true`, requests StrongBox-backed key-pair storage.
     * @param userAuthenticationParametersTimeout optional timeout (seconds) for key reuse after auth.
     * @param userAuthenticationParametersType optional Android keystore auth type bitmask.
     * @param userAuthenticationRequired when `true`, private-key operations require user auth.
     */
    override fun generateKeyPair(
        alias: String,
        attestationChallenge: ByteArray?,
        invalidatedByBiometricEnrollment: Boolean,
        isStrongBoxBacked: Boolean,
        userAuthenticationParametersTimeout: Int?,
        userAuthenticationParametersType: Int?,
        userAuthenticationRequired: Boolean,
    ): KeyPair = delegate.generateKeyPair(
        alias = alias,
        attestationChallenge = attestationChallenge,
        invalidatedByBiometricEnrollment = invalidatedByBiometricEnrollment,
        isStrongBoxBacked = isStrongBoxBacked,
        userAuthenticationParametersTimeout = userAuthenticationParametersTimeout,
        userAuthenticationParametersType = userAuthenticationParametersType,
        userAuthenticationRequired = userAuthenticationRequired
    )

    override fun getCertificate(alias: String): Certificate = delegate.getCertificate(alias)
    override fun getCertificateChain(alias: String): Array<Certificate> = delegate.getCertificateChain(alias)

    override fun getCertificateAlias(certificate: Certificate): String = delegate.getCertificateAlias(certificate)

    /**
     * Returns `true` if secret key already exists for [alias].
     */
    override fun isKeyExist(alias: String): Boolean = delegate.isKeyExist(alias)

    /**
     * Returns `true` if signing key pair already exists for [alias].
     */
    override fun isKeyPairExist(alias: String): Boolean = delegate.isKeyPairExist(alias)

    /**
     * Deletes key stored under [alias]. This is a no-op when key does not exist.
     *
     * Use this for encryption/decryption key aliases.
     */
    override fun deleteSecretKey(alias: String) = delegate.deleteSecretKey(alias = alias)

    /**
     * Deletes signing key pair stored under [alias]. This is a no-op when key pair does not exist.
     *
     * Use this for signing key-pair aliases.
     */
    override fun deleteKeyPair(alias: String) = delegate.deleteKeyPair(alias = alias)

    /**
     * Checks whether fingerprint hardware is available.
     */
    override fun isDeviceSupportFingerprint(): Boolean = delegate.isDeviceSupportFingerprint()

    /**
     * Checks whether face-authentication hardware is available.
     */
    override fun isDeviceSupportFaceAuth(): Boolean = delegate.isDeviceSupportFaceAuth()

    /**
     * Checks whether at least one biometric method is supported.
     */
    override fun isDeviceSupportBiometric(): Boolean = delegate.isDeviceSupportBiometric()

    /**
     * Checks whether biometric credential is already enrolled.
     */
    override fun isBiometricEnrolled(): Boolean = delegate.isBiometricEnrolled()

    /**
     * Checks whether PIN/pattern/password is already enrolled.
     */
    override fun isDeviceCredentialEnrolled(): Boolean = delegate.isDeviceCredentialEnrolled()

    /**
     * Returns normalized status for [method].
     */
    override fun checkAuthenticatorStatus(method: MarkAuthenticatorMethod): MarkAuthenticationStatus =
        delegate.checkAuthenticatorStatus(method = method)

    /**
     * Returns normalized status for secure authentication (strong biometric).
     */
    override fun checkSecureAuthentication(): MarkAuthenticationStatus =
        delegate.checkSecureAuthentication()

    /**
     * Returns `true` when [method] can authenticate in current device state.
     */
    override fun canAuthenticate(method: MarkAuthenticatorMethod): Boolean =
        delegate.canAuthenticate(method = method)

    /**
     * Shows device credential authentication prompt.
     */
    override fun authenticateDeviceCredential(
        activity: FragmentActivity,
        title: String,
        subTitle: String?,
        description: String,
        negativeText: String,
        confirmationRequired: Boolean,
        callback: WeakAuthenticationCallback,
    ) = delegate.authenticateDeviceCredential(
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
    override fun authenticateBiometric(
        activity: FragmentActivity,
        title: String,
        subTitle: String?,
        description: String,
        negativeText: String,
        confirmationRequired: Boolean,
        callback: WeakAuthenticationCallback,
    ) = delegate.authenticateBiometric(
        activity = activity,
        title = title,
        subTitle = subTitle,
        description = description,
        negativeText = negativeText,
        confirmationRequired = confirmationRequired,
        callback = callback,
    )

    /**
     * Detects whether enrollment changes invalidated an AES secret key.
     *
     * @param alias alias previously used in [generateSecretKey].
     */
    @RequiresApi(Build.VERSION_CODES.M)
    override fun isSecretKeyBiometricChanged(alias: String): Boolean =
        delegate.isSecretKeyBiometricChanged(alias = alias)

    /**
     * Detects whether enrollment changes invalidated an EC key pair.
     *
     * @param alias alias previously used in [generateKeyPair].
     */
    @RequiresApi(Build.VERSION_CODES.M)
    override fun isKeyPairBiometricChanged(alias: String): Boolean =
        delegate.isKeyPairBiometricChanged(alias = alias)

    /**
     * Authenticates using strong biometric and prepares cipher for encryption.
     *
     * This overload manages key and cipher internally.
     */
    @RequiresApi(Build.VERSION_CODES.M)
    override fun encrypt(
        activity: FragmentActivity,
        alias: String,
        title: String,
        subTitle: String?,
        description: String,
        negativeText: String,
        confirmationRequired: Boolean,
        callback: EncryptAuthenticationCallback,
        text: String,
    ) = delegate.encrypt(
        activity = activity,
        alias = alias,
        text = text,
        title = title,
        subTitle = subTitle,
        description = description,
        negativeText = negativeText,
        confirmationRequired = confirmationRequired,
        callback = callback,
    )

    /**
     * Authenticates using strong biometric and prepares cipher for decryption.
     *
     * This overload manages key and cipher internally.
     */
    @RequiresApi(Build.VERSION_CODES.M)
    override fun decrypt(
        activity: FragmentActivity,
        alias: String,
        encodedEncryptedText: String,
        encodedIVKey: String,
        title: String,
        subTitle: String?,
        description: String,
        negativeText: String,
        confirmationRequired: Boolean,
        callback: DecryptAuthenticationCallback,
    ) = delegate.decrypt(
        activity = activity,
        alias = alias,
        encodedEncryptedText = encodedEncryptedText,
        encodedIVKey = encodedIVKey,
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

    /**
     * Performs strong-biometric prompt and signs [text] with a key pair from [alias].
     */
    override fun signing(
        activity: FragmentActivity,
        alias: String,
        text: String,
        title: String,
        subTitle: String?,
        description: String,
        negativeText: String,
        confirmationRequired: Boolean,
        callback: SigningAuthenticationCallback,
    ) = delegate.signing(
        activity = activity,
        alias = alias,
        text = text,
        title = title,
        subTitle = subTitle,
        description = description,
        negativeText = negativeText,
        confirmationRequired = confirmationRequired,
        callback = callback,
    )
}
