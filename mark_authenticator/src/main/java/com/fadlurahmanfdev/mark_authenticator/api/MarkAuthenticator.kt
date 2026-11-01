package com.fadlurahmanfdev.mark_authenticator.api

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import androidx.annotation.RequiresApi
import androidx.fragment.app.FragmentActivity
import com.fadlurahmanfdev.mark_authenticator.api.callback.DecryptAuthenticationCallback
import com.fadlurahmanfdev.mark_authenticator.api.callback.EncryptAuthenticationCallback
import com.fadlurahmanfdev.mark_authenticator.api.callback.SigningAuthenticationCallback
import com.fadlurahmanfdev.mark_authenticator.api.callback.WeakAuthenticationCallback
import com.fadlurahmanfdev.mark_authenticator.domain.contracts.MarkAuthenticatorOperation
import com.fadlurahmanfdev.mark_authenticator.internal.DefaultMarkAuthenticatorOperation
import com.fadlurahmanfdev.mark_authenticator.internal.composition.MarkAuthenticatorCompositionRoot
import com.fadlurahmanfdev.mark_authenticator.internal.dependency.capability.AndroidDeviceCapabilityDataSource
import com.fadlurahmanfdev.mark_authenticator.internal.dependency.capability.DeviceCapabilityDataSource
import java.security.cert.Certificate
import javax.crypto.SecretKey

/**
 * Public entry point for Mark Authenticator.
 *
 * This class delegates all operations to the internal implementation while keeping a stable,
 * consumer-friendly API.
 */
class MarkAuthenticator internal constructor(
    private val context: Context,
    private val operation: MarkAuthenticatorOperation
) {
    private val delegate: MarkAuthenticatorApi = MarkAuthenticatorCompositionRoot.create(context)

    private val deviceCapabilityDataSource: DeviceCapabilityDataSource =
        AndroidDeviceCapabilityDataSource(context)

    companion object {
        fun create(context: Context) : MarkAuthenticator {
            return MarkAuthenticator(
                context = context,
                operation = DefaultMarkAuthenticatorOperation.create()
            )
        }
    }

    /**
     * Generates a new Android KeyStore secret key for [alias].
     *
     * @param alias key identifier in Android KeyStore, for example `login_aes_key`.
     * @param invalidatedByBiometricEnrollment if `true`, biometric enrollment changes invalidate key.
     * @param isStrongBoxBacked when `true`, requests StrongBox-backed key storage.
     * @param userAuthenticationRequired when `true`, key usage requires user authentication.
     */
    fun generateSecretKey(
        keyStoreAlias: String,
        keySize : Int = 256,
        attestationChallenge: ByteArray? = null,
        invalidatedByBiometricEnrollment: Boolean = true,
        strongBoxBacked: Boolean,
        userAuthenticationRequired: Boolean = true,
        keyGenParameterSpecBuilder: KeyGenParameterSpec.Builder.() -> Unit = {},
    ): SecretKey = operation.generateSecretKey(
        keyStoreAlias = keyStoreAlias,
        keySize = keySize,
        attestationChallenge = attestationChallenge,
        invalidatedByBiometricEnrollment = invalidatedByBiometricEnrollment,
        strongBoxBacked = strongBoxBacked,
        userAuthenticationRequired = userAuthenticationRequired,
        keyGenParameterSpecBuilder = keyGenParameterSpecBuilder,
    )

    fun getCertificate(alias: String): Certificate = operation.getCertificate(alias)
    fun getCertificateChain(alias: String): Array<Certificate> =
        operation.getCertificateChain(alias)

    fun getCertificateAlias(certificate: Certificate): String =
        operation.getCertificateAlias(certificate)

    /**
     * Deletes signing key pair stored under [alias]. This is a no-op when key pair does not exist.
     *
     * Use this for signing key-pair aliases.
     */
    fun deleteKeyPair(alias: String) = delegate.deleteKeyPair(alias = alias)

    /**
     * Shows device credential authentication prompt.
     */
    fun authenticateDeviceCredential(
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
    fun authenticateBiometric(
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
     * Detects whether enrollment changes invalidated an EC key pair.
     *
     * @param alias alias previously used in [generateKeyPair].
     */
    fun isKeyPairBiometricChanged(alias: String): Boolean =
        delegate.isKeyPairBiometricChanged(alias = alias)

    /**
     * Returns whether the current device supports StrongBox.
     *
     * You can use this result for your own hardware capability telemetry.
     */
    fun isSupportStrongBox(): Boolean = deviceCapabilityDataSource.isSupportStrongBox()

    /**
     * Performs strong-biometric prompt and signs [text] with a key pair from [alias].
     */
    fun signing(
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
