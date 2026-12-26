package com.fadlurahmanfdev.markauthenticator.api

import android.content.Context
import androidx.fragment.app.FragmentActivity
import com.fadlurahmanfdev.markauthenticator.callback.SigningAuthenticationCallback
import com.fadlurahmanfdev.markauthenticator.contracts.MarkAuthenticatorRSAPSSV2Operation
import com.fadlurahmanfdev.markauthenticator.exception.MarkAuthenticatorException
import com.fadlurahmanfdev.markauthenticator.internal.DefaultMarkAuthenticatorRSAPSSV2Operation

/**
 * RSA-PSS (SHA-256) signing keys in Android KeyStore, protected by biometric authentication.
 */
class MarkAuthenticatorRSAPSSV2 internal constructor(
    private val operation: MarkAuthenticatorRSAPSSV2Operation,
) {

    companion object {
        /** Creates a [MarkAuthenticatorRSAPSSV2] instance. */
        fun create(context: Context): MarkAuthenticatorRSAPSSV2 =
            MarkAuthenticatorRSAPSSV2(DefaultMarkAuthenticatorRSAPSSV2Operation.create(context))
    }

    /**
     * Generates a signing key under [keyStoreAlias] and returns its public key (X.509 DER). Generation takes
     * seconds: call it off the main thread.
     *
     * The authentication options are those of [MarkAuthenticatorAESV2.generateKey], and
     * [attestationChallenge] is that of [MarkAuthenticatorECDSAV2.generateKey]. [keySize] is 2048, 3072 or
     * 4096 bits. When the device cannot make it (StrongBox only makes 2048), [fallbackKeySize] is used;
     * `null` means fail instead.
     *
     * Throws [MarkAuthenticatorException] with `KEY_PAIR_ALREADY_EXIST` when the alias is taken (the existing
     * key is kept), or `UNABLE_SECURE_AUTHENTICATE` when the key cannot be generated.
     */
    fun generateKey(
        keyStoreAlias: String,
        userAuthenticationValiditySeconds: Int = 0,
        allowDeviceCredential: Boolean = false,
        invalidatedByBiometricEnrollment: Boolean = true,
        strongBoxBacked: Boolean = false,
        unlockedDeviceRequired: Boolean = false,
        keySize: Int = 3072,
        fallbackKeySize: Int? = 2048,
        attestationChallenge: ByteArray? = null,
    ): ByteArray = operation.generateKey(
        keyStoreAlias = keyStoreAlias,
        userAuthenticationValiditySeconds = userAuthenticationValiditySeconds,
        allowDeviceCredential = allowDeviceCredential,
        invalidatedByBiometricEnrollment = invalidatedByBiometricEnrollment,
        strongBoxBacked = strongBoxBacked,
        unlockedDeviceRequired = unlockedDeviceRequired,
        keySize = keySize,
        fallbackKeySize = fallbackKeySize,
        attestationChallenge = attestationChallenge,
    )

    /**
     * Signs exactly [data] with the signing key under [keyStoreAlias], prompting as [MarkAuthenticatorAESV2.encrypt] does. The
     * signature on [callback] is as long as the key (256 bytes for 2048 bits).
     * Error codes: `KEY_PAIR_MISSING`, `KEY_PERMANENTLY_INVALIDATED`, a platform biometric error code, or
     * `UNABLE_SECURE_AUTHENTICATE`.
     */
    fun sign(
        activity: FragmentActivity,
        keyStoreAlias: String,
        data: ByteArray,
        title: String,
        subTitle: String?,
        description: String,
        negativeText: String,
        callback: SigningAuthenticationCallback,
        allowDeviceCredential: Boolean = false,
        confirmationRequired: Boolean = true,
    ) = operation.sign(
        activity = activity,
        keyStoreAlias = keyStoreAlias,
        data = data,
        title = title,
        subTitle = subTitle,
        description = description,
        negativeText = negativeText,
        callback = callback,
        allowDeviceCredential = allowDeviceCredential,
        confirmationRequired = confirmationRequired,
    )

    /** Same as [MarkAuthenticatorECDSAV2.verify], for an RSA signing key. */
    fun verify(keyStoreAlias: String, data: ByteArray, signatureBytes: ByteArray): Boolean =
        operation.verify(keyStoreAlias, data, signatureBytes)

     /** Returns the certificate chain (DER) of the key, leaf first. It proves nothing until a server checks it. */
    fun getCertificateChain(keyStoreAlias: String): List<ByteArray> =
        operation.getCertificateChain(keyStoreAlias)

    /** Same as [MarkAuthenticatorECDSAV2.isBiometricChanged], for an RSA key. */
    fun isBiometricChanged(keyStoreAlias: String): Boolean = operation.isBiometricChanged(keyStoreAlias)
}
