package com.fadlurahmanfdev.markauthenticator.api

import android.content.Context
import androidx.fragment.app.FragmentActivity
import com.fadlurahmanfdev.markauthenticator.callback.SigningAuthenticationCallback
import com.fadlurahmanfdev.markauthenticator.contracts.MarkAuthenticatorECDSAV2Operation
import com.fadlurahmanfdev.markauthenticator.exception.MarkAuthenticatorException
import com.fadlurahmanfdev.markauthenticator.internal.DefaultMarkAuthenticatorECDSAV2Operation

/**
 * ECDSA P-256 with SHA-256 signing keys in Android KeyStore, protected by biometric authentication.
 */
class MarkAuthenticatorECDSAV2 internal constructor(
    private val operation: MarkAuthenticatorECDSAV2Operation,
) {

    companion object {
        /** Creates a [MarkAuthenticatorECDSAV2] instance. */
        fun create(context: Context): MarkAuthenticatorECDSAV2 =
            MarkAuthenticatorECDSAV2(DefaultMarkAuthenticatorECDSAV2Operation.create(context))
    }

    /**
     * Generates a signing key under [keyStoreAlias] and returns its public key (X.509 DER). The options are
     * those of [MarkAuthenticatorAESV2.generateKey], plus [attestationChallenge]: when set, Android attests the
     * key and [getCertificateChain] returns the proof.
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
        attestationChallenge: ByteArray? = null,
    ): ByteArray = operation.generateKey(
        keyStoreAlias = keyStoreAlias,
        userAuthenticationValiditySeconds = userAuthenticationValiditySeconds,
        allowDeviceCredential = allowDeviceCredential,
        invalidatedByBiometricEnrollment = invalidatedByBiometricEnrollment,
        strongBoxBacked = strongBoxBacked,
        unlockedDeviceRequired = unlockedDeviceRequired,
        attestationChallenge = attestationChallenge,
    )

    /**
     * Signs exactly [data] with the key under [keyStoreAlias], asking the user to authenticate when the key
     * needs it. The signature on [callback] is 64 raw bytes (`r | s`), not DER.
     *
     * Prompting, [allowDeviceCredential] and [confirmationRequired] work as in [MarkAuthenticatorAESV2.encrypt].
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

    /**
     * Returns whether [signatureBytes] is a valid signature of [data] by the key under [keyStoreAlias]. Uses
     * the public key, so there is no prompt. Throws `KEY_PAIR_MISSING` when there is no key.
     */
    fun verify(keyStoreAlias: String, data: ByteArray, signatureBytes: ByteArray): Boolean =
        operation.verify(keyStoreAlias, data, signatureBytes)

    /** Returns the certificate chain (DER) of the key, leaf first. It proves nothing until a server checks it. */
    fun getCertificateChain(keyStoreAlias: String): List<ByteArray> =
        operation.getCertificateChain(keyStoreAlias)

    /**
     * Returns `true` when Android permanently invalidated the key under [keyStoreAlias]: delete it and generate
     * a new one. There is no prompt.
     *
     * This happens when a new biometric is enrolled (or all are removed), for a `0` second, biometric only key
     * generated with `invalidatedByBiometricEnrollment = true`, and when the screen lock is removed. Other keys
     * do not report enrollment changes.
     *
     * Throws [MarkAuthenticatorException] with `KEY_PAIR_MISSING` when there is no key.
     */
    fun isBiometricChanged(keyStoreAlias: String): Boolean = operation.isBiometricChanged(keyStoreAlias)
}
