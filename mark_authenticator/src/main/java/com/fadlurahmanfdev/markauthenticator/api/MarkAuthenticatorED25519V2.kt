package com.fadlurahmanfdev.markauthenticator.api

import android.content.Context
import android.os.Build
import androidx.annotation.RequiresApi
import androidx.fragment.app.FragmentActivity
import com.fadlurahmanfdev.markauthenticator.callback.SigningAuthenticationCallback
import com.fadlurahmanfdev.markauthenticator.contracts.MarkAuthenticatorED25519V2Operation
import com.fadlurahmanfdev.markauthenticator.exception.MarkAuthenticatorException
import com.fadlurahmanfdev.markauthenticator.internal.DefaultMarkAuthenticatorED25519V2Operation

/**
 * Ed25519 signing keys in Android KeyStore, protected by biometric authentication. Android 13 or newer.
 *
 * Some devices cannot make Ed25519 keys, or keep them in software: check with
 * [MarkAuthenticatorKeyStoreManager.getKeyProtectionLevel] if that matters to you.
 */
@RequiresApi(Build.VERSION_CODES.TIRAMISU)
class MarkAuthenticatorED25519V2 internal constructor(
    private val operation: MarkAuthenticatorED25519V2Operation,
) {

    companion object {
        /** Creates a [MarkAuthenticatorED25519V2] instance. */
        fun create(context: Context): MarkAuthenticatorED25519V2 =
            MarkAuthenticatorED25519V2(DefaultMarkAuthenticatorED25519V2Operation.create(context))
    }

    /**
     * Generates a signing key under [keyStoreAlias] and returns its raw 32-byte public key. The options are
     * those of [MarkAuthenticatorAESV2.generateKey] except `strongBoxBacked` (StrongBox has no Ed25519), plus
     * [attestationChallenge]: when set, Android attests the key and [getCertificateChain] returns the proof.
     *
     * Throws [MarkAuthenticatorException] with `KEY_PAIR_ALREADY_EXIST` when the alias is taken (the existing
     * key is kept), or `UNABLE_SECURE_AUTHENTICATE` when the key cannot be generated.
     */
    fun generateKey(
        keyStoreAlias: String,
        userAuthenticationValiditySeconds: Int = 0,
        allowDeviceCredential: Boolean = false,
        invalidatedByBiometricEnrollment: Boolean = true,
        unlockedDeviceRequired: Boolean = false,
        attestationChallenge: ByteArray? = null,
    ): ByteArray = operation.generateKey(
        keyStoreAlias = keyStoreAlias,
        userAuthenticationValiditySeconds = userAuthenticationValiditySeconds,
        allowDeviceCredential = allowDeviceCredential,
        invalidatedByBiometricEnrollment = invalidatedByBiometricEnrollment,
        unlockedDeviceRequired = unlockedDeviceRequired,
        attestationChallenge = attestationChallenge,
    )

    /**
     * Signs exactly [data] with the key under [keyStoreAlias], asking the user to authenticate when the key
     * needs it. The signature on [callback] is 64 raw bytes.
     * [data] is at most 16 KiB; sign a hash of anything bigger.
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
