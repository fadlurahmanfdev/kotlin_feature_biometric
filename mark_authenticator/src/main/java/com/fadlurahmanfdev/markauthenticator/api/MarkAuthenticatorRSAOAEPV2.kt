package com.fadlurahmanfdev.markauthenticator.api

import android.content.Context
import android.os.Build
import androidx.annotation.RequiresApi
import androidx.fragment.app.FragmentActivity
import com.fadlurahmanfdev.markauthenticator.callback.DecryptAuthenticationCallback
import com.fadlurahmanfdev.markauthenticator.contracts.MarkAuthenticatorRSAOAEPV2Operation
import com.fadlurahmanfdev.markauthenticator.exception.MarkAuthenticatorException
import com.fadlurahmanfdev.markauthenticator.internal.DefaultMarkAuthenticatorRSAOAEPV2Operation

/**
 * RSA-OAEP (SHA-256) decryption keys in Android KeyStore, protected by biometric authentication.
 * Android 15 or newer.
 */
@RequiresApi(Build.VERSION_CODES.VANILLA_ICE_CREAM)
class MarkAuthenticatorRSAOAEPV2 internal constructor(
    private val operation: MarkAuthenticatorRSAOAEPV2Operation,
) {

    companion object {
        /** Creates a [MarkAuthenticatorRSAOAEPV2] instance. */
        fun create(context: Context): MarkAuthenticatorRSAOAEPV2 =
            MarkAuthenticatorRSAOAEPV2(DefaultMarkAuthenticatorRSAOAEPV2Operation.create(context))
    }

    /**
     * Generates a decryption key under [keyStoreAlias] and returns its public key (X.509 DER). Generation takes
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
     * Encrypts [plainText] (UTF-8) for the decryption key under [keyStoreAlias]. Uses the public key, so there
     * is no prompt. The text is at most `key bytes - 66` long (190 bytes for 2048 bits, 318 for 3072): for more,
     * encrypt the data with an AES key and only that key with RSA. There is no `aad`.
     *
     * Throws [MarkAuthenticatorException] with `KEY_PAIR_MISSING` when there is no key.
     */
    fun encrypt(keyStoreAlias: String, plainText: String): ByteArray = operation.encrypt(keyStoreAlias, plainText)

    /**
     * Decrypts [encryptedBytes] from [encrypt] with the key under [keyStoreAlias]. The plain text arrives on
     * [callback] as a UTF-8 `String`.
     *
     * Prompting, [allowDeviceCredential] and [confirmationRequired] work as in [MarkAuthenticatorAESV2.encrypt].
     * Error codes: `KEY_PAIR_MISSING`, `KEY_PERMANENTLY_INVALIDATED`, `BAD_PADDING` for bytes this key cannot
     * open, a platform biometric error code, or `UNABLE_SECURE_AUTHENTICATE`.
     */
    fun decrypt(
        activity: FragmentActivity,
        keyStoreAlias: String,
        encryptedBytes: ByteArray,
        title: String,
        subTitle: String?,
        description: String,
        negativeText: String,
        callback: DecryptAuthenticationCallback,
        allowDeviceCredential: Boolean = false,
        confirmationRequired: Boolean = true,
    ) = operation.decrypt(
        activity = activity,
        keyStoreAlias = keyStoreAlias,
        encryptedBytes = encryptedBytes,
        title = title,
        subTitle = subTitle,
        description = description,
        negativeText = negativeText,
        callback = callback,
        allowDeviceCredential = allowDeviceCredential,
        confirmationRequired = confirmationRequired,
    )

    /** Returns the certificate chain (DER) of the key, leaf first. It proves nothing until a server checks it. */
    fun getCertificateChain(keyStoreAlias: String): List<ByteArray> =
        operation.getCertificateChain(keyStoreAlias)

    /** Same as [MarkAuthenticatorECDSAV2.isBiometricChanged], for an RSA key. */
    fun isBiometricChanged(keyStoreAlias: String): Boolean = operation.isBiometricChanged(keyStoreAlias)
}
