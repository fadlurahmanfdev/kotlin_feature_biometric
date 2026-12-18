package com.fadlurahmanfdev.mark_authenticator.api

import android.content.Context
import androidx.fragment.app.FragmentActivity
import com.fadlurahmanfdev.mark_authenticator.callback.DecryptAuthenticationCallback
import com.fadlurahmanfdev.mark_authenticator.callback.EncryptAuthenticationCallback
import com.fadlurahmanfdev.mark_authenticator.contracts.MarkAuthenticatorAESOperation
import com.fadlurahmanfdev.mark_authenticator.exception.MarkAuthenticatorException
import com.fadlurahmanfdev.mark_authenticator.internal.DefaultMarkAuthenticatorAESOperation

/**
 * AES encrypt/decrypt entry point backed by Android KeyStore + strong biometric.
 *
 * Typical flow:
 * 1. [generateKey]
 * 2. [encrypt]
 * 3. [decrypt] (reuse ciphertext + IV from encrypt)
 * 4. Optional: [deleteKey] / [isBiometricChanged]
 *
 * Grouped APIs:
 * 1. Key lifecycle — [generateKey], [isKeyExist], [deleteKey], [isBiometricChanged]
 * 2. Crypto operations — [encrypt], [decrypt]
 * 3. Certificates — [getCertificate], [getCertificateChain], [getCertificateAlias]
 * 4. Hardware helper — [isSupportStrongBox]
 *
 * Related: [MarkAuthenticatorChecker.checkSecureAuthentication] before crypto prompts,
 * [MarkAuthenticatorEC] for asymmetric signing instead of AES.
 */
class MarkAuthenticatorAES internal constructor(
    private val operation: MarkAuthenticatorAESOperation,
) {

    companion object {
        /**
         * Creates a [MarkAuthenticatorAES] instance.
         */
        fun create(context: Context): MarkAuthenticatorAES {
            return MarkAuthenticatorAES(
                operation = DefaultMarkAuthenticatorAESOperation.create(context),
            )
        }
    }


    /**
     * Generates a new AES secret key in Android KeyStore for [keyStoreAlias].
     *
     * Possible [keySize] values: `128` or `256` (default `256`).
     *
     * Possible [strongBoxBacked] values:
     * - `true` — request StrongBox (use [isSupportStrongBox] first)
     * - `false` — standard KeyStore/TEE
     *
     * Possible [userAuthenticationValiditySeconds] values: `> 0`. After a successful biometric prompt the
     * key stays usable for that many seconds, so keep it short. Per-use authentication via
     * `BiometricPrompt.CryptoObject` is not supported by crypto_vault 3.x.
     *
     * Throws [MarkAuthenticatorException] when generation fails (for example `SECRET_KEY_ALREADY_EXIST`).
     *
     * Related: [isKeyExist], [encrypt], [decrypt], [deleteKey], [isBiometricChanged], [isSupportStrongBox]
     */
    fun generateKey(
        keyStoreAlias: String,
        keySize: Int = 256,
        strongBoxBacked: Boolean = false,
        userAuthenticationValiditySeconds: Int = 30,
    ) = operation.generateKey(
        keyStoreAlias = keyStoreAlias,
        keySize = keySize,
        strongBoxBacked = strongBoxBacked,
        userAuthenticationValiditySeconds = userAuthenticationValiditySeconds,
    )

    /**
     * Returns whether an AES secret key already exists for [keyStoreAlias].
     *
     * Possible values:
     * - `true` — key exists; skip [generateKey] or call [deleteKey] first
     * - `false` — safe to call [generateKey]
     *
     * Related: [generateKey], [deleteKey], [encrypt], [decrypt]
     */
    fun isKeyExist(keyStoreAlias: String): Boolean = operation.isKeyExist(keyStoreAlias)

    /**
     * Deletes the AES secret key for [keyStoreAlias].
     *
     * No-op when the key does not exist.
     *
     * Related: [generateKey], [isKeyExist], [isBiometricChanged]
     */
    fun deleteKey(keyStoreAlias: String) = operation.deleteKey(keyStoreAlias)

    /**
     * Detects whether biometric enrollment changes invalidated the AES key for [keyStoreAlias].
     *
     * Possible values:
     * - `true` — key is permanently invalidated; delete and [generateKey] again
     * - `false` — key is still valid for crypto use
     *
     * May throw [MarkAuthenticatorException] when the alias is missing or detection fails.
     *
     * Related: [generateKey], [deleteKey], [encrypt], [decrypt]
     */
    fun isBiometricChanged(keyStoreAlias: String): Boolean =
        operation.isBiometricChanged(keyStoreAlias)



    /**
     * Authenticates with **strong biometric** and encrypts [text].
     *
     * Prerequisite: [generateKey] for the same [keyStoreAlias] (and usually
     * [MarkAuthenticatorChecker.checkSecureAuthentication] == SUCCESS).
     *
     * Possible [confirmationRequired] values: `true` / `false`.
     *
     * Possible [callback] outcomes ([EncryptAuthenticationCallback]):
     * - success — receives `encryptedBytes` and `ivKeyBytes` (keep both for [decrypt])
     * - failed / canceled / error — see [EncryptAuthenticationCallback] / [MarkAuthenticatorException]
     *
     * Common [MarkAuthenticatorException.code] values:
     * - `SECRET_KEY_MISSING`
     * - `CRYPTO_OBJECT_MISSING`
     * - `CIPHER_MISSING`
     * - `KEY_PERMANENTLY_INVALIDATED`
     * - `UNABLE_SECURE_AUTHENTICATE`
     * - platform biometric error codes as strings
     *
     * Related: [generateKey], [isKeyExist], [decrypt], [isBiometricChanged]
     */
    fun encrypt(
        activity: FragmentActivity,
        keyStoreAlias: String,
        title: String,
        subTitle: String?,
        description: String,
        negativeText: String,
        confirmationRequired: Boolean,
        callback: EncryptAuthenticationCallback,
        text: String,
    ) = operation.encrypt(
        activity = activity,
        keyStoreAlias = keyStoreAlias,
        text = text,
        title = title,
        subTitle = subTitle,
        description = description,
        negativeText = negativeText,
        confirmationRequired = confirmationRequired,
        callback = callback,
    )

    /**
     * Authenticates with **strong biometric** and decrypts [encryptedBytes] using [ivKeyBytes].
     *
     * Prerequisite: successful [encrypt] for the same [keyStoreAlias] (reuse ciphertext + IV).
     *
     * Possible [confirmationRequired] values: `true` / `false`.
     *
     * Possible [callback] outcomes ([DecryptAuthenticationCallback]):
     * - success — receives plaintext `String`
     * - failed / canceled / error — see callback / [MarkAuthenticatorException]
     *
     * Common [MarkAuthenticatorException.code] values:
     * - `SECRET_KEY_MISSING`
     * - `CRYPTO_OBJECT_MISSING`
     * - `CIPHER_MISSING`
     * - `KEY_PERMANENTLY_INVALIDATED`
     * - `BAD_PADDING`
     * - `UNABLE_SECURE_AUTHENTICATE`
     *
     * Related: [encrypt], [generateKey], [isBiometricChanged]
     */
    fun decrypt(
        activity: FragmentActivity,
        keyStoreAlias: String,
        encryptedBytes: ByteArray,
        ivKeyBytes: ByteArray,
        title: String,
        subTitle: String?,
        description: String,
        negativeText: String,
        confirmationRequired: Boolean,
        callback: DecryptAuthenticationCallback,
    ) = operation.decrypt(
        activity = activity,
        keyStoreAlias = keyStoreAlias,
        encryptedBytes = encryptedBytes,
        ivKeyBytes = ivKeyBytes,
        title = title,
        subTitle = subTitle,
        description = description,
        negativeText = negativeText,
        confirmationRequired = confirmationRequired,
        callback = callback,
    )



    /**
     * Returns the certificate associated with [alias] in Android KeyStore.
     *
     * Related: [generateKey], [getCertificateChain], [getCertificateAlias]
     */
    fun getCertificate(alias: String): ByteArray = operation.getCertificate(alias)

    /**
     * Returns the certificate chain associated with [alias] in Android KeyStore.
     *
     * Related: [generateKey], [getCertificate], [getCertificateAlias]
     */
    fun getCertificateChain(alias: String): List<ByteArray> =
        operation.getCertificateChain(alias)

    /**
     * Returns the KeyStore alias for [certificate], when present.
     *
     * Related: [getCertificate], [getCertificateChain]
     */
    fun getCertificateAlias(certificate: ByteArray): String? =
        operation.getCertificateAlias(certificate)
}
