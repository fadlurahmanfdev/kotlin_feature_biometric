package com.fadlurahmanfdev.mark_authenticator.api

import android.security.keystore.KeyGenParameterSpec
import androidx.fragment.app.FragmentActivity
import com.fadlurahmanfdev.mark_authenticator.callback.DecryptAuthenticationCallback
import com.fadlurahmanfdev.mark_authenticator.callback.EncryptAuthenticationCallback
import com.fadlurahmanfdev.mark_authenticator.contracts.MarkAuthenticatorAESOperation
import com.fadlurahmanfdev.mark_authenticator.exception.MarkAuthenticatorException
import com.fadlurahmanfdev.mark_authenticator.internal.DefaultMarkAuthenticatorAESOperation
import java.security.cert.Certificate
import javax.crypto.SecretKey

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
        fun create(): MarkAuthenticatorAES {
            return MarkAuthenticatorAES(
                operation = DefaultMarkAuthenticatorAESOperation.create(),
            )
        }
    }


    /**
     * Generates a new AES secret key in Android KeyStore for [keyStoreAlias].
     *
     * Possible [keySize] values: typically `128`, `192`, or `256` (default `256`).
     *
     * Possible [attestationChallenge] values:
     * - non-null bytes — request key attestation with that challenge
     * - `null` — no attestation challenge
     *
     * Possible [invalidatedByBiometricEnrollment] values:
     * - `true` — enrollment changes permanently invalidate the key
     * - `false` — key survives biometric enrollment changes
     *
     * Possible [strongBoxBacked] values:
     * - `true` — request StrongBox (use [isSupportStrongBox] first)
     * - `false` — standard KeyStore/TEE
     *
     * Possible [userAuthenticationRequired] values:
     * - `true` — encrypt/decrypt requires user authentication (recommended)
     * - `false` — key usable without biometric/credential gate
     *
     * Throws [MarkAuthenticatorException] when generation fails (for example alias already exists
     * depending on underlying KeyStore behavior).
     *
     * Related: [isKeyExist], [encrypt], [decrypt], [deleteKey], [isBiometricChanged], [isSupportStrongBox]
     */
    fun generateKey(
        keyStoreAlias: String,
        keySize: Int = 256,
        attestationChallenge: ByteArray? = null,
        invalidatedByBiometricEnrollment: Boolean = true,
        strongBoxBacked: Boolean,
        userAuthenticationRequired: Boolean = true,
        keyGenParameterSpecBuilder: KeyGenParameterSpec.Builder.() -> Unit = {},
    ): SecretKey = operation.generateKey(
        keyStoreAlias = keyStoreAlias,
        keySize = keySize,
        attestationChallenge = attestationChallenge,
        invalidatedByBiometricEnrollment = invalidatedByBiometricEnrollment,
        strongBoxBacked = strongBoxBacked,
        userAuthenticationRequired = userAuthenticationRequired,
        keyGenParameterSpecBuilder = keyGenParameterSpecBuilder,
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
    fun getCertificate(alias: String): Certificate = operation.getCertificate(alias)

    /**
     * Returns the certificate chain associated with [alias] in Android KeyStore.
     *
     * Related: [generateKey], [getCertificate], [getCertificateAlias]
     */
    fun getCertificateChain(alias: String): Array<Certificate> =
        operation.getCertificateChain(alias)

    /**
     * Returns the KeyStore alias for [certificate], when present.
     *
     * Related: [getCertificate], [getCertificateChain]
     */
    fun getCertificateAlias(certificate: Certificate): String =
        operation.getCertificateAlias(certificate)



    /**
     * Returns whether StrongBox-backed key storage is supported.
     *
     * Possible values: `true` / `false`.
     *
     * Related: [generateKey] (`strongBoxBacked` parameter)
     */
    fun isSupportStrongBox(): Boolean = operation.isSupportStrongBox()

}
