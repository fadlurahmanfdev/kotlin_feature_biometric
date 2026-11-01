package com.fadlurahmanfdev.mark_authenticator.api

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.fragment.app.FragmentActivity
import com.fadlurahmanfdev.mark_authenticator.callback.SigningAuthenticationCallback
import com.fadlurahmanfdev.mark_authenticator.callback.VerifySigningAuthenticationCallback
import com.fadlurahmanfdev.mark_authenticator.contracts.MarkAuthenticatorECOperation
import com.fadlurahmanfdev.mark_authenticator.exception.MarkAuthenticatorException
import com.fadlurahmanfdev.mark_authenticator.internal.DefaultMarkAuthenticatorECOperation
import java.security.KeyPair
import java.security.cert.Certificate

/**
 * EC (elliptic-curve) signing/verify entry point backed by Android KeyStore.
 *
 * Typical flow:
 * 1. [generateKey] (share/store the **public** key with your backend if needed)
 * 2. [signing] (strong biometric unlocks private key; returns signature bytes)
 * 3. [verify] (public-key verification; biometric is a presence gate only)
 * 4. Optional: [deleteKey] / [isBiometricChanged]
 *
 * Grouped APIs:
 * 1. Key lifecycle — [generateKey], [isKeyExist], [deleteKey], [isBiometricChanged]
 * 2. Crypto operations — [signing], [verify]
 * 3. Certificates — [getCertificate], [getCertificateChain], [getCertificateAlias]
 *
 * Related: [MarkAuthenticatorChecker.checkSecureAuthentication] before signing,
 * [MarkAuthenticatorAES] for symmetric encrypt/decrypt instead of signing.
 */
class MarkAuthenticatorEC internal constructor(
    private val operation: MarkAuthenticatorECOperation,
) {

    companion object {
        /**
         * Creates a [MarkAuthenticatorEC] bound to [context].
         *
         * @param context used for biometric prompts during signing/verify.
         */
        fun create(context: Context): MarkAuthenticatorEC {
            return MarkAuthenticatorEC(
                operation = DefaultMarkAuthenticatorECOperation.create(context),
            )
        }
    }


    /**
     * Generates an EC key pair in Android KeyStore for signing ([KeyProperties.PURPOSE_SIGN]).
     *
     * Possible [attestationChallenge] values:
     * - non-null bytes — request attestation
     * - `null` — no attestation challenge
     *
     * Possible [invalidatedByBiometricEnrollment] values: `true` / `false`.
     *
     * Possible [strongBoxBacked] values: `true` / `false`
     * (prefer [MarkAuthenticator.isSupportStrongBox] / AES helper).
     *
     * Possible [userAuthenticationParametersTimeout] values (API 30+):
     * - `null` — library/platform default behavior
     * - `0` — authenticate for every private-key use
     * - `> 0` — reuse auth for that many seconds
     *
     * Possible [userAuthenticationParametersType] values (API 30+):
     * - `null` — library default (typically [KeyProperties.AUTH_BIOMETRIC_STRONG])
     * - Android auth bitmask such as [KeyProperties.AUTH_BIOMETRIC_STRONG]
     *
     * Possible [userAuthenticationRequired] values: `true` / `false`.
     *
     * Throws [MarkAuthenticatorException] with code `KEY_PAIR_ALREADY_EXIST` when alias exists.
     *
     * Related: [isKeyExist], [signing], [verify], [deleteKey], [isBiometricChanged],
     * [getCertificate]
     */
    fun generateKey(
        keyStoreAlias: String,
        attestationChallenge: ByteArray?,
        invalidatedByBiometricEnrollment: Boolean,
        strongBoxBacked: Boolean = false,
        userAuthenticationParametersTimeout: Int? = null,
        userAuthenticationParametersType: Int? = null,
        userAuthenticationRequired: Boolean,
        keyGenParameterSpecBuilder: KeyGenParameterSpec.Builder.() -> Unit = {},
    ): KeyPair = operation.generateKey(
        keyStoreAlias = keyStoreAlias,
        attestationChallenge = attestationChallenge,
        invalidatedByBiometricEnrollment = invalidatedByBiometricEnrollment,
        strongBoxBacked = strongBoxBacked,
        userAuthenticationParametersTimeout = userAuthenticationParametersTimeout,
        userAuthenticationParametersType = userAuthenticationParametersType,
        userAuthenticationRequired = userAuthenticationRequired,
        keyGenParameterSpecBuilder = keyGenParameterSpecBuilder,
    )

    /**
     * Returns whether an EC key pair already exists for [keyStoreAlias].
     *
     * Possible values: `true` / `false`.
     *
     * Related: [generateKey], [deleteKey], [signing], [verify]
     */
    fun isKeyExist(keyStoreAlias: String): Boolean = operation.isKeyExist(keyStoreAlias)

    /**
     * Deletes the EC key pair for [keyStoreAlias].
     *
     * No-op when the key pair does not exist.
     * May throw [MarkAuthenticatorException] with code `UNABLE_TO_DELETE_KEY_PAIR`.
     *
     * Related: [generateKey], [isKeyExist], [isBiometricChanged]
     */
    fun deleteKey(keyStoreAlias: String) = operation.deleteKey(keyStoreAlias)

    /**
     * Detects whether biometric enrollment changes invalidated the EC private key.
     *
     * Possible values:
     * - `true` — key permanently invalidated; [deleteKey] then [generateKey]
     * - `false` — key still usable for [signing]
     *
     * May throw [MarkAuthenticatorException] with code `UNABLE_TO_DETECT_BIOMETRIC_CHANGE`.
     *
     * Related: [generateKey], [signing], [deleteKey]
     */
    fun isBiometricChanged(keyStoreAlias: String): Boolean =
        operation.isBiometricChanged(keyStoreAlias)



    /**
     * Authenticates with **strong biometric** and signs [text] using the EC private key.
     *
     * Prerequisite: [generateKey] for [keyStoreAlias].
     *
     * Possible [confirmationRequired] values: `true` / `false`.
     *
     * Possible [callback] outcomes ([SigningAuthenticationCallback]):
     * - success — `signatureBytes` (raw signature; encode as needed for transport)
     * - failed / canceled / error
     *
     * Common [MarkAuthenticatorException.code] values:
     * - `KEY_PAIR_MISSING` / missing key failures from KeyStore
     * - `CRYPTO_OBJECT_MISSING`
     * - `CRYPTO_OBJECT_SIGNATURE_MISSING`
     * - `KEY_PERMANENTLY_INVALIDATED`
     * - `UNABLE_SECURE_AUTHENTICATE`
     *
     * Related: [generateKey], [verify], [isBiometricChanged], [isKeyExist]
     */
    fun signing(
        activity: FragmentActivity,
        keyStoreAlias: String,
        text: String,
        title: String,
        subTitle: String?,
        description: String,
        negativeText: String,
        confirmationRequired: Boolean,
        callback: SigningAuthenticationCallback,
    ) = operation.signing(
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
     * Verifies [signatureBytes] for [text] using the EC **public** key.
     *
     * Shows a biometric presence prompt (no KeyStore CryptoObject), then runs public-key verify.
     *
     * Prerequisite: [generateKey] and a prior [signing] result for the same payload/alias.
     *
     * Possible [confirmationRequired] values: `true` / `false`.
     *
     * Possible [callback] outcomes ([VerifySigningAuthenticationCallback]):
     * - success with `isVerify = true` — signature matches
     * - success with `isVerify = false` — signature does not match
     * - failed / canceled / error
     *
     * Common [MarkAuthenticatorException.code] values:
     * - `KEY_PERMANENTLY_INVALIDATED`
     * - `UNABLE_SECURE_AUTHENTICATE`
     * - platform biometric error codes as strings
     *
     * Related: [generateKey], [signing], [isKeyExist]
     */
    fun verify(
        activity: FragmentActivity,
        keyStoreAlias: String,
        text: String,
        signatureBytes: ByteArray,
        title: String,
        subTitle: String? = null,
        description: String,
        negativeText: String,
        confirmationRequired: Boolean,
        callback: VerifySigningAuthenticationCallback,
    ) = operation.verify(
        activity = activity,
        keyStoreAlias = keyStoreAlias,
        text = text,
        signatureBytes = signatureBytes,
        title = title,
        subTitle = subTitle,
        description = description,
        negativeText = negativeText,
        confirmationRequired = confirmationRequired,
        callback = callback,
    )



    /**
     * Returns the certificate associated with [keyStoreAlias].
     *
     * Related: [generateKey], [getCertificateChain], [getCertificateAlias]
     */
    fun getCertificate(keyStoreAlias: String): Certificate = operation.getCertificate(keyStoreAlias)

    /**
     * Returns the certificate chain associated with [keyStoreAlias].
     *
     * Related: [generateKey], [getCertificate], [getCertificateAlias]
     */
    fun getCertificateChain(keyStoreAlias: String): Array<Certificate> =
        operation.getCertificateChain(keyStoreAlias)

    /**
     * Returns the KeyStore alias for [certificate], when present.
     *
     * Related: [getCertificate], [getCertificateChain]
     */
    fun getCertificateAlias(certificate: Certificate): String =
        operation.getCertificateAlias(certificate)

}
