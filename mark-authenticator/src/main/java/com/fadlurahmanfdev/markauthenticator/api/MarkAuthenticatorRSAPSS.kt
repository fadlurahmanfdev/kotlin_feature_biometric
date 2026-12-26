package com.fadlurahmanfdev.markauthenticator.api

import android.content.Context
import androidx.fragment.app.FragmentActivity
import com.fadlurahmanfdev.markauthenticator.callback.SigningAuthenticationCallback
import com.fadlurahmanfdev.markauthenticator.contracts.MarkAuthenticatorRSAPSSOperation
import com.fadlurahmanfdev.markauthenticator.exception.MarkAuthenticatorException
import com.fadlurahmanfdev.markauthenticator.internal.DefaultMarkAuthenticatorRSAPSSOperation

/**
 * Signs and verifies with RSA-PSS and SHA-256, using keys that stay in Android KeyStore and are protected by
 * biometric authentication.
 *
 * Use a separate alias from [MarkAuthenticatorRSAOAEP]: one key has one purpose.
 */
class MarkAuthenticatorRSAPSS internal constructor(
    private val operation: MarkAuthenticatorRSAPSSOperation,
) {
    companion object {
        /**
         * Creates a [MarkAuthenticatorRSAPSS].
         *
         * @param context Context used to show prompts.
         * @return A new [MarkAuthenticatorRSAPSS].
         */
        fun create(context: Context): MarkAuthenticatorRSAPSS =
            MarkAuthenticatorRSAPSS(DefaultMarkAuthenticatorRSAPSSOperation.create(context))
    }

    /**
     * Generates an RSA signing key. This takes seconds, so call it off the main thread.
     *
     * Before Android 11, only two combinations work: `0` seconds without the device credential, or a positive value
     * with it.
     *
     * @param keyStoreAlias Name to store the new key under. It must not be in use.
     * @param userAuthenticationValiditySeconds `0` asks the user to authenticate for every use. A positive value
     *   keeps the key usable for that many seconds after they authenticate.
     * @param allowDeviceCredential Also lets the screen lock PIN, pattern or password unlock the key.
     * @param invalidatedByBiometricEnrollment Invalidates the key when a new biometric is enrolled. Android ignores
     *   this when [allowDeviceCredential] is `true`.
     * @param strongBoxBacked Keeps the key in StrongBox (Android 9 or newer). Check
     *   [MarkAuthenticator.isSupportStrongBox] first.
     * @param unlockedDeviceRequired Lets the key work only while the device is unlocked (Android 9 or newer).
     * @param keySize Key size in bits: 2048, 3072 or 4096.
     * @param fallbackKeySize Size to use when the device cannot make [keySize] (StrongBox only makes 2048). `null`
     *   fails instead.
     * @param attestationChallenge Challenge from your server. When set, Android attests the key, and
     *   [MarkAuthenticatorKeyStoreManager.getCertificateChain] returns the proof. `null` skips attestation.
     * @return The public key, X.509 DER encoded.
     * @throws MarkAuthenticatorException `KEY_PAIR_ALREADY_EXIST` when the alias is taken (the existing key is
     *   kept), or `UNABLE_SECURE_AUTHENTICATE` when the key cannot be generated, for example when no biometric is
     *   enrolled or the device does not support the combination of options.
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
    ): ByteArray =
        operation.generateKey(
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
     * Signs [data] exactly as given, asking the user to authenticate when the key needs it. The signature is as long
     * as the key: 256 bytes for 2048 bits. At most 16 MiB can be signed at once.
     *
     * A `0` second key prompts on every call, bound to the key through `BiometricPrompt.CryptoObject`. A timed key
     * shows no prompt while the last authentication is still valid. Before Android 11 the device credential cannot
     * be offered for a `0` second key, and on Android 9 and 10 it cannot be offered for any key.
     *
     * Errors arrive on [callback] as `KEY_PAIR_MISSING`, `KEY_PERMANENTLY_INVALIDATED`, a `BiometricPrompt` error
     * code, or `UNABLE_SECURE_AUTHENTICATE`.
     *
     * @param activity Activity that hosts the biometric prompt.
     * @param keyStoreAlias Name of the key in Android KeyStore.
     * @param data Bytes to sign. Include what your server needs to check, such as a single-use challenge.
     * @param title Title of the prompt.
     * @param subTitle Subtitle of the prompt. `null` or blank shows none.
     * @param description Text that tells the user why they are asked to authenticate.
     * @param negativeText Label of the cancel button. Not shown when the prompt offers the device credential.
     * @param callback Receives the signature, a failed attempt, a cancellation or an error.
     * @param allowDeviceCredential Also lets the screen lock PIN, pattern or password unlock the key. The key must
     *   have been generated with the same option.
     * @param confirmationRequired Asks for a confirm tap after a passive biometric such as face. The system may
     *   ignore it.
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
     * Checks a signature with the public key, so no prompt is shown.
     *
     * @param keyStoreAlias Name of the key in Android KeyStore.
     * @param data The exact bytes that were signed.
     * @param signatureBytes Signature to check.
     * @return `true` when the signature matches [data], `false` when it does not.
     * @throws MarkAuthenticatorException `KEY_PAIR_MISSING` when there is no key under the alias.
     */
    fun verify(
        keyStoreAlias: String,
        data: ByteArray,
        signatureBytes: ByteArray,
    ): Boolean = operation.verify(keyStoreAlias, data, signatureBytes)

    /**
     * Checks whether Android has permanently invalidated the key. If it has, delete the key and generate a new one.
     * No prompt is shown.
     *
     * A `0` second, biometric only key generated with `invalidatedByBiometricEnrollment = true` is invalidated when
     * a biometric is enrolled or all are removed. Removing the screen lock also invalidates keys. Other keys never
     * report an enrollment change.
     *
     * @param keyStoreAlias Name of the key in Android KeyStore.
     * @return `true` when the key can no longer be used.
     * @throws MarkAuthenticatorException `KEY_PAIR_MISSING` when there is no key under the alias.
     */
    fun isBiometricChanged(keyStoreAlias: String): Boolean = operation.isBiometricChanged(keyStoreAlias)
}
