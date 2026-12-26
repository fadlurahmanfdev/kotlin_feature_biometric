package com.fadlurahmanfdev.markauthenticator.api

import android.content.Context
import androidx.fragment.app.FragmentActivity
import com.fadlurahmanfdev.markauthenticator.callback.SigningAuthenticationCallback
import com.fadlurahmanfdev.markauthenticator.config.ECDSAKeyConfig
import com.fadlurahmanfdev.markauthenticator.config.PromptConfig
import com.fadlurahmanfdev.markauthenticator.contracts.MarkAuthenticatorECDSAOperation
import com.fadlurahmanfdev.markauthenticator.exception.MarkAuthenticatorException
import com.fadlurahmanfdev.markauthenticator.internal.DefaultMarkAuthenticatorECDSAOperation

/**
 * Signs and verifies with ECDSA P-256 and SHA-256, using keys that stay in Android KeyStore and are protected by
 * biometric authentication.
 *
 * Call [generateKey] once and register the public key with your server, then use [sign]. [verify] checks a signature
 * on the device.
 */
class MarkAuthenticatorECDSA internal constructor(
    private val operation: MarkAuthenticatorECDSAOperation,
) {
    companion object {
        /**
         * Creates a [MarkAuthenticatorECDSA].
         *
         * @param context Context used to show prompts.
         * @return A new [MarkAuthenticatorECDSA].
         */
        fun create(context: Context): MarkAuthenticatorECDSA =
            MarkAuthenticatorECDSA(DefaultMarkAuthenticatorECDSAOperation.create(context))
    }

    /**
     * Generates a P-256 signing key.
     *
     * Before Android 11, only two combinations work: `0` seconds without the device credential, or a positive value
     * with it.
     *
     * @param keyStoreAlias Name to store the new key under. It must not be in use.
     * @param config How the key is protected. See [ECDSAKeyConfig].
     * @param attestationChallenge Challenge from your server. When set, Android attests the key, and
     *   [MarkAuthenticatorKeyStoreManager.getCertificateChain] returns the proof. `null` skips attestation.
     * @return The public key, X.509 DER encoded.
     * @throws MarkAuthenticatorException `KEY_PAIR_ALREADY_EXIST` when the alias is taken (the existing key is
     *   kept), or `UNABLE_SECURE_AUTHENTICATE` when the key cannot be generated, for example when no biometric is
     *   enrolled or the device does not support the combination of options.
     */
    fun generateKey(
        keyStoreAlias: String,
        config: ECDSAKeyConfig = ECDSAKeyConfig(),
        attestationChallenge: ByteArray? = null,
    ): ByteArray = operation.generateKey(keyStoreAlias, config, attestationChallenge)

    /**
     * Signs [data] exactly as given, asking the user to authenticate when the key needs it. The signature is 64 raw
     * bytes (`r | s`). A verifier that expects DER needs to convert it. At most 16 MiB can be signed at once.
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
     * @param prompt What the prompt shows and accepts.
     * @param callback Receives the signature, a failed attempt, a cancellation or an error.
     */
    fun sign(
        activity: FragmentActivity,
        keyStoreAlias: String,
        data: ByteArray,
        prompt: PromptConfig,
        callback: SigningAuthenticationCallback,
    ) = operation.sign(activity, keyStoreAlias, data, prompt, callback)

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
