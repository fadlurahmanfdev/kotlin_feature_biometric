package com.fadlurahmanfdev.markauthenticator.api

import android.content.Context
import androidx.fragment.app.FragmentActivity
import com.fadlurahmanfdev.markauthenticator.callback.DecryptAuthenticationCallback
import com.fadlurahmanfdev.markauthenticator.callback.EncryptAuthenticationCallback
import com.fadlurahmanfdev.markauthenticator.config.AESDecryptRequest
import com.fadlurahmanfdev.markauthenticator.config.AESEncryptRequest
import com.fadlurahmanfdev.markauthenticator.config.AESKeyConfig
import com.fadlurahmanfdev.markauthenticator.config.PromptConfig
import com.fadlurahmanfdev.markauthenticator.contracts.MarkAuthenticatorAESOperation
import com.fadlurahmanfdev.markauthenticator.exception.MarkAuthenticatorException
import com.fadlurahmanfdev.markauthenticator.internal.DefaultMarkAuthenticatorAESOperation

/**
 * Encrypts and decrypts with AES-256-GCM keys that stay in Android KeyStore and are protected by biometric
 * authentication.
 *
 * Call [generateKey] once, then [encrypt] and [decrypt].
 */
class MarkAuthenticatorAES internal constructor(
    private val operation: MarkAuthenticatorAESOperation,
) {
    companion object {
        /**
         * Creates a [MarkAuthenticatorAES].
         *
         * @param context Context used to show prompts.
         * @return A new [MarkAuthenticatorAES].
         */
        fun create(context: Context): MarkAuthenticatorAES =
            MarkAuthenticatorAES(DefaultMarkAuthenticatorAESOperation.create(context))
    }

    /**
     * Generates an AES-256-GCM key. With the defaults, the user needs a strong biometric for every use, and
     * enrolling a new biometric invalidates the key.
     *
     * Before Android 11, only two combinations work: `0` seconds without the device credential, or a positive value
     * with it.
     *
     * @param keyStoreAlias Name to store the new key under. It must not be in use.
     * @param config How the key is protected. See [AESKeyConfig].
     * @throws MarkAuthenticatorException `SECRET_KEY_ALREADY_EXIST` when the alias is taken (the existing key is
     *   kept), or `UNABLE_SECURE_AUTHENTICATE` when the key cannot be generated, for example when no biometric is
     *   enrolled or the device does not support the combination of options.
     */
    fun generateKey(
        keyStoreAlias: String,
        config: AESKeyConfig = AESKeyConfig(),
    ) = operation.generateKey(keyStoreAlias, config)

    /**
     * Encrypts text, asking the user to authenticate when the key needs it.
     *
     * A `0` second key prompts on every call, bound to the key through `BiometricPrompt.CryptoObject`. A timed key
     * shows no prompt while the last authentication is still valid. Before Android 11 the device credential cannot
     * be offered for a `0` second key, and on Android 9 and 10 it cannot be offered for any key.
     *
     * Errors arrive on [callback] as `SECRET_KEY_MISSING`, `KEY_PERMANENTLY_INVALIDATED`, a `BiometricPrompt` error
     * code, or `UNABLE_SECURE_AUTHENTICATE`.
     *
     * @param activity Activity that hosts the biometric prompt.
     * @param request What to encrypt and with which key. See [AESEncryptRequest].
     * @param prompt What the prompt shows and accepts.
     * @param callback Receives the encrypted payload, a failed attempt, a cancellation or an error.
     */
    fun encrypt(
        activity: FragmentActivity,
        request: AESEncryptRequest,
        prompt: PromptConfig,
        callback: EncryptAuthenticationCallback,
    ) = operation.encrypt(activity, request, prompt, callback)

    /**
     * Decrypts a payload made by [encrypt], prompting the same way [encrypt] does.
     *
     * Errors are those of [encrypt], plus `BAD_PADDING` when the payload was changed or is malformed, was made with
     * another key, or [AESDecryptRequest.aad] differs.
     *
     * @param activity Activity that hosts the biometric prompt.
     * @param request What to decrypt and with which key. See [AESDecryptRequest].
     * @param prompt What the prompt shows and accepts.
     * @param callback Receives the plain text, a failed attempt, a cancellation or an error.
     */
    fun decrypt(
        activity: FragmentActivity,
        request: AESDecryptRequest,
        prompt: PromptConfig,
        callback: DecryptAuthenticationCallback,
    ) = operation.decrypt(activity, request, prompt, callback)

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
     * @throws MarkAuthenticatorException `SECRET_KEY_MISSING` when there is no key under the alias.
     */
    fun isBiometricChanged(keyStoreAlias: String): Boolean = operation.isBiometricChanged(keyStoreAlias)
}
