package com.fadlurahmanfdev.markauthenticator.api

import android.content.Context
import androidx.fragment.app.FragmentActivity
import com.fadlurahmanfdev.markauthenticator.callback.DecryptAuthenticationCallback
import com.fadlurahmanfdev.markauthenticator.callback.EncryptAuthenticationCallback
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
     * @param userAuthenticationValiditySeconds `0` asks the user to authenticate for every use. A positive value
     *   keeps the key usable for that many seconds after they authenticate.
     * @param allowDeviceCredential Also lets the screen lock PIN, pattern or password unlock the key.
     * @param invalidatedByBiometricEnrollment Invalidates the key when a new biometric is enrolled. Android ignores
     *   this when [allowDeviceCredential] is `true`.
     * @param strongBoxBacked Keeps the key in StrongBox (Android 9 or newer). Check
     *   [MarkAuthenticator.isSupportStrongBox] first.
     * @param unlockedDeviceRequired Lets the key work only while the device is unlocked (Android 9 or newer).
     * @throws MarkAuthenticatorException `SECRET_KEY_ALREADY_EXIST` when the alias is taken (the existing key is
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
    ) = operation.generateKey(
        keyStoreAlias = keyStoreAlias,
        userAuthenticationValiditySeconds = userAuthenticationValiditySeconds,
        allowDeviceCredential = allowDeviceCredential,
        invalidatedByBiometricEnrollment = invalidatedByBiometricEnrollment,
        strongBoxBacked = strongBoxBacked,
        unlockedDeviceRequired = unlockedDeviceRequired,
    )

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
     * @param keyStoreAlias Name of the key in Android KeyStore.
     * @param plainText Text to encrypt, encoded as UTF-8.
     * @param aad Extra data that is authenticated but not encrypted or stored. [decrypt] needs the same bytes. Your
     *   app decides what goes in it. Empty by default.
     * @param title Title of the prompt.
     * @param subTitle Subtitle of the prompt. `null` or blank shows none.
     * @param description Text that tells the user why they are asked to authenticate.
     * @param negativeText Label of the cancel button. Not shown when the prompt offers the device credential.
     * @param callback Receives the encrypted payload, a failed attempt, a cancellation or an error.
     * @param allowDeviceCredential Also lets the screen lock PIN, pattern or password unlock the key. The key must
     *   have been generated with the same option.
     * @param confirmationRequired Asks for a confirm tap after a passive biometric such as face. The system may
     *   ignore it.
     */
    fun encrypt(
        activity: FragmentActivity,
        keyStoreAlias: String,
        plainText: String,
        aad: ByteArray = ByteArray(0),
        title: String,
        subTitle: String?,
        description: String,
        negativeText: String,
        callback: EncryptAuthenticationCallback,
        allowDeviceCredential: Boolean = false,
        confirmationRequired: Boolean = true,
    ) = operation.encrypt(
        activity = activity,
        keyStoreAlias = keyStoreAlias,
        plainText = plainText,
        aad = aad,
        title = title,
        subTitle = subTitle,
        description = description,
        negativeText = negativeText,
        callback = callback,
        allowDeviceCredential = allowDeviceCredential,
        confirmationRequired = confirmationRequired,
    )

    /**
     * Decrypts a payload made by [encrypt], prompting the same way [encrypt] does.
     *
     * Errors are those of [encrypt], plus `BAD_PADDING` when the payload was changed or is malformed, was made with
     * another key, or [aad] differs.
     *
     * @param activity Activity that hosts the biometric prompt.
     * @param keyStoreAlias Name of the key in Android KeyStore.
     * @param encryptedBytes Payload returned by [encrypt].
     * @param aad The same bytes that were given to [encrypt]. Empty by default.
     * @param title Title of the prompt.
     * @param subTitle Subtitle of the prompt. `null` or blank shows none.
     * @param description Text that tells the user why they are asked to authenticate.
     * @param negativeText Label of the cancel button. Not shown when the prompt offers the device credential.
     * @param callback Receives the plain text, a failed attempt, a cancellation or an error.
     * @param allowDeviceCredential Also lets the screen lock PIN, pattern or password unlock the key. The key must
     *   have been generated with the same option.
     * @param confirmationRequired Asks for a confirm tap after a passive biometric such as face. The system may
     *   ignore it.
     */
    fun decrypt(
        activity: FragmentActivity,
        keyStoreAlias: String,
        encryptedBytes: ByteArray,
        aad: ByteArray = ByteArray(0),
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
        aad = aad,
        title = title,
        subTitle = subTitle,
        description = description,
        negativeText = negativeText,
        callback = callback,
        allowDeviceCredential = allowDeviceCredential,
        confirmationRequired = confirmationRequired,
    )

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
