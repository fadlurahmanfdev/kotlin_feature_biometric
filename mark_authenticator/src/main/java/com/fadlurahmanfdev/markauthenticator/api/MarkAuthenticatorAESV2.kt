package com.fadlurahmanfdev.markauthenticator.api

import android.content.Context
import androidx.fragment.app.FragmentActivity
import com.fadlurahmanfdev.markauthenticator.callback.DecryptAuthenticationCallback
import com.fadlurahmanfdev.markauthenticator.callback.EncryptV2AuthenticationCallback
import com.fadlurahmanfdev.markauthenticator.contracts.MarkAuthenticatorAESV2Operation
import com.fadlurahmanfdev.markauthenticator.exception.MarkAuthenticatorException
import com.fadlurahmanfdev.markauthenticator.internal.DefaultMarkAuthenticatorAESV2Operation

/**
 * AES-256-GCM keys in Android KeyStore, protected by biometric authentication.
 */
class MarkAuthenticatorAESV2 internal constructor(
    private val operation: MarkAuthenticatorAESV2Operation,
) {

    companion object {
        /** Creates a [MarkAuthenticatorAESV2] instance. */
        fun create(context: Context): MarkAuthenticatorAESV2 =
            MarkAuthenticatorAESV2(DefaultMarkAuthenticatorAESV2Operation.create(context))
    }

    /**
     * Generates an AES-256-GCM key under [keyStoreAlias]. The defaults make a key that needs a strong biometric
     * for every use and dies when a new biometric is enrolled.
     *
     * @param userAuthenticationValiditySeconds `0` means authenticate for every use (through
     *   `BiometricPrompt.CryptoObject`). A positive value keeps the key usable for that many seconds.
     * @param allowDeviceCredential whether the screen lock PIN, pattern or password can also unlock the key.
     * @param invalidatedByBiometricEnrollment whether enrolling a new biometric invalidates the key. Android
     *   ignores it when [allowDeviceCredential] is `true`.
     * @param strongBoxBacked requests StrongBox.
     * @param unlockedDeviceRequired makes the key usable only while the device is unlocked (Android 9 or newer).
     *
     * Before Android 11 only two combinations work: `0` seconds without device credential, or a positive value
     * with it.
     *
     * Throws [MarkAuthenticatorException] with `SECRET_KEY_ALREADY_EXIST` when the alias is taken (the existing
     * key is kept), or `UNABLE_SECURE_AUTHENTICATE` when the key cannot be generated, for example when no
     * biometric is enrolled or the combination is not supported.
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
     * Encrypts [plainText] (UTF-8) with the key under [keyStoreAlias], asking the user to authenticate when
     * the key needs it.
     *
     * A key with `userAuthenticationValiditySeconds = 0` shows the prompt every time, bound to the key through
     * `BiometricPrompt.CryptoObject`. A key with a positive value shows no prompt while the user's last
     * authentication is still valid, and a plain prompt otherwise.
     *
     * [allowDeviceCredential] also offers PIN, pattern or password, for keys generated that way; [negativeText]
     * is then not shown. Android does not support it before Android 11 for `0` second keys, or on Android 9 and
     * 10 for any key. [confirmationRequired] asks for a confirm tap after a passive biometric such as face; it
     * is a hint that the system may ignore.
     *
     * [aad] is authenticated but neither encrypted nor stored in the payload. It is passed on unchanged: the app
     * decides its content and must give [decrypt] the same bytes. Empty by default.
     *
     * The result arrives on [callback]. Its error code is `SECRET_KEY_MISSING` when there is no key,
     * `KEY_PERMANENTLY_INVALIDATED` when a new biometric killed it, a platform biometric error code, or
     * `UNABLE_SECURE_AUTHENTICATE`.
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
        callback: EncryptV2AuthenticationCallback,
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
     * Decrypts [encryptedBytes], the payload from [encrypt], with the key under [keyStoreAlias], prompting as
     * [encrypt] does. The plain text arrives on [callback] as a UTF-8 `String`.
     *
     * Error codes are those of [encrypt], plus `BAD_PADDING` when the payload was changed, is malformed, was made
     * with another key or [aad] differs from the one used to encrypt.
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
     * Returns `true` when Android permanently invalidated the key under [keyStoreAlias]: delete it and generate
     * a new one. There is no prompt.
     *
     * This happens when a new biometric is enrolled (or all are removed), for a `0` second, biometric only key
     * generated with `invalidatedByBiometricEnrollment = true`, and when the screen lock is removed. Other keys
     * do not report enrollment changes.
     *
     * Throws [MarkAuthenticatorException] with `SECRET_KEY_MISSING` when there is no key.
     */
    fun isBiometricChanged(keyStoreAlias: String): Boolean = operation.isBiometricChanged(keyStoreAlias)
}
