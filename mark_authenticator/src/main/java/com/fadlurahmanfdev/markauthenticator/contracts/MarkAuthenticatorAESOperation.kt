package com.fadlurahmanfdev.markauthenticator.contracts

import androidx.fragment.app.FragmentActivity
import com.fadlurahmanfdev.markauthenticator.callback.DecryptAuthenticationCallback
import com.fadlurahmanfdev.markauthenticator.callback.EncryptAuthenticationCallback

/**
 * Operation contract for [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorAES].
 */
interface MarkAuthenticatorAESOperation {
    /** See [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorAES.generateKey]. */
    fun generateKey(
        keyStoreAlias: String,
        userAuthenticationValiditySeconds: Int,
        allowDeviceCredential: Boolean,
        invalidatedByBiometricEnrollment: Boolean,
        strongBoxBacked: Boolean,
        unlockedDeviceRequired: Boolean,
    )

    /** See [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorAES.encrypt]. */
    fun encrypt(
        activity: FragmentActivity,
        keyStoreAlias: String,
        plainText: String,
        aad: ByteArray,
        title: String,
        subTitle: String?,
        description: String,
        negativeText: String,
        callback: EncryptAuthenticationCallback,
        allowDeviceCredential: Boolean,
        confirmationRequired: Boolean,
    )

    /** See [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorAES.decrypt]. */
    fun decrypt(
        activity: FragmentActivity,
        keyStoreAlias: String,
        encryptedBytes: ByteArray,
        aad: ByteArray,
        title: String,
        subTitle: String?,
        description: String,
        negativeText: String,
        callback: DecryptAuthenticationCallback,
        allowDeviceCredential: Boolean,
        confirmationRequired: Boolean,
    )

    /** Tells whether Android invalidated the key. */
    fun isBiometricChanged(keyStoreAlias: String): Boolean
}
