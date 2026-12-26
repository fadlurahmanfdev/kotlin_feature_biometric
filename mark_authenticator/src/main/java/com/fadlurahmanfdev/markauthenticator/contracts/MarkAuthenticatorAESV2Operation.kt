package com.fadlurahmanfdev.markauthenticator.contracts

import androidx.fragment.app.FragmentActivity
import com.fadlurahmanfdev.markauthenticator.callback.DecryptAuthenticationCallback
import com.fadlurahmanfdev.markauthenticator.callback.EncryptV2AuthenticationCallback

/**
 * Operation contract for [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorAESV2].
 */
interface MarkAuthenticatorAESV2Operation {
    /** See [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorAESV2.generateKey]. */
    fun generateKey(
        keyStoreAlias: String,
        userAuthenticationValiditySeconds: Int,
        allowDeviceCredential: Boolean,
        invalidatedByBiometricEnrollment: Boolean,
        strongBoxBacked: Boolean,
        unlockedDeviceRequired: Boolean,
    )

    /** See [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorAESV2.encrypt]. */
    fun encrypt(
        activity: FragmentActivity,
        keyStoreAlias: String,
        plainText: String,
        aad: ByteArray,
        title: String,
        subTitle: String?,
        description: String,
        negativeText: String,
        callback: EncryptV2AuthenticationCallback,
        allowDeviceCredential: Boolean,
        confirmationRequired: Boolean,
    )

    /** See [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorAESV2.decrypt]. */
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

    fun isBiometricChanged(keyStoreAlias: String): Boolean
}
