package com.fadlurahmanfdev.markauthenticator.contracts

import androidx.fragment.app.FragmentActivity
import com.fadlurahmanfdev.markauthenticator.callback.DecryptAuthenticationCallback

/** Operation contract for [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorRSAOAEP]. */
interface MarkAuthenticatorRSAOAEPOperation {
    /** Creates the key. */
    fun generateKey(
        keyStoreAlias: String,
        userAuthenticationValiditySeconds: Int,
        allowDeviceCredential: Boolean,
        invalidatedByBiometricEnrollment: Boolean,
        strongBoxBacked: Boolean,
        unlockedDeviceRequired: Boolean,
        keySize: Int,
        fallbackKeySize: Int?,
        attestationChallenge: ByteArray?,
    ): ByteArray

    /** Encrypts with the key. */
    fun encrypt(
        keyStoreAlias: String,
        plainText: String,
    ): ByteArray

    /** Decrypts with the key, prompting when needed. */
    fun decrypt(
        activity: FragmentActivity,
        keyStoreAlias: String,
        encryptedBytes: ByteArray,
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
