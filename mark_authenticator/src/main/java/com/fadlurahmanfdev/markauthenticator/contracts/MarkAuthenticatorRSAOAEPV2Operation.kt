package com.fadlurahmanfdev.markauthenticator.contracts

import androidx.fragment.app.FragmentActivity
import com.fadlurahmanfdev.markauthenticator.callback.DecryptAuthenticationCallback

/** Operation contract for [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorRSAOAEPV2]. */
interface MarkAuthenticatorRSAOAEPV2Operation {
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

    fun encrypt(keyStoreAlias: String, plainText: String): ByteArray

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

    fun getCertificateChain(keyStoreAlias: String): List<ByteArray>

    fun isBiometricChanged(keyStoreAlias: String): Boolean
}
