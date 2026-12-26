package com.fadlurahmanfdev.markauthenticator.contracts

import androidx.fragment.app.FragmentActivity
import com.fadlurahmanfdev.markauthenticator.callback.SigningAuthenticationCallback

/** Operation contract for [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorECDSAV2]. */
interface MarkAuthenticatorECDSAV2Operation {
    fun generateKey(
        keyStoreAlias: String,
        userAuthenticationValiditySeconds: Int,
        allowDeviceCredential: Boolean,
        invalidatedByBiometricEnrollment: Boolean,
        strongBoxBacked: Boolean,
        unlockedDeviceRequired: Boolean,
        attestationChallenge: ByteArray?,
    ): ByteArray

    fun sign(
        activity: FragmentActivity,
        keyStoreAlias: String,
        data: ByteArray,
        title: String,
        subTitle: String?,
        description: String,
        negativeText: String,
        callback: SigningAuthenticationCallback,
        allowDeviceCredential: Boolean,
        confirmationRequired: Boolean,
    )

    fun verify(keyStoreAlias: String, data: ByteArray, signatureBytes: ByteArray): Boolean

    fun getCertificateChain(keyStoreAlias: String): List<ByteArray>

    fun isBiometricChanged(keyStoreAlias: String): Boolean
}
