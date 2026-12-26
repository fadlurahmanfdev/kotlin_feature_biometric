package com.fadlurahmanfdev.markauthenticator.contracts

import androidx.fragment.app.FragmentActivity
import com.fadlurahmanfdev.markauthenticator.callback.SigningAuthenticationCallback

/** Operation contract for [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorRSAPSS]. */
interface MarkAuthenticatorRSAPSSOperation {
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

    /** Signs with the key, prompting when needed. */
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

    /** Checks a signature. No prompt. */
    fun verify(
        keyStoreAlias: String,
        data: ByteArray,
        signatureBytes: ByteArray,
    ): Boolean

    /** Tells whether Android invalidated the key. */
    fun isBiometricChanged(keyStoreAlias: String): Boolean
}
