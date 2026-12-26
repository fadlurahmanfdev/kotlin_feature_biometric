package com.fadlurahmanfdev.markauthenticator.contracts

import android.content.Context
import androidx.fragment.app.FragmentActivity
import com.fadlurahmanfdev.markauthenticator.callback.DecryptAuthenticationCallback
import com.fadlurahmanfdev.markauthenticator.callback.EncryptAuthenticationCallback

/**
 * Operation contract for [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorAES].
 *
 * Prefer the API class for app code. Method order: key lifecycle → crypto → certificates → hardware.
 */
interface MarkAuthenticatorAESOperation {
    /** See [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorAES.generateKey]. */
    fun generateKey(
        keyStoreAlias: String,
        keySize: Int = 256,
        strongBoxBacked: Boolean = false,
        userAuthenticationValiditySeconds: Int = 30,
    )

    /** See [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorAES.isKeyExist]. */
    fun isKeyExist(keyStoreAlias: String): Boolean

    /** See [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorAES.deleteKey]. */
    fun deleteKey(keyStoreAlias: String)

    /** See [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorAES.isBiometricChanged]. */
    fun isBiometricChanged(keyStoreAlias: String): Boolean

    /** See [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorAES.encrypt]. */
    fun encrypt(
        activity: FragmentActivity,
        keyStoreAlias: String,
        title: String,
        subTitle: String?,
        description: String,
        negativeText: String,
        confirmationRequired: Boolean,
        callback: EncryptAuthenticationCallback,
        text: String,
    )

    /** See [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorAES.decrypt]. */
    fun decrypt(
        activity: FragmentActivity,
        keyStoreAlias: String,
        encryptedBytes: ByteArray,
        ivKeyBytes: ByteArray,
        title: String,
        subTitle: String?,
        description: String,
        negativeText: String,
        confirmationRequired: Boolean,
        callback: DecryptAuthenticationCallback,
    )

    /** See [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorAES.getCertificate]. */
    fun getCertificate(keyStoreAlias: String): ByteArray

    /** See [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorAES.getCertificateChain]. */
    fun getCertificateChain(keyStoreAlias: String): List<ByteArray>

    /** See [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorAES.getCertificateAlias]. */
    fun getCertificateAlias(certificate: ByteArray): String?
}
