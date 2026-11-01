package com.fadlurahmanfdev.mark_authenticator.contracts

import android.security.keystore.KeyGenParameterSpec
import androidx.fragment.app.FragmentActivity
import com.fadlurahmanfdev.mark_authenticator.callback.SigningAuthenticationCallback
import com.fadlurahmanfdev.mark_authenticator.callback.VerifySigningAuthenticationCallback
import java.security.KeyPair
import java.security.cert.Certificate

/**
 * Operation contract for [com.fadlurahmanfdev.mark_authenticator.api.MarkAuthenticatorEC].
 *
 * Prefer the API class for app code. Method order: key lifecycle → crypto → certificates.
 */
interface MarkAuthenticatorECOperation {
    /** See [com.fadlurahmanfdev.mark_authenticator.api.MarkAuthenticatorEC.generateKey]. */
    fun generateKey(
        keyStoreAlias: String,
        attestationChallenge: ByteArray?,
        invalidatedByBiometricEnrollment: Boolean,
        strongBoxBacked: Boolean = false,
        userAuthenticationParametersTimeout: Int?,
        userAuthenticationParametersType: Int?,
        userAuthenticationRequired: Boolean,
        keyGenParameterSpecBuilder: KeyGenParameterSpec.Builder.() -> Unit = {},
    ): KeyPair

    /** See [com.fadlurahmanfdev.mark_authenticator.api.MarkAuthenticatorEC.isKeyExist]. */
    fun isKeyExist(keyStoreAlias: String): Boolean

    /** See [com.fadlurahmanfdev.mark_authenticator.api.MarkAuthenticatorEC.deleteKey]. */
    fun deleteKey(keyStoreAlias: String)

    /** See [com.fadlurahmanfdev.mark_authenticator.api.MarkAuthenticatorEC.isBiometricChanged]. */
    fun isBiometricChanged(keyStoreAlias: String): Boolean

    /** See [com.fadlurahmanfdev.mark_authenticator.api.MarkAuthenticatorEC.signing]. */
    fun signing(
        activity: FragmentActivity,
        keyStoreAlias: String,
        text: String,
        title: String,
        subTitle: String?,
        description: String,
        negativeText: String,
        confirmationRequired: Boolean,
        callback: SigningAuthenticationCallback,
    )

    /** See [com.fadlurahmanfdev.mark_authenticator.api.MarkAuthenticatorEC.verify]. */
    fun verify(
        activity: FragmentActivity,
        keyStoreAlias: String,
        text: String,
        signatureBytes: ByteArray,
        title: String,
        subTitle: String?,
        description: String,
        negativeText: String,
        confirmationRequired: Boolean,
        callback: VerifySigningAuthenticationCallback,
    )

    /** See [com.fadlurahmanfdev.mark_authenticator.api.MarkAuthenticatorEC.getCertificate]. */
    fun getCertificate(keyStoreAlias: String): Certificate

    /** See [com.fadlurahmanfdev.mark_authenticator.api.MarkAuthenticatorEC.getCertificateChain]. */
    fun getCertificateChain(keyStoreAlias: String): Array<Certificate>

    /** See [com.fadlurahmanfdev.mark_authenticator.api.MarkAuthenticatorEC.getCertificateAlias]. */
    fun getCertificateAlias(certificate: Certificate): String
}
