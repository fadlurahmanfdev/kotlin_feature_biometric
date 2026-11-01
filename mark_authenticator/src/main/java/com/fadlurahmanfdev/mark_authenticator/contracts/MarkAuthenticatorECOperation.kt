package com.fadlurahmanfdev.mark_authenticator.contracts

import android.security.keystore.KeyGenParameterSpec
import androidx.fragment.app.FragmentActivity
import com.fadlurahmanfdev.mark_authenticator.callback.SigningAuthenticationCallback
import com.fadlurahmanfdev.mark_authenticator.callback.VerifySigningAuthenticationCallback
import java.security.KeyPair
import java.security.cert.Certificate

/**
 * Public contract exposed by Mark Authenticator.
 *
 * It groups capability checks, prompt-based authentication, and secure cryptography helpers
 * (encrypt, decrypt, and signing).
 */
interface MarkAuthenticatorECOperation {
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

    /**
     * Deletes a signing key pair from Android KeyStore.
     *
     * This is a no-op when the key pair does not exist.
     *
     * @param keyStoreAlias key-pair identifier previously used in [generateKey].
     * Use this when clearing signing key material.
     */
    fun deleteKey(keyStoreAlias: String)
    

    /**
     * Detects whether biometric enrollment changes invalidated a signing key pair.
     *
     * Use this for EC signing key-pair aliases created by [generateKey].
     *
     * @param keyStoreAlias key-pair alias.
     * @return `true` when the private key is permanently invalid due to enrollment changes.
     */
    fun isBiometricChanged(keyStoreAlias: String): Boolean

    /**
     * Returns `true` when a key pair already exists for [keyStoreAlias].
     */
    fun isKeyExist(keyStoreAlias: String): Boolean

    /**
     * Performs strong-biometric authentication and signs [text] using an EC private key.
     *
     * @param activity [FragmentActivity] used to host [androidx.biometric.BiometricPrompt].
     * @param alias key-pair alias in Android KeyStore.
     * Developers should generate the pair first via `MarkAuthenticator.generateKeyPair`.
     * @param text plain text to be signed. Any UTF-8 text is supported.
     * @param title primary prompt title.
     * @param subTitle optional secondary prompt text.
     * @param description prompt explanation shown to user.
     * @param negativeText negative button label.
     * @param confirmationRequired platform extra confirmation behavior.
     * @param callback callback that receives the Base64-encoded signature.
     */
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

    fun getCertificate(keyStoreAlias: String): Certificate
    fun getCertificateChain(keyStoreAlias: String): Array<Certificate>

    fun getCertificateAlias(certificate: Certificate): String
}
