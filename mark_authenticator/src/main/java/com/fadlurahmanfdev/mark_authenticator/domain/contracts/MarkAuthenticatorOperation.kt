package com.fadlurahmanfdev.mark_authenticator.domain.contracts

import android.security.keystore.KeyGenParameterSpec
import androidx.fragment.app.FragmentActivity
import com.fadlurahmanfdev.mark_authenticator.api.callback.DecryptAuthenticationCallback
import com.fadlurahmanfdev.mark_authenticator.api.callback.EncryptAuthenticationCallback
import java.security.cert.Certificate
import javax.crypto.SecretKey

/**
 * Public contract exposed by Mark Authenticator.
 *
 * It groups capability checks, prompt-based authentication, and secure cryptography helpers
 * (encrypt, decrypt, and signing).
 */
interface MarkAuthenticatorOperation {
    /**
     * Generates a new secret key in Android KeyStore.
     *
     * @param keyStoreAlias key identifier inside Android KeyStore.
     * Developers should provide a stable value per use-case (for example `login_aes_key`).
     * You can use different aliases for different business domains.
     * @param invalidatedByBiometricEnrollment when `true`, enrollment changes (add/remove biometric)
     * invalidate the key. Use `true` for higher security; use `false` when you need the key to
     * survive enrollment updates.
     * @param strongBoxBacked when `true`, requests StrongBox-backed key storage.
     * You can pass `MarkAuthenticator.isSupportStrongBox()` when you want dynamic capability handling.
     * @param userAuthenticationRequired when `true`, key usage requires user authentication.
     * Keep it `true` for protected crypto operations.
     */
    fun generateSecretKey(
        keyStoreAlias: String,
        keySize : Int = 256,
        attestationChallenge: ByteArray?,
        invalidatedByBiometricEnrollment: Boolean = true,
        strongBoxBacked: Boolean,
        userAuthenticationRequired: Boolean = true,
        keyGenParameterSpecBuilder: KeyGenParameterSpec.Builder.() -> Unit = {},
    ): SecretKey

    fun getCertificate(keyStoreAlias: String): Certificate
    fun getCertificateChain(keyStoreAlias: String): Array<Certificate>

    fun getCertificateAlias(certificate: Certificate): String

    fun isKeyExist(keyStoreAlias: String): Boolean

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

    fun decrypt(
        activity: FragmentActivity,
        keyStoreAlias: String,
        encrypted: ByteArray,
        ivKey: ByteArray,
        title: String,
        subTitle: String?,
        description: String,
        negativeText: String,
        confirmationRequired: Boolean,
        callback: DecryptAuthenticationCallback,
    )
}
