package com.fadlurahmanfdev.mark_authenticator.contracts

import android.security.keystore.KeyGenParameterSpec
import androidx.fragment.app.FragmentActivity
import com.fadlurahmanfdev.mark_authenticator.callback.DecryptAuthenticationCallback
import com.fadlurahmanfdev.mark_authenticator.callback.EncryptAuthenticationCallback
import java.security.cert.Certificate
import javax.crypto.SecretKey

/**
 * Public contract exposed by Mark Authenticator.
 *
 * It groups capability checks, prompt-based authentication, and secure cryptography helpers
 * (encrypt, decrypt, and signing).
 */
interface MarkAuthenticatorAESOperation {
    /**
     * Generates a new Android KeyStore secret key for [alias].
     *
     * @param alias key identifier in Android KeyStore, for example `login_aes_key`.
     * @param invalidatedByBiometricEnrollment if `true`, biometric enrollment changes invalidate key.
     * @param isStrongBoxBacked when `true`, requests StrongBox-backed key storage.
     * @param userAuthenticationRequired when `true`, key usage requires user authentication.
     */
    fun generateKey(
        keyStoreAlias: String,
        keySize : Int = 256,
        attestationChallenge: ByteArray? = null,
        invalidatedByBiometricEnrollment: Boolean = true,
        strongBoxBacked: Boolean,
        userAuthenticationRequired: Boolean = true,
        keyGenParameterSpecBuilder: KeyGenParameterSpec.Builder.() -> Unit = {},
    ): SecretKey

    /**
     * Returns `true` if secret key already exists for [alias].
     */
    fun isKeyExist(keyStoreAlias: String): Boolean

    /**
     * Deletes key stored under [alias]. This is a no-op when key does not exist.
     *
     * Use this for encryption/decryption key aliases.
     */
    fun deleteKey(keyStoreAlias: String)

    /**
     * Detects whether enrollment changes invalidated an AES secret key.
     *
     * @param alias alias previously used in [generateKey].
     */
    fun isBiometricChanged(keyStoreAlias: String): Boolean

    /**
     * Authenticates using strong biometric and prepares cipher for encryption.
     *
     * This overload manages key and cipher internally.
     */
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

    /**
     * Authenticates using strong biometric and prepares cipher for decryption.
     *
     * This overload manages key and cipher internally.
     */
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

    /**
     * Returns whether the current device supports StrongBox.
     *
     * You can use this result for your own hardware capability telemetry.
     */
    fun isSupportStrongBox(): Boolean

    fun getCertificate(keyStoreAlias: String): Certificate
    fun getCertificateChain(keyStoreAlias: String): Array<Certificate>

    fun getCertificateAlias(certificate: Certificate): String
}
