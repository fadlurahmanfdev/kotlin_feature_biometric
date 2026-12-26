package com.fadlurahmanfdev.mark_authenticator.internal

import android.content.Context
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.fragment.app.FragmentActivity
import com.fadlurahmanfdev.crypto_vault.api.CryptoVaultCertificateManager
// import com.fadlurahmanfdev.crypto_vault.api.CryptoVaultKeyManager
// import com.fadlurahmanfdev.crypto_vault.api.aes.CryptoVaultAESAndroidKeyStore
// import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
// import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
// import com.fadlurahmanfdev.crypto_vault.model.AESKeyOptions
// import com.fadlurahmanfdev.crypto_vault.model.KeyProtection
import com.fadlurahmanfdev.mark_authenticator.callback.DecryptAuthenticationCallback
import com.fadlurahmanfdev.mark_authenticator.callback.EncryptAuthenticationCallback
import com.fadlurahmanfdev.mark_authenticator.contracts.MarkAuthenticatorAESOperation
import com.fadlurahmanfdev.mark_authenticator.exception.MarkAuthenticatorException
import com.fadlurahmanfdev.mark_authenticator.internal.constant.ErrorConstant
import com.fadlurahmanfdev.mark_authenticator.internal.constant.ErrorMessageConstant
import com.fadlurahmanfdev.mark_authenticator.internal.dependency.prompt.AndroidPromptDataSource
import com.fadlurahmanfdev.mark_authenticator.internal.dependency.prompt.PromptDataSource
import java.nio.charset.StandardCharsets

internal class DefaultMarkAuthenticatorAESOperation internal constructor(
    // private val cryptoVaultAES: CryptoVaultAESAndroidKeyStore,
    // private val cryptoVaultKeyManager: CryptoVaultKeyManager,
    private val cryptoVaultCertificateManager: CryptoVaultCertificateManager,
    private val promptDataSource: PromptDataSource,
) : MarkAuthenticatorAESOperation {
    companion object {
        fun create(context: Context): MarkAuthenticatorAESOperation {
            return DefaultMarkAuthenticatorAESOperation(
                // cryptoVaultAES = CryptoVaultAESAndroidKeyStore.create(),
                // cryptoVaultKeyManager = CryptoVaultKeyManager.create(),
                cryptoVaultCertificateManager = CryptoVaultCertificateManager.create(),
                promptDataSource = AndroidPromptDataSource(context),
            )
        }
    }

    override fun generateKey(
        keyStoreAlias: String,
        keySize: Int,
        strongBoxBacked: Boolean,
        userAuthenticationValiditySeconds: Int,
    ) {
        if (isKeyExist(keyStoreAlias)) {
            throw MarkAuthenticatorException(
                code = ErrorConstant.SECRET_KEY_ALREADY_EXIST,
                message = "${ErrorMessageConstant.SECRET_KEY_ALREADY_EXIST} keyStoreAlias=$keyStoreAlias",
            )
        }

        // try {
            // cryptoVaultAES.generateKey(
                // keyStoreAlias = keyStoreAlias,
                // options = AESKeyOptions(
                    // keySize = keySize,
                    // protection = KeyProtection(
                        // strongBoxBacked = strongBoxBacked,
                        // userAuthenticationValiditySeconds = userAuthenticationValiditySeconds,
                    // ),
                // ),
            // )
        // } catch (e: CryptoVaultException) {
            // throw MarkAuthenticatorException(
                // code = ErrorConstant.UNABLE_SECURE_AUTHENTICATE,
                // message = e.message,
                // cause = e,
            // )
        // }
        TODO("crypto_vault 4.0.0: api.encryption AES generateKey, AESKeyOptions has no keySize")
    }

    override fun isKeyExist(keyStoreAlias: String): Boolean =
        // cryptoVaultKeyManager.isKeyExist(keyStoreAlias = keyStoreAlias)
        TODO("crypto_vault 4.0.0: CryptoVaultKeyStoreManager.isKeyExist")

    override fun deleteKey(keyStoreAlias: String) {
        if (!isKeyExist(keyStoreAlias)) return

        // try {
            // cryptoVaultKeyManager.deleteKey(keyStoreAlias)
        // } catch (e: Throwable) {
            // throw MarkAuthenticatorException(
                // code = ErrorConstant.UNABLE_TO_DELETE_SECRET_KEY,
                // message = "Unable to delete secret key from Android KeyStore. keyStoreAlias=$keyStoreAlias",
                // cause = e,
            // )
        // }
        TODO("crypto_vault 4.0.0: CryptoVaultKeyStoreManager.deleteKey")
    }

    override fun isBiometricChanged(keyStoreAlias: String): Boolean {
        if (!isKeyExist(keyStoreAlias)) {
            throw MarkAuthenticatorException(
                code = ErrorConstant.SECRET_KEY_MISSING,
                message = "${ErrorMessageConstant.SECRET_KEY_MISSING} keyStoreAlias=$keyStoreAlias",
            )
        }
        // return try {
            // cryptoVaultAES.encrypt(keyStoreAlias, ByteArray(1))
            // false
        // } catch (e: CryptoVaultException) {
            // when (e.code) {
                // CryptoVaultErrorCode.KEY_PERMANENTLY_INVALIDATED -> true
                // // The key is intact, the user simply has not authenticated recently.
                // CryptoVaultErrorCode.USER_NOT_AUTHENTICATED -> false
                // else -> throw MarkAuthenticatorException(
                    // code = ErrorConstant.UNABLE_TO_DETECT_BIOMETRIC_CHANGE,
                    // message = e.message,
                    // cause = e,
                // )
            // }
        // }
        TODO("crypto_vault 4.0.0: probe key with api.encryption AES encrypt")
    }

    override fun encrypt(
        activity: FragmentActivity,
        keyStoreAlias: String,
        title: String,
        subTitle: String?,
        description: String,
        negativeText: String,
        confirmationRequired: Boolean,
        callback: EncryptAuthenticationCallback,
        text: String,
    ) {
        try {
            requireKey(keyStoreAlias)
            promptAuthenticate(
                activity = activity,
                title = title,
                subTitle = subTitle,
                description = description,
                negativeText = negativeText,
                confirmationRequired = confirmationRequired,
                callback = object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        super.onAuthenticationSucceeded(result)
                        try {
                            // val encrypted = cryptoVaultAES.encrypt(keyStoreAlias, text.toByteArray())
                            // callback.onSuccessAuthenticate(encrypted.encryptedBytes, encrypted.ivBytes)
                            TODO("crypto_vault 4.0.0: AES encrypt returns one payload (nonce|cipherText|tag)")
                        } catch (e: Throwable) {
                            callback.onErrorAuthenticate(
                                e.toMarkAuthenticatorException(ErrorConstant.SECRET_KEY_MISSING),
                            )
                        }
                    }

                    override fun onAuthenticationFailed() {
                        callback.onFailedAuthenticate()
                    }

                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                        dispatchAuthenticationError(errorCode, errString, callback)
                    }
                },
            )
        } catch (e: Throwable) {
            callback.onErrorAuthenticate(e.toMarkAuthenticatorException(ErrorConstant.SECRET_KEY_MISSING))
        }
    }

    override fun decrypt(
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
    ) {
        try {
            requireKey(keyStoreAlias)
            promptAuthenticate(
                activity = activity,
                title = title,
                subTitle = subTitle,
                description = description,
                negativeText = negativeText,
                confirmationRequired = confirmationRequired,
                callback = object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        super.onAuthenticationSucceeded(result)
                        try {
                            // val plain = cryptoVaultAES.decrypt(keyStoreAlias, encryptedBytes, ivKeyBytes)
                            // callback.onSuccessAuthenticate(String(plain, StandardCharsets.UTF_8))
                            TODO("crypto_vault 4.0.0: AES decrypt takes one payload")
                        } catch (e: Throwable) {
                            callback.onErrorAuthenticate(
                                e.toMarkAuthenticatorException(ErrorConstant.SECRET_KEY_MISSING),
                            )
                        }
                    }

                    override fun onAuthenticationFailed() {
                        callback.onFailedAuthenticate()
                    }

                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                        dispatchAuthenticationError(errorCode, errString, callback)
                    }
                },
            )
        } catch (e: Throwable) {
            callback.onErrorAuthenticate(e.toMarkAuthenticatorException(ErrorConstant.SECRET_KEY_MISSING))
        }
    }

    override fun getCertificate(keyStoreAlias: String): ByteArray =
        cryptoVaultCertificateManager.getCertificate(keyStoreAlias)

    override fun getCertificateChain(keyStoreAlias: String): List<ByteArray> =
        cryptoVaultCertificateManager.getCertificateChain(keyStoreAlias)

    override fun getCertificateAlias(certificate: ByteArray): String? =
        cryptoVaultCertificateManager.getCertificateAlias(certificate)

    private fun requireKey(keyStoreAlias: String) {
        if (!isKeyExist(keyStoreAlias)) {
            throw MarkAuthenticatorException(
                code = ErrorConstant.SECRET_KEY_MISSING,
                message = "${ErrorMessageConstant.SECRET_KEY_MISSING} keyStoreAlias=$keyStoreAlias",
            )
        }
    }

    private fun promptAuthenticate(
        activity: FragmentActivity,
        callback: BiometricPrompt.AuthenticationCallback,
        confirmationRequired: Boolean,
        description: String,
        negativeText: String,
        title: String,
        subTitle: String?,
    ) {
        promptDataSource.authenticateV2(
            activity = activity,
            authenticator = BiometricManager.Authenticators.BIOMETRIC_STRONG,
            callback = callback,
            confirmationRequired = confirmationRequired,
            cryptoObject = null,
            description = description,
            negativeText = negativeText,
            subTitle = subTitle,
            title = title,
        )
    }
}
