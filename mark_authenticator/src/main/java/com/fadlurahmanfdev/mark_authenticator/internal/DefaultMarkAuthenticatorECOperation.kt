package com.fadlurahmanfdev.mark_authenticator.internal

import android.content.Context
import androidx.biometric.BiometricManager as AndroidXBiometricManager
import androidx.biometric.BiometricPrompt
import androidx.fragment.app.FragmentActivity
import com.fadlurahmanfdev.crypto_vault.api.CryptoVaultCertificateManager
// import com.fadlurahmanfdev.crypto_vault.api.CryptoVaultKeyManager
// import com.fadlurahmanfdev.crypto_vault.api.ec.CryptoVaultECAndroidKeyStore
// import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
// import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
// import com.fadlurahmanfdev.crypto_vault.model.KeyProtection
import com.fadlurahmanfdev.mark_authenticator.callback.SigningAuthenticationCallback
import com.fadlurahmanfdev.mark_authenticator.callback.VerifySigningAuthenticationCallback
import com.fadlurahmanfdev.mark_authenticator.contracts.MarkAuthenticatorECOperation
import com.fadlurahmanfdev.mark_authenticator.exception.MarkAuthenticatorException
import com.fadlurahmanfdev.mark_authenticator.internal.constant.ErrorConstant
import com.fadlurahmanfdev.mark_authenticator.internal.constant.ErrorMessageConstant
import com.fadlurahmanfdev.mark_authenticator.internal.dependency.prompt.AndroidPromptDataSource
import com.fadlurahmanfdev.mark_authenticator.internal.dependency.prompt.PromptDataSource

internal class DefaultMarkAuthenticatorECOperation(
    // private val cryptoVaultKeyManager: CryptoVaultKeyManager,
    // private val cryptoVaultEC: CryptoVaultECAndroidKeyStore,
    private val cryptoVaultCertificateManager: CryptoVaultCertificateManager,
    private val promptDataSource: PromptDataSource,
) : MarkAuthenticatorECOperation {

    companion object {
        fun create(context: Context): MarkAuthenticatorECOperation {
            return DefaultMarkAuthenticatorECOperation(
                // cryptoVaultKeyManager = CryptoVaultKeyManager.create(),
                // cryptoVaultEC = CryptoVaultECAndroidKeyStore.create(),
                cryptoVaultCertificateManager = CryptoVaultCertificateManager.create(),
                promptDataSource = AndroidPromptDataSource(context),
            )
        }
    }

    override fun generateKey(
        keyStoreAlias: String,
        strongBoxBacked: Boolean,
        userAuthenticationValiditySeconds: Int,
    ): ByteArray {
        if (isKeyExist(keyStoreAlias)) {
            throw MarkAuthenticatorException(
                code = ErrorConstant.KEY_PAIR_ALREADY_EXIST,
                message = "${ErrorMessageConstant.KEY_PAIR_ALREADY_EXIST} alias=$keyStoreAlias",
            )
        }

        // return try {
            // cryptoVaultEC.generateKey(
                // keyStoreAlias = keyStoreAlias,
                // protection = KeyProtection(
                    // strongBoxBacked = strongBoxBacked,
                    // userAuthenticationValiditySeconds = userAuthenticationValiditySeconds,
                // ),
            // )
        // } catch (e: CryptoVaultException) {
            // throw MarkAuthenticatorException(
                // code = ErrorConstant.UNABLE_SECURE_AUTHENTICATE,
                // message = e.message,
                // cause = e,
            // )
        // }
        TODO("crypto_vault 4.0.0: CryptoVaultECDSAAndroidKeyStore.generateKey with ECKeyOptions")
    }

    override fun deleteKey(keyStoreAlias: String) {
        // if (!cryptoVaultKeyManager.isKeyExist(keyStoreAlias)) return

        // try {
            // cryptoVaultKeyManager.deleteKey(keyStoreAlias)
        // } catch (e: Throwable) {
            // throw MarkAuthenticatorException(
                // code = ErrorConstant.UNABLE_TO_DELETE_KEY_PAIR,
                // message = "${ErrorMessageConstant.UNABLE_TO_DELETE_KEY_PAIR} alias=$keyStoreAlias",
                // cause = e,
            // )
        // }
        TODO("crypto_vault 4.0.0: CryptoVaultKeyStoreManager.deleteKey")
    }

    override fun isBiometricChanged(keyStoreAlias: String): Boolean {
        // return try {
            // cryptoVaultEC.sign(keyStoreAlias, ByteArray(1))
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
        TODO("crypto_vault 4.0.0: probe key with CryptoVaultECDSAAndroidKeyStore.sign")
    }

    override fun isKeyExist(keyStoreAlias: String): Boolean =
        // cryptoVaultKeyManager.isKeyExist(keyStoreAlias)
        TODO("crypto_vault 4.0.0: CryptoVaultKeyStoreManager.isKeyExist")

    override fun signing(
        activity: FragmentActivity,
        keyStoreAlias: String,
        text: String,
        title: String,
        subTitle: String?,
        description: String,
        negativeText: String,
        confirmationRequired: Boolean,
        callback: SigningAuthenticationCallback,
    ) {
        try {
            requireKey(keyStoreAlias)
            promptDataSource.authenticateV2(
                activity = activity,
                authenticator = AndroidXBiometricManager.Authenticators.BIOMETRIC_STRONG,
                cryptoObject = null,
                description = description,
                negativeText = negativeText,
                confirmationRequired = confirmationRequired,
                subTitle = subTitle,
                title = title,
                callback = object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        super.onAuthenticationSucceeded(result)
                        try {
                            // callback.onSuccessAuthenticate(
                                // cryptoVaultEC.sign(keyStoreAlias, text.toByteArray()),
                            // )
                            TODO("crypto_vault 4.0.0: ECDSA sign returns raw 64-byte r|s, not DER")
                        } catch (e: Throwable) {
                            callback.onErrorAuthenticate(
                                e.toMarkAuthenticatorException(ErrorConstant.KEY_PAIR_MISSING),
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
            callback.onErrorAuthenticate(e.toMarkAuthenticatorException(ErrorConstant.KEY_PAIR_MISSING))
        }
    }

    override fun verify(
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
    ) {
        try {
            requireKey(keyStoreAlias)
            promptDataSource.authenticateV2(
                activity = activity,
                authenticator = AndroidXBiometricManager.Authenticators.BIOMETRIC_STRONG,
                cryptoObject = null,
                description = description,
                negativeText = negativeText,
                confirmationRequired = confirmationRequired,
                subTitle = subTitle,
                title = title,
                callback = object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        super.onAuthenticationSucceeded(result)
                        try {
                            // callback.onSuccessAuthenticate(
                                // cryptoVaultEC.verify(keyStoreAlias, text.toByteArray(), signatureBytes),
                            // )
                            TODO("crypto_vault 4.0.0: ECDSA verify expects raw 64-byte r|s")
                        } catch (e: Throwable) {
                            callback.onErrorAuthenticate(
                                e.toMarkAuthenticatorException(ErrorConstant.KEY_PAIR_MISSING),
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
            callback.onErrorAuthenticate(e.toMarkAuthenticatorException(ErrorConstant.KEY_PAIR_MISSING))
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
                code = ErrorConstant.KEY_PAIR_MISSING,
                message = "${ErrorMessageConstant.KEY_PAIR_MISSING} alias=$keyStoreAlias",
            )
        }
    }
}
