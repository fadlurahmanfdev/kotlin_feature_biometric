package com.fadlurahmanfdev.mark_authenticator.internal

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import androidx.biometric.BiometricPrompt
import androidx.fragment.app.FragmentActivity
import com.fadlurahmanfdev.crypto_vault.api.CryptoVaultCertificateManager
import com.fadlurahmanfdev.crypto_vault.api.CryptoVaultKeyManager
import com.fadlurahmanfdev.crypto_vault.api.ec.CryptoVaultECAndroidKeyStore
import com.fadlurahmanfdev.mark_authenticator.callback.MarkAuthenticationCallback
import com.fadlurahmanfdev.mark_authenticator.callback.SigningAuthenticationCallback
import com.fadlurahmanfdev.mark_authenticator.callback.VerifySigningAuthenticationCallback
import com.fadlurahmanfdev.mark_authenticator.internal.constant.ErrorConstant
import com.fadlurahmanfdev.mark_authenticator.internal.constant.ErrorMessageConstant
import com.fadlurahmanfdev.mark_authenticator.contracts.MarkAuthenticatorECOperation
import com.fadlurahmanfdev.mark_authenticator.exception.MarkAuthenticatorException
import com.fadlurahmanfdev.mark_authenticator.internal.dependency.crypto.ECSignatureDataSource
import com.fadlurahmanfdev.mark_authenticator.internal.dependency.crypto.SignatureDataSource
import com.fadlurahmanfdev.mark_authenticator.internal.dependency.prompt.AndroidPromptDataSource
import com.fadlurahmanfdev.mark_authenticator.internal.dependency.prompt.PromptDataSource
import java.security.KeyPair
import java.security.cert.Certificate
import androidx.biometric.BiometricManager as AndroidXBiometricManager

internal class DefaultMarkAuthenticatorECOperation(
    private val cryptoVaultKeyManager: CryptoVaultKeyManager,
    private val cryptoVaultECAndroidKeyStore: CryptoVaultECAndroidKeyStore,
    private val signatureDataSource: SignatureDataSource,
    private val cryptoVaultCertificateManager: CryptoVaultCertificateManager,
    private val promptDataSource: PromptDataSource,
) : MarkAuthenticatorECOperation {

    companion object {
        fun create(context: Context) : MarkAuthenticatorECOperation {
            return DefaultMarkAuthenticatorECOperation(
                cryptoVaultKeyManager = CryptoVaultKeyManager.create(),
                cryptoVaultECAndroidKeyStore = CryptoVaultECAndroidKeyStore.create(),
                signatureDataSource = ECSignatureDataSource(),
                cryptoVaultCertificateManager = CryptoVaultCertificateManager.create(),
                promptDataSource = AndroidPromptDataSource(context)
            )
        }
    }

    override fun generateKey(
        keyStoreAlias: String,
        attestationChallenge: ByteArray?,
        invalidatedByBiometricEnrollment: Boolean,
        strongBoxBacked: Boolean,
        userAuthenticationParametersTimeout: Int?,
        userAuthenticationParametersType: Int?,
        userAuthenticationRequired: Boolean,
        keyGenParameterSpecBuilder: KeyGenParameterSpec.Builder.() -> Unit,
    ): KeyPair {
        if (isKeyExist(keyStoreAlias)) {
            throw MarkAuthenticatorException(
                code = ErrorConstant.KEY_PAIR_ALREADY_EXIST,
                message = "${ErrorMessageConstant.KEY_PAIR_ALREADY_EXIST} alias=$keyStoreAlias",
            )
        }

        return cryptoVaultECAndroidKeyStore.generateKey(
            keyStoreAlias = keyStoreAlias,
            strongBoxBacked = strongBoxBacked,
            keyGenParameterSpecBuilder = {
                setAttestationChallenge(attestationChallenge)
                setInvalidatedByBiometricEnrollment(false)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    if (userAuthenticationParametersTimeout != null && userAuthenticationParametersType != null) {
                        setUserAuthenticationParameters(userAuthenticationParametersTimeout, userAuthenticationParametersType)
                    }
                }
                setUserAuthenticationRequired(userAuthenticationRequired)
            }
        )
    }

    override fun deleteKey(keyStoreAlias: String) {
        if (!cryptoVaultKeyManager.isKeyExist(keyStoreAlias)) return

        try {
            cryptoVaultKeyManager.deleteKey(keyStoreAlias)
        } catch (e: Throwable) {
            throw MarkAuthenticatorException(
                code = ErrorConstant.UNABLE_TO_DELETE_KEY_PAIR,
                message = "${ErrorMessageConstant.UNABLE_TO_DELETE_KEY_PAIR} alias=$keyStoreAlias",
                cause = e,
            )
        }
    }

    override fun isBiometricChanged(keyStoreAlias: String): Boolean {
        return try {
            val privateKey = cryptoVaultKeyManager.getKeyPair(keyStoreAlias).private
            val signatureInstance = signatureDataSource.generateSignature()
            signatureInstance.initSign(privateKey)
            false
        } catch (e: KeyPermanentlyInvalidatedException) {
            true
        } catch (e: Throwable) {
            throw MarkAuthenticatorException(
                code = ErrorConstant.UNABLE_TO_DETECT_BIOMETRIC_CHANGE,
                message = e.message,
                cause = e,
            )
        }
    }

    override fun isKeyExist(keyStoreAlias: String): Boolean = cryptoVaultKeyManager.isKeyExist(keyStoreAlias)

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
            val keyPair = cryptoVaultKeyManager.getKeyPair(keyStoreAlias)
            val signatureInstance = signatureDataSource.generateSignature()
            signatureInstance.initSign(keyPair.private)
            promptAuthenticate(
                activity = activity,
                authenticator = AndroidXBiometricManager.Authenticators.BIOMETRIC_STRONG,
                cryptoObject = BiometricPrompt.CryptoObject(signatureInstance),
                description = description,
                negativeText = negativeText,
                confirmationRequired = confirmationRequired,
                subTitle = subTitle,
                title = title,
                callback = object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        super.onAuthenticationSucceeded(result)

                        val cryptoObject = result.cryptoObject ?: throw MarkAuthenticatorException(
                            code = ErrorConstant.CRYPTO_OBJECT_MISSING,
                            message = ErrorMessageConstant.CRYPTO_OBJECT_MISSING,
                        )
                        val cryptoObjectSignature =
                            cryptoObject.signature ?: throw MarkAuthenticatorException(
                                code = ErrorConstant.CRYPTO_OBJECT_SIGNATURE_MISSING,
                                message = ErrorMessageConstant.CRYPTO_OBJECT_SIGNATURE_MISSING,
                            )

                        cryptoObjectSignature.update(text.toByteArray())
                        val signatureBytes = cryptoObjectSignature.sign()

                        callback.onSuccessAuthenticate(
                            cryptoObject,
                            signatureBytes,
                        )
                    }

                    override fun onAuthenticationFailed() {
                        callback.onFailedAuthenticate()
                    }

                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                        dispatchAuthenticationError(errorCode, errString, callback = callback)
                    }
                }
            )
        } catch (e: KeyPermanentlyInvalidatedException) {
            callback.onErrorAuthenticate(
                MarkAuthenticatorException(
                    code = ErrorConstant.KEY_PERMANENTLY_INVALIDATED,
                    message = e.message,
                    cause = e,
                ),
            )
        } catch (e: Throwable) {
            callback.onErrorAuthenticate(
                MarkAuthenticatorException(
                    code = ErrorConstant.UNABLE_SECURE_AUTHENTICATE,
                    message = e.message,
                    cause = e,
                ),
            )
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
            val keyPair = cryptoVaultKeyManager.getKeyPair(keyStoreAlias)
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
                            val signatureInstance = signatureDataSource.generateSignature()
                            signatureInstance.initVerify(keyPair.public)
                            signatureInstance.update(text.toByteArray())
                            val isVerify = signatureInstance.verify(signatureBytes)
                            callback.onSuccessAuthenticate(isVerify)
                        } catch (verifyError: Throwable) {
                            callback.onErrorAuthenticate(
                                MarkAuthenticatorException(
                                    code = ErrorConstant.UNABLE_SECURE_AUTHENTICATE,
                                    message = verifyError.message,
                                    cause = verifyError,
                                ),
                            )
                        }
                    }

                    override fun onAuthenticationFailed() {
                        callback.onFailedAuthenticate()
                    }

                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                        dispatchAuthenticationError(errorCode, errString, callback = callback)
                    }
                }
            )
        } catch (e: KeyPermanentlyInvalidatedException) {
            callback.onErrorAuthenticate(
                MarkAuthenticatorException(
                    code = ErrorConstant.KEY_PERMANENTLY_INVALIDATED,
                    message = e.message,
                    cause = e,
                ),
            )
        } catch (e: Throwable) {
            callback.onErrorAuthenticate(
                MarkAuthenticatorException(
                    code = ErrorConstant.UNABLE_SECURE_AUTHENTICATE,
                    message = e.message,
                    cause = e,
                ),
            )
        }
    }

    override fun getCertificate(keyStoreAlias: String): Certificate = cryptoVaultCertificateManager.getCertificate(keyStoreAlias)

    override fun getCertificateChain(keyStoreAlias: String): Array<Certificate> = cryptoVaultCertificateManager.getCertificateChain(keyStoreAlias)

    override fun getCertificateAlias(certificate: Certificate): String = cryptoVaultCertificateManager.getCertificateAlias(certificate)

    private fun dispatchAuthenticationError(
        errorCode: Int,
        errString: CharSequence,
        callback: MarkAuthenticationCallback,
    ) {
        if (errorCode == BiometricPrompt.ERROR_USER_CANCELED ||
            errorCode == BiometricPrompt.ERROR_NEGATIVE_BUTTON ||
            errorCode == BiometricPrompt.ERROR_CANCELED
        ) {
            callback.onCanceled()
            return
        }

        callback.onErrorAuthenticate(
            MarkAuthenticatorException(
                code = errorCode.toString(),
                message = errString.toString(),
            ),
        )
    }

    private fun promptAuthenticate(
        activity: FragmentActivity,
        authenticator: Int,
        callback: BiometricPrompt.AuthenticationCallback,
        confirmationRequired: Boolean = true,
        cryptoObject: BiometricPrompt.CryptoObject,
        description: String,
        negativeText: String,
        title: String,
        subTitle: String?,
    ) {
        promptDataSource.authenticateV2(
            activity = activity,
            authenticator = authenticator,
            title = title,
            subTitle = subTitle,
            description = description,
            negativeText = negativeText,
            confirmationRequired = confirmationRequired,
            cryptoObject = cryptoObject,
            callback = callback,
        )
    }
}
