package com.fadlurahmanfdev.mark_authenticator.internal

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import com.fadlurahmanfdev.crypto_vault.api.CryptoVaultCertificateManager
import com.fadlurahmanfdev.crypto_vault.api.CryptoVaultKeyManager
import com.fadlurahmanfdev.crypto_vault.api.aes.CryptoVaultAESAndroidKeyStore
import com.fadlurahmanfdev.mark_authenticator.callback.DecryptAuthenticationCallback
import com.fadlurahmanfdev.mark_authenticator.callback.EncryptAuthenticationCallback
import com.fadlurahmanfdev.mark_authenticator.internal.constant.ErrorConstant
import com.fadlurahmanfdev.mark_authenticator.internal.constant.ErrorMessageConstant
import com.fadlurahmanfdev.mark_authenticator.contracts.MarkAuthenticatorAESOperation
import com.fadlurahmanfdev.mark_authenticator.exception.MarkAuthenticatorException
import com.fadlurahmanfdev.mark_authenticator.internal.dependency.crypto.CipherDataSource
import com.fadlurahmanfdev.mark_authenticator.internal.dependency.crypto.DefaultCipherDataSource
import java.nio.charset.StandardCharsets
import java.security.InvalidKeyException
import java.security.cert.Certificate
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

internal class DefaultMarkAuthenticatorAESOperation internal constructor(
    private val cryptoVaultAES: CryptoVaultAESAndroidKeyStore,
    private val cryptoVaultKeyManager: CryptoVaultKeyManager,
    private val cryptoVaultCertificateManager: CryptoVaultCertificateManager,
    private val cipherDataSource: CipherDataSource,
) : MarkAuthenticatorAESOperation {
    companion object {
        fun create(): MarkAuthenticatorAESOperation {
            return DefaultMarkAuthenticatorAESOperation(
                cryptoVaultAES = CryptoVaultAESAndroidKeyStore.create(),
                cryptoVaultKeyManager = CryptoVaultKeyManager.create(),
                cryptoVaultCertificateManager = CryptoVaultCertificateManager.create(),
                cipherDataSource = DefaultCipherDataSource()
            )
        }
    }

    override fun generateKey(
        keyStoreAlias: String,
        keySize: Int,
        attestationChallenge: ByteArray?,
        invalidatedByBiometricEnrollment: Boolean,
        strongBoxBacked: Boolean,
        userAuthenticationRequired: Boolean,
        keyGenParameterSpecBuilder: KeyGenParameterSpec.Builder.() -> Unit
    ): SecretKey = cryptoVaultAES.generateKey(
        keyStoreAlias = keyStoreAlias,
        keySize = keySize,
        strongBoxBacked = strongBoxBacked,
        keyGenParameterSpecBuilder = {
            if (attestationChallenge != null) {
                setAttestationChallenge(attestationChallenge)
            }
            setInvalidatedByBiometricEnrollment(invalidatedByBiometricEnrollment)
            setUserAuthenticationRequired(userAuthenticationRequired)
            keyGenParameterSpecBuilder()
        }
    )


    override fun isKeyExist(keyStoreAlias: String): Boolean =
        cryptoVaultKeyManager.isKeyExist(keyStoreAlias = keyStoreAlias)

    override fun deleteKey(keyStoreAlias: String) = cryptoVaultKeyManager.deleteKey(keyStoreAlias)

    override fun isBiometricChanged(keyStoreAlias: String): Boolean {
        return try {
            val isKeyExist = isKeyExist(keyStoreAlias)
            if (!isKeyExist) {
                throw MarkAuthenticatorException(
                    code = "KEY NOT EXIST",
                    message = "KEY NOT EXIST",
                )
            }
            val secretKey = cryptoVaultKeyManager.getKey(keyStoreAlias)
            val encryptCipher = cipherDataSource.createCipher()
            encryptCipher.init(Cipher.ENCRYPT_MODE, secretKey)
            false
        } catch (e: KeyPermanentlyInvalidatedException) {
            true
        } catch (e: InvalidKeyException) {
            false
        } catch (e: Throwable) {
            throw MarkAuthenticatorException(
                code = ErrorConstant.UNABLE_TO_DETECT_BIOMETRIC_CHANGE,
                message = e.message,
                cause = e,
            )
        }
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
        text: String
    ) {
        try {
            val isKeyExist = cryptoVaultKeyManager.isKeyExist(keyStoreAlias)
            if (!isKeyExist) {
                throw MarkAuthenticatorException(
                    code = ErrorConstant.SECRET_KEY_MISSING,
                    message = "${ErrorMessageConstant.SECRET_KEY_MISSING} keyStoreAlias=$keyStoreAlias",
                )
            }

            val secretKey = cryptoVaultKeyManager.getKey(keyStoreAlias)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, secretKey)
            promptAuthenticate(
                activity = activity,
                authenticator = BiometricManager.Authenticators.BIOMETRIC_STRONG,
                callback = object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        super.onAuthenticationSucceeded(result)

                        val cryptoObject = result.cryptoObject ?: throw MarkAuthenticatorException(
                            code = ErrorConstant.CRYPTO_OBJECT_MISSING,
                            message = ErrorMessageConstant.CRYPTO_OBJECT_MISSING,
                        )

                        val resultCipher = cryptoObject.cipher ?: throw MarkAuthenticatorException(
                            code = ErrorConstant.CIPHER_MISSING,
                            message = ErrorMessageConstant.CIPHER_MISSING,
                        )

                        val encrypted = resultCipher.doFinal(text.toByteArray())
                        val ivKey = resultCipher.iv
                        callback.onSuccessAuthenticate(cryptoObject, encrypted, ivKey)
                    }

                    override fun onAuthenticationFailed() {
                        callback.onFailedAuthenticate()
                    }

                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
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
                },
                confirmationRequired = confirmationRequired,
                cryptoObject = BiometricPrompt.CryptoObject(cipher),
                description = description,
                negativeText = negativeText,
                title = title,
                subTitle = subTitle,
            )
        } catch (e: Throwable) {
            callback.onErrorAuthenticate(
                MarkAuthenticatorException(
                    code = ErrorConstant.KEY_PERMANENTLY_INVALIDATED,
                    message = e.message,
                    cause = e,
                ),
            )
        }
    }

    override fun isSupportStrongBox(): Boolean {
        TODO("Not yet implemented")
    }

    override fun getCertificate(keyStoreAlias: String): Certificate = cryptoVaultCertificateManager.getCertificate(keyStoreAlias)

    override fun getCertificateChain(keyStoreAlias: String): Array<Certificate> = cryptoVaultCertificateManager.getCertificateChain(keyStoreAlias)

    override fun getCertificateAlias(certificate: Certificate): String = cryptoVaultCertificateManager.getCertificateAlias(certificate)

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
        callback: DecryptAuthenticationCallback
    ) {
        try {
            val isKeyExist = cryptoVaultKeyManager.isKeyExist(keyStoreAlias)
            if (!isKeyExist) {
                throw MarkAuthenticatorException(
                    code = ErrorConstant.SECRET_KEY_MISSING,
                    message = "${ErrorMessageConstant.SECRET_KEY_MISSING} keyStoreAlias=$keyStoreAlias",
                )
            }

            val secretKey = cryptoVaultKeyManager.getKey(keyStoreAlias)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, secretKey, GCMParameterSpec(128, ivKeyBytes))

            promptAuthenticate(
                activity = activity,
                authenticator = BiometricManager.Authenticators.BIOMETRIC_STRONG,
                title = title,
                subTitle = subTitle,
                description = description,
                negativeText = negativeText,
                confirmationRequired = confirmationRequired,
                cryptoObject = BiometricPrompt.CryptoObject(cipher),
                callback = object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        super.onAuthenticationSucceeded(result)

                        val cryptoObject = result.cryptoObject ?: throw MarkAuthenticatorException(
                            code = ErrorConstant.CRYPTO_OBJECT_MISSING,
                            message = ErrorMessageConstant.CRYPTO_OBJECT_MISSING,
                        )

                        val resultCipher = cryptoObject.cipher ?: throw MarkAuthenticatorException(
                            code = ErrorConstant.CIPHER_MISSING,
                            message = ErrorMessageConstant.CIPHER_MISSING,
                        )

                        val plainText = String(resultCipher.doFinal(encryptedBytes), StandardCharsets.UTF_8)

                        callback.onSuccessAuthenticate(cryptoObject, plainText)
                    }

                    override fun onAuthenticationFailed() {
                        callback.onFailedAuthenticate()
                    }

                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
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
                },
            )
        } catch (e: Throwable) {
            if (e is KeyPermanentlyInvalidatedException) {
                callback.onErrorAuthenticate(
                    MarkAuthenticatorException(
                        code = ErrorConstant.KEY_PERMANENTLY_INVALIDATED,
                        message = e.message,
                        cause = e,
                    ),
                )
            } else {
                callback.onErrorAuthenticate(
                    MarkAuthenticatorException(
                        code = ErrorConstant.UNABLE_SECURE_AUTHENTICATE,
                        message = e.message,
                        cause = e,
                    ),
                )
            }
        }
    }

    private fun promptAuthenticate(
        activity: FragmentActivity,
        authenticator: Int,
        callback: BiometricPrompt.AuthenticationCallback,
        confirmationRequired: Boolean = true,
        cryptoObject: BiometricPrompt.CryptoObject?,
        description: String,
        negativeText: String,
        title: String,
        subTitle: String?,
    ) {
        val executor = ContextCompat.getMainExecutor(activity)
        val promptBuilder = BiometricPrompt.PromptInfo.Builder()
            .setTitle(title)
            .setDescription(description)
            .setAllowedAuthenticators(authenticator)
            .setConfirmationRequired(confirmationRequired)

        if (!subTitle.isNullOrBlank()) {
            promptBuilder.setSubtitle(subTitle)
        }

        if (authenticator != BiometricManager.Authenticators.DEVICE_CREDENTIAL) {
            promptBuilder.setNegativeButtonText(negativeText)
        }

        val prompt = BiometricPrompt(activity, executor, callback)


        val promptInfo = promptBuilder.build()


        if (cryptoObject != null) {
            prompt.authenticate(promptInfo, cryptoObject)
        } else {
            prompt.authenticate(promptInfo)
        }
    }

}