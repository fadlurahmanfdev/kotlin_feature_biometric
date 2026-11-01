package com.fadlurahmanfdev.mark_authenticator.internal

import android.content.pm.PackageManager
import android.hardware.biometrics.BiometricManager
import android.os.Build
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.util.Base64
import androidx.annotation.RequiresApi
import androidx.biometric.BiometricPrompt
import androidx.fragment.app.FragmentActivity
import com.fadlurahmanfdev.mark_authenticator.api.MarkAuthenticatorApi
import com.fadlurahmanfdev.mark_authenticator.api.callback.DecryptAuthenticationCallback
import com.fadlurahmanfdev.mark_authenticator.api.callback.EncryptAuthenticationCallback
import com.fadlurahmanfdev.mark_authenticator.api.callback.SigningAuthenticationCallback
import com.fadlurahmanfdev.mark_authenticator.api.callback.WeakAuthenticationCallback
import com.fadlurahmanfdev.mark_authenticator.core.constant.ErrorConstant
import com.fadlurahmanfdev.mark_authenticator.core.constant.ErrorMessageConstant
import com.fadlurahmanfdev.mark_authenticator.internal.dependency.capability.DeviceCapabilityDataSource
import com.fadlurahmanfdev.mark_authenticator.internal.dependency.crypto.CipherDataSource
import com.fadlurahmanfdev.mark_authenticator.internal.dependency.crypto.SecretKeyDataSource
import com.fadlurahmanfdev.mark_authenticator.internal.dependency.encoding.Base64DataSource
import com.fadlurahmanfdev.mark_authenticator.internal.dependency.prompt.PromptDataSource
import com.fadlurahmanfdev.mark_authenticator.internal.dependency.prompt.PromptRequest
import com.fadlurahmanfdev.mark_authenticator.domain.enums.MarkAuthenticationType
import com.fadlurahmanfdev.mark_authenticator.domain.enums.MarkAuthenticationStatus
import com.fadlurahmanfdev.mark_authenticator.domain.exception.MarkAuthenticatorException
import com.fadlurahmanfdev.mark_authenticator.domain.enums.MarkAuthenticatorMethod
import com.fadlurahmanfdev.mark_authenticator.internal.dependency.crypto.SecretKeyPairDataSource
import com.fadlurahmanfdev.mark_authenticator.internal.dependency.crypto.SignatureDataSource
import java.nio.charset.StandardCharsets
import java.security.InvalidKeyException
import java.security.KeyPair
import java.security.cert.Certificate
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import androidx.biometric.BiometricManager as AndroidXBiometricManager

internal class MarkAuthenticatorInternal(
    private val capabilityDataSource: DeviceCapabilityDataSource,
    private val secretKeyDataSource: SecretKeyDataSource,
    private val cipherDataSource: CipherDataSource,
    private val promptDataSource: PromptDataSource,
    private val base64DataSource: Base64DataSource,
    private val keyPairDataSource: SecretKeyPairDataSource,
    private val signatureDataSource: SignatureDataSource,
) : MarkAuthenticatorApi {

    override fun isKeyPairExist(alias: String): Boolean {
        return keyPairDataSource.isKeyExist(alias)
    }

    override fun generateSecretKey(
        alias: String,
        attestationChallenge: ByteArray?,
        invalidatedByBiometricEnrollment: Boolean,
        isStrongBoxBacked: Boolean,
        userAuthenticationRequired: Boolean
    ): SecretKey {
        val isKeyExist = secretKeyDataSource.loadKey(alias) != null
        if (isKeyExist) {
            throw MarkAuthenticatorException(
                code = ErrorConstant.SECRET_KEY_ALREADY_EXIST,
                message = "${ErrorMessageConstant.SECRET_KEY_ALREADY_EXIST} alias=$alias",
            )
        }

        return try {
            secretKeyDataSource.generateSecretKey(
                alias = alias,
                attestationChallenge = attestationChallenge,
                invalidatedByBiometricEnrollment = invalidatedByBiometricEnrollment,
                isStrongBoxBacked = isStrongBoxBacked,
                userAuthenticationRequired = userAuthenticationRequired
            )
        } catch (e: Throwable) {
            throw MarkAuthenticatorException(
                code = ErrorConstant.UNABLE_SECURE_AUTHENTICATE,
                message = e.message,
                cause = e,
            )
        }
    }

    override fun generateKeyPair(
        alias: String,
        attestationChallenge: ByteArray?,
        invalidatedByBiometricEnrollment: Boolean,
        isStrongBoxBacked: Boolean,
        userAuthenticationParametersTimeout: Int?,
        userAuthenticationParametersType: Int?,
        userAuthenticationRequired: Boolean
    ): KeyPair {
        if (keyPairDataSource.isKeyExist(alias)) {
            throw MarkAuthenticatorException(
                code = ErrorConstant.KEY_PAIR_ALREADY_EXIST,
                message = "${ErrorMessageConstant.KEY_PAIR_ALREADY_EXIST} alias=$alias",
            )
        }

        return keyPairDataSource.generate(
            alias = alias,
            attestationChallenge = attestationChallenge,
            invalidatedByBiometricEnrollment = invalidatedByBiometricEnrollment,
            isStrongBoxBacked = isStrongBoxBacked,
            userAuthenticationParametersTimeout = 0,
            userAuthenticationParametersType = KeyProperties.AUTH_BIOMETRIC_STRONG,
            userAuthenticationRequired = userAuthenticationRequired,
        )
    }

    override fun getCertificate(alias: String): Certificate =
        keyPairDataSource.getCertificate(alias)

    override fun getCertificateChain(alias: String): Array<Certificate> =
        keyPairDataSource.getCertificateChain(alias)

    override fun getCertificateAlias(certificate: Certificate): String =
        keyPairDataSource.getCertificateAlias(certificate)

    override fun deleteKeyPair(alias: String) {
        if (!keyPairDataSource.isKeyExist(alias)) return

        try {
            keyPairDataSource.deleteKeyPair(alias)
        } catch (e: Throwable) {
            throw MarkAuthenticatorException(
                code = ErrorConstant.UNABLE_TO_DELETE_KEY_PAIR,
                message = "${ErrorMessageConstant.UNABLE_TO_DELETE_KEY_PAIR} alias=$alias",
                cause = e,
            )
        }
    }

    override fun authenticateDeviceCredential(
        activity: FragmentActivity,
        title: String,
        subTitle: String?,
        description: String,
        negativeText: String,
        confirmationRequired: Boolean,
        callback: WeakAuthenticationCallback,
    ) {
        promptDataSource.authenticate(
            PromptRequest(
                activity = activity,
                title = title,
                subTitle = subTitle,
                description = description,
                negativeText = negativeText,
                confirmationRequired = confirmationRequired,
                authenticator = AndroidXBiometricManager.Authenticators.DEVICE_CREDENTIAL,
                cryptoObject = null,
                callback = object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        callback.onSuccessAuthenticate()
                    }

                    override fun onAuthenticationFailed() {
                        callback.onFailedAuthenticate()
                    }

                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                        dispatchAuthenticationError(errorCode, errString, callback)
                    }
                },
            ),
        )
    }

    override fun authenticateBiometric(
        activity: FragmentActivity,
        title: String,
        subTitle: String?,
        description: String,
        negativeText: String,
        confirmationRequired: Boolean,
        callback: WeakAuthenticationCallback,
    ) {
        promptDataSource.authenticate(
            PromptRequest(
                activity = activity,
                title = title,
                subTitle = subTitle,
                description = description,
                negativeText = negativeText,
                confirmationRequired = confirmationRequired,
                authenticator = AndroidXBiometricManager.Authenticators.BIOMETRIC_WEAK,
                cryptoObject = null,
                callback = object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        callback.onSuccessAuthenticate()
                    }

                    override fun onAuthenticationFailed() {
                        callback.onFailedAuthenticate()
                    }

                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                        dispatchAuthenticationError(errorCode, errString, callback)
                    }
                },
            ),
        )
    }

    @RequiresApi(Build.VERSION_CODES.M)
    override fun isKeyPairBiometricChanged(alias: String): Boolean {
        return try {
            val privateKey = keyPairDataSource.loadKey(alias) ?: return false
            val signatureInstance = signatureDataSource.generateSignature()
            signatureInstance.initSign(privateKey)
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

    @RequiresApi(Build.VERSION_CODES.M)
    override fun signing(
        activity: FragmentActivity,
        alias: String,
        text: String,
        title: String,
        subTitle: String?,
        description: String,
        negativeText: String,
        confirmationRequired: Boolean,
        callback: SigningAuthenticationCallback,
    ) {
        try {
            val privateKey =
                keyPairDataSource.loadKey(alias = alias) ?: throw MarkAuthenticatorException(
                    code = ErrorConstant.KEY_PAIR_MISSING,
                    message = "${ErrorMessageConstant.KEY_PAIR_MISSING} alias=$alias",
                )

            val signatureInstance = signatureDataSource.generateSignature()
            signatureInstance.initSign(privateKey)
            promptAuthenticate(
                activity = activity,
                authenticator = AndroidXBiometricManager.Authenticators.BIOMETRIC_STRONG,
                cryptoObject = BiometricPrompt.CryptoObject(signatureInstance),
                description = description,
                negativeText = negativeText,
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
                        val plainSignature = cryptoObjectSignature.sign()

                        callback.onSuccessAuthenticate(
                            cryptoObject,
                            Base64.encodeToString(plainSignature, Base64.NO_WRAP)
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

    private fun dispatchAuthenticationError(
        errorCode: Int,
        errString: CharSequence,
        callback: com.fadlurahmanfdev.mark_authenticator.api.callback.MarkAuthenticationCallback,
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
