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

    override fun isKeyExist(alias: String): Boolean {
        return secretKeyDataSource.isKeyExist(alias)
    }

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

    override fun deleteSecretKey(alias: String) {
        if (!secretKeyDataSource.isKeyExist(alias)) return

        try {
            secretKeyDataSource.deleteSecretKey(alias)
        } catch (e: Throwable) {
            throw MarkAuthenticatorException(
                code = ErrorConstant.UNABLE_TO_DELETE_SECRET_KEY,
                message = e.message,
                cause = e,
            )
        }
    }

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

    override fun isDeviceSupportFingerprint(): Boolean {
        return when {
            capabilityDataSource.sdkInt >= Build.VERSION_CODES.Q ->
                capabilityDataSource.hasSystemFeature(PackageManager.FEATURE_FINGERPRINT)

            capabilityDataSource.sdkInt >= Build.VERSION_CODES.M ->
                capabilityDataSource.isFingerprintHardwareDetected()

            else -> false
        }
    }

    override fun isDeviceSupportFaceAuth(): Boolean {
        return if (capabilityDataSource.sdkInt >= Build.VERSION_CODES.Q) {
            capabilityDataSource.hasSystemFeature(PackageManager.FEATURE_FACE) ||
                    capabilityDataSource.hasSystemFeature("com.samsung.android.bio.face")
        } else {
            capabilityDataSource.hasSystemFeature("com.samsung.android.bio.face")
        }
    }

    override fun isDeviceSupportBiometric(): Boolean {
        return isDeviceSupportFingerprint() || isDeviceSupportFaceAuth()
    }

    override fun isBiometricEnrolled(): Boolean {
        return checkAuthenticatorStatus(MarkAuthenticatorMethod.BIOMETRIC) == MarkAuthenticationStatus.SUCCESS
    }

    override fun isDeviceCredentialEnrolled(): Boolean {
        return if (capabilityDataSource.sdkInt >= Build.VERSION_CODES.M) {
            capabilityDataSource.isDeviceSecure()
        } else {
            false
        }
    }

    private fun checkAuthenticatorStatusByType(type: MarkAuthenticationType): MarkAuthenticationStatus {
        if (capabilityDataSource.sdkInt >= Build.VERSION_CODES.R) {
            val androidAuthenticator = when (type) {
                MarkAuthenticationType.BIOMETRIC_WEAK ->
                    BiometricManager.Authenticators.BIOMETRIC_WEAK

                MarkAuthenticationType.BIOMETRIC_STRONG ->
                    BiometricManager.Authenticators.BIOMETRIC_STRONG

                MarkAuthenticationType.DEVICE_CREDENTIAL ->
                    BiometricManager.Authenticators.DEVICE_CREDENTIAL
            }

            val status = capabilityDataSource.canAuthenticate(androidAuthenticator)
                ?: return MarkAuthenticationStatus.UNKNOWN

            return when (status) {
                BiometricManager.BIOMETRIC_SUCCESS -> MarkAuthenticationStatus.SUCCESS
                BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE -> MarkAuthenticationStatus.NO_HARDWARE
                BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE -> MarkAuthenticationStatus.UNAVAILABLE
                BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED -> MarkAuthenticationStatus.NONE_ENROLLED
                BiometricManager.BIOMETRIC_ERROR_SECURITY_UPDATE_REQUIRED ->
                    MarkAuthenticationStatus.SECURITY_UPDATE_REQUIRED

                else -> MarkAuthenticationStatus.UNKNOWN
            }
        }

        if (capabilityDataSource.sdkInt >= Build.VERSION_CODES.M) {
            return when (type) {
                MarkAuthenticationType.BIOMETRIC_WEAK ->
                    when {
                        !isDeviceSupportBiometric() -> MarkAuthenticationStatus.NO_HARDWARE
                        capabilityDataSource.hasEnrolledFingerprints() -> MarkAuthenticationStatus.SUCCESS
                        else -> MarkAuthenticationStatus.NONE_ENROLLED
                    }

                MarkAuthenticationType.BIOMETRIC_STRONG ->
                    when {
                        !isDeviceSupportBiometric() -> MarkAuthenticationStatus.NO_HARDWARE
                        capabilityDataSource.hasEnrolledFingerprints() -> MarkAuthenticationStatus.SUCCESS
                        else -> MarkAuthenticationStatus.NONE_ENROLLED
                    }

                MarkAuthenticationType.DEVICE_CREDENTIAL ->
                    if (capabilityDataSource.isDeviceSecure()) {
                        MarkAuthenticationStatus.SUCCESS
                    } else {
                        MarkAuthenticationStatus.NONE_ENROLLED
                    }
            }
        }

        return MarkAuthenticationStatus.UNSUPPORTED_OS_VERSION
    }

    override fun checkAuthenticatorStatus(method: MarkAuthenticatorMethod): MarkAuthenticationStatus {
        return when (method) {
            MarkAuthenticatorMethod.BIOMETRIC ->
                checkAuthenticatorStatusByType(MarkAuthenticationType.BIOMETRIC_WEAK)

            MarkAuthenticatorMethod.DEVICE_CREDENTIAL ->
                checkAuthenticatorStatusByType(MarkAuthenticationType.DEVICE_CREDENTIAL)
        }
    }

    override fun checkSecureAuthentication(): MarkAuthenticationStatus {
        return checkAuthenticatorStatusByType(MarkAuthenticationType.BIOMETRIC_STRONG)
    }

    override fun canAuthenticate(method: MarkAuthenticatorMethod): Boolean {
        return checkAuthenticatorStatus(method) == MarkAuthenticationStatus.SUCCESS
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
    override fun isSecretKeyBiometricChanged(alias: String): Boolean {
        return try {
            val secretKey = secretKeyDataSource.loadKey(alias) ?: return false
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

    @RequiresApi(Build.VERSION_CODES.M)
    override fun encrypt(
        activity: FragmentActivity,
        alias: String,
        title: String,
        subTitle: String?,
        description: String,
        negativeText: String,
        confirmationRequired: Boolean,
        callback: EncryptAuthenticationCallback,
        text: String,
    ) {
        try {
            val secretKey =
                secretKeyDataSource.loadKey(alias = alias) ?: throw MarkAuthenticatorException(
                    code = ErrorConstant.SECRET_KEY_MISSING,
                    message = "${ErrorMessageConstant.SECRET_KEY_MISSING} alias=$alias",
                )
            val cipher = cipherDataSource.createCipher()
            cipher.init(Cipher.ENCRYPT_MODE, secretKey)
            promptAuthenticate(
                activity = activity,
                authenticator = AndroidXBiometricManager.Authenticators.BIOMETRIC_STRONG,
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

                        val encryptedText =
                            base64DataSource.encode(
                                resultCipher.doFinal(
                                    text.toByteArray(
                                        StandardCharsets.UTF_8
                                    )
                                )
                            )
                        val encodedIv = base64DataSource.encode(resultCipher.iv)
//                        callback.onSuccessAuthenticate(cryptoObject, encryptedText, encodedIv)
                    }

                    override fun onAuthenticationFailed() {
                        callback.onFailedAuthenticate()
                    }

                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                        dispatchAuthenticationError(errorCode, errString, callback = callback)
                    }
                },
                confirmationRequired = confirmationRequired,
                cryptoObject = BiometricPrompt.CryptoObject(cipher),
                description = description,
                negativeText = negativeText,
                title = title,
                subTitle = subTitle,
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

    @RequiresApi(Build.VERSION_CODES.M)
    override fun decrypt(
        activity: FragmentActivity,
        alias: String,
        encodedEncryptedText: String,
        encodedIVKey: String,
        title: String,
        subTitle: String?,
        description: String,
        negativeText: String,
        confirmationRequired: Boolean,
        callback: DecryptAuthenticationCallback,
    ) {
        try {
            val secretKey = secretKeyDataSource.loadKey(alias = alias)
            val cipher = cipherDataSource.createCipher()
            val iv = base64DataSource.decode(encodedIVKey)
            cipher.init(Cipher.DECRYPT_MODE, secretKey, GCMParameterSpec(128, iv))
            promptAuthenticate(
                activity = activity,
                authenticator = AndroidXBiometricManager.Authenticators.BIOMETRIC_STRONG,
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

                        val encryptedText = base64DataSource.decode(encodedEncryptedText)

                        val plainText =
                            String(resultCipher.doFinal(encryptedText), StandardCharsets.UTF_8)

                        callback.onSuccessAuthenticate(cryptoObject, plainText)
                    }

                    override fun onAuthenticationFailed() {
                        callback.onFailedAuthenticate()
                    }

                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                        dispatchAuthenticationError(errorCode, errString, callback = callback)
                    }
                },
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
