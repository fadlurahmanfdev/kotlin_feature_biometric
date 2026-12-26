package com.fadlurahmanfdev.markauthenticator.internal

import android.content.Context
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.fragment.app.FragmentActivity
import com.fadlurahmanfdev.crypto_vault.api.CryptoVaultCipherOperation
import com.fadlurahmanfdev.crypto_vault.api.encryption.CryptoVaultAESAndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.model.AESKeyOptions
import com.fadlurahmanfdev.crypto_vault.model.KeyProtection
import com.fadlurahmanfdev.crypto_vault.model.UserAuthenticationType
import com.fadlurahmanfdev.markauthenticator.callback.DecryptAuthenticationCallback
import com.fadlurahmanfdev.markauthenticator.callback.EncryptV2AuthenticationCallback
import com.fadlurahmanfdev.markauthenticator.callback.MarkAuthenticationCallback
import com.fadlurahmanfdev.markauthenticator.contracts.MarkAuthenticatorAESV2Operation
import com.fadlurahmanfdev.markauthenticator.exception.MarkAuthenticatorException
import com.fadlurahmanfdev.markauthenticator.internal.constant.ErrorConstant
import com.fadlurahmanfdev.markauthenticator.internal.constant.ErrorMessageConstant
import com.fadlurahmanfdev.markauthenticator.internal.dependency.prompt.AndroidPromptDataSource
import com.fadlurahmanfdev.markauthenticator.internal.dependency.prompt.PromptDataSource

internal class DefaultMarkAuthenticatorAESV2Operation(
    private val cryptoVaultAES: CryptoVaultAESAndroidKeyStore,
    private val promptDataSource: PromptDataSource,
) : MarkAuthenticatorAESV2Operation {

    companion object {
        fun create(context: Context): MarkAuthenticatorAESV2Operation =
            DefaultMarkAuthenticatorAESV2Operation(
                cryptoVaultAES = CryptoVaultAESAndroidKeyStore.create(),
                promptDataSource = AndroidPromptDataSource(context),
            )
    }

    override fun generateKey(
        keyStoreAlias: String,
        userAuthenticationValiditySeconds: Int,
        allowDeviceCredential: Boolean,
        invalidatedByBiometricEnrollment: Boolean,
        strongBoxBacked: Boolean,
        unlockedDeviceRequired: Boolean,
    ) {
        try {
            // The vault refuses a taken alias itself, checking and creating under one lock.
            cryptoVaultAES.generateKey(
                keyStoreAlias = keyStoreAlias,
                options = AESKeyOptions(
                    protection = KeyProtection(
                        strongBoxBacked = strongBoxBacked,
                        unlockedDeviceRequired = unlockedDeviceRequired,
                        userAuthenticationValiditySeconds = userAuthenticationValiditySeconds,
                        userAuthenticationType = if (allowDeviceCredential) {
                            UserAuthenticationType.BIOMETRIC_STRONG_OR_DEVICE_CREDENTIAL
                        } else {
                            UserAuthenticationType.BIOMETRIC_STRONG
                        },
                        invalidatedByBiometricEnrollment = invalidatedByBiometricEnrollment,
                    ),
                ),
            )
        } catch (e: CryptoVaultException) {
            if (e.code == CryptoVaultErrorCode.KEY_ALREADY_EXISTS) {
                throw MarkAuthenticatorException(
                    code = ErrorConstant.SECRET_KEY_ALREADY_EXIST,
                    message = "${ErrorMessageConstant.SECRET_KEY_ALREADY_EXIST} keyStoreAlias=$keyStoreAlias",
                    cause = e,
                )
            }
            throw e.toMarkAuthenticatorException(ErrorConstant.SECRET_KEY_MISSING)
        }
    }

    override fun encrypt(
        activity: FragmentActivity,
        keyStoreAlias: String,
        plainText: String,
        aad: ByteArray,
        title: String,
        subTitle: String?,
        description: String,
        negativeText: String,
        callback: EncryptV2AuthenticationCallback,
        allowDeviceCredential: Boolean,
        confirmationRequired: Boolean,
    ) {
        val plainTextBytes = plainText.toByteArray()
        val aadBytes = aad.copyOf()
        authenticate(
            activity = activity,
            title = title,
            subTitle = subTitle,
            description = description,
            negativeText = negativeText,
            callback = callback,
            allowDeviceCredential = allowDeviceCredential,
            confirmationRequired = confirmationRequired,
            direct = { cryptoVaultAES.encrypt(keyStoreAlias, plainTextBytes, aadBytes) },
            start = { cryptoVaultAES.initEncrypt(keyStoreAlias, plainTextBytes, aadBytes) },
            onSuccess = { callback.onSuccessAuthenticate(it) },
        )
    }

    override fun decrypt(
        activity: FragmentActivity,
        keyStoreAlias: String,
        encryptedBytes: ByteArray,
        aad: ByteArray,
        title: String,
        subTitle: String?,
        description: String,
        negativeText: String,
        callback: DecryptAuthenticationCallback,
        allowDeviceCredential: Boolean,
        confirmationRequired: Boolean,
    ) {
        val payloadBytes = encryptedBytes.copyOf()
        val aadBytes = aad.copyOf()
        authenticate(
            activity = activity,
            title = title,
            subTitle = subTitle,
            description = description,
            negativeText = negativeText,
            callback = callback,
            allowDeviceCredential = allowDeviceCredential,
            confirmationRequired = confirmationRequired,
            direct = { cryptoVaultAES.decrypt(keyStoreAlias, payloadBytes, aadBytes) },
            start = { cryptoVaultAES.initDecrypt(keyStoreAlias, payloadBytes, aadBytes) },
            onSuccess = { callback.onSuccessAuthenticate(it.decodeToString()) },
        )
    }

    /**
     * Runs [direct] straight away when the key allows it (a timed key that is still valid). Otherwise prompts:
     * bound to the cipher from [start] for a per-use key, or plain followed by [direct] for a timed key.
     */
    private fun authenticate(
        activity: FragmentActivity,
        title: String,
        subTitle: String?,
        description: String,
        negativeText: String,
        callback: MarkAuthenticationCallback,
        allowDeviceCredential: Boolean,
        confirmationRequired: Boolean,
        direct: () -> ByteArray,
        start: () -> CryptoVaultCipherOperation,
        onSuccess: (ByteArray) -> Unit,
    ) {
        fun fail(e: Exception) =
            callback.onErrorAuthenticate(e.toMarkAuthenticatorException(ErrorConstant.SECRET_KEY_MISSING))

        try {
            val ready = nullIfNotAuthenticated(direct)
            if (ready != null) {
                onSuccess(ready)
                return
            }
            // A per-use key can start a cipher before authentication; a timed key cannot.
            val operation = nullIfNotAuthenticated(start)
            promptDataSource.authenticateV2(
                activity = activity,
                authenticator = if (allowDeviceCredential) {
                    BiometricManager.Authenticators.BIOMETRIC_STRONG or
                        BiometricManager.Authenticators.DEVICE_CREDENTIAL
                } else {
                    BiometricManager.Authenticators.BIOMETRIC_STRONG
                },
                confirmationRequired = confirmationRequired,
                cryptoObject = operation?.let { BiometricPrompt.CryptoObject(it.cipher) },
                title = title,
                subTitle = subTitle,
                description = description,
                negativeText = negativeText,
                callback = object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        val output = try {
                            if (operation != null) operation.finish() else direct()
                        } catch (e: CryptoVaultException) {
                            fail(e)
                            return
                        }
                        onSuccess(output)
                    }

                    override fun onAuthenticationFailed() {
                        callback.onFailedAuthenticate()
                    }

                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                        dispatchAuthenticationError(errorCode, errString, callback)
                    }
                },
            )
        } catch (e: Exception) {
            fail(e)
        }
    }

    private fun <T> nullIfNotAuthenticated(block: () -> T): T? =
        try {
            block()
        } catch (e: CryptoVaultException) {
            if (e.code != CryptoVaultErrorCode.USER_NOT_AUTHENTICATED) throw e
            null
        }
}
