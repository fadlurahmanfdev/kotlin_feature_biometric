package com.fadlurahmanfdev.markauthenticator.internal

import android.content.Context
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
import com.fadlurahmanfdev.markauthenticator.callback.EncryptAuthenticationCallback
import com.fadlurahmanfdev.markauthenticator.contracts.MarkAuthenticatorAESOperation
import com.fadlurahmanfdev.markauthenticator.exception.MarkAuthenticatorException
import com.fadlurahmanfdev.markauthenticator.internal.constant.ErrorConstant
import com.fadlurahmanfdev.markauthenticator.internal.constant.ErrorMessageConstant
import com.fadlurahmanfdev.markauthenticator.internal.dependency.prompt.AndroidPromptDataSource
import com.fadlurahmanfdev.markauthenticator.internal.dependency.prompt.PromptDataSource

/** Implements [MarkAuthenticatorAES] with crypto_vault and the biometric prompt. */
internal class DefaultMarkAuthenticatorAESOperation(
    private val cryptoVaultAES: CryptoVaultAESAndroidKeyStore,
    private val promptDataSource: PromptDataSource,
) : MarkAuthenticatorAESOperation {
    companion object {
        /** Wires the crypto_vault and prompt classes. */
        fun create(context: Context): MarkAuthenticatorAESOperation =
            DefaultMarkAuthenticatorAESOperation(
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
                options =
                    AESKeyOptions(
                        protection =
                            KeyProtection(
                                strongBoxBacked = strongBoxBacked,
                                unlockedDeviceRequired = unlockedDeviceRequired,
                                userAuthenticationValiditySeconds = userAuthenticationValiditySeconds,
                                userAuthenticationType =
                                    if (allowDeviceCredential) {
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
        callback: EncryptAuthenticationCallback,
        allowDeviceCredential: Boolean,
        confirmationRequired: Boolean,
    ) {
        val plainTextBytes = plainText.toByteArray()
        val aadBytes = aad.copyOf()
        promptDataSource.authenticateKey(
            activity = activity,
            title = title,
            subTitle = subTitle,
            description = description,
            negativeText = negativeText,
            callback = callback,
            keyMissingCode = ErrorConstant.SECRET_KEY_MISSING,
            allowDeviceCredential = allowDeviceCredential,
            confirmationRequired = confirmationRequired,
            direct = { cryptoVaultAES.encrypt(keyStoreAlias, plainTextBytes, aadBytes) },
            start = { cryptoVaultAES.initEncrypt(keyStoreAlias, plainTextBytes, aadBytes).toPending() },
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
        promptDataSource.authenticateKey(
            activity = activity,
            title = title,
            subTitle = subTitle,
            description = description,
            negativeText = negativeText,
            callback = callback,
            keyMissingCode = ErrorConstant.SECRET_KEY_MISSING,
            allowDeviceCredential = allowDeviceCredential,
            confirmationRequired = confirmationRequired,
            direct = { cryptoVaultAES.decrypt(keyStoreAlias, payloadBytes, aadBytes) },
            start = { cryptoVaultAES.initDecrypt(keyStoreAlias, payloadBytes, aadBytes).toPending() },
            onSuccess = { callback.onSuccessAuthenticate(it.decodeToString()) },
        )
    }

    /** Wraps a vault cipher operation so the prompt can unlock it. */
    private fun CryptoVaultCipherOperation.toPending() =
        PendingKeyOperation(BiometricPrompt.CryptoObject(cipher), ::finish)

    override fun isBiometricChanged(keyStoreAlias: String): Boolean =
        isKeyInvalidated(ErrorConstant.SECRET_KEY_MISSING) {
            cryptoVaultAES.initEncrypt(keyStoreAlias, ByteArray(0))
        }
}
