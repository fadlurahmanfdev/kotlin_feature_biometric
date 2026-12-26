package com.fadlurahmanfdev.markauthenticator.internal

import android.content.Context
import androidx.biometric.BiometricPrompt
import androidx.fragment.app.FragmentActivity
import com.fadlurahmanfdev.crypto_vault.api.CryptoVaultCertificateManager
import com.fadlurahmanfdev.crypto_vault.api.signing.CryptoVaultECDSAAndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.model.ECKeyOptions
import com.fadlurahmanfdev.crypto_vault.model.KeyProtection
import com.fadlurahmanfdev.crypto_vault.model.UserAuthenticationType
import com.fadlurahmanfdev.markauthenticator.callback.SigningAuthenticationCallback
import com.fadlurahmanfdev.markauthenticator.contracts.MarkAuthenticatorECDSAV2Operation
import com.fadlurahmanfdev.markauthenticator.exception.MarkAuthenticatorException
import com.fadlurahmanfdev.markauthenticator.internal.constant.ErrorConstant
import com.fadlurahmanfdev.markauthenticator.internal.constant.ErrorMessageConstant
import com.fadlurahmanfdev.markauthenticator.internal.dependency.prompt.AndroidPromptDataSource
import com.fadlurahmanfdev.markauthenticator.internal.dependency.prompt.PromptDataSource

internal class DefaultMarkAuthenticatorECDSAV2Operation(
    private val cryptoVaultECDSA: CryptoVaultECDSAAndroidKeyStore,
    private val certificateManager: CryptoVaultCertificateManager,
    private val promptDataSource: PromptDataSource,
) : MarkAuthenticatorECDSAV2Operation {

    companion object {
        fun create(context: Context): MarkAuthenticatorECDSAV2Operation =
            DefaultMarkAuthenticatorECDSAV2Operation(
                cryptoVaultECDSA = CryptoVaultECDSAAndroidKeyStore.create(),
                certificateManager = CryptoVaultCertificateManager.create(),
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
        attestationChallenge: ByteArray?,
    ): ByteArray =
        try {
            cryptoVaultECDSA.generateKey(
                keyStoreAlias = keyStoreAlias,
                options = ECKeyOptions(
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
                    attestationChallenge = attestationChallenge,
                ),
            )
        } catch (e: CryptoVaultException) {
            if (e.code == CryptoVaultErrorCode.KEY_ALREADY_EXISTS) {
                throw MarkAuthenticatorException(
                    code = ErrorConstant.KEY_PAIR_ALREADY_EXIST,
                    message = "${ErrorMessageConstant.KEY_PAIR_ALREADY_EXIST} keyStoreAlias=$keyStoreAlias",
                    cause = e,
                )
            }
            throw e.toMarkAuthenticatorException(ErrorConstant.KEY_PAIR_MISSING)
        }

    override fun sign(
        activity: FragmentActivity,
        keyStoreAlias: String,
        data: ByteArray,
        title: String,
        subTitle: String?,
        description: String,
        negativeText: String,
        callback: SigningAuthenticationCallback,
        allowDeviceCredential: Boolean,
        confirmationRequired: Boolean,
    ) {
        val dataBytes = data.copyOf()
        promptDataSource.authenticateKey(
            activity = activity,
            title = title,
            subTitle = subTitle,
            description = description,
            negativeText = negativeText,
            callback = callback,
            keyMissingCode = ErrorConstant.KEY_PAIR_MISSING,
            allowDeviceCredential = allowDeviceCredential,
            confirmationRequired = confirmationRequired,
            direct = { cryptoVaultECDSA.sign(keyStoreAlias, dataBytes) },
            start = {
                val operation = cryptoVaultECDSA.initSign(keyStoreAlias, dataBytes)
                PendingKeyOperation(BiometricPrompt.CryptoObject(operation.signature), operation::finish)
            },
            onSuccess = { callback.onSuccessAuthenticate(it) },
        )
    }

    override fun verify(keyStoreAlias: String, data: ByteArray, signatureBytes: ByteArray): Boolean =
        try {
            cryptoVaultECDSA.verify(keyStoreAlias, data, signatureBytes)
        } catch (e: CryptoVaultException) {
            throw e.toMarkAuthenticatorException(ErrorConstant.KEY_PAIR_MISSING)
        }

    override fun getCertificateChain(keyStoreAlias: String): List<ByteArray> =
        try {
            certificateManager.getCertificateChain(keyStoreAlias)
        } catch (e: CryptoVaultException) {
            throw e.toMarkAuthenticatorException(ErrorConstant.KEY_PAIR_MISSING)
        }

    override fun isBiometricChanged(keyStoreAlias: String): Boolean =
        isKeyInvalidated(ErrorConstant.KEY_PAIR_MISSING) {
            cryptoVaultECDSA.initSign(keyStoreAlias, ByteArray(0))
        }
}
