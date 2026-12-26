package com.fadlurahmanfdev.markauthenticator.internal

import android.content.Context
import androidx.biometric.BiometricPrompt
import androidx.fragment.app.FragmentActivity
import com.fadlurahmanfdev.crypto_vault.api.signing.CryptoVaultECDSAAndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.model.ECKeyOptions
import com.fadlurahmanfdev.crypto_vault.model.KeyProtection
import com.fadlurahmanfdev.crypto_vault.model.UserAuthenticationType
import com.fadlurahmanfdev.markauthenticator.callback.SigningAuthenticationCallback
import com.fadlurahmanfdev.markauthenticator.config.ECDSAKeyConfig
import com.fadlurahmanfdev.markauthenticator.config.PromptConfig
import com.fadlurahmanfdev.markauthenticator.contracts.MarkAuthenticatorECDSAOperation
import com.fadlurahmanfdev.markauthenticator.exception.MarkAuthenticatorException
import com.fadlurahmanfdev.markauthenticator.internal.constant.ErrorConstant
import com.fadlurahmanfdev.markauthenticator.internal.constant.ErrorMessageConstant
import com.fadlurahmanfdev.markauthenticator.internal.dependency.prompt.AndroidPromptDataSource
import com.fadlurahmanfdev.markauthenticator.internal.dependency.prompt.PromptDataSource

/** Implements [MarkAuthenticatorECDSA] with crypto_vault and the biometric prompt. */
internal class DefaultMarkAuthenticatorECDSAOperation(
    private val cryptoVaultECDSA: CryptoVaultECDSAAndroidKeyStore,
    private val promptDataSource: PromptDataSource,
) : MarkAuthenticatorECDSAOperation {
    companion object {
        /** Wires the crypto_vault and prompt classes. */
        fun create(context: Context): MarkAuthenticatorECDSAOperation =
            DefaultMarkAuthenticatorECDSAOperation(
                cryptoVaultECDSA = CryptoVaultECDSAAndroidKeyStore.create(),
                promptDataSource = AndroidPromptDataSource(context),
            )
    }

    override fun generateKey(
        keyStoreAlias: String,
        config: ECDSAKeyConfig,
        attestationChallenge: ByteArray?,
    ): ByteArray =
        try {
            cryptoVaultECDSA.generateKey(
                keyStoreAlias = keyStoreAlias,
                options =
                    ECKeyOptions(
                        protection =
                            KeyProtection(
                                strongBoxBacked = config.strongBoxBacked,
                                unlockedDeviceRequired = config.unlockedDeviceRequired,
                                userAuthenticationValiditySeconds = config.userAuthenticationValiditySeconds,
                                userAuthenticationType =
                                    if (config.allowDeviceCredential) {
                                        UserAuthenticationType.BIOMETRIC_STRONG_OR_DEVICE_CREDENTIAL
                                    } else {
                                        UserAuthenticationType.BIOMETRIC_STRONG
                                    },
                                invalidatedByBiometricEnrollment = config.invalidatedByBiometricEnrollment,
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
        prompt: PromptConfig,
        callback: SigningAuthenticationCallback,
    ) {
        val dataBytes = data.copyOf()
        promptDataSource.authenticateKey(
            activity = activity,
            prompt = prompt,
            callback = callback,
            operation =
                KeyOperation(
                    keyMissingCode = ErrorConstant.KEY_PAIR_MISSING,
                    direct = { cryptoVaultECDSA.sign(keyStoreAlias, dataBytes) },
                    start = {
                        val operation = cryptoVaultECDSA.initSign(keyStoreAlias, dataBytes)
                        PendingKeyOperation(BiometricPrompt.CryptoObject(operation.signature), operation::finish)
                    },
                    onSuccess = { callback.onSuccessAuthenticate(it) },
                ),
        )
    }

    override fun verify(
        keyStoreAlias: String,
        data: ByteArray,
        signatureBytes: ByteArray,
    ): Boolean =
        try {
            cryptoVaultECDSA.verify(keyStoreAlias, data, signatureBytes)
        } catch (e: CryptoVaultException) {
            throw e.toMarkAuthenticatorException(ErrorConstant.KEY_PAIR_MISSING)
        }

    override fun isBiometricChanged(keyStoreAlias: String): Boolean =
        isKeyInvalidated(ErrorConstant.KEY_PAIR_MISSING) {
            cryptoVaultECDSA.initSign(keyStoreAlias, ByteArray(0))
        }
}
