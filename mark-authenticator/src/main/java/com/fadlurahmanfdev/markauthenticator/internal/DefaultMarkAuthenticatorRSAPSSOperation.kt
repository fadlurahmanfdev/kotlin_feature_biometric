package com.fadlurahmanfdev.markauthenticator.internal

import android.content.Context
import androidx.biometric.BiometricPrompt
import androidx.fragment.app.FragmentActivity
import com.fadlurahmanfdev.crypto_vault.api.signing.CryptoVaultRSAPSSAndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.model.KeyProtection
import com.fadlurahmanfdev.crypto_vault.model.RSAKeyOptions
import com.fadlurahmanfdev.crypto_vault.model.UserAuthenticationType
import com.fadlurahmanfdev.markauthenticator.callback.SigningAuthenticationCallback
import com.fadlurahmanfdev.markauthenticator.config.PromptConfig
import com.fadlurahmanfdev.markauthenticator.config.RSAKeyConfig
import com.fadlurahmanfdev.markauthenticator.contracts.MarkAuthenticatorRSAPSSOperation
import com.fadlurahmanfdev.markauthenticator.exception.MarkAuthenticatorException
import com.fadlurahmanfdev.markauthenticator.internal.constant.ErrorConstant
import com.fadlurahmanfdev.markauthenticator.internal.constant.ErrorMessageConstant
import com.fadlurahmanfdev.markauthenticator.internal.dependency.prompt.AndroidPromptDataSource
import com.fadlurahmanfdev.markauthenticator.internal.dependency.prompt.PromptDataSource

/** Implements [MarkAuthenticatorRSAPSS] with crypto_vault and the biometric prompt. */
internal class DefaultMarkAuthenticatorRSAPSSOperation(
    private val rsaPss: CryptoVaultRSAPSSAndroidKeyStore,
    private val promptDataSource: PromptDataSource,
) : MarkAuthenticatorRSAPSSOperation {
    companion object {
        /** Wires the crypto_vault and prompt classes. */
        fun create(context: Context): MarkAuthenticatorRSAPSSOperation =
            DefaultMarkAuthenticatorRSAPSSOperation(
                rsaPss = CryptoVaultRSAPSSAndroidKeyStore.create(),
                promptDataSource = AndroidPromptDataSource(context),
            )
    }

    override fun generateKey(
        keyStoreAlias: String,
        config: RSAKeyConfig,
        attestationChallenge: ByteArray?,
    ): ByteArray =
        generate(keyStoreAlias) {
            rsaPss.generateKey(
                keyStoreAlias,
                config.toKeyOptions(attestationChallenge),
            )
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
                    direct = { rsaPss.sign(keyStoreAlias, dataBytes) },
                    start = {
                        val operation = rsaPss.initSign(keyStoreAlias, dataBytes)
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
    ): Boolean = read { rsaPss.verify(keyStoreAlias, data, signatureBytes) }

    override fun isBiometricChanged(keyStoreAlias: String): Boolean =
        isKeyInvalidated(ErrorConstant.KEY_PAIR_MISSING) {
            rsaPss.initSign(keyStoreAlias, ByteArray(0))
        }

    /** Maps the public options to crypto_vault key options. */
    private fun RSAKeyConfig.toKeyOptions(attestationChallenge: ByteArray?) =
        RSAKeyOptions(
            keySize = keySize,
            fallbackKeySize = fallbackKeySize,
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
            attestationChallenge = attestationChallenge,
        )

    /** Runs key generation and maps a taken alias to `KEY_PAIR_ALREADY_EXIST`. */
    private fun generate(
        keyStoreAlias: String,
        block: () -> ByteArray,
    ): ByteArray =
        try {
            block()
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

    /** Runs [block] and turns a vault error into this library's exception. */
    private fun <T> read(block: () -> T): T =
        try {
            block()
        } catch (e: CryptoVaultException) {
            throw e.toMarkAuthenticatorException(ErrorConstant.KEY_PAIR_MISSING)
        }
}
