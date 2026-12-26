package com.fadlurahmanfdev.markauthenticator.internal

import android.content.Context
import androidx.biometric.BiometricPrompt
import androidx.fragment.app.FragmentActivity
import com.fadlurahmanfdev.crypto_vault.api.CryptoVaultCertificateManager
import com.fadlurahmanfdev.crypto_vault.api.signing.CryptoVaultRSAPSSAndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.model.KeyProtection
import com.fadlurahmanfdev.crypto_vault.model.RSAKeyOptions
import com.fadlurahmanfdev.crypto_vault.model.UserAuthenticationType
import com.fadlurahmanfdev.markauthenticator.callback.SigningAuthenticationCallback
import com.fadlurahmanfdev.markauthenticator.contracts.MarkAuthenticatorRSAPSSV2Operation
import com.fadlurahmanfdev.markauthenticator.exception.MarkAuthenticatorException
import com.fadlurahmanfdev.markauthenticator.internal.constant.ErrorConstant
import com.fadlurahmanfdev.markauthenticator.internal.constant.ErrorMessageConstant
import com.fadlurahmanfdev.markauthenticator.internal.dependency.prompt.AndroidPromptDataSource
import com.fadlurahmanfdev.markauthenticator.internal.dependency.prompt.PromptDataSource

internal class DefaultMarkAuthenticatorRSAPSSV2Operation(
    private val rsaPss: CryptoVaultRSAPSSAndroidKeyStore,
    private val certificateManager: CryptoVaultCertificateManager,
    private val promptDataSource: PromptDataSource,
) : MarkAuthenticatorRSAPSSV2Operation {

    companion object {
        fun create(context: Context): MarkAuthenticatorRSAPSSV2Operation =
            DefaultMarkAuthenticatorRSAPSSV2Operation(
                rsaPss = CryptoVaultRSAPSSAndroidKeyStore.create(),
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
        keySize: Int,
        fallbackKeySize: Int?,
        attestationChallenge: ByteArray?,
    ): ByteArray = generate(keyStoreAlias) {
        rsaPss.generateKey(
            keyStoreAlias,
            options(
                userAuthenticationValiditySeconds,
                allowDeviceCredential,
                invalidatedByBiometricEnrollment,
                strongBoxBacked,
                unlockedDeviceRequired,
                keySize,
                fallbackKeySize,
                attestationChallenge,
            ),
        )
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
            direct = { rsaPss.sign(keyStoreAlias, dataBytes) },
            start = {
                val operation = rsaPss.initSign(keyStoreAlias, dataBytes)
                PendingKeyOperation(BiometricPrompt.CryptoObject(operation.signature), operation::finish)
            },
            onSuccess = { callback.onSuccessAuthenticate(it) },
        )
    }

    override fun verify(keyStoreAlias: String, data: ByteArray, signatureBytes: ByteArray): Boolean =
        read { rsaPss.verify(keyStoreAlias, data, signatureBytes) }

    override fun getCertificateChain(keyStoreAlias: String): List<ByteArray> =
        read { certificateManager.getCertificateChain(keyStoreAlias) }

    override fun isBiometricChanged(keyStoreAlias: String): Boolean =
        isKeyInvalidated(ErrorConstant.KEY_PAIR_MISSING) {
            rsaPss.initSign(keyStoreAlias, ByteArray(0))
        }

    private fun options(
        userAuthenticationValiditySeconds: Int,
        allowDeviceCredential: Boolean,
        invalidatedByBiometricEnrollment: Boolean,
        strongBoxBacked: Boolean,
        unlockedDeviceRequired: Boolean,
        keySize: Int,
        fallbackKeySize: Int?,
        attestationChallenge: ByteArray?,
    ) =
        RSAKeyOptions(
            keySize = keySize,
            fallbackKeySize = fallbackKeySize,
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
        )

    private fun generate(keyStoreAlias: String, block: () -> ByteArray): ByteArray =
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

    private fun <T> read(block: () -> T): T =
        try {
            block()
        } catch (e: CryptoVaultException) {
            throw e.toMarkAuthenticatorException(ErrorConstant.KEY_PAIR_MISSING)
        }
}
