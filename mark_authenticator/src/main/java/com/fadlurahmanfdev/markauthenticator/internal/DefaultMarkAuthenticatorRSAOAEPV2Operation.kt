package com.fadlurahmanfdev.markauthenticator.internal

import android.content.Context
import android.os.Build
import androidx.annotation.RequiresApi
import androidx.biometric.BiometricPrompt
import androidx.fragment.app.FragmentActivity
import com.fadlurahmanfdev.crypto_vault.api.CryptoVaultCertificateManager
import com.fadlurahmanfdev.crypto_vault.api.encryption.CryptoVaultRSAOAEPAndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.model.KeyProtection
import com.fadlurahmanfdev.crypto_vault.model.RSAKeyOptions
import com.fadlurahmanfdev.crypto_vault.model.UserAuthenticationType
import com.fadlurahmanfdev.markauthenticator.callback.DecryptAuthenticationCallback
import com.fadlurahmanfdev.markauthenticator.contracts.MarkAuthenticatorRSAOAEPV2Operation
import com.fadlurahmanfdev.markauthenticator.exception.MarkAuthenticatorException
import com.fadlurahmanfdev.markauthenticator.internal.constant.ErrorConstant
import com.fadlurahmanfdev.markauthenticator.internal.constant.ErrorMessageConstant
import com.fadlurahmanfdev.markauthenticator.internal.dependency.prompt.AndroidPromptDataSource
import com.fadlurahmanfdev.markauthenticator.internal.dependency.prompt.PromptDataSource

@RequiresApi(Build.VERSION_CODES.VANILLA_ICE_CREAM)
internal class DefaultMarkAuthenticatorRSAOAEPV2Operation(
    private val rsaOaep: CryptoVaultRSAOAEPAndroidKeyStore,
    private val certificateManager: CryptoVaultCertificateManager,
    private val promptDataSource: PromptDataSource,
) : MarkAuthenticatorRSAOAEPV2Operation {

    companion object {
        fun create(context: Context): MarkAuthenticatorRSAOAEPV2Operation =
            DefaultMarkAuthenticatorRSAOAEPV2Operation(
                rsaOaep = CryptoVaultRSAOAEPAndroidKeyStore.create(),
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
        rsaOaep.generateKey(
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

    override fun encrypt(keyStoreAlias: String, plainText: String): ByteArray =
        read { rsaOaep.encrypt(keyStoreAlias, plainText.toByteArray()) }

    override fun decrypt(
        activity: FragmentActivity,
        keyStoreAlias: String,
        encryptedBytes: ByteArray,
        title: String,
        subTitle: String?,
        description: String,
        negativeText: String,
        callback: DecryptAuthenticationCallback,
        allowDeviceCredential: Boolean,
        confirmationRequired: Boolean,
    ) {
        val payloadBytes = encryptedBytes.copyOf()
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
            direct = { rsaOaep.decrypt(keyStoreAlias, payloadBytes) },
            start = {
                val operation = rsaOaep.initDecrypt(keyStoreAlias, payloadBytes)
                PendingKeyOperation(BiometricPrompt.CryptoObject(operation.cipher), operation::finish)
            },
            onSuccess = { callback.onSuccessAuthenticate(it.decodeToString()) },
        )
    }

    override fun getCertificateChain(keyStoreAlias: String): List<ByteArray> =
        read { certificateManager.getCertificateChain(keyStoreAlias) }

    override fun isBiometricChanged(keyStoreAlias: String): Boolean =
        isKeyInvalidated(ErrorConstant.KEY_PAIR_MISSING) {
            // Starting a decryption needs input as long as the key.
            rsaOaep.initDecrypt(keyStoreAlias, ByteArray(rsaOaep.getKeyInfo(keyStoreAlias).keySize / 8))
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
