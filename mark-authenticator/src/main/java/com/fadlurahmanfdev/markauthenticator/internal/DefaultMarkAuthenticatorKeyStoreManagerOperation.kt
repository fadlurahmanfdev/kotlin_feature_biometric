package com.fadlurahmanfdev.markauthenticator.internal

import com.fadlurahmanfdev.crypto_vault.api.CryptoVaultCertificateManager
import com.fadlurahmanfdev.crypto_vault.api.CryptoVaultKeyStoreManager
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.model.KeyProtectionLevel
import com.fadlurahmanfdev.markauthenticator.contracts.MarkAuthenticatorKeyStoreManagerOperation
import com.fadlurahmanfdev.markauthenticator.exception.MarkAuthenticatorException
import com.fadlurahmanfdev.markauthenticator.internal.constant.ErrorConstant

/** KeyStore lookups and deletion through crypto_vault. */
internal class DefaultMarkAuthenticatorKeyStoreManagerOperation(
    private val keyStore: CryptoVaultKeyStoreManager,
    private val certificateManager: CryptoVaultCertificateManager,
) : MarkAuthenticatorKeyStoreManagerOperation {
    companion object {
        /** Wires the crypto_vault classes. */
        fun create(): MarkAuthenticatorKeyStoreManagerOperation =
            DefaultMarkAuthenticatorKeyStoreManagerOperation(
                keyStore = CryptoVaultKeyStoreManager.create(),
                certificateManager = CryptoVaultCertificateManager.create(),
            )
    }

    override fun isKeyExist(keyStoreAlias: String): Boolean =
        try {
            keyStore.isKeyExist(keyStoreAlias)
        } catch (e: CryptoVaultException) {
            throw MarkAuthenticatorException(
                code = ErrorConstant.UNABLE_FETCH_GET_SECRET_KEY,
                message = e.message,
                cause = e,
            )
        }

    override fun getKeyProtectionLevel(keyStoreAlias: String): KeyProtectionLevel =
        read { keyStore.getKeyProtectionLevel(keyStoreAlias) }

    override fun getCertificate(keyStoreAlias: String): ByteArray =
        read { certificateManager.getCertificate(keyStoreAlias) }

    override fun getCertificateChain(keyStoreAlias: String): List<ByteArray> =
        read { certificateManager.getCertificateChain(keyStoreAlias) }

    /** Runs [block] and turns a vault error into this library's exception. */
    private fun <T> read(block: () -> T): T =
        try {
            block()
        } catch (e: CryptoVaultException) {
            throw MarkAuthenticatorException(
                code =
                    if (e.code == CryptoVaultErrorCode.KEY_NOT_FOUND) {
                        ErrorConstant.SECRET_KEY_MISSING
                    } else {
                        ErrorConstant.UNABLE_FETCH_GET_SECRET_KEY
                    },
                message = e.message,
                cause = e,
            )
        }

    override fun deleteKey(keyStoreAlias: String) {
        if (!isKeyExist(keyStoreAlias)) return

        try {
            keyStore.deleteKey(keyStoreAlias)
        } catch (e: CryptoVaultException) {
            throw MarkAuthenticatorException(
                code = ErrorConstant.UNABLE_TO_DELETE_SECRET_KEY,
                message = "Unable to delete secret key from Android KeyStore. keyStoreAlias=$keyStoreAlias",
                cause = e,
            )
        }
    }
}
