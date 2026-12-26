package com.fadlurahmanfdev.markauthenticator.api

import com.fadlurahmanfdev.crypto_vault.model.KeyProtectionLevel
import com.fadlurahmanfdev.markauthenticator.contracts.MarkAuthenticatorKeyStoreManagerOperation
import com.fadlurahmanfdev.markauthenticator.exception.MarkAuthenticatorException
import com.fadlurahmanfdev.markauthenticator.internal.DefaultMarkAuthenticatorKeyStoreManagerOperation

/**
 * Looks up and deletes Android KeyStore entries, whatever their algorithm.
 */
class MarkAuthenticatorKeyStoreManager internal constructor(
    private val operation: MarkAuthenticatorKeyStoreManagerOperation,
) {

    companion object {
        /**
         * Creates a [MarkAuthenticatorKeyStoreManager].
         *
         * @return A new [MarkAuthenticatorKeyStoreManager].
         */
        fun create(): MarkAuthenticatorKeyStoreManager =
            MarkAuthenticatorKeyStoreManager(DefaultMarkAuthenticatorKeyStoreManagerOperation.create())
    }

    /**
     * Checks whether KeyStore holds an entry of any key type under the alias.
     *
     * @param keyStoreAlias Name of the key in Android KeyStore.
     * @return `true` when the alias is in use.
     * @throws MarkAuthenticatorException `UNABLE_FETCH_GET_SECRET_KEY` when the lookup fails.
     */
    fun isKeyExist(keyStoreAlias: String): Boolean = operation.isKeyExist(keyStoreAlias)

    /**
     * Tells where the key is kept, such as StrongBox or the trusted execution environment.
     *
     * @param keyStoreAlias Name of the key in Android KeyStore.
     * @return The protection level of the key.
     * @throws MarkAuthenticatorException `SECRET_KEY_MISSING` when there is nothing to read under the alias, or
     *   `UNABLE_FETCH_GET_SECRET_KEY` when KeyStore cannot be read.
     */
    fun getKeyProtectionLevel(keyStoreAlias: String): KeyProtectionLevel =
        operation.getKeyProtectionLevel(keyStoreAlias)

    /**
     * Reads the certificate of a key pair. A secret key, such as an AES key, has none.
     *
     * @param keyStoreAlias Name of the key in Android KeyStore.
     * @return The certificate, X.509 DER encoded.
     * @throws MarkAuthenticatorException `SECRET_KEY_MISSING` when there is nothing to read under the alias, or
     *   `UNABLE_FETCH_GET_SECRET_KEY` when KeyStore cannot be read.
     */
    fun getCertificate(keyStoreAlias: String): ByteArray = operation.getCertificate(keyStoreAlias)

    /**
     * Reads the certificate chain of a key pair. A key generated with an attestation challenge carries its proof
     * here, which means nothing until your server checks it.
     *
     * @param keyStoreAlias Name of the key in Android KeyStore.
     * @return The certificates, X.509 DER encoded, leaf first.
     * @throws MarkAuthenticatorException `SECRET_KEY_MISSING` when there is nothing to read under the alias, or
     *   `UNABLE_FETCH_GET_SECRET_KEY` when KeyStore cannot be read.
     */
    fun getCertificateChain(keyStoreAlias: String): List<ByteArray> =
        operation.getCertificateChain(keyStoreAlias)

    /**
     * Deletes the entry under the alias. Does nothing when there is none. Data protected by the key can no longer be
     * opened.
     *
     * @param keyStoreAlias Name of the key in Android KeyStore.
     * @throws MarkAuthenticatorException `UNABLE_TO_DELETE_SECRET_KEY` when deletion fails, or
     *   `UNABLE_FETCH_GET_SECRET_KEY` when KeyStore cannot be read.
     */
    fun deleteKey(keyStoreAlias: String) = operation.deleteKey(keyStoreAlias)
}
