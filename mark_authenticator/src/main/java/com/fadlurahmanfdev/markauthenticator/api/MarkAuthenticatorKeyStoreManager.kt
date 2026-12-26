package com.fadlurahmanfdev.markauthenticator.api

import com.fadlurahmanfdev.crypto_vault.model.KeyProtectionLevel
import com.fadlurahmanfdev.markauthenticator.contracts.MarkAuthenticatorKeyStoreManagerOperation
import com.fadlurahmanfdev.markauthenticator.exception.MarkAuthenticatorException
import com.fadlurahmanfdev.markauthenticator.internal.DefaultMarkAuthenticatorKeyStoreManagerOperation

/**
 * Android KeyStore key lifecycle for keys of any algorithm: [isKeyExist], [getKeyProtectionLevel],
 * [getCertificate], [getCertificateChain], [deleteKey].
 */
class MarkAuthenticatorKeyStoreManager internal constructor(
    private val operation: MarkAuthenticatorKeyStoreManagerOperation,
) {

    companion object {
        /** Creates a [MarkAuthenticatorKeyStoreManager] instance. */
        fun create(): MarkAuthenticatorKeyStoreManager =
            MarkAuthenticatorKeyStoreManager(DefaultMarkAuthenticatorKeyStoreManagerOperation.create())
    }

    /**
     * Returns whether Android KeyStore holds an entry under [keyStoreAlias], of any key type.
     *
     * Throws [MarkAuthenticatorException] with `UNABLE_FETCH_GET_SECRET_KEY` when the lookup fails.
     */
    fun isKeyExist(keyStoreAlias: String): Boolean = operation.isKeyExist(keyStoreAlias)

    /**
     * Returns where the key under [keyStoreAlias] is kept, for example StrongBox or the trusted environment.
     *
     * Throws [MarkAuthenticatorException] with `SECRET_KEY_MISSING` when there is no key, or
     * `UNABLE_FETCH_GET_SECRET_KEY` when it cannot be read.
     */
    fun getKeyProtectionLevel(keyStoreAlias: String): KeyProtectionLevel =
        operation.getKeyProtectionLevel(keyStoreAlias)

    /**
     * Returns the certificate (X.509 DER) of the key pair under [keyStoreAlias]. A secret key, such as an AES
     * key, has none.
     *
     * Throws [MarkAuthenticatorException] with `SECRET_KEY_MISSING` when there is no certificate under the alias,
     * or `UNABLE_FETCH_GET_SECRET_KEY` when it cannot be read.
     */
    fun getCertificate(keyStoreAlias: String): ByteArray = operation.getCertificate(keyStoreAlias)

    /**
     * Returns the certificate chain (X.509 DER) of the key pair under [keyStoreAlias], leaf first. A key generated
     * with an attestation challenge carries its proof here; it proves nothing until a server checks it.
     *
     * Throws the same errors as [getCertificate].
     */
    fun getCertificateChain(keyStoreAlias: String): List<ByteArray> =
        operation.getCertificateChain(keyStoreAlias)

    /**
     * Deletes the entry under [keyStoreAlias], of any key type. No-op when there is none. Data protected by the
     * key can no longer be opened.
     *
     * Throws [MarkAuthenticatorException] with `UNABLE_TO_DELETE_SECRET_KEY` when deletion fails.
     */
    fun deleteKey(keyStoreAlias: String) = operation.deleteKey(keyStoreAlias)
}
