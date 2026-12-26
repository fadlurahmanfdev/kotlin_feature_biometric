package com.fadlurahmanfdev.markauthenticator.contracts

import com.fadlurahmanfdev.crypto_vault.model.KeyProtectionLevel

/**
 * Operation contract for [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorKeyStoreManager].
 */
interface MarkAuthenticatorKeyStoreManagerOperation {
    /** See [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorKeyStoreManager.isKeyExist]. */
    fun isKeyExist(keyStoreAlias: String): Boolean

    /** See [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorKeyStoreManager.getKeyProtectionLevel]. */
    fun getKeyProtectionLevel(keyStoreAlias: String): KeyProtectionLevel

    /** See [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorKeyStoreManager.getCertificate]. */
    fun getCertificate(keyStoreAlias: String): ByteArray

    /** See [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorKeyStoreManager.getCertificateChain]. */
    fun getCertificateChain(keyStoreAlias: String): List<ByteArray>

    /** See [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorKeyStoreManager.deleteKey]. */
    fun deleteKey(keyStoreAlias: String)
}
