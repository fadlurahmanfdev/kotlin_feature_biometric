package com.fadlurahmanfdev.markauthenticator.config

/**
 * What to decrypt and with which key.
 *
 * @property keyStoreAlias Name of the key in Android KeyStore.
 * @property encryptedBytes Payload returned by `encrypt`.
 * @property aad The same bytes that were given to `encrypt`. Empty by default.
 */
class AESDecryptRequest(
    val keyStoreAlias: String,
    val encryptedBytes: ByteArray,
    val aad: ByteArray = ByteArray(0),
)
