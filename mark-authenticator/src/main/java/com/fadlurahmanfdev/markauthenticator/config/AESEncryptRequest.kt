package com.fadlurahmanfdev.markauthenticator.config

/**
 * What to encrypt and with which key.
 *
 * @property keyStoreAlias Name of the key in Android KeyStore.
 * @property plainText Text to encrypt, encoded as UTF-8.
 * @property aad Extra data that is authenticated but not encrypted or stored. Decryption needs the same bytes. Your
 *   app decides what goes in it. Empty by default.
 */
class AESEncryptRequest(
    val keyStoreAlias: String,
    val plainText: String,
    val aad: ByteArray = ByteArray(0),
)
