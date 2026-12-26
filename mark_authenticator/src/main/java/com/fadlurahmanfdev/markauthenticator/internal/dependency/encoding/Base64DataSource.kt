package com.fadlurahmanfdev.markauthenticator.internal.dependency.encoding

internal interface Base64DataSource {
    fun encode(raw: ByteArray): String
    fun decode(encoded: String): ByteArray
}
