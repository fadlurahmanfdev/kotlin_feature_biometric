package com.fadlurahmanfdev.mark_authenticator.internal.dependency.crypto

import javax.crypto.SecretKey

internal interface SecretKeyDataSource {
    fun loadKey(alias: String): SecretKey?
    fun isKeyExist(alias: String): Boolean
    fun generateSecretKey(
        alias: String,
        invalidatedByBiometricEnrollment: Boolean,
        isStrongBoxBacked: Boolean,
        userAuthenticationRequired: Boolean,
    ): SecretKey

    fun deleteSecretKey(alias: String)
}
