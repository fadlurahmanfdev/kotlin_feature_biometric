package com.fadlurahmanfdev.mark_authenticator.internal.dependency.crypto

import android.security.keystore.KeyProperties
import java.security.KeyPair
import java.security.PrivateKey

internal interface SecretKeyPairDataSource {
    fun loadKey(alias: String): PrivateKey?
    fun isKeyExist(alias: String): Boolean
    fun deleteKeyPair(alias: String)
    fun generate(
        alias: String,
        invalidatedByBiometricEnrollment: Boolean,
        isStrongBoxBacked: Boolean,
        userAuthenticationParametersTimeout: Int?,
        userAuthenticationParametersType: Int?,
        userAuthenticationRequired: Boolean,
    ): KeyPair
}
