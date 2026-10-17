package com.fadlurahmanfdev.mark_authenticator.internal.dependency.crypto

import java.security.KeyPair
import java.security.PrivateKey
import java.security.cert.Certificate

internal interface SecretKeyPairDataSource {
    fun loadKey(alias: String): PrivateKey?
    fun getCertificate(alias: String): Certificate
    fun getCertificateChain(alias: String): Array<Certificate>
    fun getCertificateAlias(certificate: Certificate): String
    fun isKeyExist(alias: String): Boolean
    fun deleteKeyPair(alias: String)
    fun generate(
        alias: String,
        attestationChallenge: ByteArray?,
        invalidatedByBiometricEnrollment: Boolean = false,
        isStrongBoxBacked: Boolean = false,
        userAuthenticationParametersTimeout: Int?,
        userAuthenticationParametersType: Int?,
        userAuthenticationRequired: Boolean = false,
    ): KeyPair
}
