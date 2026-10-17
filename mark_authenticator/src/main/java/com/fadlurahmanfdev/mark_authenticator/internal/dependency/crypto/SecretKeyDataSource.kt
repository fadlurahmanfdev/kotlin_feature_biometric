package com.fadlurahmanfdev.mark_authenticator.internal.dependency.crypto

import java.security.cert.Certificate
import javax.crypto.SecretKey

internal interface SecretKeyDataSource {
    fun loadKey(alias: String): SecretKey?
    fun isKeyExist(alias: String): Boolean
    fun getCertificate(alias: String): Certificate
    fun getCertificateChain(alias: String): Array<Certificate>
    fun getCertificateAlias(certificate: Certificate): String
    fun generateSecretKey(
        alias: String,
        attestationChallenge: ByteArray?,
        invalidatedByBiometricEnrollment: Boolean = false,
        isStrongBoxBacked: Boolean = false,
        userAuthenticationRequired: Boolean = false,
    ): SecretKey

    fun deleteSecretKey(alias: String)
}
