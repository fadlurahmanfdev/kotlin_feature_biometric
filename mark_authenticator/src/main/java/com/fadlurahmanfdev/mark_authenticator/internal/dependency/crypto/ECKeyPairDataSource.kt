package com.fadlurahmanfdev.mark_authenticator.internal.dependency.crypto

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.annotation.RequiresApi
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.cert.Certificate
import java.security.spec.ECGenParameterSpec

internal class ECKeyPairDataSource : SecretKeyPairDataSource {
    override fun loadKey(alias: String): PrivateKey? {
        val keyStore = KeyStore.getInstance("AndroidKeyStore")
        keyStore.load(null)

        return keyStore.getKey(alias, null) as PrivateKey?
    }

    override fun getCertificate(alias: String): Certificate {
        val keystore = KeyStore.getInstance("AndroidKeyStore")
        keystore.load(null)
        return keystore.getCertificate(alias)
    }

    override fun getCertificateChain(alias: String): Array<Certificate> {
        val keystore = KeyStore.getInstance("AndroidKeyStore")
        keystore.load(null)
        return keystore.getCertificateChain(alias)
    }

    override fun getCertificateAlias(certificate: Certificate): String {
        val keystore = KeyStore.getInstance("AndroidKeyStore")
        keystore.load(null)
        return keystore.getCertificateAlias(certificate)
    }

    override fun isKeyExist(alias: String): Boolean {
        return loadKey(alias = alias) != null
    }

    override fun deleteKeyPair(alias: String) {
        val keyStore = KeyStore.getInstance("AndroidKeyStore")
        keyStore.load(null)
        if (keyStore.containsAlias(alias)) {
            keyStore.deleteEntry(alias)
        }
    }

    @RequiresApi(Build.VERSION_CODES.M)
    override fun generate(
        alias: String,
        attestationChallenge: ByteArray?,
        invalidatedByBiometricEnrollment: Boolean,
        isStrongBoxBacked: Boolean,
        userAuthenticationParametersTimeout: Int?,
        userAuthenticationParametersType: Int?,
        userAuthenticationRequired: Boolean,
    ): KeyPair {
        val keyPairGenerator = KeyPairGenerator
            .getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")

        val parameterSpec = KeyGenParameterSpec
            .Builder(alias, KeyProperties.PURPOSE_SIGN).apply {
                setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                    if (attestationChallenge != null) {
                        setAttestationChallenge(attestationChallenge)
                    }
                }
                setDigests(KeyProperties.DIGEST_SHA256)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                    setInvalidatedByBiometricEnrollment(invalidatedByBiometricEnrollment)
                }
                setUserAuthenticationRequired(userAuthenticationRequired)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    setIsStrongBoxBacked(isStrongBoxBacked)
                }

                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    if (userAuthenticationParametersTimeout != null && userAuthenticationParametersType != null) {
                        setUserAuthenticationParameters(
                            userAuthenticationParametersTimeout,
                            userAuthenticationParametersType
                        )
                    } else {
                        setUserAuthenticationParameters(
                            0,
                            KeyProperties.AUTH_BIOMETRIC_STRONG
                        )
                    }
                }
            }
            .build()

        keyPairGenerator.initialize(parameterSpec)
        return keyPairGenerator.generateKeyPair()
    }
}