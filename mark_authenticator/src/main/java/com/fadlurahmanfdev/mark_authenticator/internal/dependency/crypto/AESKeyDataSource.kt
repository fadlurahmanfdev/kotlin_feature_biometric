package com.fadlurahmanfdev.mark_authenticator.internal.dependency.crypto

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.annotation.RequiresApi
import java.security.KeyStore
import java.security.cert.Certificate
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

internal class AESKeyDataSource : SecretKeyDataSource {
    override fun loadKey(alias: String): SecretKey? {
        val keyStore = KeyStore.getInstance("AndroidKeyStore")
        keyStore.load(null)
        return keyStore.getKey(alias, null) as SecretKey?
    }

    override fun isKeyExist(alias: String): Boolean {
        return loadKey(alias) != null
    }

    override fun getCertificate(alias: String): Certificate {
        val keyStore = KeyStore.getInstance("AndroidKeyStore")
        keyStore.load(null)
        return keyStore.getCertificate(alias)
    }

    override fun getCertificateChain(alias: String): Array<Certificate> {
        val keyStore = KeyStore.getInstance("AndroidKeyStore")
        keyStore.load(null)
        return keyStore.getCertificateChain(alias)
    }

    override fun getCertificateAlias(certificate: Certificate): String {
        val keyStore = KeyStore.getInstance("AndroidKeyStore")
        keyStore.load(null)
        return keyStore.getCertificateAlias(certificate)
    }

    @RequiresApi(Build.VERSION_CODES.M)
    override fun generateSecretKey(
        alias: String,
        attestationChallenge: ByteArray?,
        invalidatedByBiometricEnrollment: Boolean,
        isStrongBoxBacked: Boolean,
        userAuthenticationRequired: Boolean,
    ): SecretKey {
        val keyGenerator =
            KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        val spec = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        ).apply {
            setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            setUserAuthenticationRequired(userAuthenticationRequired)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                setIsStrongBoxBacked(isStrongBoxBacked)
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                setInvalidatedByBiometricEnrollment(invalidatedByBiometricEnrollment)
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                setAttestationChallenge(attestationChallenge)
            }
        }.build()
        keyGenerator.init(spec)
        return keyGenerator.generateKey()
    }

    override fun deleteSecretKey(alias: String) {
        val keyStore = KeyStore.getInstance("AndroidKeyStore")
        keyStore.load(null)
        keyStore.deleteEntry(alias)
    }
}
