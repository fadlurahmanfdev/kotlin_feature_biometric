package com.fadlurahmanfdev.example

import android.os.Bundle
import android.util.Base64
import android.util.Log
import android.widget.Button
import android.widget.TextView
import androidx.activity.enableEdgeToEdge
import androidx.appcompat.app.AppCompatActivity
import com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticator
import com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorAESV2
import com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorKeyStoreManager
import com.fadlurahmanfdev.markauthenticator.callback.DecryptAuthenticationCallback
import com.fadlurahmanfdev.markauthenticator.callback.EncryptV2AuthenticationCallback
import com.fadlurahmanfdev.markauthenticator.exception.MarkAuthenticatorException

/** The AES feature. Sub feature "Encrypt Biometric": generate a key, then encrypt with [MarkAuthenticatorAESV2]. */
class AesFeatureActivity : AppCompatActivity() {
    private lateinit var markAuthenticatorAES: MarkAuthenticatorAESV2
    private val keyStoreManager = MarkAuthenticatorKeyStoreManager.create()
    private val keyStoreAlias = "example_aes_v2_key"
    private var encryptedBytes: ByteArray? = null

    // The app decides what aad holds; encrypt and decrypt must get the same bytes.
    private val aad = "example/v1/aes"

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContentView(R.layout.activity_aes_feature)
        markAuthenticatorAES = MarkAuthenticatorAESV2.create(this)

        findViewById<Button>(R.id.btnGenerateKey).setOnClickListener { generateKey() }
        findViewById<Button>(R.id.btnBiometricChanged).setOnClickListener { isBiometricChanged() }
        findViewById<Button>(R.id.btnEncrypt).setOnClickListener { encrypt() }
        findViewById<Button>(R.id.btnDecrypt).setOnClickListener { decrypt() }
    }

    private fun generateKey() {
        val isStrongBoxSupported = MarkAuthenticator.create(this).isSupportStrongBox()
        log("isSupportStrongBox() = $isStrongBoxSupported")

        log("generateKey(keyStoreAlias = $keyStoreAlias, strongBoxBacked = $isStrongBoxSupported)")
        try {
            markAuthenticatorAES.generateKey(
                keyStoreAlias = keyStoreAlias,
                userAuthenticationValiditySeconds = 0, // authenticate on every use
                allowDeviceCredential = false, // biometric only, no PIN/pattern/password
                invalidatedByBiometricEnrollment = true, // a new biometric kills the key
                strongBoxBacked = isStrongBoxSupported,
            )
            log("success: key generated")
        } catch (e: MarkAuthenticatorException) {
            log("error: ${e.code} (${e.message})")
        }

        try {
            // STRONG_BOX or TRUSTED_ENVIRONMENT; below Android 12 only SECURE_HARDWARE.
            log("getKeyProtectionLevel() = ${keyStoreManager.getKeyProtectionLevel(keyStoreAlias)}")
        } catch (e: MarkAuthenticatorException) {
            log("error: ${e.code} (${e.message})")
        }
    }

    private fun encrypt() {
        val plainText = "Passw0rd!"
        log("encrypt(keyStoreAlias = $keyStoreAlias, plainText = $plainText, aad = $aad)")
        markAuthenticatorAES.encrypt(
            activity = this,
            keyStoreAlias = keyStoreAlias,
            plainText = plainText,
            aad = aad.toByteArray(),
            title = "Encrypt",
            subTitle = null,
            description = "Authenticate to encrypt the sample text.",
            negativeText = "Cancel",
            callback = object : EncryptV2AuthenticationCallback {
                override fun onSuccessAuthenticate(encryptedBytes: ByteArray) {
                    this@AesFeatureActivity.encryptedBytes = encryptedBytes
                    log("success: ${Base64.encodeToString(encryptedBytes, Base64.NO_WRAP)}")
                }

                override fun onFailedAuthenticate() {
                    log("failed: biometric not recognized")
                }

                override fun onErrorAuthenticate(exception: MarkAuthenticatorException) {
                    log("error: ${exception.code} (${exception.message})")
                }

                override fun onCanceled() {
                    log("canceled")
                }
            },
        )
    }

    private fun decrypt() {
        val encryptedBytes = encryptedBytes ?: return log("decrypt: nothing to decrypt, tap Encrypt first")
        log("decrypt(keyStoreAlias = $keyStoreAlias, aad = $aad)")
        markAuthenticatorAES.decrypt(
            activity = this,
            keyStoreAlias = keyStoreAlias,
            encryptedBytes = encryptedBytes,
            aad = aad.toByteArray(),
            title = "Decrypt",
            subTitle = null,
            description = "Authenticate to decrypt the sample text.",
            negativeText = "Cancel",
            callback = object : DecryptAuthenticationCallback {
                override fun onSuccessAuthenticate(plainText: String) {
                    log("success: $plainText")
                }

                override fun onFailedAuthenticate() {
                    log("failed: biometric not recognized")
                }

                override fun onErrorAuthenticate(exception: MarkAuthenticatorException) {
                    log("error: ${exception.code} (${exception.message})")
                }

                override fun onCanceled() {
                    log("canceled")
                }
            },
        )
    }

    private fun isBiometricChanged() {
        log("isBiometricChanged(keyStoreAlias = $keyStoreAlias)")
        try {
            log("success: ${markAuthenticatorAES.isBiometricChanged(keyStoreAlias)}")
        } catch (e: MarkAuthenticatorException) {
            log("error: ${e.code} (${e.message})")
        }
    }

    private fun log(message: String) {
        Log.d("AesFeature", message)
        findViewById<TextView>(R.id.tvLog).append("$message\n")
    }
}
