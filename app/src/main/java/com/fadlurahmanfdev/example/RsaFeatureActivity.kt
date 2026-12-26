package com.fadlurahmanfdev.example

import android.os.Build
import android.os.Bundle
import android.util.Base64
import android.util.Log
import android.widget.Button
import android.widget.TextView
import androidx.activity.enableEdgeToEdge
import androidx.appcompat.app.AppCompatActivity
import com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticator
import com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorKeyStoreManager
import com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorRSAOAEPV2
import com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorRSAPSSV2
import com.fadlurahmanfdev.markauthenticator.callback.DecryptAuthenticationCallback
import com.fadlurahmanfdev.markauthenticator.callback.SigningAuthenticationCallback
import com.fadlurahmanfdev.markauthenticator.exception.MarkAuthenticatorException
import kotlin.concurrent.thread

/**
 * The RSA feature. Sub feature "Encrypt Biometric" (OAEP): generate a key, encrypt, then decrypt. Sub feature
 * "Signing Biometric" (PSS): generate a key, sign, then verify.
 */
class RsaFeatureActivity : AppCompatActivity() {
    private lateinit var markAuthenticatorRSAPSS: MarkAuthenticatorRSAPSSV2
    private val keyStoreManager = MarkAuthenticatorKeyStoreManager.create()

    // One RSA key has one purpose, so each sub feature has its own alias.
    private val oaepKeyStoreAlias = "example_rsa_oaep_v2_key"
    private val pssKeyStoreAlias = "example_rsa_pss_v2_key"
    private var encryptedBytes: ByteArray? = null
    private var signatureBytes: ByteArray? = null
    private val plainText = "Passw0rd!"

    // The app decides what gets signed; verify must get the same bytes.
    private val message = "example/v1/rsa-pss|Passw0rd!"

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContentView(R.layout.activity_rsa_feature)
        markAuthenticatorRSAPSS = MarkAuthenticatorRSAPSSV2.create(this)

        findViewById<Button>(R.id.btnOaepGenerateKey).setOnClickListener { generateOaepKey() }
        findViewById<Button>(R.id.btnOaepEncrypt).setOnClickListener { encrypt() }
        findViewById<Button>(R.id.btnOaepDecrypt).setOnClickListener { decrypt() }
        findViewById<Button>(R.id.btnOaepBiometricChanged).setOnClickListener { isOaepBiometricChanged() }
        findViewById<Button>(R.id.btnPssGenerateKey).setOnClickListener { generatePssKey() }
        findViewById<Button>(R.id.btnPssSign).setOnClickListener { sign() }
        findViewById<Button>(R.id.btnPssVerify).setOnClickListener { verify() }
        findViewById<Button>(R.id.btnPssBiometricChanged).setOnClickListener { isPssBiometricChanged() }
    }

    private fun generateOaepKey() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.VANILLA_ICE_CREAM) {
            return log("RSA-OAEP needs Android 15 or newer")
        }
        val isStrongBoxSupported = MarkAuthenticator.create(this).isSupportStrongBox()
        log("isSupportStrongBox() = $isStrongBoxSupported")

        log("generateKey(keyStoreAlias = $oaepKeyStoreAlias, strongBoxBacked = $isStrongBoxSupported)")
        // RSA key generation takes seconds, so keep it off the main thread.
        thread {
            try {
                val publicKey = MarkAuthenticatorRSAOAEPV2.create(this).generateKey(
                    keyStoreAlias = oaepKeyStoreAlias,
                    userAuthenticationValiditySeconds = 0, // authenticate on every use
                    allowDeviceCredential = false, // biometric only, no PIN/pattern/password
                    invalidatedByBiometricEnrollment = true, // a new biometric kills the key
                    strongBoxBacked = isStrongBoxSupported, // StrongBox only makes 2048-bit keys
                )
                log("success: public key = ${publicKey.toBase64()}")
                log("getKeyProtectionLevel() = ${keyStoreManager.getKeyProtectionLevel(oaepKeyStoreAlias)}")
            } catch (e: MarkAuthenticatorException) {
                log("error: ${e.code} (${e.message})")
            }
        }
    }

    private fun encrypt() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.VANILLA_ICE_CREAM) {
            return log("RSA-OAEP needs Android 15 or newer")
        }
        log("encrypt(keyStoreAlias = $oaepKeyStoreAlias, plainText = $plainText)")
        try {
            // Uses the public key, so there is no prompt.
            val result = MarkAuthenticatorRSAOAEPV2.create(this).encrypt(oaepKeyStoreAlias, plainText)
            encryptedBytes = result
            log("success: ${result.toBase64()}")
        } catch (e: MarkAuthenticatorException) {
            log("error: ${e.code} (${e.message})")
        }
    }

    private fun decrypt() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.VANILLA_ICE_CREAM) {
            return log("RSA-OAEP needs Android 15 or newer")
        }
        val encryptedBytes = encryptedBytes ?: return log("decrypt: nothing to decrypt, tap Encrypt first")
        log("decrypt(keyStoreAlias = $oaepKeyStoreAlias)")
        MarkAuthenticatorRSAOAEPV2.create(this).decrypt(
            activity = this,
            keyStoreAlias = oaepKeyStoreAlias,
            encryptedBytes = encryptedBytes,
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

    private fun isOaepBiometricChanged() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.VANILLA_ICE_CREAM) {
            return log("RSA-OAEP needs Android 15 or newer")
        }
        log("isBiometricChanged(keyStoreAlias = $oaepKeyStoreAlias)")
        try {
            log("success: ${MarkAuthenticatorRSAOAEPV2.create(this).isBiometricChanged(oaepKeyStoreAlias)}")
        } catch (e: MarkAuthenticatorException) {
            log("error: ${e.code} (${e.message})")
        }
    }

    private fun generatePssKey() {
        val isStrongBoxSupported = MarkAuthenticator.create(this).isSupportStrongBox()
        log("isSupportStrongBox() = $isStrongBoxSupported")

        log("generateKey(keyStoreAlias = $pssKeyStoreAlias, strongBoxBacked = $isStrongBoxSupported)")
        // RSA key generation takes seconds, so keep it off the main thread.
        thread {
            try {
                val publicKey = markAuthenticatorRSAPSS.generateKey(
                    keyStoreAlias = pssKeyStoreAlias,
                    userAuthenticationValiditySeconds = 0, // authenticate on every use
                    allowDeviceCredential = false, // biometric only, no PIN/pattern/password
                    invalidatedByBiometricEnrollment = true, // a new biometric kills the key
                    strongBoxBacked = isStrongBoxSupported, // StrongBox only makes 2048-bit keys
                )
                log("success: public key = ${publicKey.toBase64()}")
                log("getKeyProtectionLevel() = ${keyStoreManager.getKeyProtectionLevel(pssKeyStoreAlias)}")
            } catch (e: MarkAuthenticatorException) {
                log("error: ${e.code} (${e.message})")
            }
        }
    }

    private fun sign() {
        log("sign(keyStoreAlias = $pssKeyStoreAlias, message = $message)")
        markAuthenticatorRSAPSS.sign(
            activity = this,
            keyStoreAlias = pssKeyStoreAlias,
            data = message.toByteArray(),
            title = "Sign",
            subTitle = null,
            description = "Authenticate to sign the sample message.",
            negativeText = "Cancel",
            callback = object : SigningAuthenticationCallback {
                override fun onSuccessAuthenticate(signatureBytes: ByteArray) {
                    this@RsaFeatureActivity.signatureBytes = signatureBytes
                    log("success: ${signatureBytes.toBase64()}")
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

    private fun verify() {
        val signatureBytes = signatureBytes ?: return log("verify: nothing to verify, tap Sign first")
        log("verify(keyStoreAlias = $pssKeyStoreAlias, message = $message)")
        try {
            val isValid = markAuthenticatorRSAPSS.verify(pssKeyStoreAlias, message.toByteArray(), signatureBytes)
            log("success: isValid = $isValid")
        } catch (e: MarkAuthenticatorException) {
            log("error: ${e.code} (${e.message})")
        }
    }

    private fun isPssBiometricChanged() {
        log("isBiometricChanged(keyStoreAlias = $pssKeyStoreAlias)")
        try {
            log("success: ${markAuthenticatorRSAPSS.isBiometricChanged(pssKeyStoreAlias)}")
        } catch (e: MarkAuthenticatorException) {
            log("error: ${e.code} (${e.message})")
        }
    }

    private fun ByteArray.toBase64() = Base64.encodeToString(this, Base64.NO_WRAP)

    private fun log(message: String) {
        Log.d("RsaFeature", message)
        runOnUiThread { findViewById<TextView>(R.id.tvLog).append("$message\n") }
    }
}
