package com.fadlurahmanfdev.example

import android.os.Build
import android.os.Bundle
import android.util.Base64
import android.widget.TextView
import androidx.activity.enableEdgeToEdge
import androidx.appcompat.app.AppCompatActivity
import androidx.biometric.BiometricPrompt
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.recyclerview.widget.RecyclerView
import com.fadlurahmanfdev.example.data.FeatureAction
import com.fadlurahmanfdev.example.data.FeatureModel
import com.fadlurahmanfdev.example.presentation.ListExampleAdapter
import com.fadlurahmanfdev.mark_authenticator.api.MarkAuthenticator
import com.fadlurahmanfdev.mark_authenticator.api.MarkAuthenticatorAES
import com.fadlurahmanfdev.mark_authenticator.api.MarkAuthenticatorChecker
import com.fadlurahmanfdev.mark_authenticator.api.MarkAuthenticatorEC
import com.fadlurahmanfdev.mark_authenticator.api.callback.DecryptAuthenticationCallback
import com.fadlurahmanfdev.mark_authenticator.api.callback.EncryptAuthenticationCallback
import com.fadlurahmanfdev.mark_authenticator.api.callback.SigningAuthenticationCallback
import com.fadlurahmanfdev.mark_authenticator.api.callback.VerifySigningAuthenticationCallback
import com.fadlurahmanfdev.mark_authenticator.api.callback.WeakAuthenticationCallback
import com.fadlurahmanfdev.mark_authenticator.domain.exception.MarkAuthenticatorException
import com.fadlurahmanfdev.mark_authenticator.domain.enums.MarkAuthenticatorMethod

/**
 * Sample activity used to simulate each supported Mark Authenticator flow.
 */
class SelectionFeature : AppCompatActivity(), ListExampleAdapter.Callback {
    private var encryptedBytes: ByteArray? = null
    private var encodedEncrypted: String? = null
    private var ivKeyBytes: ByteArray? = null
    private var encodedIVKey: String? = null
    private var signatureBytes: ByteArray? = null
    private var encodedSignature: String? = null
    private val encryptionAlias = "sample_mark_authenticator_alias"
    private val plainText = "PASSW0RD"
    private lateinit var markAuthenticator: MarkAuthenticator
    private lateinit var markAuthenticatorAES: MarkAuthenticatorAES
    private lateinit var markAuthenticatorEC: MarkAuthenticatorEC
    private lateinit var markAuthenticatorChecker: MarkAuthenticatorChecker
    private lateinit var resultTextView: TextView
    private val signingAlias = "sample_mark_authenticator_signing_alias"
    private val attestationChallenge = "attestation_challenge"
    private val signingText = "example_fake_challenge"

    // Keep this list in the same order as README feature walkthrough.
    private val featureItems = listOf(
        FeatureModel(
            featureIcon = R.drawable.baseline_developer_mode_24,
            action = FeatureAction.SUPPORT_FINGERPRINT,
            title = "Is Device Support Fingerprint?",
            description = "Checks if fingerprint hardware is available.",
        ),
        FeatureModel(
            featureIcon = R.drawable.baseline_developer_mode_24,
            action = FeatureAction.SUPPORT_FACE_AUTH,
            title = "Is Device Support Face Authentication?",
            description = "Checks if face authentication hardware is available.",
        ),
        FeatureModel(
            featureIcon = R.drawable.baseline_developer_mode_24,
            action = FeatureAction.SUPPORT_BIOMETRIC,
            title = "Is Device Support Biometric?",
            description = "Checks if any biometric auth method is available.",
        ),
        FeatureModel(
            featureIcon = R.drawable.baseline_developer_mode_24,
            action = FeatureAction.BIOMETRIC_ENROLLED,
            title = "Is Any Biometric Enrolled?",
            description = "Checks whether biometric credentials are enrolled.",
        ),
        FeatureModel(
            featureIcon = R.drawable.baseline_developer_mode_24,
            action = FeatureAction.DEVICE_CREDENTIAL_ENROLLED,
            title = "Is Device Credential Enrolled?",
            description = "Checks PIN/pattern/password enrollment.",
        ),
        FeatureModel(
            featureIcon = R.drawable.baseline_developer_mode_24,
            action = FeatureAction.BIOMETRIC_STATUS,
            title = "Check Biometric Authenticator Status",
            description = "Returns normalized biometric status.",
        ),
        FeatureModel(
            featureIcon = R.drawable.baseline_developer_mode_24,
            action = FeatureAction.DEVICE_CREDENTIAL_STATUS,
            title = "Check Device Credential Status",
            description = "Returns normalized device credential status.",
        ),
        FeatureModel(
            featureIcon = R.drawable.baseline_developer_mode_24,
            action = FeatureAction.PROMPT_BIOMETRIC,
            title = "Prompt Weak Biometric",
            description = "Shows biometric prompt and captures callback result.",
        ),
        FeatureModel(
            featureIcon = R.drawable.baseline_developer_mode_24,
            action = FeatureAction.PROMPT_DEVICE_CREDENTIAL,
            title = "Prompt Device Credential",
            description = "Shows device credential prompt and captures callback result.",
        ),
        FeatureModel(
            featureIcon = R.drawable.baseline_developer_mode_24,
            action = FeatureAction.SECRET_KEY_BIOMETRIC_CHANGED,
            title = "Is Secret Key Biometric Changed?",
            description = "Checks if biometric enrollment invalidated encryption key.",
        ),
        FeatureModel(
            featureIcon = R.drawable.baseline_developer_mode_24,
            action = FeatureAction.KEY_PAIR_BIOMETRIC_CHANGED,
            title = "Is Key Pair Biometric Changed?",
            description = "Checks if biometric enrollment invalidated signing key pair.",
        ),
        FeatureModel(
            featureIcon = R.drawable.baseline_developer_mode_24,
            action = FeatureAction.GENERATE_SECRET_KEY,
            title = "Generate Secret Key",
            description = "Creates encryption key and returns error if alias already exists.",
        ),
        FeatureModel(
            featureIcon = R.drawable.baseline_developer_mode_24,
            action = FeatureAction.GENERATE_KEY_PAIR,
            title = "Generate Key Pair",
            description = "Creates signing key pair and returns error if alias already exists.",
        ),
        FeatureModel(
            featureIcon = R.drawable.baseline_developer_mode_24,
            action = FeatureAction.DELETE_KEY,
            title = "Delete Keys",
            description = "Deletes both encryption secret key and signing key pair.",
        ),
        FeatureModel(
            featureIcon = R.drawable.baseline_developer_mode_24,
            action = FeatureAction.LOAD_KEY_PAIR_CERTIFICATE_CHAIN,
            title = "Load Key Pair Certificate Chains",
            description = "Load a certificate chains inside a keypair",
        ),
        FeatureModel(
            featureIcon = R.drawable.baseline_developer_mode_24,
            action = FeatureAction.ENCRYPT,
            title = "Encrypt (Strong Biometric)",
            description = "Authenticates and encrypts sample text.",
        ),
        FeatureModel(
            featureIcon = R.drawable.baseline_developer_mode_24,
            action = FeatureAction.DECRYPT,
            title = "Decrypt (Strong Biometric)",
            description = "Authenticates and decrypts previously encrypted text.",
        ),
        FeatureModel(
            featureIcon = R.drawable.baseline_developer_mode_24,
            action = FeatureAction.SIGNING,
            title = "Signing (Strong Biometric)",
            description = "Authenticates and signs sample text with EC key pair.",
        ),
        FeatureModel(
            featureIcon = R.drawable.baseline_developer_mode_24,
            action = FeatureAction.VERIFY,
            title = "Verify (Strong Biometric)",
            description = "Authenticates and verify sample text with EC key pair.",
        ),
    )

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContentView(R.layout.activity_selection_feature)

        ViewCompat.setOnApplyWindowInsetsListener(findViewById(R.id.main)) { view, insets ->
            val systemBars = insets.getInsets(WindowInsetsCompat.Type.systemBars())
            view.setPadding(systemBars.left, systemBars.top, systemBars.right, systemBars.bottom)
            insets
        }

        markAuthenticator = MarkAuthenticator.create(this)
        markAuthenticatorAES = MarkAuthenticatorAES.create()
        markAuthenticatorEC = MarkAuthenticatorEC.create(this)
        markAuthenticatorChecker = MarkAuthenticatorChecker.create(this)
        resultTextView = findViewById(R.id.tvResult)

        val recyclerView = findViewById<RecyclerView>(R.id.rv)
        recyclerView.setHasFixedSize(true)
        recyclerView.setItemViewCacheSize(featureItems.size)

        val adapter = ListExampleAdapter()
        adapter.setCallback(this)
        adapter.setList(featureItems)
        recyclerView.adapter = adapter

        showResult("Tap any item below to simulate a library flow.")
    }

    override fun onClicked(item: FeatureModel) {
        when (item.action) {
            FeatureAction.SUPPORT_FINGERPRINT -> {
                showResult("Fingerprint support: ${markAuthenticatorChecker.isDeviceSupportFingerprint()}")
            }

            FeatureAction.SUPPORT_FACE_AUTH -> {
                showResult("Face auth support: ${markAuthenticatorChecker.isDeviceSupportFaceAuth()}")
            }

            FeatureAction.SUPPORT_BIOMETRIC -> {
                showResult("Biometric support: ${markAuthenticatorChecker.isDeviceSupportBiometric()}")
            }

            FeatureAction.BIOMETRIC_ENROLLED -> {
                showResult("Biometric enrolled: ${markAuthenticatorChecker.isBiometricEnrolled()}")
            }

            FeatureAction.DEVICE_CREDENTIAL_ENROLLED -> {
                showResult("Device credential enrolled: ${markAuthenticatorChecker.isDeviceCredentialEnrolled()}")
            }

            FeatureAction.BIOMETRIC_STATUS -> {
                val status =
                    markAuthenticatorChecker.checkAuthenticatorStatus(MarkAuthenticatorMethod.BIOMETRIC)
                showResult("Biometric status: $status")
            }

            FeatureAction.DEVICE_CREDENTIAL_STATUS -> {
                val status =
                    markAuthenticatorChecker.checkAuthenticatorStatus(MarkAuthenticatorMethod.DEVICE_CREDENTIAL)
                showResult("Device credential status: $status")
            }

            FeatureAction.PROMPT_BIOMETRIC -> {
                markAuthenticator.authenticateBiometric(
                    activity = this,
                    title = "Weak Biometric Authentication",
                    subTitle = "Sample Demo",
                    description = "Authenticate to simulate weak biometric flow.",
                    negativeText = "Cancel",
                    confirmationRequired = true,
                    callback = object : WeakAuthenticationCallback {
                        override fun onSuccessAuthenticate() {
                            showResult("Weak biometric authentication succeeded.")
                        }

                        override fun onErrorAuthenticate(exception: MarkAuthenticatorException) {
                            showResult("Weak biometric error: ${exception.code} (${exception.message})")
                        }

                        override fun onFailedAuthenticate() {
                            showResult("Weak biometric failed. Try again.")
                        }

                        override fun onCanceled() {
                            showResult("Weak biometric canceled by user.")
                        }
                    },
                )
            }

            FeatureAction.PROMPT_DEVICE_CREDENTIAL -> {
                markAuthenticator.authenticateDeviceCredential(
                    activity = this,
                    title = "Device Credential Authentication",
                    subTitle = "Sample Demo",
                    description = "Authenticate to simulate device credential flow.",
                    negativeText = "Cancel",
                    confirmationRequired = true,
                    callback = object : WeakAuthenticationCallback {
                        override fun onSuccessAuthenticate() {
                            showResult("Device credential authentication succeeded.")
                        }

                        override fun onErrorAuthenticate(exception: MarkAuthenticatorException) {
                            showResult("Device credential error: ${exception.code} (${exception.message})")
                        }

                        override fun onFailedAuthenticate() {
                            showResult("Device credential failed. Try again.")
                        }

                        override fun onCanceled() {
                            showResult("Device credential canceled by user.")
                        }
                    },
                )
            }

            FeatureAction.SECRET_KEY_BIOMETRIC_CHANGED -> {
                val changed = markAuthenticatorAES.isBiometricChanged(encryptionAlias)
                showResult("Secret key biometric changed: $changed")
            }

            FeatureAction.KEY_PAIR_BIOMETRIC_CHANGED -> {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                    val changed = markAuthenticator.isKeyPairBiometricChanged(signingAlias)
                    showResult("Key pair biometric changed: $changed")
                } else {
                    showResult("Device not supported to check key pair biometric changed")
                }
            }

            FeatureAction.GENERATE_SECRET_KEY -> {
                if (markAuthenticatorAES.isKeyExist(keyStoreAlias = encryptionAlias)) {
                    showResult("Generate secret key error: SECRET_KEY_ALREADY_EXIST (Secret key already exists for alias: $encryptionAlias)")
                    return
                }

                try {
                    val isSupportStrongBox = markAuthenticator.isSupportStrongBox()

                    markAuthenticatorAES.generateKey(
                        keyStoreAlias = encryptionAlias,
                        attestationChallenge = attestationChallenge.toByteArray(),
                        invalidatedByBiometricEnrollment = true,
                        strongBoxBacked = isSupportStrongBox,
                        userAuthenticationRequired = true,
                    )
                    showResult("Secret key generated for alias: $encryptionAlias")
                } catch (exception: MarkAuthenticatorException) {
                    showResult("Generate secret key error: ${exception.code} (${exception.message})")
                } catch (exception: Throwable) {
                    showResult("Generate secret key error: ${exception.message ?: "unknown"}")
                }
            }

            FeatureAction.GENERATE_KEY_PAIR -> {
                if (Build.VERSION.SDK_INT < Build.VERSION_CODES.M) {
                    showResult("Device not supported to generate key pair")
                    return
                }

                if (markAuthenticatorEC.isKeyExist(keyStoreAlias = signingAlias)) {
                    showResult("Generate key pair error: KEY_PAIR_ALREADY_EXIST (Key pair already exists for alias: $signingAlias)")
                    return
                }

                try {
                    val isSupportStrongBox = markAuthenticator.isSupportStrongBox()

                    val keyPair = markAuthenticatorEC.generateKey(
                        keyStoreAlias = signingAlias,
                        attestationChallenge = attestationChallenge.toByteArray(),
                        invalidatedByBiometricEnrollment = true,
                        strongBoxBacked = isSupportStrongBox,
                        userAuthenticationRequired = true,
                    )

                    showResult(
                        "Key pair generated.\n" +
                                "Public key: ${Base64.encodeToString(keyPair.public.encoded, Base64.NO_WRAP)}",
                    )
                } catch (exception: MarkAuthenticatorException) {
                    showResult("Generate key pair error: ${exception.code} (${exception.message})")
                } catch (exception: Throwable) {
                    showResult("Generate key pair error: ${exception.message ?: "unknown"}")
                }
            }

            FeatureAction.DELETE_KEY -> {
                markAuthenticatorAES.deleteKey(encryptionAlias)
                markAuthenticator.deleteKeyPair(signingAlias)
                encryptedBytes = null
                encodedEncrypted = null
                ivKeyBytes = null
                encodedIVKey = null
                encodedSignature = null
                showResult("Keys deleted for aliases: $encryptionAlias, $signingAlias")
            }

            FeatureAction.LOAD_KEY_PAIR_CERTIFICATE_CHAIN -> {
                val certificateChains = markAuthenticator.getCertificateChain(signingAlias)
                certificateChains.forEachIndexed { index, certificate ->
                    println("Certificate $index, ${Base64.encodeToString(certificate.encoded, Base64.NO_WRAP)}")
                    println("Certificate $index, ${certificate.type}")
                }
            }

            FeatureAction.ENCRYPT -> {
                try {
                    markAuthenticatorAES.encrypt(
                        activity = this,
                        keyStoreAlias = encryptionAlias,
                        title = "Encrypt",
                        subTitle = "Strong Biometric",
                        description = "Authenticate to encrypt sample text.",
                        negativeText = "Cancel",
                        confirmationRequired = false,
                        text = plainText,
                        callback = object : EncryptAuthenticationCallback {
                            override fun onSuccessAuthenticate(
                                cryptoObject: BiometricPrompt.CryptoObject,
                                encryptedBytes: ByteArray,
                                ivKeyBytes: ByteArray
                            ) {
                                this@SelectionFeature.encryptedBytes = encryptedBytes
                                this@SelectionFeature.encodedEncrypted = Base64.encodeToString(encryptedBytes ,
                                    Base64.NO_WRAP)
                                val encodedEncryptedText = Base64.encodeToString(encryptedBytes, Base64.NO_WRAP)
                                this@SelectionFeature.ivKeyBytes = ivKeyBytes
                                this@SelectionFeature.encodedIVKey = Base64.encodeToString(ivKeyBytes,
                                    Base64.NO_WRAP)
                                val encodedIvKey = Base64.encodeToString(ivKeyBytes, Base64.NO_WRAP)
                                showResult(
                                    "Encryption success.\n" +
                                            "Encrypted: $encodedEncryptedText\n" +
                                            "Encoded IV: $encodedIvKey\n",
                                )
                            }

                            override fun onCanceled() {
                                showResult("Encrypt canceled by user.")
                            }

                            override fun onFailedAuthenticate() {
                                showResult("Encrypt failed. Try again.")
                            }

                            override fun onErrorAuthenticate(exception: MarkAuthenticatorException) {
                                showResult("Encrypt error: ${exception.code} (${exception.message})")
                            }
                        },
                    )
                } catch (e : Throwable) {
                    showResult("Device not supported to perform encrypt authentication: ${e.message}")
                }

            }

            FeatureAction.DECRYPT -> {
                val localEncryptedBytes = encryptedBytes
                val localIVKeyBytes = ivKeyBytes
                if (localEncryptedBytes == null || localIVKeyBytes == null) {
                    showResult("No encrypted payload found. Run Encrypt first.")
                    return
                }

                markAuthenticatorAES.decrypt(
                    activity = this,
                    keyStoreAlias = encryptionAlias,
                    title = "Decrypt",
                    ivKeyBytes = localIVKeyBytes,
                    encryptedBytes = localEncryptedBytes,
                    subTitle = "Strong Biometric",
                    description = "Authenticate to decrypt sample text.",
                    negativeText = "Cancel",
                    confirmationRequired = false,
                    callback = object : DecryptAuthenticationCallback {
                        override fun onSuccessAuthenticate(
                            cryptoObject: BiometricPrompt.CryptoObject,
                            plainText: String
                        ) {
                            showResult("Decryption success. Plain text: $plainText")
                        }

                        override fun onCanceled() {
                            showResult("Decrypt canceled by user.")
                        }

                        override fun onFailedAuthenticate() {
                            showResult("Decrypt failed. Try again.")
                        }

                        override fun onErrorAuthenticate(exception: MarkAuthenticatorException) {
                            showResult("Decrypt error: ${exception.code} (${exception.message})")
                        }
                    },
                )
            }

            FeatureAction.SIGNING -> {
                markAuthenticatorEC.signing(
                    activity = this,
                    keyStoreAlias = signingAlias,
                    text = signingText,
                    title = "Signing",
                    subTitle = "Strong Biometric",
                    description = "Authenticate to sign sample text.",
                    negativeText = "Cancel",
                    confirmationRequired = true,
                    callback = object : SigningAuthenticationCallback {
                        override fun onSuccessAuthenticate(
                            cryptoObject: BiometricPrompt.CryptoObject,
                            signatureBytes: ByteArray
                        ) {
                            this@SelectionFeature.signatureBytes = signatureBytes
                            this@SelectionFeature.encodedSignature = Base64.encodeToString(signatureBytes,
                                Base64.NO_WRAP)
                            showResult(
                                "Signing success.\n" +
                                        "Text: $signingText\n" +
                                        "Signature: $encodedSignature",
                            )
                        }

                        override fun onCanceled() {
                            showResult("Signing canceled by user.")
                        }

                        override fun onFailedAuthenticate() {
                            showResult("Signing failed. Try again.")
                        }

                        override fun onErrorAuthenticate(exception: MarkAuthenticatorException) {
                            showResult("Signing error: ${exception.code} (${exception.message})")
                        }
                    },
                )
            }

            FeatureAction.VERIFY -> {
                val localSignatureBytes = signatureBytes

                if (localSignatureBytes == null) {
                    showResult("No signature payload found. Run Encrypt first.")
                    return
                }

                markAuthenticatorEC.verify(
                    activity = this,
                    keyStoreAlias = signingAlias,
                    text = signingText,
                    signatureBytes = localSignatureBytes,
                    title = "Verify",
                    subTitle = "Strong Biometric",
                    description = "Authenticate to sign sample text.",
                    negativeText = "Cancel",
                    confirmationRequired = true,
                    callback = object : VerifySigningAuthenticationCallback {
                        override fun onSuccessAuthenticate(
                            cryptoObject: BiometricPrompt.CryptoObject,
                            isVerify: Boolean
                        ) {
                            showResult(
                                "Verify Signing success.\n" +
                                        "is Verify: $isVerify",
                            )
                        }

                        override fun onCanceled() {
                            showResult("Signing canceled by user.")
                        }

                        override fun onFailedAuthenticate() {
                            showResult("Signing failed. Try again.")
                        }

                        override fun onErrorAuthenticate(exception: MarkAuthenticatorException) {
                            showResult("Signing error: ${exception.code} (${exception.message})")
                        }
                    },
                )
            }
        }
    }

    private fun showResult(message: String) {
        resultTextView.text = message
    }
}
