package com.fadlurahmanfdev.example

import android.content.Intent
import android.os.Bundle
import android.util.Base64
import android.widget.TextView
import androidx.activity.enableEdgeToEdge
import androidx.appcompat.app.AppCompatActivity
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.recyclerview.widget.RecyclerView
import com.fadlurahmanfdev.example.data.FeatureAction
import com.fadlurahmanfdev.example.data.FeatureModel
import com.fadlurahmanfdev.example.presentation.ListExampleAdapter
import com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticator
import com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorChecker
import com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorEC
import com.fadlurahmanfdev.markauthenticator.callback.SigningAuthenticationCallback
import com.fadlurahmanfdev.markauthenticator.callback.VerifySigningAuthenticationCallback
import com.fadlurahmanfdev.markauthenticator.callback.WeakAuthenticationCallback
import com.fadlurahmanfdev.markauthenticator.exception.MarkAuthenticatorException
import com.fadlurahmanfdev.markauthenticator.enums.MarkAuthenticatorMethod

/**
 * Sample activity used to simulate each supported Mark Authenticator flow.
 */
class SelectionFeature : AppCompatActivity(), ListExampleAdapter.Callback {
    private var signatureBytes: ByteArray? = null
    private var encodedSignature: String? = null
    private lateinit var markAuthenticator: MarkAuthenticator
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
            action = FeatureAction.AES,
            title = "AES",
            description = "AES examples.",
        ),
        FeatureModel(
            featureIcon = R.drawable.baseline_developer_mode_24,
            action = FeatureAction.ECDSA,
            title = "ECDSA",
            description = "ECDSA examples.",
        ),
        FeatureModel(
            featureIcon = R.drawable.baseline_developer_mode_24,
            action = FeatureAction.RSA,
            title = "RSA",
            description = "RSA examples.",
        ),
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
            action = FeatureAction.KEY_PAIR_BIOMETRIC_CHANGED,
            title = "Is Key Pair Biometric Changed?",
            description = "Checks if biometric enrollment invalidated signing key pair.",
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
            title = "Delete Key Pair",
            description = "Deletes the signing key pair.",
        ),
        FeatureModel(
            featureIcon = R.drawable.baseline_developer_mode_24,
            action = FeatureAction.LOAD_KEY_PAIR_CERTIFICATE_CHAIN,
            title = "Load Key Pair Certificate Chains",
            description = "Load a certificate chains inside a keypair",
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

            FeatureAction.KEY_PAIR_BIOMETRIC_CHANGED -> {
                val changed = markAuthenticatorEC.isBiometricChanged(signingAlias)
                showResult("Key pair biometric changed: $changed")
            }

            FeatureAction.GENERATE_KEY_PAIR -> {
                if (markAuthenticatorEC.isKeyExist(keyStoreAlias = signingAlias)) {
                    showResult("Generate key pair error: KEY_PAIR_ALREADY_EXIST (Key pair already exists for alias: $signingAlias)")
                    return
                }

                try {
                    val isSupportStrongBox = markAuthenticator.isSupportStrongBox()

                    val publicKey = markAuthenticatorEC.generateKey(
                        keyStoreAlias = signingAlias,
                        strongBoxBacked = isSupportStrongBox,
                    )

                    showResult(
                        "Key pair generated.\n" +
                                "Public key: ${Base64.encodeToString(publicKey, Base64.NO_WRAP)}",
                    )
                } catch (exception: MarkAuthenticatorException) {
                    showResult("Generate key pair error: ${exception.code} (${exception.message})")
                } catch (exception: Throwable) {
                    showResult("Generate key pair error: ${exception.message ?: "unknown"}")
                }
            }

            FeatureAction.DELETE_KEY -> {
                markAuthenticatorEC.deleteKey(signingAlias)
                encodedSignature = null
                showResult("Key pair deleted for alias: $signingAlias")
            }

            FeatureAction.LOAD_KEY_PAIR_CERTIFICATE_CHAIN -> {
                val certificateChains = markAuthenticatorEC.getCertificateChain(signingAlias)
                certificateChains.forEachIndexed { index, certificate ->
                    println("Certificate $index, ${Base64.encodeToString(certificate, Base64.NO_WRAP)}")
                }
            }

            FeatureAction.AES -> {
                startActivity(Intent(this, AesFeatureActivity::class.java))
            }

            FeatureAction.ECDSA -> {
                startActivity(Intent(this, EcdsaFeatureActivity::class.java))
            }

            FeatureAction.RSA -> {
                startActivity(Intent(this, RsaFeatureActivity::class.java))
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
                        override fun onSuccessAuthenticate(isVerify: Boolean) {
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
