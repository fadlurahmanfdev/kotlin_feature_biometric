package com.fadlurahmanfdev.example

import android.content.Intent
import android.os.Bundle
import android.util.Base64
import com.fadlurahmanfdev.example.data.FeatureAction
import com.fadlurahmanfdev.example.data.FeatureModel
import com.fadlurahmanfdev.example.presentation.FeatureListActivity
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
class SelectionFeature : FeatureListActivity() {
    override val screenTitle = "Example App"
    override val showBack = false

    private var signatureBytes: ByteArray? = null
    private var encodedSignature: String? = null
    private lateinit var markAuthenticator: MarkAuthenticator
    private lateinit var markAuthenticatorEC: MarkAuthenticatorEC
    private lateinit var markAuthenticatorChecker: MarkAuthenticatorChecker
    private val signingAlias = "sample_mark_authenticator_signing_alias"
    private val attestationChallenge = "attestation_challenge"
    private val signingText = "example_fake_challenge"

    override val items = listOf(
        feature(FeatureAction.AES, "AES", "AES examples.", R.drawable.ic_lock, hasSubFeature = true),
        feature(FeatureAction.ECDSA, "ECDSA", "ECDSA examples.", R.drawable.ic_edit, hasSubFeature = true),
        feature(FeatureAction.ED25519, "Ed25519", "Ed25519 signing examples.", R.drawable.ic_edit, hasSubFeature = true),
        feature(FeatureAction.RSA_OAEP, "RSA OAEP", "RSA encryption examples.", R.drawable.ic_lock, hasSubFeature = true),
        feature(FeatureAction.RSA_PSS, "RSA PSS", "RSA signing examples.", R.drawable.ic_edit, hasSubFeature = true),
        feature(FeatureAction.SUPPORT_FINGERPRINT, "Is Device Support Fingerprint?", "Checks if fingerprint hardware is available."),
        feature(FeatureAction.SUPPORT_FACE_AUTH, "Is Device Support Face Authentication?", "Checks if face authentication hardware is available."),
        feature(FeatureAction.SUPPORT_BIOMETRIC, "Is Device Support Biometric?", "Checks if any biometric auth method is available."),
        feature(FeatureAction.BIOMETRIC_ENROLLED, "Is Any Biometric Enrolled?", "Checks whether biometric credentials are enrolled."),
        feature(FeatureAction.DEVICE_CREDENTIAL_ENROLLED, "Is Device Credential Enrolled?", "Checks PIN/pattern/password enrollment."),
        feature(FeatureAction.BIOMETRIC_STATUS, "Check Biometric Authenticator Status", "Returns normalized biometric status."),
        feature(FeatureAction.DEVICE_CREDENTIAL_STATUS, "Check Device Credential Status", "Returns normalized device credential status."),
        feature(FeatureAction.PROMPT_BIOMETRIC, "Prompt Weak Biometric", "Shows biometric prompt and captures callback result.", showsPrompt = true),
        feature(FeatureAction.PROMPT_DEVICE_CREDENTIAL, "Prompt Device Credential", "Shows device credential prompt and captures callback result.", showsPrompt = true),
        feature(FeatureAction.KEY_PAIR_BIOMETRIC_CHANGED, "Is Key Pair Biometric Changed?", "Checks if biometric enrollment invalidated signing key pair."),
        feature(FeatureAction.GENERATE_KEY_PAIR, "Generate Key Pair", "Creates signing key pair and returns error if alias already exists."),
        feature(FeatureAction.DELETE_KEY, "Delete Key Pair", "Deletes the signing key pair."),
        feature(FeatureAction.LOAD_KEY_PAIR_CERTIFICATE_CHAIN, "Load Key Pair Certificate Chains", "Load a certificate chains inside a keypair"),
        feature(FeatureAction.SIGNING, "Signing (Strong Biometric)", "Authenticates and signs sample text with EC key pair.", showsPrompt = true),
        feature(FeatureAction.VERIFY, "Verify (Strong Biometric)", "Authenticates and verify sample text with EC key pair.", showsPrompt = true),
    )

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        markAuthenticator = MarkAuthenticator.create(this)
        markAuthenticatorEC = MarkAuthenticatorEC.create(this)
        markAuthenticatorChecker = MarkAuthenticatorChecker.create(this)
    }

    private fun feature(
        action: FeatureAction,
        title: String,
        description: String,
        icon: Int? = null,
        hasSubFeature: Boolean = false,
        showsPrompt: Boolean = false,
    ) = FeatureModel(title, description, icon, hasSubFeature, showsPrompt) { run(action) }

    private fun run(action: FeatureAction) {
        when (action) {
            FeatureAction.SUPPORT_FINGERPRINT -> {
                log("Fingerprint support: ${markAuthenticatorChecker.isDeviceSupportFingerprint()}")
            }

            FeatureAction.SUPPORT_FACE_AUTH -> {
                log("Face auth support: ${markAuthenticatorChecker.isDeviceSupportFaceAuth()}")
            }

            FeatureAction.SUPPORT_BIOMETRIC -> {
                log("Biometric support: ${markAuthenticatorChecker.isDeviceSupportBiometric()}")
            }

            FeatureAction.BIOMETRIC_ENROLLED -> {
                log("Biometric enrolled: ${markAuthenticatorChecker.isBiometricEnrolled()}")
            }

            FeatureAction.DEVICE_CREDENTIAL_ENROLLED -> {
                log("Device credential enrolled: ${markAuthenticatorChecker.isDeviceCredentialEnrolled()}")
            }

            FeatureAction.BIOMETRIC_STATUS -> {
                val status =
                    markAuthenticatorChecker.checkAuthenticatorStatus(MarkAuthenticatorMethod.BIOMETRIC)
                log("Biometric status: $status")
            }

            FeatureAction.DEVICE_CREDENTIAL_STATUS -> {
                val status =
                    markAuthenticatorChecker.checkAuthenticatorStatus(MarkAuthenticatorMethod.DEVICE_CREDENTIAL)
                log("Device credential status: $status")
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
                            logResult("Weak biometric authentication succeeded.")
                        }

                        override fun onErrorAuthenticate(exception: MarkAuthenticatorException) {
                            logResult("Weak biometric error: ${exception.code} (${exception.message})")
                        }

                        override fun onFailedAuthenticate() {
                            log("Weak biometric failed. Try again.")
                        }

                        override fun onCanceled() {
                            logResult("Weak biometric canceled by user.")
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
                            logResult("Device credential authentication succeeded.")
                        }

                        override fun onErrorAuthenticate(exception: MarkAuthenticatorException) {
                            logResult("Device credential error: ${exception.code} (${exception.message})")
                        }

                        override fun onFailedAuthenticate() {
                            log("Device credential failed. Try again.")
                        }

                        override fun onCanceled() {
                            logResult("Device credential canceled by user.")
                        }
                    },
                )
            }

            FeatureAction.KEY_PAIR_BIOMETRIC_CHANGED -> {
                val changed = markAuthenticatorEC.isBiometricChanged(signingAlias)
                log("Key pair biometric changed: $changed")
            }

            FeatureAction.GENERATE_KEY_PAIR -> {
                if (markAuthenticatorEC.isKeyExist(keyStoreAlias = signingAlias)) {
                    log("Generate key pair error: KEY_PAIR_ALREADY_EXIST (Key pair already exists for alias: $signingAlias)")
                    return
                }

                try {
                    val isSupportStrongBox = markAuthenticator.isSupportStrongBox()

                    val publicKey = markAuthenticatorEC.generateKey(
                        keyStoreAlias = signingAlias,
                        strongBoxBacked = isSupportStrongBox,
                    )

                    log(
                        "Key pair generated.\n" +
                                "Public key: ${Base64.encodeToString(publicKey, Base64.NO_WRAP)}",
                    )
                } catch (exception: MarkAuthenticatorException) {
                    log("Generate key pair error: ${exception.code} (${exception.message})")
                } catch (exception: Throwable) {
                    log("Generate key pair error: ${exception.message ?: "unknown"}")
                }
            }

            FeatureAction.DELETE_KEY -> {
                markAuthenticatorEC.deleteKey(signingAlias)
                encodedSignature = null
                log("Key pair deleted for alias: $signingAlias")
            }

            FeatureAction.LOAD_KEY_PAIR_CERTIFICATE_CHAIN -> {
                val certificateChains = markAuthenticatorEC.getCertificateChain(signingAlias)
                certificateChains.forEachIndexed { index, certificate ->
                    log("Certificate $index, ${Base64.encodeToString(certificate, Base64.NO_WRAP)}")
                }
            }

            FeatureAction.AES -> {
                startActivity(Intent(this, AesFeatureActivity::class.java))
            }

            FeatureAction.ECDSA -> {
                startActivity(Intent(this, EcdsaFeatureActivity::class.java))
            }

            FeatureAction.ED25519 -> {
                startActivity(Intent(this, Ed25519FeatureActivity::class.java))
            }

            FeatureAction.RSA_OAEP -> {
                startActivity(Intent(this, RsaOaepFeatureActivity::class.java))
            }

            FeatureAction.RSA_PSS -> {
                startActivity(Intent(this, RsaPssFeatureActivity::class.java))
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
                            logResult(
                                "Signing success.\n" +
                                        "Text: $signingText\n" +
                                        "Signature: $encodedSignature",
                            )
                        }

                        override fun onCanceled() {
                            logResult("Signing canceled by user.")
                        }

                        override fun onFailedAuthenticate() {
                            log("Signing failed. Try again.")
                        }

                        override fun onErrorAuthenticate(exception: MarkAuthenticatorException) {
                            logResult("Signing error: ${exception.code} (${exception.message})")
                        }
                    },
                )
            }

            FeatureAction.VERIFY -> {
                val localSignatureBytes = signatureBytes

                if (localSignatureBytes == null) {
                    logResult("No signature payload found. Run Encrypt first.")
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
                            logResult(
                                "Verify Signing success.\n" +
                                        "is Verify: $isVerify",
                            )
                        }

                        override fun onCanceled() {
                            logResult("Signing canceled by user.")
                        }

                        override fun onFailedAuthenticate() {
                            log("Signing failed. Try again.")
                        }

                        override fun onErrorAuthenticate(exception: MarkAuthenticatorException) {
                            logResult("Signing error: ${exception.code} (${exception.message})")
                        }
                    },
                )
            }
        }
    }
}
