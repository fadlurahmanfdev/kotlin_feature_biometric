package com.fadlurahmanfdev.example

import android.content.Intent
import android.os.Bundle
import com.fadlurahmanfdev.example.data.FeatureAction
import com.fadlurahmanfdev.example.data.FeatureModel
import com.fadlurahmanfdev.example.presentation.FeatureListActivity
import com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticator
import com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorChecker
import com.fadlurahmanfdev.markauthenticator.callback.WeakAuthenticationCallback
import com.fadlurahmanfdev.markauthenticator.exception.MarkAuthenticatorException
import com.fadlurahmanfdev.markauthenticator.enums.MarkAuthenticatorMethod

/**
 * Sample activity used to simulate each supported Mark Authenticator flow.
 */
class SelectionFeature : FeatureListActivity() {
    override val screenTitle = "Example App"
    override val showBack = false

    private lateinit var markAuthenticator: MarkAuthenticator
    private lateinit var markAuthenticatorChecker: MarkAuthenticatorChecker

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
    )

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        markAuthenticator = MarkAuthenticator.create(this)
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
        }
    }
}
