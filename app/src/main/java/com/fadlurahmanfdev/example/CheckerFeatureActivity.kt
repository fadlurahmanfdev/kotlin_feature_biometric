package com.fadlurahmanfdev.example

import com.fadlurahmanfdev.example.data.FeatureModel
import com.fadlurahmanfdev.example.presentation.FeatureListActivity
import com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticator
import com.fadlurahmanfdev.markauthenticator.enums.MarkAuthenticatorMethod

/** The checker feature: what the device supports and what the user has enrolled. No prompt. */
class CheckerFeatureActivity : FeatureListActivity() {
    private val markAuthenticator by lazy { MarkAuthenticator.create(this) }

    override val screenTitle = "Checker"
    override val items = listOf(
        check("Is Device Support Fingerprint?", "Checks if fingerprint hardware is available.") {
            markAuthenticator.isDeviceSupportFingerprint()
        },
        check("Is Device Support Face Authentication?", "Checks if face authentication hardware is available.") {
            markAuthenticator.isDeviceSupportFaceAuth()
        },
        check("Is Device Support Biometric?", "Checks if any biometric auth method is available.") {
            markAuthenticator.isDeviceSupportBiometric()
        },
        check("Is Device Support StrongBox?", "Checks if StrongBox-backed keys are available.") {
            markAuthenticator.isSupportStrongBox()
        },
        check("Is Any Biometric Enrolled?", "Checks whether biometric credentials are enrolled.") {
            markAuthenticator.isBiometricEnrolled()
        },
        check("Is Device Credential Enrolled?", "Checks PIN/pattern/password enrollment.") {
            markAuthenticator.isDeviceCredentialEnrolled()
        },
        check("Check Biometric Authenticator Status", "Returns normalized biometric status.") {
            markAuthenticator.checkAuthenticatorStatus(MarkAuthenticatorMethod.BIOMETRIC)
        },
        check("Check Device Credential Status", "Returns normalized device credential status.") {
            markAuthenticator.checkAuthenticatorStatus(MarkAuthenticatorMethod.DEVICE_CREDENTIAL)
        },
        check("Check Secure Authentication", "Returns the strong biometric status used by crypto features.") {
            markAuthenticator.checkSecureAuthentication()
        },
        check("Can Authenticate With Biometric?", "Checks if a biometric prompt can be shown now.") {
            markAuthenticator.canAuthenticate(MarkAuthenticatorMethod.BIOMETRIC)
        },
        check("Can Authenticate With Device Credential?", "Checks if a device credential prompt can be shown now.") {
            markAuthenticator.canAuthenticate(MarkAuthenticatorMethod.DEVICE_CREDENTIAL)
        },
    )

    /** A row that logs the answer of one check. */
    private fun check(title: String, description: String, result: () -> Any) =
        FeatureModel(title, description) { log("$title ${result()}") }
}
