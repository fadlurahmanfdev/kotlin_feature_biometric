package com.fadlurahmanfdev.example

import android.content.Intent
import com.fadlurahmanfdev.example.data.FeatureModel
import com.fadlurahmanfdev.example.presentation.FeatureListActivity

/**
 * Sample activity that lists each group of Mark Authenticator examples.
 */
class SelectionFeature : FeatureListActivity() {
    override val screenTitle = "Example App"
    override val showBack = false

    override val items = listOf(
        group("Checker", "Device support, enrollment and status.", R.drawable.ic_lock, CheckerFeatureActivity::class.java),
        group("Weak Authenticator", "Biometric and device credential prompts without crypto.", R.drawable.ic_lock, WeakAuthenticatorFeatureActivity::class.java),
        group("AES", "AES examples.", R.drawable.ic_lock, AesFeatureActivity::class.java),
        group("ECDSA", "ECDSA examples.", R.drawable.ic_edit, EcdsaFeatureActivity::class.java),
        group("Ed25519", "Ed25519 signing examples.", R.drawable.ic_edit, Ed25519FeatureActivity::class.java),
        group("RSA OAEP", "RSA encryption examples.", R.drawable.ic_lock, RsaOaepFeatureActivity::class.java),
        group("RSA PSS", "RSA signing examples.", R.drawable.ic_edit, RsaPssFeatureActivity::class.java),
    )

    /** A row that opens another screen. */
    private fun group(title: String, description: String, icon: Int, activity: Class<out FeatureListActivity>) =
        FeatureModel(title, description, icon, hasSubFeature = true) { startActivity(Intent(this, activity)) }
}
