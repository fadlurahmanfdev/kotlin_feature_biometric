package com.fadlurahmanfdev.markauthenticator.contracts

import androidx.fragment.app.FragmentActivity
import com.fadlurahmanfdev.markauthenticator.callback.SigningAuthenticationCallback
import com.fadlurahmanfdev.markauthenticator.config.ED25519KeyConfig
import com.fadlurahmanfdev.markauthenticator.config.PromptConfig

/** Operation contract for [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorED25519]. */
interface MarkAuthenticatorED25519Operation {
    /** Creates the key. */
    fun generateKey(
        keyStoreAlias: String,
        config: ED25519KeyConfig,
        attestationChallenge: ByteArray?,
    ): ByteArray

    /** Signs with the key, prompting when needed. */
    fun sign(
        activity: FragmentActivity,
        keyStoreAlias: String,
        data: ByteArray,
        prompt: PromptConfig,
        callback: SigningAuthenticationCallback,
    )

    /** Checks a signature. No prompt. */
    fun verify(
        keyStoreAlias: String,
        data: ByteArray,
        signatureBytes: ByteArray,
    ): Boolean

    /** Tells whether Android invalidated the key. */
    fun isBiometricChanged(keyStoreAlias: String): Boolean
}
