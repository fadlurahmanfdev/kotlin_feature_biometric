package com.fadlurahmanfdev.markauthenticator.contracts

import androidx.fragment.app.FragmentActivity
import com.fadlurahmanfdev.markauthenticator.callback.DecryptAuthenticationCallback
import com.fadlurahmanfdev.markauthenticator.config.PromptConfig
import com.fadlurahmanfdev.markauthenticator.config.RSAKeyConfig

/** Operation contract for [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorRSAOAEP]. */
interface MarkAuthenticatorRSAOAEPOperation {
    /** Creates the key. */
    fun generateKey(
        keyStoreAlias: String,
        config: RSAKeyConfig,
        attestationChallenge: ByteArray?,
    ): ByteArray

    /** Encrypts with the key. */
    fun encrypt(
        keyStoreAlias: String,
        plainText: String,
    ): ByteArray

    /** Decrypts with the key, prompting when needed. */
    fun decrypt(
        activity: FragmentActivity,
        keyStoreAlias: String,
        encryptedBytes: ByteArray,
        prompt: PromptConfig,
        callback: DecryptAuthenticationCallback,
    )

    /** Tells whether Android invalidated the key. */
    fun isBiometricChanged(keyStoreAlias: String): Boolean
}
