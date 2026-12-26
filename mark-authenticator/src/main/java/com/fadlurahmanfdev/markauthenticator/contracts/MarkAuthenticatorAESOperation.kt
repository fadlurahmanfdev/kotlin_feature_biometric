package com.fadlurahmanfdev.markauthenticator.contracts

import androidx.fragment.app.FragmentActivity
import com.fadlurahmanfdev.markauthenticator.callback.DecryptAuthenticationCallback
import com.fadlurahmanfdev.markauthenticator.callback.EncryptAuthenticationCallback
import com.fadlurahmanfdev.markauthenticator.config.AESDecryptRequest
import com.fadlurahmanfdev.markauthenticator.config.AESEncryptRequest
import com.fadlurahmanfdev.markauthenticator.config.AESKeyConfig
import com.fadlurahmanfdev.markauthenticator.config.PromptConfig

/**
 * Operation contract for [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorAES].
 */
interface MarkAuthenticatorAESOperation {
    /** See [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorAES.generateKey]. */
    fun generateKey(
        keyStoreAlias: String,
        config: AESKeyConfig,
    )

    /** See [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorAES.encrypt]. */
    fun encrypt(
        activity: FragmentActivity,
        request: AESEncryptRequest,
        prompt: PromptConfig,
        callback: EncryptAuthenticationCallback,
    )

    /** See [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticatorAES.decrypt]. */
    fun decrypt(
        activity: FragmentActivity,
        request: AESDecryptRequest,
        prompt: PromptConfig,
        callback: DecryptAuthenticationCallback,
    )

    /** Tells whether Android invalidated the key. */
    fun isBiometricChanged(keyStoreAlias: String): Boolean
}
