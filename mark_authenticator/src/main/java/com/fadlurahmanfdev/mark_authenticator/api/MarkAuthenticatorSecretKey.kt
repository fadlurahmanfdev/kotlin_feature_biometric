package com.fadlurahmanfdev.mark_authenticator.api

import android.security.keystore.KeyGenParameterSpec
import androidx.fragment.app.FragmentActivity
import com.fadlurahmanfdev.mark_authenticator.api.callback.DecryptAuthenticationCallback
import com.fadlurahmanfdev.mark_authenticator.api.callback.EncryptAuthenticationCallback
import com.fadlurahmanfdev.mark_authenticator.domain.contracts.MarkAuthenticatorOperation
import com.fadlurahmanfdev.mark_authenticator.internal.DefaultMarkAuthenticatorOperation
import javax.crypto.SecretKey

/**
 * Public entry point for Mark Authenticator.
 *
 * This class delegates all operations to the internal implementation while keeping a stable,
 * consumer-friendly API.
 */
class MarkAuthenticatorSecretKey internal constructor(
    private val operation: MarkAuthenticatorOperation,
) {

    companion object {
        fun create(): MarkAuthenticatorSecretKey {
            return MarkAuthenticatorSecretKey(
                operation = DefaultMarkAuthenticatorOperation.create()
            )
        }
    }

    fun generateSecretKey(
        keyStoreAlias: String,
        keySize: Int = 256,
        attestationChallenge: ByteArray?,
        invalidatedByBiometricEnrollment: Boolean = true,
        strongBoxBacked: Boolean,
        userAuthenticationRequired: Boolean = true,
        keyGenParameterSpecBuilder: KeyGenParameterSpec.Builder.() -> Unit = {},
    ): SecretKey = operation.generateSecretKey(
        keyStoreAlias = keyStoreAlias,
        keySize = keySize,
        attestationChallenge = attestationChallenge,
        invalidatedByBiometricEnrollment = invalidatedByBiometricEnrollment,
        strongBoxBacked = strongBoxBacked,
        userAuthenticationRequired = userAuthenticationRequired,
        keyGenParameterSpecBuilder = keyGenParameterSpecBuilder,
    )

    fun isKeyExist(keyStoreAlias: String): Boolean = operation.isKeyExist(keyStoreAlias = keyStoreAlias)

    fun encrypt(
        activity: FragmentActivity,
        keyStoreAlias: String,
        title: String,
        subTitle: String?,
        description: String,
        negativeText: String,
        confirmationRequired: Boolean,
        callback: EncryptAuthenticationCallback,
        text: String,
    ) = operation.encrypt(
        activity = activity,
        keyStoreAlias = keyStoreAlias,
        text = text,
        title = title,
        subTitle = subTitle,
        description = description,
        negativeText = negativeText,
        confirmationRequired = confirmationRequired,
        callback = callback,
    )

    fun decrypt(
        activity: FragmentActivity,
        keyStoreAlias: String,
        encrypted: ByteArray,
        ivKey: ByteArray,
        title: String,
        subTitle: String?,
        description: String,
        negativeText: String,
        confirmationRequired: Boolean,
        callback: DecryptAuthenticationCallback,
    ) = operation.decrypt(
        activity = activity,
        keyStoreAlias = keyStoreAlias,
        encrypted = encrypted,
        ivKey = ivKey,
        title = title,
        subTitle = subTitle,
        description = description,
        negativeText = negativeText,
        confirmationRequired = confirmationRequired,
        callback = callback,
    )
}
