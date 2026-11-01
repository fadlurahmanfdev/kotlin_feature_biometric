package com.fadlurahmanfdev.mark_authenticator.api

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import androidx.annotation.RequiresApi
import androidx.fragment.app.FragmentActivity
import com.fadlurahmanfdev.mark_authenticator.api.callback.DecryptAuthenticationCallback
import com.fadlurahmanfdev.mark_authenticator.api.callback.EncryptAuthenticationCallback
import com.fadlurahmanfdev.mark_authenticator.api.callback.SigningAuthenticationCallback
import com.fadlurahmanfdev.mark_authenticator.api.callback.WeakAuthenticationCallback
import com.fadlurahmanfdev.mark_authenticator.domain.contracts.MarkAuthenticatorAESOperation
import com.fadlurahmanfdev.mark_authenticator.domain.contracts.MarkAuthenticatorOperation
import com.fadlurahmanfdev.mark_authenticator.internal.DefaultMarkAuthenticatorAESOperation
import com.fadlurahmanfdev.mark_authenticator.internal.DefaultMarkAuthenticatorOperation
import com.fadlurahmanfdev.mark_authenticator.internal.composition.MarkAuthenticatorCompositionRoot
import com.fadlurahmanfdev.mark_authenticator.internal.dependency.capability.AndroidDeviceCapabilityDataSource
import com.fadlurahmanfdev.mark_authenticator.internal.dependency.capability.DeviceCapabilityDataSource
import java.security.cert.Certificate
import javax.crypto.SecretKey

/**
 * Public entry point for Mark Authenticator.
 *
 * This class delegates all operations to the internal implementation while keeping a stable,
 * consumer-friendly API.
 */
class MarkAuthenticatorAES internal constructor(
    private val operation: MarkAuthenticatorAESOperation
) {

    companion object {
        fun create() : MarkAuthenticatorAES {
            return MarkAuthenticatorAES(
                operation = DefaultMarkAuthenticatorAESOperation.create()
            )
        }
    }

    /**
     * Generates a new Android KeyStore secret key for [alias].
     *
     * @param alias key identifier in Android KeyStore, for example `login_aes_key`.
     * @param invalidatedByBiometricEnrollment if `true`, biometric enrollment changes invalidate key.
     * @param isStrongBoxBacked when `true`, requests StrongBox-backed key storage.
     * @param userAuthenticationRequired when `true`, key usage requires user authentication.
     */
    fun generateKey(
        keyStoreAlias: String,
        keySize : Int = 256,
        attestationChallenge: ByteArray? = null,
        invalidatedByBiometricEnrollment: Boolean = true,
        strongBoxBacked: Boolean,
        userAuthenticationRequired: Boolean = true,
        keyGenParameterSpecBuilder: KeyGenParameterSpec.Builder.() -> Unit = {},
    ): SecretKey = operation.generateKey(
        keyStoreAlias = keyStoreAlias,
        keySize = keySize,
        attestationChallenge = attestationChallenge,
        invalidatedByBiometricEnrollment = invalidatedByBiometricEnrollment,
        strongBoxBacked = strongBoxBacked,
        userAuthenticationRequired = userAuthenticationRequired,
        keyGenParameterSpecBuilder = keyGenParameterSpecBuilder,
    )

    /**
     * Returns `true` if secret key already exists for [alias].
     */
    fun isKeyExist(keyStoreAlias: String): Boolean = operation.isKeyExist(keyStoreAlias)

    /**
     * Deletes key stored under [alias]. This is a no-op when key does not exist.
     *
     * Use this for encryption/decryption key aliases.
     */
    fun deleteKey(keyStoreAlias: String) = operation.deleteKey(keyStoreAlias)

    /**
     * Detects whether enrollment changes invalidated an AES secret key.
     *
     * @param alias alias previously used in [generateKey].
     */
    fun isBiometricChanged(keyStoreAlias: String): Boolean =
        operation.isBiometricChanged(keyStoreAlias)

    /**
     * Authenticates using strong biometric and prepares cipher for encryption.
     *
     * This overload manages key and cipher internally.
     */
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

    /**
     * Authenticates using strong biometric and prepares cipher for decryption.
     *
     * This overload manages key and cipher internally.
     */
    fun decrypt(
        activity: FragmentActivity,
        keyStoreAlias: String,
        encodedEncryptedText: String,
        encodedIVKey: String,
        title: String,
        subTitle: String?,
        description: String,
        negativeText: String,
        confirmationRequired: Boolean,
        callback: DecryptAuthenticationCallback,
    ) = operation.decrypt(
        activity = activity,
        keyStoreAlias = keyStoreAlias,
        encodedEncryptedText = encodedEncryptedText,
        encodedIVKey = encodedIVKey,
        title = title,
        subTitle = subTitle,
        description = description,
        negativeText = negativeText,
        confirmationRequired = confirmationRequired,
        callback = callback,
    )

    /**
     * Returns whether the current device supports StrongBox.
     *
     * You can use this result for your own hardware capability telemetry.
     */
    fun isSupportStrongBox(): Boolean = operation.isSupportStrongBox()
}
