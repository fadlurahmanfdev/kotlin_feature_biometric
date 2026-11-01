package com.fadlurahmanfdev.mark_authenticator.api

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import androidx.fragment.app.FragmentActivity
import com.fadlurahmanfdev.mark_authenticator.callback.SigningAuthenticationCallback
import com.fadlurahmanfdev.mark_authenticator.callback.VerifySigningAuthenticationCallback
import com.fadlurahmanfdev.mark_authenticator.contracts.MarkAuthenticatorECOperation
import com.fadlurahmanfdev.mark_authenticator.internal.DefaultMarkAuthenticatorECOperation
import java.security.KeyPair
import java.security.cert.Certificate

/**
 * Public entry point for Mark Authenticator.
 *
 * This class delegates all operations to the internal implementation while keeping a stable,
 * consumer-friendly API.
 */
class MarkAuthenticatorEC internal constructor(
    private val operation: MarkAuthenticatorECOperation,
) {

    companion object {
        fun create(context: Context): MarkAuthenticatorEC {
            return MarkAuthenticatorEC(
                operation = DefaultMarkAuthenticatorECOperation.create(context)
            )
        }
    }

    fun generateKey(
        keyStoreAlias: String,
        attestationChallenge: ByteArray?,
        invalidatedByBiometricEnrollment: Boolean,
        strongBoxBacked: Boolean = false,
        userAuthenticationParametersTimeout: Int? = null,
        userAuthenticationParametersType: Int? = null,
        userAuthenticationRequired: Boolean,
        keyGenParameterSpecBuilder: KeyGenParameterSpec.Builder.() -> Unit = {},
    ): KeyPair = operation.generateKey(
        keyStoreAlias = keyStoreAlias,
        attestationChallenge = attestationChallenge,
        invalidatedByBiometricEnrollment = invalidatedByBiometricEnrollment,
        strongBoxBacked = strongBoxBacked,
        userAuthenticationParametersTimeout = userAuthenticationParametersTimeout,
        userAuthenticationParametersType = userAuthenticationParametersType,
        userAuthenticationRequired = userAuthenticationRequired,
        keyGenParameterSpecBuilder = keyGenParameterSpecBuilder,
    )

    fun deleteKey(keyStoreAlias: String) = operation.deleteKey(keyStoreAlias)

    fun isBiometricChanged(keyStoreAlias: String): Boolean =
        operation.isBiometricChanged(keyStoreAlias)

    fun isKeyExist(keyStoreAlias: String): Boolean = operation.isKeyExist(keyStoreAlias)

    fun signing(
        activity: FragmentActivity,
        keyStoreAlias: String,
        text: String,
        title: String,
        subTitle: String?,
        description: String,
        negativeText: String,
        confirmationRequired: Boolean,
        callback: SigningAuthenticationCallback,
    ) = operation.signing(
        activity = activity,
        keyStoreAlias = keyStoreAlias,
        text = text,
        title = title,
        subTitle = subTitle,
        description = description,
        negativeText = negativeText,
        confirmationRequired = confirmationRequired,
        callback = callback
    )

    fun verify(
        activity: FragmentActivity,
        keyStoreAlias: String,
        text: String,
        signatureBytes: ByteArray,
        title: String,
        subTitle: String? = null,
        description: String,
        negativeText: String,
        confirmationRequired: Boolean,
        callback: VerifySigningAuthenticationCallback,
    ) = operation.verify(
        activity = activity,
        keyStoreAlias = keyStoreAlias,
        text = text,
        signatureBytes = signatureBytes,
        title = title,
        subTitle = subTitle,
        description = description,
        negativeText = negativeText,
        confirmationRequired = confirmationRequired,
        callback = callback,
    )

    fun getCertificate(keyStoreAlias: String): Certificate = operation.getCertificate(keyStoreAlias)
    fun getCertificateChain(keyStoreAlias: String): Array<Certificate> =
        operation.getCertificateChain(keyStoreAlias)

    fun getCertificateAlias(certificate: Certificate): String =
        operation.getCertificateAlias(certificate)
}
