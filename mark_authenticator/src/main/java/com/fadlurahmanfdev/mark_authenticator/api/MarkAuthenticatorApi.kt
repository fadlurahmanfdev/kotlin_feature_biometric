package com.fadlurahmanfdev.mark_authenticator.api

import androidx.fragment.app.FragmentActivity
import com.fadlurahmanfdev.mark_authenticator.api.callback.DecryptAuthenticationCallback
import com.fadlurahmanfdev.mark_authenticator.api.callback.EncryptAuthenticationCallback
import com.fadlurahmanfdev.mark_authenticator.api.callback.SigningAuthenticationCallback
import com.fadlurahmanfdev.mark_authenticator.api.callback.WeakAuthenticationCallback
import com.fadlurahmanfdev.mark_authenticator.domain.enums.MarkAuthenticationStatus
import com.fadlurahmanfdev.mark_authenticator.domain.enums.MarkAuthenticatorMethod
import java.security.KeyPair
import java.security.cert.Certificate
import javax.crypto.SecretKey

/**
 * Public contract exposed by Mark Authenticator.
 *
 * It groups capability checks, prompt-based authentication, and secure cryptography helpers
 * (encrypt, decrypt, and signing).
 */
interface MarkAuthenticatorApi {
    /**
     * Generates a new secret key in Android KeyStore.
     *
     * @param alias key identifier inside Android KeyStore.
     * Developers should provide a stable value per use-case (for example `login_aes_key`).
     * You can use different aliases for different business domains.
     * @param invalidatedByBiometricEnrollment when `true`, enrollment changes (add/remove biometric)
     * invalidate the key. Use `true` for higher security; use `false` when you need the key to
     * survive enrollment updates.
     * @param isStrongBoxBacked when `true`, requests StrongBox-backed key storage.
     * You can pass `MarkAuthenticator.isSupportStrongBox()` when you want dynamic capability handling.
     * @param userAuthenticationRequired when `true`, key usage requires user authentication.
     * Keep it `true` for protected crypto operations.
     */
    fun generateSecretKey(
        alias: String,
        attestationChallenge: ByteArray?,
        invalidatedByBiometricEnrollment: Boolean,
        isStrongBoxBacked: Boolean,
        userAuthenticationRequired: Boolean,
    ): SecretKey

    /**
     * Generates a new EC key pair in Android KeyStore for signing use cases.
     *
     * @param alias key-pair identifier in Android KeyStore.
     * @param invalidatedByBiometricEnrollment when `true`, key pair is invalidated after biometric
     * enrollment changes.
     * @param isStrongBoxBacked when `true`, requests StrongBox-backed key-pair storage.
     * @param userAuthenticationParametersTimeout optional timeout (seconds) for key reuse after auth.
     * Set `0` for per-use authentication; use `null` to keep platform default behavior.
     * @param userAuthenticationParametersType optional Android keystore auth type bitmask.
     * For example `AUTH_BIOMETRIC_STRONG`; use `null` to keep platform defaults.
     * @param userAuthenticationRequired when `true`, private-key operations require user auth.
     * @throws com.fadlurahmanfdev.mark_authenticator.domain.exception.MarkAuthenticatorException when key pair
     * already exists for [alias].
     */
    fun generateKeyPair(
        alias: String,
        attestationChallenge: ByteArray?,
        invalidatedByBiometricEnrollment: Boolean,
        isStrongBoxBacked: Boolean,
        userAuthenticationParametersTimeout: Int? = null,
        userAuthenticationParametersType: Int? = null,
        userAuthenticationRequired: Boolean,
    ): KeyPair

    fun getCertificate(alias: String): Certificate
    fun getCertificateChain(alias: String): Array<Certificate>

    fun getCertificateAlias(certificate: Certificate): String

    /**
     * Deletes a secret key from Android KeyStore.
     *
     * This is a no-op when the key does not exist.
     *
     * @param alias key identifier previously used in [generateSecretKey].
     * Use this when clearing encryption/decryption key material.
     */
    fun deleteSecretKey(alias: String)

    /**
     * Deletes a signing key pair from Android KeyStore.
     *
     * This is a no-op when the key pair does not exist.
     *
     * @param alias key-pair identifier previously used in [generateKeyPair].
     * Use this when clearing signing key material.
     */
    fun deleteKeyPair(alias: String)

    /**
     * Checks whether fingerprint hardware is available on the current device.
     */
    fun isDeviceSupportFingerprint(): Boolean

    /**
     * Checks whether face biometric hardware is available on the current device.
     */
    fun isDeviceSupportFaceAuth(): Boolean

    /**
     * Checks whether the device supports at least one biometric method.
     */
    fun isDeviceSupportBiometric(): Boolean

    /**
     * Checks whether at least one biometric credential is enrolled.
     */
    fun isBiometricEnrolled(): Boolean

    /**
     * Checks whether a device credential (PIN, pattern, or password) is enrolled.
     */
    fun isDeviceCredentialEnrolled(): Boolean

    /**
     * Returns normalized capability status for the provided authentication [method].
     *
     * @param method authentication type to check:
     * [MarkAuthenticatorMethod.BIOMETRIC] or [MarkAuthenticatorMethod.DEVICE_CREDENTIAL].
     */
    fun checkAuthenticatorStatus(method: MarkAuthenticatorMethod): MarkAuthenticationStatus

    /**
     * Returns normalized capability status for secure authentication (strong biometric).
     */
    fun checkSecureAuthentication(): MarkAuthenticationStatus

    /**
     * Returns `true` when [method] can authenticate right now.
     *
     * @param method authentication type to check immediately.
     */
    fun canAuthenticate(method: MarkAuthenticatorMethod): Boolean

    /**
     * Shows authentication prompt using device credential authenticator.
     *
     * @param activity [FragmentActivity] used to host [androidx.biometric.BiometricPrompt].
     * Should be currently resumed/visible.
     * @param title primary prompt title shown to users, for example `Unlock`.
     * @param subTitle optional secondary text; use `null` when not needed.
     * @param description guidance text explaining why authentication is needed.
     * @param negativeText negative button label, usually `Cancel`.
     * @param confirmationRequired whether the platform should request an extra confirmation
     * after recognized biometric/credential when supported by device.
     * @param callback callback that receives success, fail, cancel, and error events.
     */
    fun authenticateDeviceCredential(
        activity: FragmentActivity,
        title: String,
        subTitle: String?,
        description: String,
        negativeText: String,
        confirmationRequired: Boolean,
        callback: WeakAuthenticationCallback,
    )

    /**
     * Shows authentication prompt using weak biometric authenticator.
     *
     * @param activity [FragmentActivity] used to host [androidx.biometric.BiometricPrompt].
     * Should be currently resumed/visible.
     * @param title primary prompt title shown to users, for example `Sign In`.
     * @param subTitle optional secondary text; use `null` when not needed.
     * @param description guidance text explaining the action being protected.
     * @param negativeText negative button label, usually `Cancel`.
     * @param confirmationRequired whether the platform should request an extra confirmation
     * after recognized biometric when supported by device.
     * @param callback callback that receives success, fail, cancel, and error events.
     */
    fun authenticateBiometric(
        activity: FragmentActivity,
        title: String,
        subTitle: String?,
        description: String,
        negativeText: String,
        confirmationRequired: Boolean,
        callback: WeakAuthenticationCallback,
    )

    /**
     * Detects whether biometric enrollment changes invalidated a secret key.
     *
     * Use this for AES/encrypt-decrypt key aliases created by [generateSecretKey].
     *
     * @param alias secret-key alias.
     * @return `true` when the key is permanently invalid due to enrollment changes.
     */
    fun isSecretKeyBiometricChanged(alias: String): Boolean

    /**
     * Detects whether biometric enrollment changes invalidated a signing key pair.
     *
     * Use this for EC signing key-pair aliases created by [generateKeyPair].
     *
     * @param alias key-pair alias.
     * @return `true` when the private key is permanently invalid due to enrollment changes.
     */
    fun isKeyPairBiometricChanged(alias: String): Boolean

    /**
     * Returns `true` when a secret key already exists for [alias].
     */
    fun isKeyExist(alias: String): Boolean

    /**
     * Returns `true` when a key pair already exists for [alias].
     */
    fun isKeyPairExist(alias: String): Boolean

    /**
     * Performs strong-biometric authentication and encrypts [text].
     *
     * @param activity [FragmentActivity] used to host [androidx.biometric.BiometricPrompt].
     * @param alias key identifier for an AES key in Android KeyStore.
     * Developers should keep this stable for decrypt flow compatibility.
     * @param title primary prompt title.
     * @param subTitle optional secondary prompt text.
     * @param description prompt explanation shown to user.
     * @param negativeText negative button label.
     * @param confirmationRequired platform extra confirmation behavior.
     * @param callback callback that receives encoded encrypted payload and encoded IV.
     * @param text plaintext to encrypt after successful authentication.
     */
    fun encrypt(
        activity: FragmentActivity,
        alias: String,
        title: String,
        subTitle: String?,
        description: String,
        negativeText: String,
        confirmationRequired: Boolean,
        callback: EncryptAuthenticationCallback,
        text: String,
    )

    /**
     * Performs strong-biometric authentication and decrypts [encodedEncryptedText].
     *
     * @param activity [FragmentActivity] used to host [androidx.biometric.BiometricPrompt].
     * @param alias key identifier for an AES key in Android KeyStore.
     * Must match the alias used during encrypt.
     * @param encodedEncryptedText encrypted text from encrypt flow, encoded in Base64.
     * @param encodedIVKey initialization vector (IV) from encrypt flow, encoded in Base64.
     * @param title primary prompt title.
     * @param subTitle optional secondary prompt text.
     * @param description prompt explanation shown to user.
     * @param negativeText negative button label.
     * @param confirmationRequired platform extra confirmation behavior.
     * @param callback callback that receives decrypted plain text.
     */
    fun decrypt(
        activity: FragmentActivity,
        alias: String,
        encodedEncryptedText: String,
        encodedIVKey: String,
        title: String,
        subTitle: String?,
        description: String,
        negativeText: String,
        confirmationRequired: Boolean,
        callback: DecryptAuthenticationCallback,
    )

    /**
     * Performs strong-biometric authentication and signs [text] using an EC private key.
     *
     * @param activity [FragmentActivity] used to host [androidx.biometric.BiometricPrompt].
     * @param alias key-pair alias in Android KeyStore.
     * Developers should generate the pair first via `MarkAuthenticator.generateKeyPair`.
     * @param text plain text to be signed. Any UTF-8 text is supported.
     * @param title primary prompt title.
     * @param subTitle optional secondary prompt text.
     * @param description prompt explanation shown to user.
     * @param negativeText negative button label.
     * @param confirmationRequired platform extra confirmation behavior.
     * @param callback callback that receives the Base64-encoded signature.
     */
    fun signing(
        activity: FragmentActivity,
        alias: String,
        text: String,
        title: String,
        subTitle: String?,
        description: String,
        negativeText: String,
        confirmationRequired: Boolean,
        callback: SigningAuthenticationCallback,
    )
}
