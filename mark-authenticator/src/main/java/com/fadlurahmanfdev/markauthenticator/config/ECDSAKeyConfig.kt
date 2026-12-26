package com.fadlurahmanfdev.markauthenticator.config

/**
 * How an ECDSA key is protected.
 *
 * @property userAuthenticationValiditySeconds `0` asks the user to authenticate for every use. A positive value
 *   keeps the key usable for that many seconds after they authenticate.
 * @property allowDeviceCredential Also lets the screen lock PIN, pattern or password unlock the key.
 * @property invalidatedByBiometricEnrollment Invalidates the key when a new biometric is enrolled. Android
 *   ignores this when [allowDeviceCredential] is `true`.
 * @property strongBoxBacked Keeps the key in StrongBox (Android 9 or newer). Check
 *   [com.fadlurahmanfdev.markauthenticator.api.MarkAuthenticator.isSupportStrongBox] first.
 * @property unlockedDeviceRequired Lets the key work only while the device is unlocked (Android 9 or newer).
 */
data class ECDSAKeyConfig(
    val userAuthenticationValiditySeconds: Int = 0,
    val allowDeviceCredential: Boolean = false,
    val invalidatedByBiometricEnrollment: Boolean = true,
    val strongBoxBacked: Boolean = false,
    val unlockedDeviceRequired: Boolean = false,
)
