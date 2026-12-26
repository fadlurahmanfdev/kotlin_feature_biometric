package com.fadlurahmanfdev.markauthenticator.config

/**
 * How an Ed25519 key is protected. There is no StrongBox option because StrongBox does not support Ed25519.
 *
 * @property userAuthenticationValiditySeconds `0` asks the user to authenticate for every use. A positive value
 *   keeps the key usable for that many seconds after they authenticate.
 * @property allowDeviceCredential Also lets the screen lock PIN, pattern or password unlock the key.
 * @property invalidatedByBiometricEnrollment Invalidates the key when a new biometric is enrolled. Android
 *   ignores this when [allowDeviceCredential] is `true`.
 * @property unlockedDeviceRequired Lets the key work only while the device is unlocked (Android 9 or newer).
 */
data class ED25519KeyConfig(
    val userAuthenticationValiditySeconds: Int = 0,
    val allowDeviceCredential: Boolean = false,
    val invalidatedByBiometricEnrollment: Boolean = true,
    val unlockedDeviceRequired: Boolean = false,
)
