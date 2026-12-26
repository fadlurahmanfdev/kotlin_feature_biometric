package com.fadlurahmanfdev.markauthenticator.enums

/** Internal form of the method being checked. Unlike the public enum, it separates weak and strong biometrics. */
internal enum class MarkAuthenticationType {
    BIOMETRIC_WEAK,
    BIOMETRIC_STRONG,
    DEVICE_CREDENTIAL,
}
