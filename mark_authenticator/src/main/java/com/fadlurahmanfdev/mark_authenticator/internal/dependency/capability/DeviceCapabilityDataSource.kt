package com.fadlurahmanfdev.mark_authenticator.internal.dependency.capability

internal interface DeviceCapabilityDataSource {
    val sdkInt: Int
    fun hasSystemFeature(feature: String): Boolean
    fun isSupportStrongBox(): Boolean
    fun isFingerprintHardwareDetected(): Boolean
    fun hasEnrolledFingerprints(): Boolean
    fun isDeviceSecure(): Boolean
    fun canAuthenticate(authenticator: Int): Int?
}
