package com.fadlurahmanfdev.markauthenticator.internal.dependency.capability

/** What the library asks the device. An interface so tests can fake it. */
internal interface DeviceCapabilityDataSource {
    /** Android version of the device. */
    val sdkInt: Int

    /** Whether the package manager reports [feature]. */
    fun hasSystemFeature(feature: String): Boolean

    /** Whether the device has StrongBox. */
    fun isSupportStrongBox(): Boolean

    /** Fingerprint hardware check through the old FingerprintManager. */
    fun isFingerprintHardwareDetected(): Boolean

    /** Whether a fingerprint is enrolled. */
    fun hasEnrolledFingerprints(): Boolean

    /** Whether a screen lock is set. */
    fun isDeviceSecure(): Boolean

    /** Status from the platform BiometricManager, or `null` when it is not available. */
    fun canAuthenticate(authenticator: Int): Int?
}
