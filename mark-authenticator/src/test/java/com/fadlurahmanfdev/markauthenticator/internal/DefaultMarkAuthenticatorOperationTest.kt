package com.fadlurahmanfdev.markauthenticator.internal

import com.fadlurahmanfdev.markauthenticator.enums.MarkAuthenticationStatus
import com.fadlurahmanfdev.markauthenticator.enums.MarkAuthenticatorMethod
import com.fadlurahmanfdev.markauthenticator.internal.dependency.capability.DeviceCapabilityDataSource
import com.fadlurahmanfdev.markauthenticator.internal.dependency.prompt.PromptDataSource
import io.mockk.every
import io.mockk.mockk
import org.junit.Assert.assertEquals
import org.junit.Test

class DefaultMarkAuthenticatorOperationTest {
    private val capability = mockk<DeviceCapabilityDataSource>()
    private val sut = DefaultMarkAuthenticatorOperation(mockk<PromptDataSource>(), capability)

    @Test
    fun `asks BiometricManager from Android 11`() {
        every { capability.sdkInt } returns 30
        // 11 is BIOMETRIC_ERROR_NONE_ENROLLED.
        every { capability.canAuthenticate(any()) } returns 11
        assertEquals(MarkAuthenticationStatus.NONE_ENROLLED, sut.checkSecureAuthentication())

        every { capability.canAuthenticate(any()) } returns null
        assertEquals(MarkAuthenticationStatus.UNKNOWN, sut.checkSecureAuthentication())
    }

    @Test
    fun `falls back to fingerprint and screen lock checks below Android 11`() {
        every { capability.sdkInt } returns 29
        every { capability.hasSystemFeature(any()) } returns true
        every { capability.hasEnrolledFingerprints() } returns true
        every { capability.isDeviceSecure() } returns false

        assertEquals(MarkAuthenticationStatus.SUCCESS, sut.checkSecureAuthentication())
        assertEquals(
            MarkAuthenticationStatus.NONE_ENROLLED,
            sut.checkAuthenticatorStatus(MarkAuthenticatorMethod.DEVICE_CREDENTIAL),
        )
    }
}
