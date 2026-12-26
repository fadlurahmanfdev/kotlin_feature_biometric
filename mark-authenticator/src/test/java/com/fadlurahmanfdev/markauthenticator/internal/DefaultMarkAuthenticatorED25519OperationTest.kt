package com.fadlurahmanfdev.markauthenticator.internal

import com.fadlurahmanfdev.crypto_vault.api.CryptoVaultSignatureOperation
import com.fadlurahmanfdev.crypto_vault.api.signing.CryptoVaultED25519AndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.model.Ed25519KeyOptions
import com.fadlurahmanfdev.crypto_vault.model.KeyProtection
import com.fadlurahmanfdev.crypto_vault.model.UserAuthenticationType
import com.fadlurahmanfdev.markauthenticator.callback.SigningAuthenticationCallback
import com.fadlurahmanfdev.markauthenticator.config.ED25519KeyConfig
import com.fadlurahmanfdev.markauthenticator.config.PromptConfig
import com.fadlurahmanfdev.markauthenticator.exception.MarkAuthenticatorException
import com.fadlurahmanfdev.markauthenticator.internal.constant.ErrorConstant
import com.fadlurahmanfdev.markauthenticator.internal.dependency.prompt.PromptDataSource
import com.fadlurahmanfdev.markauthenticator.internal.dependency.prompt.PromptRequest
import io.mockk.Called
import io.mockk.Runs
import io.mockk.every
import io.mockk.just
import io.mockk.mockk
import io.mockk.slot
import io.mockk.verify
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import java.security.Signature

class DefaultMarkAuthenticatorED25519OperationTest {
    private val vault = mockk<CryptoVaultED25519AndroidKeyStore>()
    private val prompt = mockk<PromptDataSource>(relaxed = true)
    private val sut = DefaultMarkAuthenticatorED25519Operation(vault, prompt)
    private val callback = mockk<SigningAuthenticationCallback>(relaxed = true)

    private fun sign() =
        sut.sign(mockk(), "alias", byteArrayOf(1), PromptConfig("title", "description", "cancel"), callback)

    private fun generate() = sut.generateKey("alias", ED25519KeyConfig(unlockedDeviceRequired = true), byteArrayOf(5))

    @Test
    fun `generates with the given parameters and returns the public key`() {
        val options =
            Ed25519KeyOptions(
                protection =
                    KeyProtection(
                        unlockedDeviceRequired = true,
                        userAuthenticationValiditySeconds = 0,
                        userAuthenticationType = UserAuthenticationType.BIOMETRIC_STRONG,
                    ),
                attestationChallenge = byteArrayOf(5),
            )
        every { vault.generateKey("alias", options) } returns byteArrayOf(7)

        assertArrayEquals(byteArrayOf(7), generate())
    }

    @Test
    fun `reports a taken alias`() {
        every { vault.generateKey(any(), any()) } throws
            CryptoVaultException(CryptoVaultErrorCode.KEY_ALREADY_EXISTS, "message")

        val error = assertThrows(MarkAuthenticatorException::class.java) { generate() }

        assertEquals(ErrorConstant.KEY_PAIR_ALREADY_EXIST, error.code)
    }

    @Test
    fun `signs through the CryptoObject for a per-use key`() {
        val operation = mockk<CryptoVaultSignatureOperation>()
        every { operation.signature } returns mockk<Signature>()
        every { operation.finish() } returns byteArrayOf(2)
        every { vault.sign("alias", any()) } throws
            CryptoVaultException(CryptoVaultErrorCode.USER_NOT_AUTHENTICATED, "message")
        every { vault.initSign("alias", any()) } returns operation
        val request = slot<PromptRequest>()
        every { prompt.authenticate(capture(request)) } just Runs

        sign()
        request.captured.callback.onAuthenticationSucceeded(mockk())

        verify { callback.onSuccessAuthenticate(byteArrayOf(2)) }
    }

    @Test
    fun `reports a missing key without showing the prompt`() {
        every { vault.sign(any(), any()) } throws
            CryptoVaultException(CryptoVaultErrorCode.KEY_NOT_FOUND, "message")

        sign()

        verify { callback.onErrorAuthenticate(match { it.code == ErrorConstant.KEY_PAIR_MISSING }) }
        verify { prompt wasNot Called }
    }

    @Test
    fun `reports whether the key was invalidated`() {
        every { vault.initSign("alias", any()) } throws
            CryptoVaultException(CryptoVaultErrorCode.KEY_PERMANENTLY_INVALIDATED, "message")
        assertEquals(true, sut.isBiometricChanged("alias"))

        // A timed key outside its window is not authenticated, but still valid.
        every { vault.initSign("alias", any()) } throws
            CryptoVaultException(CryptoVaultErrorCode.USER_NOT_AUTHENTICATED, "message")
        assertEquals(false, sut.isBiometricChanged("alias"))

        every {
            vault.initSign(
                "alias",
                any(),
            )
        } throws CryptoVaultException(CryptoVaultErrorCode.KEY_NOT_FOUND, "message")
        val error = assertThrows(MarkAuthenticatorException::class.java) { sut.isBiometricChanged("alias") }
        assertEquals(ErrorConstant.KEY_PAIR_MISSING, error.code)
    }
}
