package com.fadlurahmanfdev.markauthenticator.internal

import com.fadlurahmanfdev.crypto_vault.api.CryptoVaultCipherOperation
import com.fadlurahmanfdev.crypto_vault.api.encryption.CryptoVaultRSAOAEPAndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.model.KeyProtection
import com.fadlurahmanfdev.crypto_vault.model.KeyProtectionLevel
import com.fadlurahmanfdev.crypto_vault.model.RSAKeyInfo
import com.fadlurahmanfdev.crypto_vault.model.RSAKeyOptions
import com.fadlurahmanfdev.crypto_vault.model.UserAuthenticationType
import com.fadlurahmanfdev.markauthenticator.callback.DecryptAuthenticationCallback
import com.fadlurahmanfdev.markauthenticator.config.PromptConfig
import com.fadlurahmanfdev.markauthenticator.config.RSAKeyConfig
import com.fadlurahmanfdev.markauthenticator.internal.dependency.prompt.PromptDataSource
import com.fadlurahmanfdev.markauthenticator.internal.dependency.prompt.PromptRequest
import io.mockk.Runs
import io.mockk.every
import io.mockk.just
import io.mockk.mockk
import io.mockk.slot
import io.mockk.verify
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Test
import javax.crypto.Cipher

class DefaultMarkAuthenticatorRSAOAEPOperationTest {
    private val oaep = mockk<CryptoVaultRSAOAEPAndroidKeyStore>()
    private val prompt = mockk<PromptDataSource>(relaxed = true)
    private val sut = DefaultMarkAuthenticatorRSAOAEPOperation(oaep, prompt)

    private fun failure(code: CryptoVaultErrorCode) = CryptoVaultException(code, "message")

    @Test
    fun `generates with the given parameters`() {
        val options =
            RSAKeyOptions(
                keySize = 4096,
                fallbackKeySize = null,
                protection =
                    KeyProtection(
                        userAuthenticationValiditySeconds = 0,
                        userAuthenticationType = UserAuthenticationType.BIOMETRIC_STRONG,
                    ),
            )
        every { oaep.generateKey("alias", options) } returns byteArrayOf(1)

        assertArrayEquals(
            byteArrayOf(1),
            sut.generateKey("alias", RSAKeyConfig(keySize = 4096, fallbackKeySize = null), null),
        )
    }

    @Test
    fun `decrypts through the CryptoObject for a per-use key`() {
        val callback = mockk<DecryptAuthenticationCallback>(relaxed = true)
        val operation = mockk<CryptoVaultCipherOperation>()
        every { operation.cipher } returns mockk<Cipher>()
        every { operation.finish() } returns "secret".toByteArray()
        every { oaep.decrypt("alias", any()) } throws failure(CryptoVaultErrorCode.USER_NOT_AUTHENTICATED)
        every { oaep.initDecrypt("alias", any()) } returns operation
        val request = slot<PromptRequest>()
        every { prompt.authenticate(capture(request)) } just Runs

        sut.decrypt(mockk(), "alias", byteArrayOf(1), PromptConfig("title", "description", "cancel"), callback)
        request.captured.callback.onAuthenticationSucceeded(mockk())

        verify { callback.onSuccessAuthenticate("secret") }
    }

    @Test
    fun `reports an invalidated key`() {
        every { oaep.getKeyInfo("alias") } returns
            RSAKeyInfo(2048, KeyProtectionLevel.TRUSTED_ENVIRONMENT)
        every { oaep.initDecrypt("alias", match { it.size == 256 }) } throws
            failure(CryptoVaultErrorCode.KEY_PERMANENTLY_INVALIDATED)
        assertEquals(true, sut.isBiometricChanged("alias"))
    }
}
