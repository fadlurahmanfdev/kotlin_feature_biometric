package com.fadlurahmanfdev.markauthenticator.internal

import com.fadlurahmanfdev.crypto_vault.api.CryptoVaultCertificateManager
import com.fadlurahmanfdev.crypto_vault.api.signing.CryptoVaultRSAPSSAndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.model.KeyProtection
import com.fadlurahmanfdev.crypto_vault.model.RSAKeyOptions
import com.fadlurahmanfdev.crypto_vault.model.UserAuthenticationType
import com.fadlurahmanfdev.markauthenticator.exception.MarkAuthenticatorException
import com.fadlurahmanfdev.markauthenticator.internal.constant.ErrorConstant
import com.fadlurahmanfdev.markauthenticator.internal.dependency.prompt.PromptDataSource
import io.mockk.every
import io.mockk.mockk
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class DefaultMarkAuthenticatorRSAPSSV2OperationTest {
    private val pss = mockk<CryptoVaultRSAPSSAndroidKeyStore>()
    private val prompt = mockk<PromptDataSource>(relaxed = true)
    private val sut = DefaultMarkAuthenticatorRSAPSSV2Operation(pss, mockk<CryptoVaultCertificateManager>(), prompt)

    private fun failure(code: CryptoVaultErrorCode) = CryptoVaultException(code, "message")

    @Test
    fun `generates with the given parameters`() {
        val options = RSAKeyOptions(
            keySize = 4096,
            fallbackKeySize = null,
            protection = KeyProtection(
                userAuthenticationValiditySeconds = 0,
                userAuthenticationType = UserAuthenticationType.BIOMETRIC_STRONG,
            ),
        )
        every { pss.generateKey("alias", options) } returns byteArrayOf(2)

        assertArrayEquals(byteArrayOf(2), sut.generateKey("alias", 0, false, true, false, false, 4096, null, null))
    }

    @Test
    fun `reports a taken alias`() {
        every { pss.generateKey(any(), any()) } throws failure(CryptoVaultErrorCode.KEY_ALREADY_EXISTS)

        val error = assertThrows(MarkAuthenticatorException::class.java) {
            sut.generateKey("alias", 0, false, true, false, false, 3072, 2048, null)
        }

        assertEquals(ErrorConstant.KEY_PAIR_ALREADY_EXIST, error.code)
    }

    @Test
    fun `reports an invalidated key`() {
        every { pss.initSign("alias", any()) } throws failure(CryptoVaultErrorCode.KEY_PERMANENTLY_INVALIDATED)
        assertEquals(true, sut.isBiometricChanged("alias"))

    }
}
