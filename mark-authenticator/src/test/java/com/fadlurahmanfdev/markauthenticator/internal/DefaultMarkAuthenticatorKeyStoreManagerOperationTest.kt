package com.fadlurahmanfdev.markauthenticator.internal

import com.fadlurahmanfdev.crypto_vault.api.CryptoVaultCertificateManager
import com.fadlurahmanfdev.crypto_vault.api.CryptoVaultKeyStoreManager
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.model.KeyProtectionLevel
import com.fadlurahmanfdev.markauthenticator.exception.MarkAuthenticatorException
import com.fadlurahmanfdev.markauthenticator.internal.constant.ErrorConstant
import io.mockk.every
import io.mockk.mockk
import io.mockk.verify
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class DefaultMarkAuthenticatorKeyStoreManagerOperationTest {
    private val vault = mockk<CryptoVaultKeyStoreManager>(relaxed = true)
    private val certificates = mockk<CryptoVaultCertificateManager>()
    private val sut = DefaultMarkAuthenticatorKeyStoreManagerOperation(vault, certificates)

    private fun failure(code: CryptoVaultErrorCode) = CryptoVaultException(code, "message")

    private fun codeOf(block: () -> Unit) =
        assertThrows(MarkAuthenticatorException::class.java) { block() }.code

    @Test
    fun `isKeyExist returns the vault answer and maps failure`() {
        every { vault.isKeyExist("alias") } returns true
        assertEquals(true, sut.isKeyExist("alias"))

        every { vault.isKeyExist("alias") } throws failure(CryptoVaultErrorCode.UNKNOWN)
        assertEquals(ErrorConstant.UNABLE_FETCH_GET_SECRET_KEY, codeOf { sut.isKeyExist("alias") })
    }

    @Test
    fun `getKeyProtectionLevel returns the vault answer and maps failure`() {
        every { vault.getKeyProtectionLevel("alias") } returns KeyProtectionLevel.STRONG_BOX
        assertEquals(KeyProtectionLevel.STRONG_BOX, sut.getKeyProtectionLevel("alias"))

        every { vault.getKeyProtectionLevel("alias") } throws failure(CryptoVaultErrorCode.KEY_NOT_FOUND)
        assertEquals(ErrorConstant.SECRET_KEY_MISSING, codeOf { sut.getKeyProtectionLevel("alias") })
    }

    @Test
    fun `getCertificate returns the vault answer and maps failure`() {
        every { certificates.getCertificate("alias") } returns byteArrayOf(1)
        assertArrayEquals(byteArrayOf(1), sut.getCertificate("alias"))

        every { certificates.getCertificate("alias") } throws failure(CryptoVaultErrorCode.KEY_NOT_FOUND)
        assertEquals(ErrorConstant.SECRET_KEY_MISSING, codeOf { sut.getCertificate("alias") })
    }

    @Test
    fun `getCertificateChain returns the vault answer and maps failure`() {
        every { certificates.getCertificateChain("alias") } returns listOf(byteArrayOf(1))
        assertArrayEquals(byteArrayOf(1), sut.getCertificateChain("alias").single())

        every { certificates.getCertificateChain("alias") } throws failure(CryptoVaultErrorCode.KEY_NOT_FOUND)
        assertEquals(ErrorConstant.SECRET_KEY_MISSING, codeOf { sut.getCertificateChain("alias") })
    }

    @Test
    fun `deleteKey skips a missing key`() {
        every { vault.isKeyExist("alias") } returns false

        sut.deleteKey("alias")

        verify(exactly = 0) { vault.deleteKey(any()) }
    }

    @Test
    fun `deleteKey deletes and maps failure`() {
        every { vault.isKeyExist("alias") } returns true
        sut.deleteKey("alias")
        verify { vault.deleteKey("alias") }

        every { vault.deleteKey("alias") } throws failure(CryptoVaultErrorCode.UNKNOWN)
        assertEquals(ErrorConstant.UNABLE_TO_DELETE_SECRET_KEY, codeOf { sut.deleteKey("alias") })
    }
}
