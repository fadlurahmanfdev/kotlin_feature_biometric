package com.fadlurahmanfdev.markauthenticator.internal

import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.markauthenticator.exception.MarkAuthenticatorException
import com.fadlurahmanfdev.markauthenticator.internal.constant.ErrorConstant
import org.junit.Assert.assertEquals
import org.junit.Assert.assertSame
import org.junit.Test

class VaultErrorMapperTest {
    private fun codeOf(error: Throwable) = error.toMarkAuthenticatorException("KEY_MISSING").code

    private fun vault(code: CryptoVaultErrorCode) = CryptoVaultException(code, "message")

    @Test
    fun `maps vault and non vault errors`() {
        assertEquals(
            ErrorConstant.KEY_PERMANENTLY_INVALIDATED,
            codeOf(vault(CryptoVaultErrorCode.KEY_PERMANENTLY_INVALIDATED)),
        )
        assertEquals("KEY_MISSING", codeOf(vault(CryptoVaultErrorCode.KEY_NOT_FOUND)))
        assertEquals(ErrorConstant.BAD_PADDING, codeOf(vault(CryptoVaultErrorCode.INTEGRITY_CHECK_FAILED)))
        assertEquals(ErrorConstant.UNABLE_SECURE_AUTHENTICATE, codeOf(vault(CryptoVaultErrorCode.UNKNOWN)))
        assertEquals(ErrorConstant.UNABLE_SECURE_AUTHENTICATE, codeOf(IllegalStateException()))
    }

    @Test
    fun `passes MarkAuthenticatorException through`() {
        val error = MarkAuthenticatorException(code = "CODE", message = "message")
        assertSame(error, error.toMarkAuthenticatorException("KEY_MISSING"))
    }
}
