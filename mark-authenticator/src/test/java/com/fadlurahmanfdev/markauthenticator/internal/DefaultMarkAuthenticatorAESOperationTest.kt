package com.fadlurahmanfdev.markauthenticator.internal

import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import com.fadlurahmanfdev.crypto_vault.api.CryptoVaultCipherOperation
import com.fadlurahmanfdev.crypto_vault.api.encryption.CryptoVaultAESAndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.model.AESKeyOptions
import com.fadlurahmanfdev.crypto_vault.model.KeyProtection
import com.fadlurahmanfdev.crypto_vault.model.UserAuthenticationType
import com.fadlurahmanfdev.markauthenticator.callback.DecryptAuthenticationCallback
import com.fadlurahmanfdev.markauthenticator.callback.EncryptAuthenticationCallback
import com.fadlurahmanfdev.markauthenticator.exception.MarkAuthenticatorException
import com.fadlurahmanfdev.markauthenticator.internal.constant.ErrorConstant
import com.fadlurahmanfdev.markauthenticator.internal.dependency.prompt.PromptDataSource
import io.mockk.Called
import io.mockk.Runs
import io.mockk.every
import io.mockk.just
import io.mockk.mockk
import io.mockk.slot
import io.mockk.verify
import org.junit.Assert.assertEquals
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Before
import org.junit.Test
import javax.crypto.Cipher

class DefaultMarkAuthenticatorAESOperationTest {
    private val vault = mockk<CryptoVaultAESAndroidKeyStore>(relaxed = true)
    private val prompt = mockk<PromptDataSource>(relaxed = true)
    private val sut = DefaultMarkAuthenticatorAESOperation(vault, prompt)
    private val callback = mockk<EncryptAuthenticationCallback>(relaxed = true)

    private val aad = "aad".toByteArray()

    private val notAuthenticated = CryptoVaultException(CryptoVaultErrorCode.USER_NOT_AUTHENTICATED, "message")

    @Before
    fun perUseKeyByDefault() {
        every { vault.encrypt(any(), any(), any()) } throws notAuthenticated
        every { vault.decrypt(any(), any(), any()) } throws notAuthenticated
    }

    private fun encrypt() =
        sut.encrypt(mockk(), "alias", "text", aad, "title", null, "description", "cancel", callback, false, true)

    @Test
    fun `encrypt binds the cipher to the prompt and returns the payload`() {
        val cipher = mockk<Cipher>()
        val operation = mockk<CryptoVaultCipherOperation>()
        every { operation.cipher } returns cipher
        every { operation.finish() } returns byteArrayOf(1, 2, 3)
        every { vault.initEncrypt("alias", any(), aad) } returns operation
        val cryptoObject = slot<BiometricPrompt.CryptoObject>()
        val promptCallback = slot<BiometricPrompt.AuthenticationCallback>()
        every {
            prompt.authenticate(
                any(),
                any(),
                capture(promptCallback),
                any(),
                capture(cryptoObject),
                any(),
                any(),
                any(),
                any(),
            )
        } just Runs

        encrypt()
        promptCallback.captured.onAuthenticationSucceeded(mockk())

        assertSame(cipher, cryptoObject.captured.cipher)
        verify { callback.onSuccessAuthenticate(byteArrayOf(1, 2, 3)) }
    }

    @Test
    fun `decrypt returns the plain text after the prompt`() {
        val operation = mockk<CryptoVaultCipherOperation>()
        every { operation.cipher } returns mockk()
        every { operation.finish() } returns "text".toByteArray()
        every { vault.initDecrypt("alias", any(), aad) } returns operation
        val promptCallback = slot<BiometricPrompt.AuthenticationCallback>()
        every {
            prompt.authenticate(any(), any(), capture(promptCallback), any(), any(), any(), any(), any(), any())
        } just Runs
        val decryptCallback = mockk<DecryptAuthenticationCallback>(relaxed = true)

        sut.decrypt(
            mockk(),
            "alias",
            byteArrayOf(1),
            aad,
            "title",
            null,
            "description",
            "cancel",
            decryptCallback,
            false,
            true,
        )
        promptCallback.captured.onAuthenticationSucceeded(mockk())

        verify { decryptCallback.onSuccessAuthenticate("text") }
    }

    @Test
    fun `timed key that is still valid encrypts without a prompt`() {
        every { vault.encrypt("alias", any(), aad) } returns byteArrayOf(9)

        encrypt()

        verify { callback.onSuccessAuthenticate(byteArrayOf(9)) }
        verify { prompt wasNot Called }
    }

    @Test
    fun `expired timed key prompts without a CryptoObject, offering the device credential`() {
        every { vault.encrypt("alias", any(), aad) } throws notAuthenticated andThen byteArrayOf(9)
        every { vault.initEncrypt(any(), any(), any()) } throws notAuthenticated
        val promptCallback = slot<BiometricPrompt.AuthenticationCallback>()
        val authenticator = slot<Int>()
        every {
            prompt.authenticate(
                any(),
                capture(authenticator),
                capture(promptCallback),
                any(),
                isNull(),
                any(),
                any(),
                any(),
                any(),
            )
        } just Runs

        sut.encrypt(mockk(), "alias", "text", aad, "title", null, "description", "cancel", callback, true, true)
        promptCallback.captured.onAuthenticationSucceeded(mockk())

        assertEquals(
            BiometricManager.Authenticators.BIOMETRIC_STRONG or BiometricManager.Authenticators.DEVICE_CREDENTIAL,
            authenticator.captured,
        )
        verify { callback.onSuccessAuthenticate(byteArrayOf(9)) }
    }

    @Test
    fun `encrypt reports a missing key without showing the prompt`() {
        every { vault.initEncrypt(any(), any(), any()) } throws
            CryptoVaultException(CryptoVaultErrorCode.KEY_NOT_FOUND, "message")

        encrypt()

        verify { callback.onErrorAuthenticate(match { it.code == ErrorConstant.SECRET_KEY_MISSING }) }
        verify { prompt wasNot Called }
    }

    private fun generate(allowDeviceCredential: Boolean) =
        sut.generateKey(
            keyStoreAlias = "alias",
            userAuthenticationValiditySeconds = 0,
            allowDeviceCredential = allowDeviceCredential,
            invalidatedByBiometricEnrollment = false,
            strongBoxBacked = true,
            unlockedDeviceRequired = true,
        )

    private fun options(type: UserAuthenticationType) =
        AESKeyOptions(
            KeyProtection(
                strongBoxBacked = true,
                unlockedDeviceRequired = true,
                userAuthenticationValiditySeconds = 0,
                userAuthenticationType = type,
                invalidatedByBiometricEnrollment = false,
            ),
        )

    @Test
    fun `passes the biometric parameters to the vault`() {
        generate(allowDeviceCredential = false)
        verify { vault.generateKey("alias", options(UserAuthenticationType.BIOMETRIC_STRONG)) }

        generate(allowDeviceCredential = true)
        verify { vault.generateKey("alias", options(UserAuthenticationType.BIOMETRIC_STRONG_OR_DEVICE_CREDENTIAL)) }
    }

    @Test
    fun `maps vault failures`() {
        fun codeFor(code: CryptoVaultErrorCode): String {
            every { vault.generateKey(any(), any()) } throws CryptoVaultException(code, "message")
            return assertThrows(MarkAuthenticatorException::class.java) { generate(false) }.code
        }

        assertEquals(ErrorConstant.SECRET_KEY_ALREADY_EXIST, codeFor(CryptoVaultErrorCode.KEY_ALREADY_EXISTS))
        assertEquals(ErrorConstant.UNABLE_SECURE_AUTHENTICATE, codeFor(CryptoVaultErrorCode.ALGORITHM_NOT_SUPPORTED))
    }

    @Test
    fun `reports whether the key was invalidated`() {
        every { vault.initEncrypt("alias", any(), any()) } throws
            CryptoVaultException(CryptoVaultErrorCode.KEY_PERMANENTLY_INVALIDATED, "message")
        assertEquals(true, sut.isBiometricChanged("alias"))

        // A timed key outside its window is not authenticated, but still valid.
        every { vault.initEncrypt("alias", any(), any()) } throws
            CryptoVaultException(CryptoVaultErrorCode.USER_NOT_AUTHENTICATED, "message")
        assertEquals(false, sut.isBiometricChanged("alias"))

        every {
            vault.initEncrypt("alias", any(), any())
        } throws CryptoVaultException(CryptoVaultErrorCode.KEY_NOT_FOUND, "message")
        val error = assertThrows(MarkAuthenticatorException::class.java) { sut.isBiometricChanged("alias") }
        assertEquals(ErrorConstant.SECRET_KEY_MISSING, error.code)
    }
}
