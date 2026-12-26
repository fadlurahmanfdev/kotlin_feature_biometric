# Mark Authenticator

## 🙏 Support Me

If you find my apps, libraries, or plugins helpful and would like to support their development and maintenance, you can consider buying me a coffee:

- 🌍 [Support me on Ko-fi (Global)](https://ko-fi.com/fadlurahmanfdev)
- 🇮🇩 [Dukung saya di Trakteer (Indonesia)](https://trakteer.id/fadlurahmanfdev/tip)

---

Mark Authenticator is a Kotlin library for biometric authentication on Android. It can check what a device supports, show a biometric or screen lock prompt, and encrypt or sign with keys that stay in Android Keystore.

| Class | What it does | Android |
|-------|--------------|---------|
| `MarkAuthenticator` | Support and enrollment checks, prompts without a key | 7.0+ |
| `MarkAuthenticatorAES` | AES-256-GCM encrypt and decrypt | 7.0+ |
| `MarkAuthenticatorECDSA` | ECDSA P-256 sign and verify | 7.0+ |
| `MarkAuthenticatorED25519` | Ed25519 sign and verify | 13+ |
| `MarkAuthenticatorRSAOAEP` | RSA-OAEP encrypt and decrypt | 15+ |
| `MarkAuthenticatorRSAPSS` | RSA-PSS sign and verify | 7.0+ |
| `MarkAuthenticatorKeyStoreManager` | Look up and delete keys, read certificates | 7.0+ |

## Install

```kotlin
dependencies {
    implementation("com.fadlurahmanfdev:mark-authenticator:0.0.1")
}
```

## Requirements

These come from Android and the underlying libraries, so they apply to every app. [AGENTS.md](AGENTS.md) has the full list.

- `minSdk` 24.
- The screen that shows a prompt must be a `FragmentActivity` (`AppCompatActivity` is one).
- The key classes need an enrolled strong biometric, or a screen lock if the key allows the device credential.

## Flows

Every example below runs inside a `FragmentActivity`. The steps shown are one way to order them; your app can do it differently. Keys are generated once, and generating again under a taken alias throws.

The defaults ask for a strong biometric on every use and invalidate the key when a new biometric is enrolled. To change them, pass a key config:

```kotlin
aes.generateKey("aes_key", AESKeyConfig(strongBoxBacked = true))
```

Each algorithm has its own: `AESKeyConfig`, `ECDSAKeyConfig`, `ED25519KeyConfig` and `RSAKeyConfig`. A prompt takes a `PromptConfig`; set `allowDeviceCredential` there too when the key allows it. `attestationChallenge` is a separate argument of `generateKey`.

### Check the device and show a prompt

These prompts confirm the user is present. No key is involved.

```kotlin
val authenticator = MarkAuthenticator.create(this)

if (authenticator.canAuthenticate(MarkAuthenticatorMethod.BIOMETRIC)) {
    authenticator.authenticateBiometric(
        activity = this,
        prompt = PromptConfig(
            title = "Sign in",
            description = "Authenticate to continue",
            negativeText = "Cancel",
        ),
        callback = object : WeakAuthenticationCallback {
            override fun onSuccessAuthenticate() {}
            override fun onFailedAuthenticate() {}
            override fun onErrorAuthenticate(exception: MarkAuthenticatorException) {}
        },
    )
}
```

`authenticateDeviceCredential` takes the same arguments and asks for the PIN, pattern or password. It needs Android 11 or newer and throws `IllegalArgumentException` on older versions.

Other checks: `isDeviceSupportFingerprint()`, `isDeviceSupportFaceAuth()`, `isDeviceSupportBiometric()`, `isBiometricEnrolled()`, `isDeviceCredentialEnrolled()`, `isSupportStrongBox()`, `checkAuthenticatorStatus(method)` and `checkSecureAuthentication()`.

### Encrypt and decrypt with AES

```kotlin
val keyStoreManager = MarkAuthenticatorKeyStoreManager.create()
val aes = MarkAuthenticatorAES.create(this)

if (!keyStoreManager.isKeyExist("aes_key")) aes.generateKey("aes_key")

aes.encrypt(
    activity = this,
    request = AESEncryptRequest(keyStoreAlias = "aes_key", plainText = "secret"),
    prompt = PromptConfig(title = "Encrypt", description = "Authenticate to encrypt", negativeText = "Cancel"),
    callback = object : EncryptAuthenticationCallback {
        override fun onSuccessAuthenticate(encryptedBytes: ByteArray) {
            // Store encryptedBytes. To read it back:
            aes.decrypt(
                activity = this@MainActivity,
                request = AESDecryptRequest(keyStoreAlias = "aes_key", encryptedBytes = encryptedBytes),
                prompt = PromptConfig(title = "Decrypt", description = "Authenticate to decrypt", negativeText = "Cancel"),
                callback = object : DecryptAuthenticationCallback {
                    override fun onSuccessAuthenticate(plainText: String) {}
                    override fun onFailedAuthenticate() {}
                    override fun onErrorAuthenticate(exception: MarkAuthenticatorException) {}
                },
            )
        }

        override fun onFailedAuthenticate() {}
        override fun onErrorAuthenticate(exception: MarkAuthenticatorException) {}
    },
)
```

### Sign and verify with ECDSA

```kotlin
val keyStoreManager = MarkAuthenticatorKeyStoreManager.create()
val ecdsa = MarkAuthenticatorECDSA.create(this)

if (!keyStoreManager.isKeyExist("ecdsa_key")) {
    val publicKey = ecdsa.generateKey("ecdsa_key") // register it with your server
}

val data = "challenge-from-server".toByteArray()

ecdsa.sign(
    activity = this,
    keyStoreAlias = "ecdsa_key",
    data = data,
    prompt = PromptConfig(title = "Sign", description = "Authenticate to sign", negativeText = "Cancel"),
    callback = object : SigningAuthenticationCallback {
        override fun onSuccessAuthenticate(signatureBytes: ByteArray) {
            // Send it to your server, or check it here. No prompt.
            val isValid = ecdsa.verify("ecdsa_key", data, signatureBytes)
        }

        override fun onFailedAuthenticate() {}
        override fun onErrorAuthenticate(exception: MarkAuthenticatorException) {}
    },
)
```

The signature is 64 raw bytes (`r | s`). A verifier that expects DER needs to convert it.

### Sign with Ed25519 or RSA-PSS

`MarkAuthenticatorED25519` and `MarkAuthenticatorRSAPSS` have the same `generateKey`, `sign` and `verify` functions as ECDSA.

```kotlin
if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
    val ed25519 = MarkAuthenticatorED25519.create(this)
}

val rsaPss = MarkAuthenticatorRSAPSS.create(this)
```

- Ed25519 returns a raw 32-byte public key and signs at most 16 KiB at once. Not every device can make these keys.
- RSA key generation takes seconds, so call it off the main thread.

### Encrypt and decrypt with RSA-OAEP

Encryption uses the public key and shows no prompt. Only decryption asks the user to authenticate.

```kotlin
if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.VANILLA_ICE_CREAM) {
    val keyStoreManager = MarkAuthenticatorKeyStoreManager.create()
    val rsa = MarkAuthenticatorRSAOAEP.create(this)

    thread { // key generation takes seconds
        if (!keyStoreManager.isKeyExist("rsa_key")) rsa.generateKey("rsa_key")
        val encryptedBytes = rsa.encrypt("rsa_key", "secret")

        runOnUiThread {
            rsa.decrypt(
                activity = this,
                keyStoreAlias = "rsa_key",
                encryptedBytes = encryptedBytes,
                prompt = PromptConfig(title = "Decrypt", description = "Authenticate to decrypt", negativeText = "Cancel"),
                callback = object : DecryptAuthenticationCallback {
                    override fun onSuccessAuthenticate(plainText: String) {}
                    override fun onFailedAuthenticate() {}
                    override fun onErrorAuthenticate(exception: MarkAuthenticatorException) {}
                },
            )
        }
    }
}
```

With the default 3072-bit key, the text can be at most 318 bytes. For more data, encrypt it with AES and use RSA only for the AES key.

### Manage keys

```kotlin
val keyStoreManager = MarkAuthenticatorKeyStoreManager.create()

if (keyStoreManager.isKeyExist("ecdsa_key")) {
    val level = keyStoreManager.getKeyProtectionLevel("ecdsa_key") // for example StrongBox
    val chain = keyStoreManager.getCertificateChain("ecdsa_key") // not for AES keys
    keyStoreManager.deleteKey("ecdsa_key")
}
```

Each key class also has `isBiometricChanged(alias)`. It returns `true` when Android has invalidated the key; delete it and generate a new one.

## Handle errors

A prompt reports to its callback:

| Function | Meaning |
|----------|---------|
| `onSuccessAuthenticate` | Done |
| `onFailedAuthenticate()` | Biometric not recognized; the user can try again |
| `onCanceled()` | The user or system closed the prompt (optional to override) |
| `onErrorAuthenticate(exception)` | The operation failed |

Functions without a prompt, such as `generateKey` and `verify`, throw `MarkAuthenticatorException` instead. Branch on its `code`:

```kotlin
fun handle(exception: MarkAuthenticatorException) {
    when (exception.code) {
        "SECRET_KEY_MISSING", "KEY_PAIR_MISSING" -> { /* generate a key */ }
        "KEY_PERMANENTLY_INVALIDATED" -> { /* delete the key and generate a new one */ }
        else -> { /* log exception.message */ }
    }
}
```

The other codes are listed in the documentation of `MarkAuthenticatorException`.

## Recommendations

These are good practice, and the library does not force them on your app.

- Keep the default of authenticating on every use for high-value data.
- Verify signatures on your server, and sign a single-use challenge so a signature cannot be replayed.
- With AES, pass `aad` in `AESEncryptRequest` and `AESDecryptRequest` (the same bytes) to tie a payload to its purpose.

The [example app](app/src/main/java/com/fadlurahmanfdev/example) shows each feature on a device.
