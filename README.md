# Mark Authenticator

Android Kotlin library for biometric / device-credential authentication and KeyStore-backed AES encrypt-decrypt and EC signing-verify flows.

**minSdk:** 24

## Modules / entry points

| Class | Purpose |
|-------|---------|
| `MarkAuthenticatorChecker` | Hardware support, enrollment, status checks |
| `MarkAuthenticator` | Weak biometric / device-credential prompts (presence only) |
| `MarkAuthenticatorAES` | AES key + strong-biometric encrypt / decrypt |
| `MarkAuthenticatorEC` | EC key pair + strong-biometric signing / verify |

## Install

```kotlin
dependencies {
    implementation("com.fadlurahmanfdev:mark_authenticator:<version>")
}
```

## Initialize

```kotlin
val checker = MarkAuthenticatorChecker.create(context)
val authenticator = MarkAuthenticator.create(context)
val aes = MarkAuthenticatorAES.create()
val ec = MarkAuthenticatorEC.create(context)
```

---

## 1. `MarkAuthenticatorChecker` — capability & enrollment

### Hardware support

#### `isDeviceSupportFingerprint()`

Checks fingerprint hardware/feature support.

**Possible values:** `true` / `false`

**Related:** `isDeviceSupportFaceAuth()`, `isDeviceSupportBiometric()`, `isBiometricEnrolled()`

```kotlin
val supported = checker.isDeviceSupportFingerprint()
```

#### `isDeviceSupportFaceAuth()`

Checks face-auth feature support (including some OEM face features).

**Possible values:** `true` / `false`

**Related:** `isDeviceSupportFingerprint()`, `isDeviceSupportBiometric()`

```kotlin
val supported = checker.isDeviceSupportFaceAuth()
```

#### `isDeviceSupportBiometric()`

`true` when fingerprint and/or face is supported.

**Possible values:** `true` / `false`

**Related:** `isBiometricEnrolled()`, `canAuthenticate(BIOMETRIC)`, `MarkAuthenticator.authenticateBiometric()`

```kotlin
val supported = checker.isDeviceSupportBiometric()
```

### Enrollment

#### `isBiometricEnrolled()`

Whether weak biometric can be used now (`status == SUCCESS`).

**Possible values:** `true` / `false`

**Related:** `checkAuthenticatorStatus(BIOMETRIC)`, `MarkAuthenticator.authenticateBiometric()`

```kotlin
val enrolled = checker.isBiometricEnrolled()
```

#### `isDeviceCredentialEnrolled()`

Whether PIN/pattern/password is enrolled.

**Possible values:** `true` / `false`

**Related:** `canAuthenticate(DEVICE_CREDENTIAL)`, `MarkAuthenticator.authenticateDeviceCredential()`

```kotlin
val enrolled = checker.isDeviceCredentialEnrolled()
```

### Status helpers

#### `checkAuthenticatorStatus(method)`

Normalized status for a method.

**Possible `method` values:**
- `MarkAuthenticatorMethod.BIOMETRIC`
- `MarkAuthenticatorMethod.DEVICE_CREDENTIAL`

**Possible return values (`MarkAuthenticationStatus`):**
- `SUCCESS`
- `NO_HARDWARE`
- `UNAVAILABLE`
- `NONE_ENROLLED`
- `SECURITY_UPDATE_REQUIRED`
- `UNKNOWN`
- `UNSUPPORTED_OS_VERSION` (deprecated; not returned with minSdk 24)

**Related:** `canAuthenticate()`, `isBiometricEnrolled()`, `isDeviceCredentialEnrolled()`

```kotlin
val status = checker.checkAuthenticatorStatus(MarkAuthenticatorMethod.BIOMETRIC)
```

#### `checkSecureAuthentication()`

Status for **strong** biometric (needed by AES/EC crypto prompts).

**Possible return values:** same as `checkAuthenticatorStatus`

**Related:** `MarkAuthenticatorAES.encrypt()`, `MarkAuthenticatorAES.decrypt()`, `MarkAuthenticatorEC.signing()`

```kotlin
val strongStatus = checker.checkSecureAuthentication()
```

#### `canAuthenticate(method)`

Shortcut for `checkAuthenticatorStatus(method) == SUCCESS`.

**Possible `method` values:** `BIOMETRIC` / `DEVICE_CREDENTIAL`  
**Possible return values:** `true` / `false`

**Related:** `checkAuthenticatorStatus()`, prompt APIs on `MarkAuthenticator`

```kotlin
val canBio = checker.canAuthenticate(MarkAuthenticatorMethod.BIOMETRIC)
```

---

## 2. `MarkAuthenticator` — weak prompts (presence only)

### Prompt authentication

#### `authenticateBiometric(...)`

Shows weak biometric prompt. Does **not** bind to KeyStore crypto.

**Possible `confirmationRequired`:** `true` / `false`

**Possible callback outcomes (`WeakAuthenticationCallback`):**
- `onSuccessAuthenticate()`
- `onFailedAuthenticate()`
- `onCanceled()`
- `onErrorAuthenticate(MarkAuthenticatorException)`

**Related:**
- Before: `MarkAuthenticatorChecker.canAuthenticate(BIOMETRIC)` / `isBiometricEnrolled()`
- Strong crypto: `MarkAuthenticatorAES.encrypt()`, `MarkAuthenticatorEC.signing()`

```kotlin
authenticator.authenticateBiometric(
    activity = this,
    title = "Sign In",
    subTitle = null,
    description = "Authenticate to continue",
    negativeText = "Cancel",
    confirmationRequired = true,
    callback = object : WeakAuthenticationCallback {
        override fun onSuccessAuthenticate() {}
        override fun onFailedAuthenticate() {}
        override fun onErrorAuthenticate(exception: MarkAuthenticatorException) {}
    },
)
```

#### `authenticateDeviceCredential(...)`

Shows PIN/pattern/password prompt.

**Possible `confirmationRequired`:** `true` / `false`  
**Possible callback outcomes:** same as `authenticateBiometric`

**Related:**
- Before: `MarkAuthenticatorChecker.isDeviceCredentialEnrolled()` / `canAuthenticate(DEVICE_CREDENTIAL)`

```kotlin
authenticator.authenticateDeviceCredential(
    activity = this,
    title = "Unlock",
    subTitle = null,
    description = "Enter device credential",
    negativeText = "Cancel",
    confirmationRequired = true,
    callback = object : WeakAuthenticationCallback {
        override fun onSuccessAuthenticate() {}
        override fun onFailedAuthenticate() {}
        override fun onErrorAuthenticate(exception: MarkAuthenticatorException) {}
    },
)
```

### Hardware helper

#### `isSupportStrongBox()`

Whether StrongBox-backed KeyStore is available.

**Possible values:** `true` / `false`

**Related:** `MarkAuthenticatorAES.generateKey(strongBoxBacked = ...)`, `MarkAuthenticatorEC.generateKey(strongBoxBacked = ...)`

```kotlin
val strongBox = authenticator.isSupportStrongBox()
```

---

## 3. `MarkAuthenticatorAES` — encrypt / decrypt

**Recommended flow:** `generateKey` → `encrypt` → `decrypt` → optional `deleteKey` / `isBiometricChanged`

### Key lifecycle

#### `generateKey(...)`

Creates AES KeyStore secret key.

**Possible values (selected params):**
- `keySize`: typically `128` / `192` / `256` (default `256`)
- `attestationChallenge`: `ByteArray?` (`null` = no attestation)
- `invalidatedByBiometricEnrollment`: `true` / `false`
- `strongBoxBacked`: `true` / `false`
- `userAuthenticationRequired`: `true` / `false`

**Related:** `isKeyExist()`, `encrypt()`, `decrypt()`, `deleteKey()`, `isSupportStrongBox()`

```kotlin
if (!aes.isKeyExist("login_aes_key")) {
    aes.generateKey(
        keyStoreAlias = "login_aes_key",
        invalidatedByBiometricEnrollment = true,
        strongBoxBacked = authenticator.isSupportStrongBox(),
        userAuthenticationRequired = true,
    )
}
```

#### `isKeyExist(keyStoreAlias)`

**Possible values:** `true` / `false`  
**Related:** `generateKey()`, `deleteKey()`, `encrypt()`

```kotlin
val exists = aes.isKeyExist("login_aes_key")
```

#### `deleteKey(keyStoreAlias)`

Deletes AES key (no-op if missing).  
**Related:** `generateKey()`, `isBiometricChanged()`

```kotlin
aes.deleteKey("login_aes_key")
```

#### `isBiometricChanged(keyStoreAlias)`

**Possible values:** `true` (invalidated) / `false` (still valid)  
**Related:** `deleteKey()` then `generateKey()`, then re-`encrypt`

```kotlin
if (aes.isBiometricChanged("login_aes_key")) {
    aes.deleteKey("login_aes_key")
    // generateKey again...
}
```

### Crypto operations

#### `encrypt(...)`

Strong biometric + encrypt plaintext.

**Prerequisite:** `generateKey()` for the same alias; prefer `checker.checkSecureAuthentication() == SUCCESS`

**Possible callback outcomes (`EncryptAuthenticationCallback`):**
- success → `encryptedBytes`, `ivKeyBytes` (keep both for decrypt)
- failed / canceled / error

**Related:** `generateKey()`, `decrypt()`, `isBiometricChanged()`

```kotlin
aes.encrypt(
    activity = this,
    keyStoreAlias = "login_aes_key",
    title = "Encrypt",
    subTitle = "Strong Biometric",
    description = "Authenticate to encrypt",
    negativeText = "Cancel",
    confirmationRequired = false,
    text = "PASSW0RD",
    callback = object : EncryptAuthenticationCallback {
        override fun onSuccessAuthenticate(
            cryptoObject: BiometricPrompt.CryptoObject,
            encryptedBytes: ByteArray,
            ivKeyBytes: ByteArray,
        ) {
            // persist encryptedBytes + ivKeyBytes for decrypt
        }
        override fun onFailedAuthenticate() {}
        override fun onErrorAuthenticate(exception: MarkAuthenticatorException) {}
    },
)
```

#### `decrypt(...)`

Strong biometric + decrypt using ciphertext + IV from `encrypt`.

**Prerequisite:** prior `encrypt()` success for same alias  
**Related:** `encrypt()`, `generateKey()`, `isBiometricChanged()`

```kotlin
aes.decrypt(
    activity = this,
    keyStoreAlias = "login_aes_key",
    encryptedBytes = encryptedBytes,
    ivKeyBytes = ivKeyBytes,
    title = "Decrypt",
    subTitle = "Strong Biometric",
    description = "Authenticate to decrypt",
    negativeText = "Cancel",
    confirmationRequired = false,
    callback = object : DecryptAuthenticationCallback {
        override fun onSuccessAuthenticate(
            cryptoObject: BiometricPrompt.CryptoObject,
            plainText: String,
        ) {}
        override fun onFailedAuthenticate() {}
        override fun onErrorAuthenticate(exception: MarkAuthenticatorException) {}
    },
)
```

### Certificates & StrongBox

#### `getCertificate(alias)` / `getCertificateChain(alias)` / `getCertificateAlias(certificate)`

Read attestation/certificate material for an existing AES key alias.

**Related:** `generateKey()`

```kotlin
val cert = aes.getCertificate("login_aes_key")
val chain = aes.getCertificateChain("login_aes_key")
```

#### `isSupportStrongBox()`

**Possible values:** `true` / `false`  
**Related:** `generateKey(strongBoxBacked = ...)`

```kotlin
val strongBox = aes.isSupportStrongBox()
```

---

## 4. `MarkAuthenticatorEC` — signing / verify

**Recommended flow:** `generateKey` → `signing` → `verify` → optional `deleteKey` / `isBiometricChanged`

### Key lifecycle

#### `generateKey(...)`

Creates EC key pair for signing (`PURPOSE_SIGN`).

**Possible values (selected params):**
- `attestationChallenge`: `ByteArray?`
- `invalidatedByBiometricEnrollment`: `true` / `false`
- `strongBoxBacked`: `true` / `false`
- `userAuthenticationParametersTimeout`: `null` / `0` / `> 0` seconds (API 30+)
- `userAuthenticationParametersType`: `null` or Android auth bitmask (e.g. `KeyProperties.AUTH_BIOMETRIC_STRONG`)
- `userAuthenticationRequired`: `true` / `false`

**Throws:** `MarkAuthenticatorException` with `KEY_PAIR_ALREADY_EXIST` when alias exists

**Related:** `isKeyExist()`, `signing()`, `verify()`, `deleteKey()`, `getCertificate()`

```kotlin
if (!ec.isKeyExist("tx_signing_key")) {
    val keyPair = ec.generateKey(
        keyStoreAlias = "tx_signing_key",
        attestationChallenge = null,
        invalidatedByBiometricEnrollment = true,
        strongBoxBacked = authenticator.isSupportStrongBox(),
        userAuthenticationRequired = true,
    )
    // share keyPair.public with backend if needed
}
```

#### `isKeyExist(keyStoreAlias)`

**Possible values:** `true` / `false`  
**Related:** `generateKey()`, `signing()`, `deleteKey()`

```kotlin
val exists = ec.isKeyExist("tx_signing_key")
```

#### `deleteKey(keyStoreAlias)`

Deletes EC key pair (no-op if missing).  
**Related:** `generateKey()`, `isBiometricChanged()`

```kotlin
ec.deleteKey("tx_signing_key")
```

#### `isBiometricChanged(keyStoreAlias)`

**Possible values:** `true` / `false`  
**Related:** `deleteKey()` → `generateKey()` → re-register public key → `signing()`

```kotlin
val changed = ec.isBiometricChanged("tx_signing_key")
```

### Crypto operations

#### `signing(...)`

Strong biometric + sign UTF-8 text with EC private key.

**Prerequisite:** `generateKey()` for same alias  
**Related:** `generateKey()`, `verify()`, `isBiometricChanged()`

**Possible callback outcomes (`SigningAuthenticationCallback`):**
- success → `signatureBytes`
- failed / canceled / error

```kotlin
ec.signing(
    activity = this,
    keyStoreAlias = "tx_signing_key",
    text = "challenge-or-payload",
    title = "Sign",
    subTitle = "Strong Biometric",
    description = "Authenticate to sign",
    negativeText = "Cancel",
    confirmationRequired = true,
    callback = object : SigningAuthenticationCallback {
        override fun onSuccessAuthenticate(
            cryptoObject: BiometricPrompt.CryptoObject,
            signatureBytes: ByteArray,
        ) {
            // send signatureBytes to backend, or keep for verify()
        }
        override fun onFailedAuthenticate() {}
        override fun onErrorAuthenticate(exception: MarkAuthenticatorException) {}
    },
)
```

#### `verify(...)`

Biometric presence gate + public-key verify of `signatureBytes` for `text`.

**Prerequisite:** `generateKey()` and a prior `signing()` for the same text/alias  
**Related:** `generateKey()`, `signing()`, `isKeyExist()`

**Possible callback outcomes (`VerifySigningAuthenticationCallback`):**
- `onSuccessAuthenticate(isVerify = true)` — valid signature
- `onSuccessAuthenticate(isVerify = false)` — invalid signature
- failed / canceled / error

```kotlin
ec.verify(
    activity = this,
    keyStoreAlias = "tx_signing_key",
    text = "challenge-or-payload",
    signatureBytes = signatureBytes,
    title = "Verify",
    subTitle = "Biometric",
    description = "Authenticate to verify signature",
    negativeText = "Cancel",
    confirmationRequired = true,
    callback = object : VerifySigningAuthenticationCallback {
        override fun onSuccessAuthenticate(isVerify: Boolean) {}
        override fun onFailedAuthenticate() {}
        override fun onErrorAuthenticate(exception: MarkAuthenticatorException) {}
    },
)
```

### Certificates

#### `getCertificate` / `getCertificateChain` / `getCertificateAlias`

**Related:** `generateKey()`

```kotlin
val cert = ec.getCertificate("tx_signing_key")
```

---

## Callback outcomes (all prompt APIs)

| Callback method | Meaning |
|-----------------|---------|
| success overload | Operation completed |
| `onFailedAuthenticate()` | Retryable biometric mismatch |
| `onCanceled()` | User/system canceled |
| `onErrorAuthenticate(exception)` | Terminal error |

Applies to: `authenticateBiometric`, `authenticateDeviceCredential`, `encrypt`, `decrypt`, `signing`, `verify`.

---

## Error handling

Failures use `MarkAuthenticatorException(code, message, cause)`.

**Possible library `code` values:**
- `CRYPTO_OBJECT_MISSING`
- `CRYPTO_OBJECT_SIGNATURE_MISSING`
- `CIPHER_MISSING`
- `KEY_PAIR_MISSING`
- `KEY_PAIR_ALREADY_EXIST`
- `UNABLE_FETCH_GET_SECRET_KEY`
- `SECRET_KEY_MISSING`
- `SECRET_KEY_ALREADY_EXIST`
- `UNABLE_SECURE_AUTHENTICATE`
- `KEY_PERMANENTLY_INVALIDATED`
- `UNABLE_TO_DELETE_SECRET_KEY`
- `UNABLE_TO_DELETE_KEY_PAIR`
- `UNABLE_TO_DETECT_BIOMETRIC_CHANGE`
- `BAD_PADDING`
- platform biometric error codes as strings (from `BiometricPrompt`)

```kotlin
override fun onErrorAuthenticate(exception: MarkAuthenticatorException) {
    when (exception.code) {
        "SECRET_KEY_MISSING", "KEY_PAIR_MISSING" -> { /* generate key first */ }
        "KEY_PERMANENTLY_INVALIDATED" -> { /* delete + regenerate + re-enroll */ }
        else -> { /* log exception.message */ }
    }
}
```

---

## Quick related-function map

| You want to… | Call in order |
|--------------|---------------|
| Weak biometric login | `checker.canAuthenticate(BIOMETRIC)` → `authenticator.authenticateBiometric` |
| Device credential unlock | `checker.isDeviceCredentialEnrolled()` → `authenticator.authenticateDeviceCredential` |
| Encrypt local secret | `aes.generateKey` → `aes.encrypt` → later `aes.decrypt` |
| Sign a challenge | `ec.generateKey` → `ec.signing` → `ec.verify` (or verify on server with public key) |
| Recover after biometric change | `isBiometricChanged` → `deleteKey` → `generateKey` → re-run crypto / re-register public key |
