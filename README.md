# Mark Authenticator

Android Kotlin library for biometric / device-credential authentication and KeyStore-backed AES encrypt-decrypt and signing-verify flows.

**minSdk:** 24

## Modules / entry points

| Class | Purpose |
|-------|---------|
| `MarkAuthenticatorChecker` | Hardware support, enrollment, status checks |
| `MarkAuthenticator` | Weak biometric / device-credential prompts (presence only) |
| `MarkAuthenticatorAESV2` | AES-256-GCM key + biometric encrypt / decrypt |
| `MarkAuthenticatorECDSAV2` | ECDSA P-256 key + biometric sign, verify |
| `MarkAuthenticatorED25519V2` | Ed25519 key + biometric sign, verify (Android 13+) |
| `MarkAuthenticatorRSAOAEPV2` | RSA-OAEP key + encrypt, biometric decrypt (Android 15+) |
| `MarkAuthenticatorRSAPSSV2` | RSA-PSS key + biometric sign, verify |
| `MarkAuthenticatorKeyStoreManager` | Key exists, protection level, delete |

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
val aes = MarkAuthenticatorAESV2.create(context)
val keyStoreManager = MarkAuthenticatorKeyStoreManager.create()
val ecdsa = MarkAuthenticatorECDSAV2.create(context)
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

Status for **strong** biometric (needed by key-bound crypto prompts).

**Possible return values:** same as `checkAuthenticatorStatus`

**Related:** `MarkAuthenticatorAESV2.encrypt()`, `MarkAuthenticatorAESV2.decrypt()`, `MarkAuthenticatorECDSAV2.sign()`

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
- Strong crypto: `MarkAuthenticatorAESV2.encrypt()`, `MarkAuthenticatorECDSAV2.sign()`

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

**Related:** `MarkAuthenticatorAESV2.generateKey(strongBoxBacked = ...)`, `MarkAuthenticatorECDSAV2.generateKey(strongBoxBacked = ...)`

```kotlin
val strongBox = authenticator.isSupportStrongBox()
```

---

## 3. `MarkAuthenticatorAESV2` — encrypt / decrypt

**Flow:** `generateKey` → `encrypt` → `decrypt`. Platform requirements are listed in [AGENTS.md](AGENTS.md).

```kotlin
if (!keyStoreManager.isKeyExist("login_aes_key")) {
    // Defaults: authenticate on every use, biometric only.
    aes.generateKey(keyStoreAlias = "login_aes_key")
}

aes.encrypt(
    activity = this,
    keyStoreAlias = "login_aes_key",
    plainText = "PASSW0RD",
    aad = "com.example/v1/login".toByteArray(), // optional; decrypt needs the same bytes
    title = "Encrypt",
    subTitle = null,
    description = "Authenticate to encrypt",
    negativeText = "Cancel",
    callback = object : EncryptV2AuthenticationCallback {
        override fun onSuccessAuthenticate(encryptedBytes: ByteArray) {
            // keep encryptedBytes for decrypt
        }
        override fun onFailedAuthenticate() {}
        override fun onErrorAuthenticate(exception: MarkAuthenticatorException) {}
    },
)
```

`decrypt` takes the same arguments with `encryptedBytes` instead of `plainText`, and a `DecryptAuthenticationCallback` that receives the plain text.

`keyStoreManager.deleteKey("login_aes_key")` removes the key.

---

## Callback outcomes (all prompt APIs)

| Callback method | Meaning |
|-----------------|---------|
| success overload | Operation completed |
| `onFailedAuthenticate()` | Retryable biometric mismatch |
| `onCanceled()` | User/system canceled |
| `onErrorAuthenticate(exception)` | Terminal error |

Applies to: `authenticateBiometric`, `authenticateDeviceCredential`, `encrypt`, `decrypt`, `sign`.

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
| Sign a challenge | `ecdsa.generateKey` → `ecdsa.sign` → `ecdsa.verify` (or verify on server with public key) |
| Recover after biometric change | `isBiometricChanged` → `deleteKey` → `generateKey` → re-run crypto / re-register public key |
