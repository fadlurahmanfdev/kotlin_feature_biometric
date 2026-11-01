# Mark Authenticator

Android Kotlin library for biometric/device-credential authentication and secure encrypt/decrypt/signing flows backed by Android KeyStore.

## Install

```kotlin
dependencies {
    implementation("com.fadlurahmanfdev:mark_authenticator:<version>")
}
```

## Initialize

```kotlin
val authenticator = MarkAuthenticator(context)
```

## Public API (Minimal Description + Minimal Example)

### `generateSecretKey(...)`
Creates AES secret key for encryption/decryption.

What to fill:
- `alias`: unique key name, for example `"login_encrypt_key"`.
- `invalidatedByBiometricEnrollment`: `true` or `false`.
- `isStrongBoxBacked`: usually `authenticator.isSupportStrongBox()`.
- `userAuthenticationRequired`: `true` or `false`.

```kotlin
val secretKey = authenticator.generateSecretKey(
    alias = "sample_encrypt_alias",
    invalidatedByBiometricEnrollment = true,
    isStrongBoxBacked = authenticator.isSupportStrongBox(),
    userAuthenticationRequired = true,
)
```

### `generateKeyPair(...)`
Creates EC key pair for signing.

What to fill:
- `alias`: unique key-pair name, for example `"transaction_signing_key"`.
- `invalidatedByBiometricEnrollment`: `true` or `false`.
- `isStrongBoxBacked`: usually `authenticator.isSupportStrongBox()`.
- `userAuthenticationParametersTimeout`: `null`, `0`, or `> 0` (seconds).
- `userAuthenticationParametersType`: `null` or Android auth type bitmask (for example `KeyProperties.AUTH_BIOMETRIC_STRONG`).
- `userAuthenticationRequired`: `true` or `false`.

```kotlin
val keyPair = authenticator.generateKeyPair(
    alias = "sample_signing_alias",
    invalidatedByBiometricEnrollment = true,
    isStrongBoxBacked = authenticator.isSupportStrongBox(),
    userAuthenticationParametersTimeout = 0,
    userAuthenticationParametersType = null,
    userAuthenticationRequired = true,
)
```

### `isKeyExist(...)`
Checks whether secret key alias already exists.

What to fill:
- `alias`: secret-key alias string.

```kotlin
val isSecretKeyExists = authenticator.isKeyExist("sample_encrypt_alias")
```

### `isKeyPairExist(...)`
Checks whether key-pair alias already exists.

What to fill:
- `alias`: key-pair alias string.

```kotlin
val isKeyPairExists = authenticator.isKeyPairExist("sample_signing_alias")
```

### `deleteSecretKey(...)`
Deletes encryption secret key by alias.

What to fill:
- `alias`: secret-key alias to delete.

```kotlin
authenticator.deleteSecretKey("sample_encrypt_alias")
```

### `deleteKeyPair(...)`
Deletes signing key pair by alias.

What to fill:
- `alias`: key-pair alias to delete.

```kotlin
authenticator.deleteKeyPair("sample_signing_alias")
```

### `isDeviceSupportFingerprint()`
Checks fingerprint hardware support.

```kotlin
val isFingerprintSupported = authenticator.isDeviceSupportFingerprint()
```

### `isDeviceSupportFaceAuth()`
Checks face-auth hardware support.

```kotlin
val isFaceSupported = authenticator.isDeviceSupportFaceAuth()
```

### `isDeviceSupportBiometric()`
Checks whether at least one biometric type is supported.

```kotlin
val isBiometricSupported = authenticator.isDeviceSupportBiometric()
```

### `isBiometricEnrolled()`
Checks whether any biometric credential is enrolled.

```kotlin
val isBiometricEnrolled = authenticator.isBiometricEnrolled()
```

### `isDeviceCredentialEnrolled()`
Checks whether PIN/pattern/password is enrolled.

```kotlin
val isDeviceCredentialEnrolled = authenticator.isDeviceCredentialEnrolled()
```

### `checkAuthenticatorStatus(...)`
Gets normalized status for biometric or device credential.

Possible return values:
- `SUCCESS`
- `NO_HARDWARE`
- `UNAVAILABLE`
- `NONE_ENROLLED`
- `SECURITY_UPDATE_REQUIRED`
- `UNKNOWN`

Deprecated (kept for compatibility, not returned with minSdk 24):
- `UNSUPPORTED_OS_VERSION`

What to fill:
- `method`: one of:
  - `MarkAuthenticatorMethod.BIOMETRIC`
  - `MarkAuthenticatorMethod.DEVICE_CREDENTIAL`

```kotlin
val biometricStatus = authenticator.checkAuthenticatorStatus(MarkAuthenticatorMethod.BIOMETRIC)
```

### `checkSecureAuthentication()`
Gets normalized status for strong biometric auth.

```kotlin
val secureStatus = authenticator.checkSecureAuthentication()
```

### `canAuthenticate(...)`
Shortcut check for `status == SUCCESS`.

What to fill:
- `method`: one of:
  - `MarkAuthenticatorMethod.BIOMETRIC`
  - `MarkAuthenticatorMethod.DEVICE_CREDENTIAL`

```kotlin
val canUseDeviceCredential =
    authenticator.canAuthenticate(MarkAuthenticatorMethod.DEVICE_CREDENTIAL)
```

### `authenticateDeviceCredential(...)`
Shows device credential prompt (PIN/pattern/password).

What to fill:
- `activity`: current foreground `FragmentActivity`.
- `title`: prompt title.
- `subTitle`: `null` or subtitle text.
- `description`: explain why auth is needed.
- `negativeText`: usually `"Cancel"`.
- `confirmationRequired`: `true` or `false`.
- `callback`: implement `onSuccessAuthenticate`, `onFailedAuthenticate`, `onErrorAuthenticate`, optional `onCanceled`.

```kotlin
authenticator.authenticateDeviceCredential(
    activity = this,
    title = "Device Credential",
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

### `authenticateBiometric(...)`
Shows weak biometric prompt.

What to fill:
- `activity`: current foreground `FragmentActivity`.
- `title`: prompt title.
- `subTitle`: `null` or subtitle text.
- `description`: explain why auth is needed.
- `negativeText`: usually `"Cancel"`.
- `confirmationRequired`: `true` or `false`.
- `callback`: implement `onSuccessAuthenticate`, `onFailedAuthenticate`, `onErrorAuthenticate`, optional `onCanceled`.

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

### `isSecretKeyBiometricChanged(...)`
Checks whether secret key is invalidated by biometric enrollment changes.

What to fill:
- `alias`: secret-key alias previously generated for encryption.

```kotlin
val isSecretKeyChanged = authenticator.isSecretKeyBiometricChanged("sample_encrypt_alias")
```

### `isKeyPairBiometricChanged(...)`
Checks whether signing key pair is invalidated by biometric enrollment changes.

What to fill:
- `alias`: key-pair alias previously generated for signing.

```kotlin
val isKeyPairChanged = authenticator.isKeyPairBiometricChanged("sample_signing_alias")
```

### `encrypt(...)`
Authenticates with strong biometric and returns Base64 ciphertext + IV.

What to fill:
- `activity`: current foreground `FragmentActivity`.
- `alias`: existing encryption secret-key alias.
- `title`: prompt title.
- `subTitle`: `null` or subtitle text.
- `description`: explain why encryption auth is needed.
- `negativeText`: usually `"Cancel"`.
- `confirmationRequired`: `true` or `false`.
- `text`: plain UTF-8 text to encrypt.
- `callback`: handle `encodedEncryptedText` and `encodedIVKey` for decrypt flow.

```kotlin
authenticator.encrypt(
    activity = this,
    alias = "sample_encrypt_alias",
    title = "Encrypt",
    subTitle = "Strong Biometric",
    description = "Authenticate to encrypt data",
    negativeText = "Cancel",
    confirmationRequired = false,
    text = "PASSW0RD",
    callback = object : EncryptAuthenticationCallback {
        override fun onSuccessAuthenticate(
            cryptoObject: BiometricPrompt.CryptoObject,
            encodedEncryptedText: String,
            encodedIVKey: String,
        ) {}
        override fun onFailedAuthenticate() {}
        override fun onErrorAuthenticate(exception: MarkAuthenticatorException) {}
    },
)
```

### `decrypt(...)`
Authenticates with strong biometric and decrypts Base64 ciphertext.

What to fill:
- `activity`: current foreground `FragmentActivity`.
- `alias`: same secret-key alias used during encrypt.
- `encodedEncryptedText`: Base64 encrypted text from encrypt callback.
- `encodedIVKey`: Base64 IV from encrypt callback.
- `title`: prompt title.
- `subTitle`: `null` or subtitle text.
- `description`: explain why decrypt auth is needed.
- `negativeText`: usually `"Cancel"`.
- `confirmationRequired`: `true` or `false`.
- `callback`: handle `plainText` result.

```kotlin
authenticator.decrypt(
    activity = this,
    alias = "sample_encrypt_alias",
    encodedEncryptedText = "<base64-ciphertext>",
    encodedIVKey = "<base64-iv>",
    title = "Decrypt",
    subTitle = "Strong Biometric",
    description = "Authenticate to decrypt data",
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

### `isSupportStrongBox()`
Checks whether device supports StrongBox hardware.

```kotlin
val isStrongBoxSupported = authenticator.isSupportStrongBox()
```

### `signing(...)`
Authenticates with strong biometric and returns Base64 signature.

What to fill:
- `activity`: current foreground `FragmentActivity`.
- `alias`: existing signing key-pair alias.
- `text`: UTF-8 payload string to sign.
- `title`: prompt title.
- `subTitle`: `null` or subtitle text.
- `description`: explain why signing auth is needed.
- `negativeText`: usually `"Cancel"`.
- `confirmationRequired`: `true` or `false`.
- `callback`: handle `encodedSignature` result.

```kotlin
authenticator.signing(
    activity = this,
    alias = "sample_signing_alias",
    text = "payload-to-sign",
    title = "Signing",
    subTitle = "Strong Biometric",
    description = "Authenticate to sign payload",
    negativeText = "Cancel",
    confirmationRequired = true,
    callback = object : SigningAuthenticationCallback {
        override fun onSuccessAuthenticate(
            cryptoObject: BiometricPrompt.CryptoObject,
            encodedSignature: String,
        ) {}
        override fun onFailedAuthenticate() {}
        override fun onErrorAuthenticate(exception: MarkAuthenticatorException) {}
    },
)
```

## One App Action, Two Delete APIs

Use one app-level "Delete Keys" action to call both library deletes:

```kotlin
authenticator.deleteSecretKey("sample_encrypt_alias")
authenticator.deleteKeyPair("sample_signing_alias")
```

## Callback Outcome Possibilities

For prompt-based methods (`authenticateBiometric`, `authenticateDeviceCredential`, `encrypt`, `decrypt`, `signing`), callbacks can produce:
- success
- failed attempt (`onFailedAuthenticate`)
- canceled by user/system (`onCanceled`)
- error (`onErrorAuthenticate`)

## Error Handling

All failures are returned as `MarkAuthenticatorException(code, message, cause)`.
Use `code` for deterministic logic, for example:
- `SECRET_KEY_MISSING`
- `KEY_PAIR_ALREADY_EXIST`
