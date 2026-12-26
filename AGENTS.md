# Agent rules

## Keep three things apart

Sort every point about a feature into one of these, and label it as such in docs, reviews and answers.

| Category | Question it answers | Same for every app? | Who owns it |
|----------|---------------------|---------------------|-------------|
| Platform and library requirements | What must the platform (Android) and the libraries (AndroidX Biometric, crypto_vault) be given or provide for this to work? | Yes | This library |
| Flow | Which steps happen, and in what order? | No, an app may differ | The app; the library only fixes the steps the platform forces |
| Best practice | What is recommended for using it safely? | No, an app may differ | The app |

## Rules

- Every feature MUST state its platform and library requirements: minimum API level, libraries and versions, key and authenticator settings, and unsupported combinations.
- The public API MUST let the caller pass every input the platform and the underlying library accept for that operation, such as `aad` for AES-GCM. Optional inputs get the underlying default.
- The library MUST NOT choose values that belong to the app, such as the content of `aad`, labels or prompt texts.
- The library MUST NOT force one app's flow or best practice on every app. Document them as recommendations.
- Every option of `generateKey` MUST work with the operations that use the key. If `generateKey` accepts it, `encrypt` and `decrypt` (or sign) must be able to use that key, or the docs must say which platform limit prevents it.
- Before calling a feature done, compare its parameters with those of the platform and library calls it makes (`KeyGenParameterSpec`, `BiometricPrompt.PromptInfo`, the crypto_vault method). Each one is passed through, or listed below with the reason it is not.
- Do not present a best practice or a flow as a requirement. If it is unclear which one a point is, ask: does it fail on the platform or in the library without it? If yes, it is a requirement.

## AES V2 (`MarkAuthenticatorAESV2`)

Platform and library requirements (every app):

- Android API 24 or higher (the module's `minSdk`).
- `androidx.biometric` and `crypto_vault` (see `mark_authenticator/build.gradle.kts`).
- A `FragmentActivity`, because `BiometricPrompt` needs one.
- An enrolled strong biometric, or a screen lock when the key and the prompt allow the device credential.
- A key with `0` seconds is prompted on every use through `CryptoObject`. A timed key is prompted only when its window has passed.
- Before Android 11, a key is either `0` seconds without device credential, or a positive value with it.
- The prompt cannot offer the device credential for a `0` second key before Android 11, or for any key on Android 9 and 10.
- `unlockedDeviceRequired` and StrongBox need Android 9.
- `decrypt` needs the same `aad` bytes as `encrypt`.
- `isBiometricChanged` can only see an enrollment change for a `0` second, biometric only key with invalidation on. It is also `true` after the screen lock is removed. ECDSA V2 is the same.

Deliberately not passed through: a key without user authentication (this library is for authenticated keys).

Flow (the app's choice, as in the example): generate key, encrypt, store the payload, decrypt.

Best practice (the app's choice): bind a flow label, version and record identifier into `aad`; prefer `0` seconds and biometric only for high-value data; keep invalidation on new enrollment.

## ECDSA V2 (`MarkAuthenticatorECDSAV2`)

Platform and library requirements (every app):

- The API level, libraries, `FragmentActivity`, enrollment, prompting and device credential limits of AES V2.
- P-256 with SHA-256 only. The signature is 64 raw bytes (`r | s`); a DER verifier needs a conversion.
- `verify` needs the same bytes as `sign`. It uses the public key, so there is no prompt.
- At most 16 MiB per `sign`.

Deliberately not passed through: a key without user authentication.

Not covered yet: verifying with another party's public key (`CryptoVaultECDSA.verify`).

Flow (the app's choice, as in the example): generate key, sign, verify.

Best practice (the app's choice): register the public key with the server and verify there; sign a flow label, version and a single-use challenge; use attestation when the server needs proof of hardware.

## Ed25519 V2 (`MarkAuthenticatorED25519V2`)

Platform and library requirements (every app):

- Android 13 (API 33) or higher, and a device whose Keystore can make Ed25519 keys. Many keep them in software.
- The libraries, `FragmentActivity`, enrollment, prompting and device credential limits of AES V2.
- Pure Ed25519. The public key is 32 raw bytes (not X.509 DER) and the signature is 64 raw bytes.
- `verify` needs the same bytes as `sign`. It uses the public key, so there is no prompt.
- At most 16 KiB per `sign`.

Deliberately not passed through: a key without user authentication, and `strongBoxBacked` (StrongBox has no Ed25519).

Not covered yet: verifying with another party's public key (`CryptoVaultED25519.verify`).

Flow (the app's choice, as in the example): generate key, sign, verify.

Best practice (the app's choice): as for ECDSA V2; sign a hash when the data is over 16 KiB.

## RSA V2 (`MarkAuthenticatorRSAOAEPV2`, `MarkAuthenticatorRSAPSSV2`)

Platform and library requirements (every app):

- The API level, libraries, `FragmentActivity`, enrollment, prompting and device credential limits of AES V2.
- One key has one purpose: OAEP decryption (`MarkAuthenticatorRSAOAEPV2`) or PSS signing (`MarkAuthenticatorRSAPSSV2`). Do not share an alias between them.
- OAEP needs Android 15 (API 35). PSS works from API 24.
- SHA-256 only, for the digest and MGF1. OAEP has an empty label and no `aad`; PSS has a 32 byte salt.
- Key size 2048, 3072 (default) or 4096. StrongBox only makes 2048, which `fallbackKeySize` covers.
- OAEP encrypts at most `key bytes - 66` bytes. PSS signs at most 16 MiB.
- `encrypt` and `verify` use the public key, so there is no prompt.

Deliberately not passed through: a key without user authentication.

Not covered yet: another party's public key (`CryptoVaultRSAOAEP.encrypt`, `CryptoVaultRSAPSS.verify`).

Flow (the app's choice): generate key, then encrypt and decrypt, or sign and verify.

Best practice (the app's choice): use ECDSA rather than RSA for signing unless a server requires RSA; for data larger than a key, encrypt it with AES and only the AES key with RSA.
