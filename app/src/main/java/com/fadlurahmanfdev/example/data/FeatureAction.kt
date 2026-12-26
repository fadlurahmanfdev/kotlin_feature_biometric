package com.fadlurahmanfdev.example.data

/**
 * Actions used by the sample app to demonstrate each library capability.
 */
enum class FeatureAction {
    SUPPORT_FINGERPRINT,
    SUPPORT_FACE_AUTH,
    SUPPORT_BIOMETRIC,
    BIOMETRIC_ENROLLED,
    DEVICE_CREDENTIAL_ENROLLED,
    BIOMETRIC_STATUS,
    DEVICE_CREDENTIAL_STATUS,
    PROMPT_BIOMETRIC,
    PROMPT_DEVICE_CREDENTIAL,
    KEY_PAIR_BIOMETRIC_CHANGED,
    GENERATE_KEY_PAIR,
    DELETE_KEY,
    LOAD_KEY_PAIR_CERTIFICATE_CHAIN,
    AES,
    ECDSA,
    ED25519,
    RSA_OAEP,
    RSA_PSS,
    SIGNING,
    VERIFY,
}
