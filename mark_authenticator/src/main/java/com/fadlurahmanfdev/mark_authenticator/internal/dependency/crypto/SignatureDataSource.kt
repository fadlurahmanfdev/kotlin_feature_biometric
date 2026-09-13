package com.fadlurahmanfdev.mark_authenticator.internal.dependency.crypto

import java.security.Signature

internal interface SignatureDataSource {
    fun generateSignature(): Signature
}
