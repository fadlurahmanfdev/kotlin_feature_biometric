package com.fadlurahmanfdev.mark_authenticator.internal.dependency.crypto

import java.security.Signature

internal class ECSignatureDataSource : SignatureDataSource {
    override fun generateSignature(): Signature {
        return Signature.getInstance("SHA256withECDSA")
    }
}