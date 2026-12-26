package com.fadlurahmanfdev.markauthenticator.internal.dependency.prompt

/** Shows the system biometric prompt. An interface so tests can fake it. */
internal interface PromptDataSource {
    /** Shows the prompt described by [request]. */
    fun authenticate(request: PromptRequest)
}
