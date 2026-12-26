package com.fadlurahmanfdev.markauthenticator.config

/**
 * What one biometric prompt shows and accepts.
 *
 * @property title Title of the prompt.
 * @property description Text that tells the user why they are asked to authenticate.
 * @property negativeText Label of the cancel button. Not shown when the prompt offers the device credential.
 * @property subTitle Subtitle of the prompt. `null` or blank shows none.
 * @property allowDeviceCredential Also lets the screen lock PIN, pattern or password unlock the key. The key must
 *   have been generated with the same option. Ignored by the prompts of `MarkAuthenticator`, which use no key.
 * @property confirmationRequired Asks for a confirm tap after a passive biometric such as face. The system may
 *   ignore it.
 */
data class PromptConfig(
    val title: String,
    val description: String,
    val negativeText: String,
    val subTitle: String? = null,
    val allowDeviceCredential: Boolean = false,
    val confirmationRequired: Boolean = true,
)
