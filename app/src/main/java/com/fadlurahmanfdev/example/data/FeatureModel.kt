package com.fadlurahmanfdev.example.data

import androidx.annotation.DrawableRes

/** One row in a feature or sub feature list. */
data class FeatureModel(
    val title: String,
    val description: String,
    @DrawableRes val icon: Int? = null,
    /** `true` shows the arrow and opens another list; `false` runs [onClick] and shows the log. */
    val hasSubFeature: Boolean = false,
    /** `true` opens the log sheet only after the biometric prompt is finished. */
    val showsPrompt: Boolean = false,
    val onClick: () -> Unit,
)
