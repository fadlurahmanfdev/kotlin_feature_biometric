package com.fadlurahmanfdev.example.data

import androidx.annotation.DrawableRes

/**
 * One row in a feature or sub feature list.
 *
 * @property title Text of the row.
 * @property description Smaller text under the title.
 * @property icon Optional icon at the start of the row.
 * @property hasSubFeature `true` shows the arrow and opens another list; `false` runs [onClick] and shows the log.
 * @property showsPrompt `true` opens the log sheet only after the biometric prompt is finished.
 * @property onClick What tapping the row does.
 */
data class FeatureModel(
    val title: String,
    val description: String,
    @DrawableRes val icon: Int? = null,
    val hasSubFeature: Boolean = false,
    val showsPrompt: Boolean = false,
    val onClick: () -> Unit,
)
