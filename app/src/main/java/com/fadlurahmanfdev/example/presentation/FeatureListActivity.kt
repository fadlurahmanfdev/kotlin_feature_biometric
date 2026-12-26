package com.fadlurahmanfdev.example.presentation

import android.graphics.Color
import android.os.Bundle
import android.util.Log
import android.view.View
import android.widget.ImageButton
import android.widget.LinearLayout
import android.widget.TextView
import androidx.activity.SystemBarStyle
import androidx.activity.enableEdgeToEdge
import androidx.appcompat.app.AppCompatActivity
import androidx.core.view.isVisible
import androidx.recyclerview.widget.RecyclerView
import com.fadlurahmanfdev.example.R
import com.fadlurahmanfdev.example.data.FeatureModel
import com.google.android.material.bottomsheet.BottomSheetBehavior
import com.google.android.material.bottomsheet.BottomSheetDialog

/**
 * A list of features or sub features. Tapping a row without sub features runs it and shows its log in a bottom
 * sheet: right away, or with [logResult] once the biometric prompt is finished.
 */
abstract class FeatureListActivity : AppCompatActivity() {
    protected abstract val screenTitle: String
    protected abstract val items: List<FeatureModel>
    protected open val showBack = true

    private var logSheet: BottomSheetDialog? = null
    private var logTitle = ""
    private val logMessages = mutableListOf<String>()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // The design is light only, so the system bar icons stay dark.
        val bars = SystemBarStyle.light(Color.TRANSPARENT, Color.TRANSPARENT)
        enableEdgeToEdge(statusBarStyle = bars, navigationBarStyle = bars)
        setContentView(R.layout.activity_feature_list)

        findViewById<TextView>(R.id.tvTitle).apply {
            text = screenTitle
            if (!showBack) (layoutParams as LinearLayout.LayoutParams).marginStart =
                (12 * resources.displayMetrics.density).toInt()
        }
        findViewById<ImageButton>(R.id.btnBack).apply {
            isVisible = showBack
            setOnClickListener { finish() }
        }
        findViewById<RecyclerView>(R.id.rv).adapter = ListExampleAdapter(items) { item ->
            if (!item.hasSubFeature) {
                logSheet?.dismiss()
                logSheet = null
                logTitle = item.title
                logMessages.clear()
                if (!item.showsPrompt) showLogSheet()
            }
            item.onClick()
        }
    }

    override fun onDestroy() {
        logSheet?.dismiss()
        super.onDestroy()
    }

    /** Opens the bottom sheet with the entries logged so far. */
    private fun showLogSheet() {
        if (logSheet?.isShowing == true || isFinishing || isDestroyed) return
        val view = layoutInflater.inflate(R.layout.sheet_log, null)
        view.findViewById<TextView>(R.id.tvSheetTitle).text = logTitle
        logSheet = BottomSheetDialog(this).apply {
            setContentView(view)
            view.findViewById<View>(R.id.btnClose).setOnClickListener { dismiss() }
            // Let the rounded background of the layout show instead of the default one.
            (view.parent as View).setBackgroundColor(Color.TRANSPARENT)
            behavior.maxHeight = (resources.displayMetrics.heightPixels * 0.7).toInt()
            behavior.skipCollapsed = true
            behavior.state = BottomSheetBehavior.STATE_EXPANDED
            window?.setDimAmount(0.4f)
            show()
        }
        logMessages.forEach(::addRow)
    }

    /** Adds one entry to the log of the tapped row. Safe to call from any thread. */
    protected fun log(message: String) {
        Log.d(javaClass.simpleName, message)
        runOnUiThread {
            logMessages += message
            addRow(message)
        }
    }

    /** [log] for the last entry of an action with a prompt: it also opens the sheet. Main thread only. */
    protected fun logResult(message: String) {
        log(message)
        showLogSheet()
    }

    /** Adds one entry to the open sheet, if any. */
    private fun addRow(message: String) {
        val logs = logSheet?.findViewById<LinearLayout>(R.id.llLogs) ?: return
        val row = layoutInflater.inflate(R.layout.item_log, logs, false)
        row.findViewById<TextView>(R.id.tvLogItem).text = message
        logs.addView(row)
    }
}
