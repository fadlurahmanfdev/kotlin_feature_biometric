package com.fadlurahmanfdev.example.presentation

import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.ImageView
import android.widget.TextView
import androidx.core.view.isVisible
import androidx.recyclerview.widget.RecyclerView
import com.fadlurahmanfdev.example.R
import com.fadlurahmanfdev.example.data.FeatureModel

/** Shows the rows of a feature list. */
class ListExampleAdapter(
    private val items: List<FeatureModel>,
    private val onClick: (FeatureModel) -> Unit,
) : RecyclerView.Adapter<ListExampleAdapter.ViewHolder>() {

    /** Views of one row. */
    class ViewHolder(view: View) : RecyclerView.ViewHolder(view) {
        val icon: ImageView = view.findViewById(R.id.ivIcon)
        val title: TextView = view.findViewById(R.id.tvFeatureTitle)
        val desc: TextView = view.findViewById(R.id.tvFeatureDesc)
        val arrow: ImageView = view.findViewById(R.id.ivArrow)
    }

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): ViewHolder =
        ViewHolder(LayoutInflater.from(parent.context).inflate(R.layout.item_feature, parent, false))

    override fun getItemCount(): Int = items.size

    override fun onBindViewHolder(holder: ViewHolder, position: Int) {
        val item = items[position]
        holder.icon.isVisible = item.icon != null
        item.icon?.let(holder.icon::setImageResource)
        holder.title.text = item.title
        holder.desc.text = item.description
        holder.arrow.isVisible = item.hasSubFeature
        holder.itemView.setOnClickListener { onClick(item) }
    }
}
