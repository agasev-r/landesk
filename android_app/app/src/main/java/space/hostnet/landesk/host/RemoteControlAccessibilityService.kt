package space.hostnet.landesk.host

import android.accessibilityservice.AccessibilityService
import android.accessibilityservice.GestureDescription
import android.graphics.Path
import android.os.Bundle
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import kotlin.math.hypot

/**
 * Accessibility-based remote input controller (no root required).
 * Translates PC mouse/wheel/keyboard events into Android gestures, global actions & text input.
 */
class RemoteControlAccessibilityService : AccessibilityService() {

    private var dragDownTime = 0L
    private var dragStartX = 0f
    private var dragStartY = 0f
    private var dragLastX = 0f
    private var dragLastY = 0f
    private var leftDown = false
    private var dragPath: Path? = null

    override fun onServiceConnected() {
        super.onServiceConnected()
        instance = this
        onStateChanged?.invoke(true)
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        // Not needed; we pull focused node on demand for text entry.
    }

    override fun onInterrupt() {}

    override fun onDestroy() {
        super.onDestroy()
        if (instance === this) {
            instance = null
            onStateChanged?.invoke(false)
        }
    }

    fun handleMouse(
        action: String,
        normX: Float,
        normY: Float,
        button: String,
        delta: Int,
        screenW: Int,
        screenH: Int,
    ) {
        val x = (normX.coerceIn(0f, 1f) * maxOf(1, screenW)).coerceIn(1f, maxOf(1f, screenW - 1f))
        val y = (normY.coerceIn(0f, 1f) * maxOf(1, screenH)).coerceIn(1f, maxOf(1f, screenH - 1f))

        when (action) {
            "down" -> {
                when (button) {
                    "right" -> performGlobalAction(GLOBAL_ACTION_BACK)
                    "middle" -> performGlobalAction(GLOBAL_ACTION_HOME)
                    else -> {
                        leftDown = true
                        dragDownTime = System.currentTimeMillis()
                        dragStartX = x
                        dragStartY = y
                        dragLastX = x
                        dragLastY = y
                        dragPath = Path().apply { moveTo(x, y) }
                    }
                }
            }
            "move" -> {
                if (leftDown) {
                    val p = dragPath ?: Path().apply { moveTo(dragStartX, dragStartY) }.also { dragPath = it }
                    if (hypot(x - dragLastX, y - dragLastY) >= 4f) {
                        p.lineTo(x, y)
                        dragLastX = x
                        dragLastY = y
                    }
                }
            }
            "up" -> {
                if (leftDown && button != "right" && button != "middle") {
                    leftDown = false
                    val elapsed = (System.currentTimeMillis() - dragDownTime).coerceIn(20L, 1200L)
                    val dist = hypot(x - dragStartX, y - dragStartY)
                    if (dist < 18f) {
                        val tapPath = Path().apply { moveTo(dragStartX, dragStartY) }
                        val dur = if (elapsed >= 480L) 600L else 55L
                        dispatchGestureSafe(tapPath, dur)
                    } else {
                        val path = dragPath ?: Path().apply {
                            moveTo(dragStartX, dragStartY)
                            lineTo(x, y)
                        }
                        path.lineTo(x, y)
                        val dur = elapsed.coerceIn(120L, 600L)
                        dispatchGestureSafe(path, dur)
                    }
                    dragPath = null
                }
            }
            "wheel" -> {
                if (delta != 0) {
                    val dy = if (delta > 0) screenH * 0.22f else -screenH * 0.22f
                    val endY = (y + dy).coerceIn(20f, maxOf(20f, screenH - 20f))
                    val path = Path().apply {
                        moveTo(x, y)
                        lineTo(x, endY)
                    }
                    dispatchGestureSafe(path, 180L)
                }
            }
        }
    }

    private fun dispatchGestureSafe(path: Path, durationMs: Long) {
        try {
            val stroke = GestureDescription.StrokeDescription(path, 0L, durationMs)
            val gesture = GestureDescription.Builder().addStroke(stroke).build()
            dispatchGesture(gesture, null, null)
        } catch (_: Exception) {
        }
    }

    fun handleKey(action: String, vk: Int, text: String, combo: String) {
        when (action) {
            "combo" -> {
                when (combo.lowercase()) {
                    "win", "home" -> performGlobalAction(GLOBAL_ACTION_HOME)
                    "alt_tab" -> performGlobalAction(GLOBAL_ACTION_RECENTS)
                    "alt_f4", "esc" -> performGlobalAction(GLOBAL_ACTION_BACK)
                    "ctrl_alt_del" -> performGlobalAction(GLOBAL_ACTION_POWER_DIALOG)
                }
            }
            "unicode" -> {
                if (text.isNotEmpty()) {
                    appendTextToFocused(text)
                }
            }
            "down" -> {
                when (vk) {
                    0x1B -> performGlobalAction(GLOBAL_ACTION_BACK) // Esc
                    0x24 -> performGlobalAction(GLOBAL_ACTION_HOME) // Home
                    0x08 -> backspaceFocused() // Backspace
                    0x0D -> submitOrNewlineFocused() // Enter
                    0x20 -> appendTextToFocused(" ") // Space
                    in 0x30..0x39 -> appendTextToFocused(vk.toChar().toString())
                    in 0x41..0x5A -> appendTextToFocused(vk.toChar().lowercaseChar().toString())
                }
            }
        }
    }

    private fun findFocusedEditable(): AccessibilityNodeInfo? {
        val root = rootInActiveWindow ?: return null
        val inputFocused = root.findFocus(AccessibilityNodeInfo.FOCUS_INPUT)
        if (inputFocused != null && inputFocused.isEditable) return inputFocused
        val accFocused = root.findFocus(AccessibilityNodeInfo.FOCUS_ACCESSIBILITY)
        if (accFocused != null && accFocused.isEditable) return accFocused
        return findFirstEditable(root)
    }

    private fun findFirstEditable(node: AccessibilityNodeInfo?): AccessibilityNodeInfo? {
        if (node == null) return null
        if (node.isEditable && node.isFocused) return node
        for (i in 0 until node.childCount) {
            val found = findFirstEditable(node.getChild(i))
            if (found != null) return found
        }
        return null
    }

    private fun appendTextToFocused(addition: String) {
        val node = findFocusedEditable() ?: return
        try {
            val isHint = if (android.os.Build.VERSION.SDK_INT >= 26) node.isShowingHintText else false
            val existing = if (isHint) "" else (node.text?.toString() ?: "")
            val args = Bundle().apply {
                putCharSequence(
                    AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE,
                    existing + addition,
                )
            }
            node.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, args)
        } catch (_: Exception) {
        } finally {
            try { node.recycle() } catch (_: Exception) {}
        }
    }

    private fun backspaceFocused() {
        val node = findFocusedEditable() ?: return
        try {
            val existing = node.text?.toString() ?: return
            if (existing.isEmpty()) return
            val args = Bundle().apply {
                putCharSequence(
                    AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE,
                    existing.dropLast(1),
                )
            }
            node.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, args)
        } catch (_: Exception) {
        } finally {
            try { node.recycle() } catch (_: Exception) {}
        }
    }

    private fun submitOrNewlineFocused() {
        val node = findFocusedEditable() ?: return
        try {
            if (android.os.Build.VERSION.SDK_INT >= 30) {
                if (node.performAction(AccessibilityNodeInfo.AccessibilityAction.ACTION_IME_ENTER.id)) {
                    return
                }
            }
            appendTextToFocused("\n")
        } catch (_: Exception) {
        } finally {
            try { node.recycle() } catch (_: Exception) {}
        }
    }

    companion object {
        @Volatile
        var instance: RemoteControlAccessibilityService? = null
            private set

        @Volatile
        var onStateChanged: ((Boolean) -> Unit)? = null

        val isEnabled: Boolean
            get() = instance != null
    }
}
