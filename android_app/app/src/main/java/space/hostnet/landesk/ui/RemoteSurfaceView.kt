package space.hostnet.landesk.ui

import android.content.Context
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.RectF
import android.util.AttributeSet
import android.view.GestureDetector
import android.view.MotionEvent
import android.view.ScaleGestureDetector
import android.view.View

/**
 * High-performance remote screen View supporting aspect-fit, pinch-zoom, pan,
 * Direct Touch mode, and Virtual Trackpad mode.
 */
class RemoteSurfaceView @JvmOverloads constructor(
    context: Context,
    attrs: AttributeSet? = null,
) : View(context, attrs) {

    var frameBitmap: Bitmap? = null
        set(value) {
            val old = field
            field = value
            if (old != null && old !== value) {
                try { old.recycle() } catch (_: Exception) {}
            }
            postInvalidateOnAnimation()
        }

    var viewOnly: Boolean = false
    var trackpadMode: Boolean = false
    var onMouseEvent: ((action: String, x: Float, y: Float, button: String, delta: Int) -> Unit)? = null

    private var zoom = 1f
    private var panX = 0f
    private var panY = 0f
    private var cursorX = 0.5f
    private var cursorY = 0.5f

    private var lastTouchX = 0f
    private var lastTouchY = 0f
    private var dragging = false
    private var scaling = false

    private val drawRect = RectF()
    private val bitmapPaint = Paint(Paint.FILTER_BITMAP_FLAG)
    private val cursorPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = Color.WHITE
        style = Paint.Style.FILL
    }
    private val cursorBorderPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = Color.parseColor("#E53935")
        style = Paint.Style.STROKE
        strokeWidth = 3f
    }

    private val scaleDetector = ScaleGestureDetector(
        context,
        object : ScaleGestureDetector.SimpleOnScaleGestureListener() {
            override fun onScaleBegin(detector: ScaleGestureDetector): Boolean {
                scaling = true
                return true
            }

            override fun onScale(detector: ScaleGestureDetector): Boolean {
                val next = (zoom * detector.scaleFactor).coerceIn(1f, 4f)
                zoom = next
                if (zoom <= 1.01f) {
                    zoom = 1f
                    panX = 0f
                    panY = 0f
                }
                invalidate()
                return true
            }

            override fun onScaleEnd(detector: ScaleGestureDetector) {
                scaling = false
            }
        }
    )

    private val gestureDetector = GestureDetector(
        context,
        object : GestureDetector.SimpleOnGestureListener() {
            override fun onSingleTapConfirmed(e: MotionEvent): Boolean {
                if (viewOnly) return true
                val (nx, ny) = if (trackpadMode) {
                    cursorX to cursorY
                } else {
                    toNormalized(e.x, e.y) ?: return true
                }
                onMouseEvent?.invoke("down", nx, ny, "left", 0)
                onMouseEvent?.invoke("up", nx, ny, "left", 0)
                return true
            }

            override fun onDoubleTap(e: MotionEvent): Boolean {
                if (viewOnly) return true
                val (nx, ny) = if (trackpadMode) {
                    cursorX to cursorY
                } else {
                    toNormalized(e.x, e.y) ?: return true
                }
                onMouseEvent?.invoke("down", nx, ny, "left", 0)
                onMouseEvent?.invoke("up", nx, ny, "left", 0)
                onMouseEvent?.invoke("down", nx, ny, "left", 0)
                onMouseEvent?.invoke("up", nx, ny, "left", 0)
                return true
            }

            override fun onLongPress(e: MotionEvent) {
                if (viewOnly) return
                val (nx, ny) = if (trackpadMode) {
                    cursorX to cursorY
                } else {
                    toNormalized(e.x, e.y) ?: return
                }
                // Long press sends right click (context menu on PC / Back on Android)
                onMouseEvent?.invoke("down", nx, ny, "right", 0)
                onMouseEvent?.invoke("up", nx, ny, "right", 0)
            }
        }
    )

    private fun updateDrawRect(bw: Int, bh: Int) {
        val vw = width.toFloat()
        val vh = height.toFloat()
        if (vw <= 0f || vh <= 0f || bw <= 0 || bh <= 0) return

        val fitScale = minOf(vw / bw.toFloat(), vh / bh.toFloat())
        val dw = bw * fitScale * zoom
        val dh = bh * fitScale * zoom

        val maxPanX = maxOf(0f, (dw - vw) / 2f)
        val maxPanY = maxOf(0f, (dh - vh) / 2f)
        panX = panX.coerceIn(-maxPanX, maxPanX)
        panY = panY.coerceIn(-maxPanY, maxPanY)

        val left = (vw - dw) / 2f + panX
        val top = (vh - dh) / 2f + panY
        drawRect.set(left, top, left + dw, top + dh)
    }

    private fun toNormalized(vx: Float, vy: Float): Pair<Float, Float>? {
        val bmp = frameBitmap ?: return null
        if (drawRect.width() <= 1f || drawRect.height() <= 1f || bmp.width <= 0) return null
        val nx = ((vx - drawRect.left) / drawRect.width()).coerceIn(0f, 1f)
        val ny = ((vy - drawRect.top) / drawRect.height()).coerceIn(0f, 1f)
        return nx to ny
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        canvas.drawColor(Color.parseColor("#0B1220"))
        val bmp = frameBitmap ?: return
        if (bmp.isRecycled) return
        updateDrawRect(bmp.width, bmp.height)
        canvas.drawBitmap(bmp, null, drawRect, bitmapPaint)

        if (trackpadMode) {
            val cx = drawRect.left + cursorX * drawRect.width()
            val cy = drawRect.top + cursorY * drawRect.height()
            canvas.drawCircle(cx, cy, 10f, cursorPaint)
            canvas.drawCircle(cx, cy, 10f, cursorBorderPaint)
        }
    }

    override fun onTouchEvent(event: MotionEvent): Boolean {
        scaleDetector.onTouchEvent(event)
        gestureDetector.onTouchEvent(event)

        if (event.pointerCount > 1 || scaling) {
            dragging = false
            return true
        }

        when (event.actionMasked) {
            MotionEvent.ACTION_DOWN -> {
                lastTouchX = event.x
                lastTouchY = event.y
                dragging = false
            }
            MotionEvent.ACTION_MOVE -> {
                val dx = event.x - lastTouchX
                val dy = event.y - lastTouchY
                lastTouchX = event.x
                lastTouchY = event.y

                if (kotlin.math.abs(dx) + kotlin.math.abs(dy) > 2f) {
                    dragging = true
                }

                if (trackpadMode && !viewOnly) {
                    val rw = maxOf(1f, drawRect.width())
                    val rh = maxOf(1f, drawRect.height())
                    cursorX = (cursorX + (dx * 1.4f) / rw).coerceIn(0f, 1f)
                    cursorY = (cursorY + (dy * 1.4f) / rh).coerceIn(0f, 1f)
                    onMouseEvent?.invoke("move", cursorX, cursorY, "left", 0)
                    invalidate()
                } else if (zoom > 1.01f) {
                    panX += dx
                    panY += dy
                    invalidate()
                } else if (!viewOnly && dragging) {
                    val (nx, ny) = toNormalized(event.x, event.y) ?: return true
                    onMouseEvent?.invoke("move", nx, ny, "left", 0)
                }
            }
            MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL -> {
                dragging = false
            }
        }
        return true
    }

    override fun onDetachedFromWindow() {
        super.onDetachedFromWindow()
        frameBitmap = null
    }
}
