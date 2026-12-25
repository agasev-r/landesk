package space.hostnet.landesk.host

import android.app.Activity
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.PixelFormat
import android.hardware.display.DisplayManager
import android.hardware.display.VirtualDisplay
import android.media.ImageReader
import android.media.projection.MediaProjection
import android.media.projection.MediaProjectionManager
import android.os.Build
import android.os.Handler
import android.os.HandlerThread
import android.os.IBinder
import android.util.DisplayMetrics
import android.view.WindowManager
import androidx.core.app.NotificationCompat
import space.hostnet.landesk.R
import space.hostnet.landesk.core.AppPrefs
import space.hostnet.landesk.core.I18n
import space.hostnet.landesk.core.NetUtil
import space.hostnet.landesk.core.RelayStatus
import space.hostnet.landesk.ui.MainActivity

/**
 * Foreground MediaProjection service capturing the Android screen and hosting LanDesk sessions.
 */
class ScreenShareService : Service() {

    private var projection: MediaProjection? = null
    private var virtualDisplay: VirtualDisplay? = null
    private var imageReader: ImageReader? = null
    private var captureThread: HandlerThread? = null
    private var captureHandler: Handler? = null

    private val frameLock = Any()
    private var latestBitmap: Bitmap? = null
    private var realScreenW = 1080
    private var realScreenH = 2400
    private var captureW = 540
    private var captureH = 1200

    private lateinit var prefs: AppPrefs
    lateinit var hostServer: HostServer
        private set

    override fun onCreate() {
        super.onCreate()
        prefs = AppPrefs(this)
        I18n.lang = prefs.language
        ensureNotificationChannel()

        hostServer = HostServer(
            context = this,
            prefs = prefs,
            frameProvider = { getLatestFrameCopy() },
            screenSizeProvider = { currentRealScreenSize() },
        )
        hostServer.onPinChanged = { pin ->
            updateNotification(pin)
            onPinUpdated?.invoke(pin)
        }
        hostServer.onSessionsChanged = { list ->
            onSessionsUpdated?.invoke(list)
        }
        hostServer.onRelayStatusChanged = { st ->
            onRelayStatusUpdated?.invoke(st)
        }
        activeService = this
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopSharing()
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_START -> {
                val resultCode = intent.getIntExtra(EXTRA_RESULT_CODE, Activity.RESULT_CANCELED)
                @Suppress("DEPRECATION")
                val resultData: Intent? = if (Build.VERSION.SDK_INT >= 33) {
                    intent.getParcelableExtra(EXTRA_RESULT_DATA, Intent::class.java)
                } else {
                    intent.getParcelableExtra(EXTRA_RESULT_DATA)
                }
                if (resultCode != Activity.RESULT_OK || resultData == null) {
                    stopSelf()
                    return START_NOT_STICKY
                }
                startForeground(NOTIF_ID, buildNotification(hostServer.dynamicPin))
                setupMediaProjection(resultCode, resultData)
                hostServer.start()
                onRunningChanged?.invoke(true)
            }
        }
        return START_NOT_STICKY
    }

    private fun setupMediaProjection(resultCode: Int, data: Intent) {
        val mpm = getSystemService(Context.MEDIA_PROJECTION_SERVICE) as MediaProjectionManager
        val mp = mpm.getMediaProjection(resultCode, data) ?: return
        projection = mp

        val thread = HandlerThread("LanDesk-Capture").apply { start() }
        captureThread = thread
        val handler = Handler(thread.looper)
        captureHandler = handler

        mp.registerCallback(object : MediaProjection.Callback() {
            override fun onStop() {
                stopSharing()
                stopSelf()
            }
        }, handler)

        val wm = getSystemService(Context.WINDOW_SERVICE) as WindowManager
        val metrics = DisplayMetrics()
        @Suppress("DEPRECATION")
        wm.defaultDisplay.getRealMetrics(metrics)
        realScreenW = maxOf(1, metrics.widthPixels)
        realScreenH = maxOf(1, metrics.heightPixels)

        val maxSide = 720
        val scale = if (realScreenW >= realScreenH) {
            minOf(1f, maxSide.toFloat() / realScreenW.toFloat())
        } else {
            minOf(1f, maxSide.toFloat() / realScreenH.toFloat())
        }
        captureW = maxOf(160, ((realScreenW * scale).toInt() / 2) * 2)
        captureH = maxOf(160, ((realScreenH * scale).toInt() / 2) * 2)

        val reader = ImageReader.newInstance(captureW, captureH, PixelFormat.RGBA_8888, 2)
        imageReader = reader
        reader.setOnImageAvailableListener({ r ->
            val img = try { r.acquireLatestImage() } catch (_: Exception) { null } ?: return@setOnImageAvailableListener
            try {
                val plane = img.planes[0]
                val buf = plane.buffer
                val pixelStride = plane.pixelStride
                val rowStride = plane.rowStride
                val rowPadding = rowStride - pixelStride * captureW
                val paddedW = captureW + rowPadding / pixelStride
                val tmp = Bitmap.createBitmap(paddedW, captureH, Bitmap.Config.ARGB_8888)
                tmp.copyPixelsFromBuffer(buf)
                val cropped = if (paddedW == captureW) {
                    tmp
                } else {
                    Bitmap.createBitmap(tmp, 0, 0, captureW, captureH).also { tmp.recycle() }
                }
                synchronized(frameLock) {
                    val old = latestBitmap
                    latestBitmap = cropped
                    old?.recycle()
                }
            } catch (_: Exception) {
            } finally {
                img.close()
            }
        }, handler)

        virtualDisplay = mp.createVirtualDisplay(
            "LanDeskCapture",
            captureW,
            captureH,
            metrics.densityDpi,
            DisplayManager.VIRTUAL_DISPLAY_FLAG_AUTO_MIRROR,
            reader.surface,
            null,
            handler,
        )
    }

    private fun currentRealScreenSize(): Pair<Int, Int> {
        return try {
            val wm = getSystemService(Context.WINDOW_SERVICE) as WindowManager
            val metrics = DisplayMetrics()
            @Suppress("DEPRECATION")
            wm.defaultDisplay.getRealMetrics(metrics)
            val w = maxOf(1, metrics.widthPixels)
            val h = maxOf(1, metrics.heightPixels)
            realScreenW = w
            realScreenH = h
            w to h
        } catch (_: Exception) {
            realScreenW to realScreenH
        }
    }

    private fun getLatestFrameCopy(): Bitmap? = synchronized(frameLock) {
        val src = latestBitmap ?: return null
        if (src.isRecycled) return null
        src.copy(Bitmap.Config.ARGB_8888, false)
    }

    private fun stopSharing() {
        hostServer.stop()
        try { virtualDisplay?.release() } catch (_: Exception) {}
        virtualDisplay = null
        try { imageReader?.close() } catch (_: Exception) {}
        imageReader = null
        try { projection?.stop() } catch (_: Exception) {}
        projection = null
        try { captureThread?.quitSafely() } catch (_: Exception) {}
        captureThread = null
        synchronized(frameLock) {
            latestBitmap?.recycle()
            latestBitmap = null
        }
        onRunningChanged?.invoke(false)
    }

    override fun onDestroy() {
        stopSharing()
        if (activeService === this) {
            activeService = null
        }
        super.onDestroy()
    }

    private fun ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            val ch = NotificationChannel(
                CHANNEL_ID,
                "LanDesk Screen Sharing",
                NotificationManager.IMPORTANCE_LOW,
            )
            nm.createNotificationChannel(ch)
        }
    }

    private fun buildNotification(pin: String): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val stopIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, ScreenShareService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val idFmt = NetUtil.formatDeviceId(prefs.deviceId)
        val pinFmt = NetUtil.formatPin(pin)
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.mipmap.ic_launcher)
            .setContentTitle(I18n.t("notif_title"))
            .setContentText(I18n.t("notif_text", "id" to idFmt, "pin" to pinFmt))
            .setOngoing(true)
            .setContentIntent(openIntent)
            .addAction(0, I18n.t("notif_stop"), stopIntent)
            .build()
    }

    private fun updateNotification(pin: String) {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        nm.notify(NOTIF_ID, buildNotification(pin))
    }

    companion object {
        const val ACTION_START = "space.hostnet.landesk.START_SHARE"
        const val ACTION_STOP = "space.hostnet.landesk.STOP_SHARE"
        const val EXTRA_RESULT_CODE = "result_code"
        const val EXTRA_RESULT_DATA = "result_data"
        private const val CHANNEL_ID = "landesk_share_channel"
        private const val NOTIF_ID = 2101

        @Volatile
        var activeService: ScreenShareService? = null
            private set

        @Volatile
        var onRunningChanged: ((Boolean) -> Unit)? = null
        @Volatile
        var onPinUpdated: ((String) -> Unit)? = null
        @Volatile
        var onSessionsUpdated: ((List<IncomingSessionInfo>) -> Unit)? = null
        @Volatile
        var onRelayStatusUpdated: ((RelayStatus) -> Unit)? = null

        val isRunning: Boolean
            get() = activeService?.hostServer?.isRunning == true
    }
}
