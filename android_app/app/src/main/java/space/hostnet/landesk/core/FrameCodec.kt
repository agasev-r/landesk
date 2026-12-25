package space.hostnet.landesk.core

import android.graphics.Bitmap
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.util.zip.CRC32

data class FrameFull(
    val monitorIdx: Int,
    val width: Int,
    val height: Int,
    val jpegBytes: ByteArray,
)

data class TileChunk(
    val tx: Int,
    val ty: Int,
    val jpegBytes: ByteArray,
)

data class FrameTiles(
    val monitorIdx: Int,
    val width: Int,
    val height: Int,
    val tiles: List<TileChunk>,
)

/**
 * Binary packing/unpacking for FRAME_FULL and FRAME_TILES.
 * Matches Python `landesk.capture` (`!BHH` and `!BHHH` + `!HHI`).
 */
object FrameCodec {
    fun packFrameFull(monitorIdx: Int, width: Int, height: Int, jpegBytes: ByteArray): ByteArray {
        val out = ByteArray(5 + jpegBytes.size)
        val buf = ByteBuffer.wrap(out)
        buf.put((monitorIdx and 0xFF).toByte())
        buf.putShort((width and 0xFFFF).toShort())
        buf.putShort((height and 0xFFFF).toShort())
        buf.put(jpegBytes)
        return out
    }

    fun unpackFrameFull(payload: ByteArray): FrameFull {
        if (payload.size < 5) {
            throw ProtocolException("FRAME_FULL packet too short: ${payload.size}")
        }
        val buf = ByteBuffer.wrap(payload)
        val monIdx = buf.get().toInt() and 0xFF
        val w = buf.short.toInt() and 0xFFFF
        val h = buf.short.toInt() and 0xFFFF
        val jpeg = payload.copyOfRange(5, payload.size)
        return FrameFull(monIdx, w, h, jpeg)
    }

    fun packFrameTiles(
        monitorIdx: Int,
        width: Int,
        height: Int,
        tiles: List<TileChunk>,
    ): ByteArray {
        var total = 7
        for (t in tiles) total += 8 + t.jpegBytes.size
        val out = ByteArray(total)
        val buf = ByteBuffer.wrap(out)
        buf.put((monitorIdx and 0xFF).toByte())
        buf.putShort((width and 0xFFFF).toShort())
        buf.putShort((height and 0xFFFF).toShort())
        buf.putShort((tiles.size and 0xFFFF).toShort())
        for (t in tiles) {
            buf.putShort((t.tx and 0xFFFF).toShort())
            buf.putShort((t.ty and 0xFFFF).toShort())
            buf.putInt(t.jpegBytes.size)
            buf.put(t.jpegBytes)
        }
        return out
    }

    fun unpackFrameTiles(payload: ByteArray): FrameTiles {
        if (payload.size < 7) {
            throw ProtocolException("FRAME_TILES packet too short: ${payload.size}")
        }
        val buf = ByteBuffer.wrap(payload)
        val monIdx = buf.get().toInt() and 0xFF
        val w = buf.short.toInt() and 0xFFFF
        val h = buf.short.toInt() and 0xFFFF
        val count = buf.short.toInt() and 0xFFFF
        val tiles = ArrayList<TileChunk>(count)
        var pos = 7
        for (i in 0 until count) {
            if (pos + 8 > payload.size) {
                throw ProtocolException("Corrupted tile header")
            }
            val tx = buf.getShort(pos).toInt() and 0xFFFF
            val ty = buf.getShort(pos + 2).toInt() and 0xFFFF
            val len = buf.getInt(pos + 4)
            pos += 8
            if (len < 0 || pos + len > payload.size) {
                throw ProtocolException("Corrupted tile data")
            }
            tiles.add(TileChunk(tx, ty, payload.copyOfRange(pos, pos + len)))
            pos += len
        }
        return FrameTiles(monIdx, w, h, tiles)
    }
}

/**
 * 128x128 tile-diff encoder for Android screen capture Bitmaps.
 */
class AndroidTileDiffer(private val tileSize: Int = 128) {
    private var prevW = -1
    private var prevH = -1
    private var prevHashes: LongArray = LongArray(0)
    private var cols = 0
    private var rows = 0
    private var pixelsBuf = IntArray(0)
    private val crc = CRC32()

    fun reset() {
        prevW = -1
        prevH = -1
        prevHashes = LongArray(0)
    }

    fun encodeDiff(bitmap: Bitmap, monitorIdx: Int, quality: Int): Pair<MsgType, ByteArray>? {
        val w = bitmap.width
        val h = bitmap.height
        if (w <= 0 || h <= 0) return null

        val ts = tileSize
        val newCols = (w + ts - 1) / ts
        val newRows = (h + ts - 1) / ts
        val totalTiles = newCols * newRows
        val forceFull = (prevW != w || prevH != h || prevHashes.size != totalTiles)

        if (pixelsBuf.size < w * h) {
            pixelsBuf = IntArray(w * h)
        }
        bitmap.getPixels(pixelsBuf, 0, w, 0, 0, w, h)

        val newHashes = LongArray(totalTiles)
        val changed = ArrayList<Pair<Int, Int>>()

        for (ry in 0 until newRows) {
            val ty = ry * ts
            val th = minOf(ts, h - ty)
            for (cx in 0 until newCols) {
                val tx = cx * ts
                val tw = minOf(ts, w - tx)
                // Fast FNV-1a style hash over tile pixels (zero allocations)
                var hash = -0x340d631b7bdddcdbL
                for (row in 0 until th) {
                    val base = (ty + row) * w + tx
                    for (col in 0 until tw) {
                        val px = pixelsBuf[base + col]
                        hash = (hash xor (px.toLong() and 0xFFFFFFL)) * 0x100000001b3L
                    }
                }
                val idx = ry * newCols + cx
                newHashes[idx] = hash
                if (forceFull || prevHashes[idx] != hash) {
                    changed.add(tx to ty)
                }
            }
        }

        prevW = w
        prevH = h
        prevHashes = newHashes
        cols = newCols
        rows = newRows

        if (changed.isEmpty()) return null

        val q = quality.coerceIn(15, 92)
        if (forceFull || changed.size > (totalTiles * 0.55)) {
            val bos = ByteArrayOutputStream(64 * 1024)
            bitmap.compress(Bitmap.CompressFormat.JPEG, q, bos)
            return MsgType.FRAME_FULL to FrameCodec.packFrameFull(monitorIdx, w, h, bos.toByteArray())
        }

        val tiles = ArrayList<TileChunk>(changed.size)
        for ((tx, ty) in changed) {
            val tw = minOf(ts, w - tx)
            val th = minOf(ts, h - ty)
            val tileBmp = Bitmap.createBitmap(bitmap, tx, ty, tw, th)
            val bos = ByteArrayOutputStream(8 * 1024)
            tileBmp.compress(Bitmap.CompressFormat.JPEG, q, bos)
            if (tileBmp !== bitmap) {
                tileBmp.recycle()
            }
            tiles.add(TileChunk(tx, ty, bos.toByteArray()))
        }
        return MsgType.FRAME_TILES to FrameCodec.packFrameTiles(monitorIdx, w, h, tiles)
    }
}
