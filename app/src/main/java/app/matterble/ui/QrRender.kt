package app.matterble.ui

import android.graphics.Bitmap
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.FilterQuality
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.toArgb
import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.common.BitMatrix
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel

/**
 * Four light modules on every side, the quiet zone the symbology spec counts on. The scanner reads
 * the camera frame and not this screen, and a symbol that runs into the edge of what it sees can
 * lose the finder pattern it needs before it can be found at all.
 */
private const val QUIET_ZONE_MODULES = 4

/**
 * Ink and paper of a pairing code, and the reason neither comes from the theme: a decoder judges
 * dark against a running average of the frame it was handed, so a dark-mode grey-on-grey code is
 * unreadable, and the app has to supply the white paper rather than let the window background show
 * through the symbol.
 */
private val qrInkArgb = Color.Black.toArgb()
private val qrPaperArgb = Color.White.toArgb()

/** What a symbol whose screen never reported a width is drawn at: the size this payload reads at, not a token. */
private const val UNMEASURED_MODULE_PX = 8

// Internal because the readers of a raster as raw pixels are this package's own screens and the test that feeds one
// back through a scanner: nothing outside the app module holds a pairing code as an ARGB array.
/**
 * The pairing code as pixels: one Int per pixel, ARGB, row-major, `width`*`height`.
 *
 * Pixels rather than a drawable type because the claim that matters about a rendered code is that a
 * scanner reads it back, and the scanner is fed an ARGB array exactly like this one. The raster is
 * the artefact under test; the image on screen is a copy away from it.
 */
internal data class QrRaster(val width: Int, val height: Int, val moduleSizePx: Int, val pixels: IntArray)

/**
 * Lays out [text] as a QR symbol [moduleSizePx] pixels to the module in the two given colours, or
 * null when the text will not encode at all.
 *
 * Error correction M is the level a code printed on a box is expected to survive at, so it is the
 * level this app's rendering of the same payload belongs at. The margin hint is pinned to 0 and the
 * quiet zone is added here instead: zxing pads at the pixel size it was asked for, so a margin it
 * draws is a margin scaled independently of the module size chosen below.
 */
internal fun renderQrPixels(text: String, moduleSizePx: Int, darkArgb: Int, lightArgb: Int): QrRaster? {
    // Whitespace is a code no scanner will hand over, and zxing answers empty contents with an
    // IllegalArgumentException rather than a null; both are the same absence of a symbol to the caller.
    if (text.isBlank() || moduleSizePx <= 0) return null
    return gridOf(text)?.let { rasterOf(it, moduleSizePx, darkArgb, lightArgb) }
}

/**
 * The same symbol as large as the [targetWidthPx] the caller has for it, reported with the module size that
 * decision came to, or null when the text will not encode at all.
 *
 * Sizing by division rather than by scaling a fixed raster because the symbol is drawn nearest-neighbour: a
 * raster stretched by a fraction of a module is a symbol whose modules stop being squares, which is exactly the
 * edge a camera cannot resolve. The room on screen is therefore the input and the module size the output, and a
 * symbol that does not fill the room it was offered loses at most the remainder of one module.
 */
internal fun renderQrPixelsForWidth(
    text: String,
    targetWidthPx: Int,
    darkArgb: Int,
    lightArgb: Int,
): QrRaster? {
    val grid = gridOf(text) ?: return null
    val sideModules = maxOf(grid.width, grid.height) + 2 * QUIET_ZONE_MODULES
    // A width that has not been measured yet is not a demand for a one-pixel symbol: the caller still has a
    // code to show, so it is drawn at the size a sticker of this payload is legible at and reported as such.
    val moduleSizePx = if (targetWidthPx <= 0) {
        UNMEASURED_MODULE_PX
    } else {
        (targetWidthPx / sideModules).coerceAtLeast(1)
    }
    return rasterOf(grid, moduleSizePx, darkArgb, lightArgb)
}

/** The symbol zxing built for [text], or null where there is no symbol to build. */
private fun gridOf(text: String): BitMatrix? {
    if (text.isBlank()) return null
    // Width and height 0 is zxing's own request for the bare symbol at one pixel per module: it
    // clamps the requested size up to the grid it built, so every scaling decision stays below here.
    // runCatching covers the encoding failure of an over-long payload with the argument errors that
    // the writer raises around it.
    return runCatching {
        QRCodeWriter().encode(
            text,
            BarcodeFormat.QR_CODE,
            0,
            0,
            mapOf(
                EncodeHintType.ERROR_CORRECTION to ErrorCorrectionLevel.M,
                EncodeHintType.MARGIN to 0,
            ),
        )
    }.getOrNull()
}

/** [grid] painted at [moduleSizePx] to the module, centered inside its own quiet zone. */
private fun rasterOf(grid: BitMatrix, moduleSizePx: Int, darkArgb: Int, lightArgb: Int): QrRaster {
    val modulesX = grid.width
    val modulesY = grid.height
    val sideModules = maxOf(modulesX, modulesY) + 2 * QUIET_ZONE_MODULES
    val width = sideModules * moduleSizePx
    val height = sideModules * moduleSizePx
    val pixels = IntArray(width * height) { lightArgb }
    for (moduleY in 0 until modulesY) {
        val top = (moduleY + (sideModules - modulesY) / 2) * moduleSizePx
        for (moduleX in 0 until modulesX) {
            if (!grid.get(moduleX, moduleY)) continue
            val left = (moduleX + (sideModules - modulesX) / 2) * moduleSizePx
            repeat(moduleSizePx) { row ->
                val start = (top + row) * width + left
                pixels.fill(darkArgb, start, start + moduleSizePx)
            }
        }
    }
    return QrRaster(width, height, moduleSizePx, pixels)
}

/**
 * The symbol as large as the [targetWidthPx] the screen has for it, as something Compose can draw. Null when the
 * text will not encode, so a screen with no symbol to show can say so in its own words instead of drawing an empty
 * white square that looks like a code loading.
 *
 * The width is an input to what is remembered, not merely to a layout modifier: the module size falls out of the
 * room offered, so a re-measured card is a different raster and has to be a different bitmap.
 */
@Composable
fun rememberQrImageForWidth(text: String, targetWidthPx: Int): ImageBitmap? =
    remember(text, targetWidthPx) {
        renderQrPixelsForWidth(text, targetWidthPx, qrInkArgb, qrPaperArgb)?.let(::asDrawnBitmap)
    }

/** Copies [raster] into a bitmap the view system can draw, leaving the caller's own raster whole. */
private fun asDrawnBitmap(raster: QrRaster): ImageBitmap =
    Bitmap.createBitmap(raster.pixels, raster.width, raster.height, Bitmap.Config.ARGB_8888)
        .asImageBitmap()
        .also(ImageBitmap::prepareToDraw)

/** Draws the raster with an opaque light background: a QR symbol is black-on-white in any theme. */
@Composable
fun QrImage(bitmap: ImageBitmap, contentDescription: String?, modifier: Modifier = Modifier) {
    Image(
        bitmap = bitmap,
        contentDescription = contentDescription,
        modifier = modifier.background(Color.White),
        // Nearest-neighbour, which is also why the raster is built at the module size the screen
        // draws it at: resampling a symbol smears the edges between modules that a camera already
        // smears.
        filterQuality = FilterQuality.None,
    )
}
