package app.matterble

import app.matterble.ui.QrRaster
import app.matterble.ui.renderQrPixels
import app.matterble.ui.renderQrPixelsForWidth
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.MultiFormatReader
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.common.HybridBinarizer
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/**
 * A pairing code this app shows has to be readable by the thing the user is holding the phone over,
 * so these tests are round trips: render, then run the raster through the decoder the scanner screen
 * runs and demand the input text back verbatim.
 *
 * Plain JVM, no Robolectric: the scanner is handed an ARGB array read off a camera frame and this
 * renders an ARGB array, so the two meet at zxing with no Android graphics type between them. The
 * step from a raster to the bitmap on screen copies that same array into a `Bitmap`.
 */
class QrRenderTest {

    /**
     * Decodes [raster] the way `QrScannerScreen` decodes a camera frame, down to its reader hints
     * and its binarizer: a symbol this renders has to survive the reader the app actually ships.
     */
    private fun decode(raster: QrRaster): String {
        val reader = MultiFormatReader().apply { setHints(mapOf(DecodeHintType.TRY_HARDER to true)) }
        val source = RGBLuminanceSource(raster.width, raster.height, raster.pixels)
        return reader.decodeWithState(BinaryBitmap(HybridBinarizer(source))).text
    }

    private fun row(raster: QrRaster, index: Int): List<Int> =
        raster.pixels.slice((index * raster.width) until (index + 1) * raster.width)

    @Test
    fun `a shown pairing code reads back as the text it was made from`() {
        for (moduleSizePx in intArrayOf(4, 8)) {
            val raster = renderQrPixels("MT:-24J0M.915RQOE2MJ00", moduleSizePx, DARK, LIGHT)
            assertEquals("MT:-24J0M.915RQOE2MJ00", decode(raster!!), "module size $moduleSizePx")
        }
    }

    @Test
    fun `a pairing code long enough for an extended payload reads back too`() {
        val payload = "Y8IJ0O7E50O6GLD1J99577150RR410K9P7F32M727G049592Q5R516K9P7F32M727G049592Q5R516K9PX"
        val text = "MT:" + payload.take(80)
        assertTrue(text.length > 80, "a payload this long needs a QR version with more capacity")
        for (moduleSizePx in intArrayOf(4, 8)) {
            val raster = renderQrPixels(text, moduleSizePx, DARK, LIGHT)
            assertEquals(text, decode(raster!!), "module size $moduleSizePx")
        }
    }

    @Test
    fun `a rendered symbol is paper out to its quiet zone`() {
        val moduleSizePx = 4
        val raster = renderQrPixels("MT:-24J0M.915RQOE2MJ00", moduleSizePx, DARK, LIGHT)!!
        val quietRows = 4 * moduleSizePx
        // Four modules of paper on every side, not zxing's margin default: the binarizer measures
        // the symbol against the surround it is drawn on, and a symbol that runs into the edge of
        // the drawable has no surround at all.
        assertEquals(0, raster.pixels.take(quietRows * raster.width).count { it != LIGHT })
        assertEquals(0, raster.pixels.takeLast(quietRows * raster.width).count { it != LIGHT })
        val leftQuietZone = (0 until raster.height).flatMap { y -> row(raster, y).take(quietRows) }
        assertTrue(leftQuietZone.all { it == LIGHT })
        // The symbol begins where the quiet zone ends, so the first row of the code itself carries ink.
        assertTrue(row(raster, quietRows).any { it == DARK })
    }

    @Test
    fun `text that will not encode is no symbol rather than an exception`() {
        assertNull(renderQrPixels("", 4, DARK, LIGHT))
        assertNull(renderQrPixels("   ", 4, DARK, LIGHT))
        assertNull(renderQrPixels("MT:", 0, DARK, LIGHT))
        assertNull(renderQrPixels("MT:" + "A".repeat(4000), 4, DARK, LIGHT))
    }

    /**
     * The room the caller has is what sizes the symbol: a wider card is a code with larger modules, and the file
     * that leaves the phone is drawn by the same rule. These are the claims a user can see — the code grows with
     * the card offered, it never overflows it, and it still decodes at the size it chose.
     */
    @Test
    fun `a wider room is a larger symbol that still decodes`() {
        val text = "MT:-24J0M.915RQOE2MJ00"
        val small = renderQrPixelsForWidth(text, 200, DARK, LIGHT)!!
        val large = renderQrPixelsForWidth(text, 800, DARK, LIGHT)!!

        assertTrue(
            large.moduleSizePx > small.moduleSizePx,
            "four times the width has to be larger modules, not the same symbol: " +
                "${small.moduleSizePx} vs ${large.moduleSizePx}",
        )
        assertTrue(large.width <= 800, "the symbol never overflows the width it was offered")
        assertTrue(
            large.width + large.moduleSizePx > 800,
            "and it takes as much of that width as whole modules allow",
        )
        assertEquals(text, decode(large))
    }

    @Test
    fun `a width nobody measured is still a code that reads back`() {
        // A screen that has not laid out yet asks for zero, which is not a demand for a one-pixel symbol.
        val raster = renderQrPixelsForWidth("MT:-24J0M.915RQOE2MJ00", 0, DARK, LIGHT)!!
        assertEquals("MT:-24J0M.915RQOE2MJ00", decode(raster))
        assertTrue(
            raster.moduleSizePx >= 4,
            "an unmeasured symbol is drawn at a size a camera resolves, not as a token: ${raster.moduleSizePx}",
        )
    }

    private companion object {
        /** Opaque black and opaque white, spelled as the Ints a raster holds them as. */
        const val DARK: Int = -0x1000000
        const val LIGHT: Int = -0x1
    }
}
