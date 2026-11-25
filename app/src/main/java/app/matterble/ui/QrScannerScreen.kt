package app.matterble.ui

import app.matterble.R
import androidx.compose.ui.unit.dp
import android.annotation.SuppressLint
import android.content.Context
import android.os.Handler
import android.os.Looper
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.Text
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Close
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.viewinterop.AndroidView
import androidx.lifecycle.compose.LocalLifecycleOwner
import app.matterble.protocol.setup.looksLikeSetupPayload
import app.matterble.wifi.looksLikeWifiQr
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.MultiFormatReader
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.common.HybridBinarizer
import java.util.concurrent.Executor
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import kotlinx.coroutines.suspendCancellableCoroutine

/**
 * Optional CameraX screen: frames go through ZXing's reader, and the first payload that is the kind this screen was
 * opened to read — a Matter pairing code, or a network's Wi-Fi code — is handed to the ViewModel and the analyzer
 * stops. No Google Play Services anywhere — ZXing core decodes straight from the camera buffer.
 *
 * The target is a parameter rather than something read off the payload because three screens open this one, and what
 * the person pointed the camera at is a fact about the press that opened it: a Wi-Fi code arriving on the pairing
 * screen is a wrong code and not a hint, and the same holds the other way.
 */
@SuppressLint("UnsafeOptInUsageError") // ImageProxy.toBitmap is stable in the pinned CameraX version.
@Composable
fun QrScannerScreen(target: QrTarget, viewModel: MatterViewModel) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val previewView = remember { mutableStateOf<PreviewView?>(null) }
    var cameraProvider: ProcessCameraProvider? by remember { mutableStateOf(null) }
    val analyzerExecutor = remember { Executors.newSingleThreadExecutor() }
    val decoded = remember { AtomicBoolean(false) }
    // A camera that never came up used to be a line in the trail and a frozen preview. The refusal has to reach the
    // person standing in front of it, and the retry has to be a control rather than a reopen of the whole screen.
    var cameraFailure by remember { mutableStateOf<String?>(null) }
    var cameraAttempt by remember { mutableStateOf(0) }

    Box(modifier = Modifier.fillMaxSize()) {
        AndroidView(
            factory = { PreviewView(it).also { view -> previewView.value = view } },
            modifier = Modifier.fillMaxSize(),
        )
        // The leave affordance, in the same slot every other screen in this app puts it: full-bleed camera behind,
        // and a scrim under the icon because the lens decides what is behind it.
        Surface(
            color = MaterialTheme.colorScheme.scrim.copy(alpha = 0.6f),
            contentColor = MaterialTheme.colorScheme.inverseOnSurface,
            shape = CircleShape,
            modifier = Modifier
                .align(Alignment.TopStart)
                .safeDrawingPadding()
                .padding(12.dp),
        ) {
            IconButton(onClick = viewModel::closeQrScanner) {
                Icon(imageVector = Icons.Filled.Close, contentDescription = stringResource(R.string.action_close))
            }
        }
        if (cameraFailure == null) {
            Surface(
                color = MaterialTheme.colorScheme.inverseSurface,
                contentColor = MaterialTheme.colorScheme.inverseOnSurface,
                shape = MaterialTheme.shapes.small,
                modifier = Modifier
                    .align(Alignment.BottomCenter)
                    .safeDrawingPadding()
                    .padding(16.dp),
            ) {
                Text(
                    text = stringResource(
                        when (target) {
                            QrTarget.MATTER_CODE -> R.string.body_qr
                            QrTarget.WIFI_FORM, QrTarget.WIFI_DRAFT -> R.string.body_qr_wifi
                        },
                    ),
                    style = MaterialTheme.typography.bodyMedium,
                    modifier = Modifier.padding(12.dp),
                )
            }
        }
        if (cameraProvider == null && cameraFailure == null) {
            CircularProgressIndicator(
                modifier = Modifier.align(Alignment.Center),
                color = MaterialTheme.colorScheme.inverseSurface,
            )
        }
        cameraFailure?.let { reason ->
            Surface(
                color = MaterialTheme.colorScheme.errorContainer,
                contentColor = MaterialTheme.colorScheme.onErrorContainer,
                shape = MaterialTheme.shapes.small,
                modifier = Modifier
                    .align(Alignment.BottomCenter)
                    .safeDrawingPadding()
                    .padding(16.dp),
            ) {
                Column(
                    modifier = Modifier.padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Text(
                        text = stringResource(R.string.error_camera_failed, reason),
                        style = MaterialTheme.typography.bodyMedium,
                    )
                    OutlinedButton(
                        onClick = {
                            cameraFailure = null
                            cameraAttempt++
                        },
                        modifier = Modifier.touchTarget(),
                    ) { Text(stringResource(R.string.action_retry)) }
                }
            }
        }
    }

    // Keyed on the target as well as the preview: the camera belongs to a reader, and a second press that opens a
    // different reader has to rebind rather than keep a session set up for the other one. The attempt counter is the
    // retry's whole mechanism: a fresh key restarts this block, which is what binding again means here.
    LaunchedEffect(previewView.value, target, cameraAttempt) {
        val view = previewView.value ?: return@LaunchedEffect
        cameraFailure = null
        val provider = runCatching { awaitCameraProvider(context) }
            .onFailure { cameraFailure = it.message ?: it::class.simpleName }
            .getOrNull() ?: return@LaunchedEffect
        cameraProvider = provider
        val preview = Preview.Builder().build().apply { setSurfaceProvider(view.surfaceProvider) }
        val analysis = ImageAnalysis.Builder()
            .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
            .build()
        val reader = MultiFormatReader().apply {
            setHints(mapOf(DecodeHintType.TRY_HARDER to true))
        }
        analysis.setAnalyzer(analyzerExecutor) { image ->
            val text = runCatching { decodeQr(image, reader) }.getOrNull()
            image.close()
            // The shape check comes before the latch: a frame carrying the other kind of code, a URL or a vCard is
            // not the payload this screen was opened for, and latching on it would leave the scanner refusing every
            // frame after one it had already thrown away.
            val wanted = text?.takeIf { carries(target, it) }
            if (wanted != null && decoded.compareAndSet(false, true)) {
                analysis.clearAnalyzer()
                viewModel.onQrDecoded(wanted)
            }
        }
        runCatching {
            provider.unbindAll()
            // Both halves of the binding are reported: on screen, because the preview is otherwise just frozen, and
            // on the trail, because the bench reads that and not the screen.
            provider.bindToLifecycle(lifecycleOwner, CameraSelector.DEFAULT_BACK_CAMERA, preview, analysis)
        }.onFailure {
            cameraFailure = it.message ?: it::class.simpleName
            viewModel.trail("camera: could not bind the preview: ${it.message ?: it::class.simpleName}")
        }
    }

    DisposableEffect(Unit) {
        onDispose {
            cameraProvider?.unbindAll()
            analyzerExecutor.shutdown()
        }
    }
}

/** Whether a decoded frame is the code this reader was opened for; the two kinds are disjoint by their prefixes. */
private fun carries(target: QrTarget, text: String): Boolean = when (target) {
    QrTarget.MATTER_CODE -> looksLikeSetupPayload(text)
    QrTarget.WIFI_FORM, QrTarget.WIFI_DRAFT -> looksLikeWifiQr(text)
}

private suspend fun awaitCameraProvider(context: Context): ProcessCameraProvider =
    suspendCancellableCoroutine { cont ->
        val future = ProcessCameraProvider.getInstance(context)
        val mainExecutor = Executor { command -> Handler(Looper.getMainLooper()).post(command) }
        future.addListener(
            {
                try {
                    cont.resume(future.get())
                } catch (e: Throwable) {
                    cont.resumeWithException(e)
                }
            },
            mainExecutor,
        )
    }

private fun decodeQr(image: ImageProxy, reader: MultiFormatReader): String? {
    val bitmap = image.toBitmap()
    try {
        val width = bitmap.width
        val height = bitmap.height
        val pixels = IntArray(width * height)
        bitmap.getPixels(pixels, 0, width, 0, 0, width, height)
        val source = RGBLuminanceSource(width, height, pixels)
        return reader.decodeWithState(BinaryBitmap(HybridBinarizer(source)))?.text
    } finally {
        bitmap.recycle()
    }
}
