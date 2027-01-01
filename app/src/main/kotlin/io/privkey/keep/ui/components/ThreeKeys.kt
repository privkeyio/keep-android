package io.privkey.keep.ui.components

import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.selection.toggleable
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.VerticalDivider
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.PathFillType
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.withTransform
import androidx.compose.ui.graphics.lerp
import androidx.compose.ui.graphics.vector.PathParser
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import io.privkey.keep.R
import io.privkey.keep.ui.theme.Dimens
import kotlin.math.PI
import kotlin.math.abs
import kotlin.math.cos
import kotlin.math.sin

// The artwork of privkey.io, in its own coordinates: 500 by 466 with the keys crossing at 250, 205.
private const val ART_WIDTH = 500f
private const val ART_HEIGHT = 466f
private const val CENTER_X = 250f
private const val CENTER_Y = 205f

private const val MIDDLE_SHAFT =
    "M-9 -196h18v316h-18zM-17 -180h34v86h-34zM-46 -164h92v9h-92zM-55 -177h9v35h-9zM46 -177h9v35h-9z" +
        "M-46 -119h92v9h-92zM-55 -132h9v35h-9zM46 -132h9v35h-9zM-19 90h38v6h-38zM-19 103h38v6h-38z"
private const val SIDE_SHAFT =
    "M-9 -204h18v324h-18zM0 -190h17v80h-17zM17 -182h30v9h-30zM47 -195h9v35h-9zM17 -127h30v9h-30z" +
        "M47 -140h9v35h-9zM-19 90h38v6h-38zM-19 103h38v6h-38z"
private const val BOW =
    "M-9 112V126C-40 128-60 150-60 180C-60 208-42 226-18 233C-9 236-4 242 0 250C4 242 9 236 18 233" +
        "C42 226 60 208 60 180C60 150 40 128 9 126V112ZM0 158.5A28 28 0 1 1 0 201.5A28 28 0 1 1 0 158.5Z"

private fun path(data: String, fill: PathFillType = PathFillType.NonZero): Path =
    PathParser().parsePathString(data).toPath().apply { fillType = fill }

private val HOLDERS = listOf(R.string.three_keys_phone, R.string.three_keys_desktop, R.string.three_keys_hardware)
private val MESSAGES = listOf(
    R.string.three_keys_none,
    R.string.three_keys_one,
    R.string.three_keys_two,
    R.string.three_keys_three
)
private val ANGLES = listOf(60f, 0f, -60f)

// In this order, so the middle key lies on top.
private val DRAW_ORDER = listOf(0, 2, 1)

/**
 * Three keys the reader can turn, where any two are enough. It explains a threshold by letting
 * someone try one, and asks nothing of them.
 *
 * With animations turned off in Android's settings every change is immediate.
 */
@Composable
fun ThreeKeys(modifier: Modifier = Modifier) {
    var turned by rememberSaveable { mutableIntStateOf(0) }
    var fannedOut by rememberSaveable { mutableIntStateOf(0) }
    val fan = remember { Animatable(fannedOut.toFloat()) }
    LaunchedEffect(Unit) {
        fan.animateTo(1f, spring(dampingRatio = 0.7f, stiffness = Spring.StiffnessVeryLow))
        fannedOut = 1
    }
    val turns = HOLDERS.indices.map { key ->
        animateFloatAsState(if (turned.has(key)) 1f else 0f, tween(750), label = "turn").value
    }

    Column(modifier = modifier.fillMaxWidth(), horizontalAlignment = Alignment.CenterHorizontally) {
        val shafts = remember { listOf(path(SIDE_SHAFT), path(MIDDLE_SHAFT), path(SIDE_SHAFT)) }
        val bow = remember { path(BOW, PathFillType.EvenOdd) }
        val face = MaterialTheme.colorScheme.background
        val edge = MaterialTheme.colorScheme.secondary
        Canvas(
            Modifier
                .widthIn(max = 320.dp)
                .fillMaxWidth()
                .aspectRatio(ART_WIDTH / ART_HEIGHT)
                .pointerInput(Unit) {
                    detectTapGestures { tap ->
                        val scale = size.width / ART_WIDTH
                        turned = turned.toggled(keyAlong(tap.x / scale - CENTER_X, tap.y / scale - CENTER_Y))
                    }
                }
        ) {
            val scale = size.width / ART_WIDTH
            DRAW_ORDER.forEach { key ->
                withTransform({
                    scale(scale, scale, Offset.Zero)
                    translate(CENTER_X, CENTER_Y)
                    rotate(ANGLES[key] * fan.value, Offset.Zero)
                    // The key turns about its own length, and is edge-on halfway.
                    val width = abs(cos(PI * turns[key])).toFloat().coerceAtLeast(0.04f)
                    scale(if (key == 2) -width else width, 1f, Offset.Zero)
                }) {
                    key(shafts[key], bow, lerp(face, edge, turns[key]), lerp(edge, face, turns[key]))
                }
            }
        }
        Spacer(Modifier.height(Dimens.space16))
        Holders(turned) { turned = turned.toggled(it) }
        Spacer(Modifier.height(Dimens.space12))
        val count = turned.countOneBits()
        Text(
            stringResource(MESSAGES[count]),
            modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite },
            style = MaterialTheme.typography.bodyMedium,
            color = if (count >= 2) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
            textAlign = TextAlign.Center,
            minLines = 2
        )
    }
}

private fun Int.has(key: Int) = this and (1 shl key) != 0
private fun Int.toggled(key: Int) = this xor (1 shl key)

/** The key whose length runs closest to this point, measured from where the keys cross. */
internal fun keyAlong(x: Float, y: Float): Int = ANGLES.indices.maxBy { key ->
    val angle = ANGLES[key] * PI / 180
    abs(-sin(angle) * x + cos(angle) * y)
}

private fun DrawScope.key(shaft: Path, bow: Path, face: Color, edge: Color) {
    val outline = Stroke(width = 3f, join = StrokeJoin.Round)
    drawPath(shaft, edge, style = outline)
    drawPath(bow, edge, style = outline)
    drawPath(shaft, face)
    drawPath(bow, face)
}

@Composable
private fun Holders(turned: Int, onToggle: (Int) -> Unit) {
    val colors = MaterialTheme.colorScheme
    Surface(
        modifier = Modifier.widthIn(max = 420.dp).fillMaxWidth(),
        shape = MaterialTheme.shapes.extraLarge,
        color = Color.Transparent,
        border = BorderStroke(Dimens.cardBorderWidth, colors.outline)
    ) {
        Row(Modifier.height(IntrinsicSize.Min)) {
            HOLDERS.forEachIndexed { key, name ->
                if (key > 0) VerticalDivider(color = colors.outline)
                val on = turned.has(key)
                Box(
                    contentAlignment = Alignment.Center,
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxHeight()
                        .heightIn(min = 48.dp)
                        .background(if (on) colors.primary else Color.Transparent)
                        .toggleable(value = on, role = Role.Switch) { onToggle(key) }
                        .padding(horizontal = Dimens.space4, vertical = Dimens.space8)
                ) {
                    Text(
                        stringResource(name),
                        style = MaterialTheme.typography.labelLarge,
                        color = if (on) colors.onPrimary else colors.onBackground,
                        textAlign = TextAlign.Center
                    )
                }
            }
        }
    }
}
