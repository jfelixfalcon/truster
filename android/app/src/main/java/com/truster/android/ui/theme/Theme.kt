package com.truster.android.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

val TrusterIndigo = Color(0xFF4F46E5)
val TrusterIndigoLight = Color(0xFF818CF8)
val TrusterEmerald = Color(0xFF059669)
val TrusterEmeraldBgLight = Color(0xFFECFDF5)
val TrusterEmeraldBgDark = Color(0xFF064E3B)
val TrusterAmber = Color(0xFFD97706)
val TrusterAmberBgLight = Color(0xFFFFFBEB)
val TrusterAmberBgDark = Color(0xFF451A03)
val TrusterRose = Color(0xFFE11D48)
val TrusterRoseBgLight = Color(0xFFFFF1F2)
val TrusterRoseBgDark = Color(0xFF4C0519)

private val LightColors = lightColorScheme(
    primary = TrusterIndigo,
    onPrimary = Color.White,
    primaryContainer = Color(0xFFE0E7FF),
    onPrimaryContainer = Color(0xFF1E1B4B),
    secondary = Color(0xFF475569),
    onSecondary = Color.White,
    background = Color(0xFFF8FAFC),
    onBackground = Color(0xFF0F172A),
    surface = Color.White,
    onSurface = Color(0xFF0F172A),
    surfaceVariant = Color(0xFFF1F5F9),
    onSurfaceVariant = Color(0xFF475569),
    outline = Color(0xFFCBD5E1),
    error = TrusterRose,
)

private val DarkColors = darkColorScheme(
    primary = TrusterIndigoLight,
    onPrimary = Color(0xFF1E1B4B),
    primaryContainer = Color(0xFF312E81),
    onPrimaryContainer = Color(0xFFE0E7FF),
    secondary = Color(0xFF94A3B8),
    onSecondary = Color(0xFF0F172A),
    background = Color(0xFF0A0A0A),
    onBackground = Color(0xFFF1F5F9),
    surface = Color(0xFF171717),
    onSurface = Color(0xFFF8FAFC),
    surfaceVariant = Color(0xFF262626),
    onSurfaceVariant = Color(0xFFA3A3A3),
    outline = Color(0xFF404040),
    error = Color(0xFFFB7185),
)

@Composable
fun TrusterTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit,
) {
    MaterialTheme(
        colorScheme = if (darkTheme) DarkColors else LightColors,
        content = content,
    )
}
