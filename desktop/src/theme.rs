//! Token-driven OKLCH theme engine for `vaelguard-desktop`.
//!
//! Provides three built-in presets (**Vaelguard Dark**, **Vaelguard Light**, and
//! **High Contrast**) derived from perceptual OKLCH tokens through [`rune::Theme::from_json`]
//! and [`rune_kit::Kit::from_palette_focus`], plus graceful custom JSON theme loading.

use std::fmt;

use rune::{Color, Theme, oklch};
use rune_kit::{Kit, PaletteFocus, PaletteSeed};

/// Built-in desktop theme presets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum ThemePreset {
    /// Forged obsidian with molten gold accents.
    #[default]
    Dark,
    /// Warm alabaster with bronze-gold accents.
    Light,
    /// Pure black/white high-contrast palette for maximum legibility.
    HighContrast,
}

impl ThemePreset {
    /// All built-in presets in selector display order.
    pub const ALL: [Self; 3] = [Self::Dark, Self::Light, Self::HighContrast];

    /// Display labels for UI theme selectors.
    pub const LABELS: [&'static str; 3] = ["Vaelguard Dark", "Vaelguard Light", "High Contrast"];

    /// Human-readable preset name.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Dark => "Vaelguard Dark",
            Self::Light => "Vaelguard Light",
            Self::HighContrast => "High Contrast",
        }
    }

    /// Parse a preset from its display name.
    #[must_use]
    pub fn from_label(label: &str) -> Option<Self> {
        match label {
            "Vaelguard Dark" => Some(Self::Dark),
            "Vaelguard Light" => Some(Self::Light),
            "High Contrast" => Some(Self::HighContrast),
            _ => None,
        }
    }

    /// Whether this preset uses a dark surface appearance.
    #[must_use]
    pub const fn is_dark(self) -> bool {
        matches!(self, Self::Dark | Self::HighContrast)
    }
}

/// Maximum accepted size for a custom JSON theme document (`64 KiB`).
pub const MAX_THEME_JSON_BYTES: usize = 64 * 1024;
/// Maximum number of entries allowed in any JSON object map inside a custom theme.
const MAX_THEME_OBJECT_ENTRIES: usize = 128;

/// Errors produced when parsing or validating a custom theme JSON document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ThemeLoadError {
    /// Custom theme JSON exceeded [`MAX_THEME_JSON_BYTES`].
    Oversized {
        /// Actual byte length supplied.
        actual: usize,
        /// Maximum allowed byte length.
        max: usize,
    },
    /// Invalid JSON or missing `"light"`/`"dark"` appearance section in [`Theme::from_json`].
    InvalidTheme(String),
    /// A required semantic color token (`bg`, `text`, or `accent`) was omitted.
    MissingToken(&'static str),
}

impl fmt::Display for ThemeLoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Oversized { actual, max } => {
                write!(
                    f,
                    "theme JSON exceeds maximum size ({actual} > {max} bytes)"
                )
            }
            Self::InvalidTheme(msg) => write!(f, "invalid theme JSON: {msg}"),
            Self::MissingToken(tok) => write!(f, "theme JSON missing required token `{tok}`"),
        }
    }
}

impl std::error::Error for ThemeLoadError {}

/// Perceptual OKLCH color specification (`L` in `0..=1`, `C >= 0`, `H` in degrees).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct OklchSpec {
    /// Perceptual lightness (`0.0` black .. `1.0` white).
    pub l: f32,
    /// Chroma (colorfulness).
    pub c: f32,
    /// Hue angle in degrees (`0.0..360.0`).
    pub h: f32,
}

impl OklchSpec {
    /// Convert this OKLCH specification into a linear sRGB [`Color`].
    #[must_use]
    pub fn to_color(self) -> Color {
        oklch(self.l, self.c, self.h)
    }

    /// Format this OKLCH color as `#rrggbbaa` sRGB hex for `rune::Theme` JSON documents.
    #[must_use]
    pub fn to_hex(self) -> String {
        self.to_color().hex()
    }
}

/// Semantic OKLCH token palette used to generate each built-in preset.
#[derive(Debug, Clone, Copy)]
struct OklchPresetTokens {
    name: &'static str,
    dark: bool,
    high_contrast: bool,
    bg: OklchSpec,
    surface: OklchSpec,
    text: OklchSpec,
    accent: OklchSpec,
    focus: OklchSpec,
    success: OklchSpec,
    warning: OklchSpec,
    danger: OklchSpec,
    info: OklchSpec,
}

const DARK_TOKENS: OklchPresetTokens = OklchPresetTokens {
    name: "Vaelguard Dark",
    dark: true,
    high_contrast: false,
    bg: OklchSpec {
        l: 0.145,
        c: 0.008,
        h: 62.0,
    },
    surface: OklchSpec {
        l: 0.195,
        c: 0.008,
        h: 62.0,
    },
    text: OklchSpec {
        l: 0.94,
        c: 0.008,
        h: 75.0,
    },
    accent: OklchSpec {
        l: 0.76,
        c: 0.145,
        h: 72.0,
    },
    focus: OklchSpec {
        l: 0.76,
        c: 0.15,
        h: 72.0,
    },
    success: OklchSpec {
        l: 0.74,
        c: 0.15,
        h: 148.0,
    },
    warning: OklchSpec {
        l: 0.79,
        c: 0.15,
        h: 72.0,
    },
    danger: OklchSpec {
        l: 0.66,
        c: 0.20,
        h: 25.0,
    },
    info: OklchSpec {
        l: 0.72,
        c: 0.14,
        h: 82.0,
    },
};

const LIGHT_TOKENS: OklchPresetTokens = OklchPresetTokens {
    name: "Vaelguard Light",
    dark: false,
    high_contrast: false,
    bg: OklchSpec {
        l: 0.975,
        c: 0.006,
        h: 75.0,
    },
    surface: OklchSpec {
        l: 0.995,
        c: 0.002,
        h: 75.0,
    },
    text: OklchSpec {
        l: 0.20,
        c: 0.018,
        h: 62.0,
    },
    // Dark enough for white primary-button text to meet WCAG AA (>= 4.5:1).
    accent: OklchSpec {
        l: 0.42,
        c: 0.13,
        h: 64.0,
    },
    focus: OklchSpec {
        l: 0.42,
        c: 0.13,
        h: 64.0,
    },
    success: OklchSpec {
        l: 0.52,
        c: 0.15,
        h: 148.0,
    },
    // Lightness <= 0.50 keeps warning text at >= 4.5:1 on `bg` and on the
    // derived `warning.bg` surface (WCAG AA).
    warning: OklchSpec {
        l: 0.48,
        c: 0.16,
        h: 72.0,
    },
    danger: OklchSpec {
        l: 0.53,
        c: 0.21,
        h: 25.0,
    },
    info: OklchSpec {
        l: 0.54,
        c: 0.16,
        h: 82.0,
    },
};

const HIGH_CONTRAST_TOKENS: OklchPresetTokens = OklchPresetTokens {
    name: "High Contrast",
    dark: true,
    high_contrast: true,
    bg: OklchSpec {
        l: 0.0,
        c: 0.0,
        h: 0.0,
    },
    surface: OklchSpec {
        l: 0.14,
        c: 0.0,
        h: 0.0,
    },
    text: OklchSpec {
        l: 1.0,
        c: 0.0,
        h: 0.0,
    },
    accent: OklchSpec {
        l: 0.86,
        c: 0.16,
        h: 75.0,
    },
    focus: OklchSpec {
        l: 0.90,
        c: 0.17,
        h: 75.0,
    },
    success: OklchSpec {
        l: 0.85,
        c: 0.18,
        h: 145.0,
    },
    warning: OklchSpec {
        l: 0.88,
        c: 0.17,
        h: 88.0,
    },
    danger: OklchSpec {
        l: 0.74,
        c: 0.22,
        h: 22.0,
    },
    info: OklchSpec {
        l: 0.84,
        c: 0.15,
        h: 82.0,
    },
};

fn preset_tokens(preset: ThemePreset) -> OklchPresetTokens {
    match preset {
        ThemePreset::Dark => DARK_TOKENS,
        ThemePreset::Light => LIGHT_TOKENS,
        ThemePreset::HighContrast => HIGH_CONTRAST_TOKENS,
    }
}

/// Generate a [`rune::Theme`]-compatible JSON string from a built-in OKLCH preset.
#[must_use]
pub fn preset_theme_json(preset: ThemePreset) -> String {
    let t = preset_tokens(preset);
    let mode_obj = serde_json::json!({
        "bg": t.bg.to_hex(),
        "surface": t.surface.to_hex(),
        "text": t.text.to_hex(),
        "accent": t.accent.to_hex(),
        "focus": t.focus.to_hex(),
        "success": t.success.to_hex(),
        "warning": t.warning.to_hex(),
        "danger": t.danger.to_hex(),
        "info": t.info.to_hex(),
        "sidebar": oklch(if t.high_contrast { 0.0 } else if t.dark { 0.125 } else { 0.945 }, 0.006, 62.0).hex(),
        "input": oklch(if t.high_contrast { 0.0 } else if t.dark { 0.115 } else { 0.935 }, 0.006, 62.0).hex(),
        "control": oklch(if t.high_contrast { 0.0 } else if t.dark { 0.245 } else { 0.995 }, 0.006, 62.0).hex(),
        "border": oklch(if t.high_contrast { 1.0 } else if t.dark { 0.55 } else { 0.61 }, if t.high_contrast { 0.0 } else { 0.008 }, 62.0).hex(),
    });
    let doc = serde_json::json!({
        "name": t.name,
        "blend": { "mode": "srgb", "over": "bg" },
        "light": mode_obj,
        "dark": mode_obj,
        "numbers": {
            "radius-sm": 4.0,
            "radius-md": 6.0,
            "radius-lg": 8.0,
        }
    });
    doc.to_string()
}

/// Resolved desktop theme combining [`rune::Theme`] tokens with a derived [`rune_kit::Kit`].
#[derive(Clone, Debug)]
pub struct DesktopTheme {
    /// Theme display name.
    pub name: String,
    /// Whether this theme targets a dark surface.
    pub dark: bool,
    /// Whether strong high-contrast borders and focus outlines are enabled.
    pub high_contrast: bool,
    /// Parsed `rune::Theme` token store.
    pub rune_theme: Theme,
    /// Three-color seed used to derive OKLab perceptual layers.
    pub seed: PaletteSeed,
}

impl DesktopTheme {
    /// Build a resolved theme from a built-in OKLCH preset.
    #[must_use]
    pub fn from_preset(preset: ThemePreset) -> Self {
        let tokens = preset_tokens(preset);
        let json = preset_theme_json(preset);
        let rune_theme =
            Theme::from_json(&json, tokens.dark).expect("built-in OKLCH preset JSON must be valid");
        let seed = PaletteSeed {
            bg: rune_theme
                .try_color("bg")
                .unwrap_or_else(|| tokens.bg.to_color()),
            fg: rune_theme
                .try_color("text")
                .unwrap_or_else(|| tokens.text.to_color()),
            accent: rune_theme
                .try_color("accent")
                .unwrap_or_else(|| tokens.accent.to_color()),
        };
        Self {
            name: tokens.name.to_owned(),
            dark: tokens.dark,
            high_contrast: tokens.high_contrast,
            rune_theme,
            seed,
        }
    }

    /// Build a [`rune_kit::Kit`] resolved for the active window's blend mode.
    #[must_use]
    pub fn kit(&self) -> Kit {
        let focus = match self.rune_theme.try_color("focus") {
            Some(c) => PaletteFocus::Custom(c),
            None if self.high_contrast => PaletteFocus::Ink,
            None => PaletteFocus::Accent,
        };
        let mut kit = Kit::from_palette_focus(self.seed, focus);
        kit.radius.sm = 4.0;
        kit.radius.md = 6.0;
        kit.radius.lg = 8.0;
        kit.ty.small = kit.ty.small.features("'tnum' 1");
        kit.ty.small_medium = kit.ty.small_medium.features("'tnum' 1");
        kit.ty.ui = kit.ty.ui.features("'tnum' 1");
        kit.ty.ui_medium = kit.ty.ui_medium.features("'tnum' 1");
        kit.ty.mono = kit.ty.mono.features("'tnum' 1");

        if let Some(surface) = self.rune_theme.try_color("surface") {
            kit.c.layer_01 = surface;
            kit.c.bg_button_neutral = surface;
            kit.c.surface_raised = surface;
            kit.c.surface_raised_base = surface;
        }
        // Explicit depth roles: palette derivation alone compresses these luminance steps.
        if let Some(sidebar) = self.rune_theme.try_color("sidebar") {
            kit.c.bg_deep = sidebar;
            kit.c.page = self.seed.bg;
            kit.c.bg_base = self.seed.bg;
            let stone = |l| oklch(l, if self.high_contrast { 0.0 } else { 0.008 }, 62.0);
            kit.c.layer_02 = stone(if self.dark { 0.275 } else { 0.935 });
            kit.c.layer_03 = stone(if self.dark { 0.31 } else { 0.87 });
            kit.c.layer_04 = stone(if self.dark { 0.37 } else { 0.81 });
            // Muted edges stay perceivable (>= 3:1 against `bg`) in both
            // appearances instead of sinking into the canvas.
            kit.c.border_muted = stone(if self.dark { 0.50 } else { 0.60 });
            kit.c.border_base = stone(if self.dark { 0.55 } else { 0.61 });
            kit.c.border_strong = stone(if self.dark { 0.61 } else { 0.47 });
            kit.c.text_muted = stone(if self.dark { 0.78 } else { 0.40 });
            kit.c.text_faint = stone(if self.dark { 0.69 } else { 0.46 });
            kit.c.icon_muted = kit.c.text_muted;
            kit.c.icon_faint = kit.c.text_faint;
            kit.c.bg_contrast = self.seed.accent;
            kit.c.text_contrast = if self.dark { stone(0.12) } else { Color::WHITE };
            kit.c.icon_contrast = kit.c.text_contrast;
            kit.c.hover = self.seed.fg.alpha(if self.dark { 0.09 } else { 0.06 });
            kit.c.pressed = Color::BLACK.alpha(if self.dark { 0.35 } else { 0.14 });
            kit.c.contrast_hover = Color::WHITE.alpha(0.12);
            kit.c.contrast_pressed = Color::BLACK.alpha(0.22);
        }
        if let Some(input) = self.rune_theme.try_color("input") {
            kit.c.surface_base = input;
            kit.c.surface_weak = input;
        }
        if let Some(control) = self.rune_theme.try_color("control") {
            kit.c.bg_button_neutral = if self.dark { control } else { Color::WHITE };
            kit.c.surface_raised_base = control;
        }
        // Unavailable actions are neutral, independent of the action's accent/danger role,
        // and distinct from rest/hover/pressed button surfaces: Dark rests at
        // 0.245, hovers at 0.275, presses at 0.17, and disables at 0.20;
        // High Contrast disables at 0.10 (rest 0.14, hover 0.22, press 0.05).
        kit.c.surface_disabled = oklch(
            if self.high_contrast {
                0.10
            } else if self.dark {
                0.20
            } else {
                0.965
            },
            if self.high_contrast { 0.0 } else { 0.008 },
            62.0,
        );
        kit.c.border_disabled = kit.c.border_muted;
        kit.elevation = kit.elevation.clone().with_input(vec![rune::Shadow {
            inset: true,
            spread: 1.0,
            color: kit.c.border_base,
            ..rune::Shadow::default()
        }]);
        apply_status_color(
            &self.rune_theme,
            "success",
            self.seed.bg,
            &mut kit.c.success,
        );
        apply_status_color(
            &self.rune_theme,
            "warning",
            self.seed.bg,
            &mut kit.c.warning,
        );
        apply_status_color(&self.rune_theme, "danger", self.seed.bg, &mut kit.c.danger);
        apply_status_color(&self.rune_theme, "info", self.seed.bg, &mut kit.c.info);

        if self.high_contrast {
            // Neutral buttons rest on the raised surface (0.14) so hover
            // (0.22) and pressed (0.05) stay distinct from rest/disabled.
            kit.c.bg_button_neutral = oklch(0.14, 0.0, 62.0);
            let border = self
                .rune_theme
                .try_color("border")
                .unwrap_or_else(|| self.seed.fg.alpha(0.75));
            kit.c.border_muted = border.alpha(0.55);
            kit.c.border_base = border;
            kit.c.border_strong = self.seed.fg;
            kit.c.text_muted = self.seed.fg.alpha(0.90);
            kit.c.text_faint = self.seed.fg.alpha(0.75);
            kit.forced = Some(kit.c.border_focus);
        } else if let Some(border) = self.rune_theme.try_color("border") {
            kit.c.border_base = border;
        }

        kit
    }
}

fn apply_status_color(theme: &Theme, token: &str, bg: Color, slot: &mut rune_kit::StateColors) {
    if let Some(fg) = theme.try_color(token) {
        let [lf, af, bf, _] = fg.to_oklab();
        let [lb, ab, bb, _] = bg.to_oklab();
        slot.fg = fg;
        slot.icon = fg;
        slot.bg = Color::from_oklab([
            lb + (lf - lb) * 0.14,
            ab + (af - ab) * 0.14,
            bb + (bf - bb) * 0.14,
            1.0,
        ]);
        // 82% toward the status foreground keeps status borders at
        // >= 3:1 against both `bg` and their own `bg` surface.
        slot.border = Color::from_oklab([
            lb + (lf - lb) * 0.82,
            ab + (af - ab) * 0.82,
            bb + (bf - bb) * 0.82,
            1.0,
        ]);
    }
}

/// Load and validate a custom theme JSON document via [`rune::Theme::from_json`].
///
/// The JSON must include a `"dark"` or `"light"` section (matching `dark`) with required
/// `"bg"`, `"text"`, and `"accent"` tokens. Missing optional tokens fall back to OKLab
/// perceptual derivation via [`Kit::from_palette_focus`].
///
/// # Errors
/// Returns [`ThemeLoadError`] if the JSON is malformed, lacks the requested appearance
/// section, or omits any required semantic token.
pub fn load_theme_json(src: &str, dark: bool) -> Result<DesktopTheme, ThemeLoadError> {
    if src.len() > MAX_THEME_JSON_BYTES {
        return Err(ThemeLoadError::Oversized {
            actual: src.len(),
            max: MAX_THEME_JSON_BYTES,
        });
    }
    let value: serde_json::Value =
        serde_json::from_str(src).map_err(|e| ThemeLoadError::InvalidTheme(e.to_string()))?;
    validate_theme_value(&value)?;

    let rune_theme = Theme::from_value(&value, dark).map_err(ThemeLoadError::InvalidTheme)?;
    let bg = rune_theme
        .try_color("bg")
        .ok_or(ThemeLoadError::MissingToken("bg"))?;
    let fg = rune_theme
        .try_color("text")
        .ok_or(ThemeLoadError::MissingToken("text"))?;
    let accent = rune_theme
        .try_color("accent")
        .ok_or(ThemeLoadError::MissingToken("accent"))?;

    let lum_a = bg.luminance();
    let lum_b = fg.luminance();
    let contrast = (lum_a.max(lum_b) + 0.05) / (lum_a.min(lum_b) + 0.05);
    let high_contrast = contrast >= 18.0;

    Ok(DesktopTheme {
        name: rune_theme.name.clone(),
        dark,
        high_contrast,
        rune_theme,
        seed: PaletteSeed { bg, fg, accent },
    })
}

fn is_valid_ascii_hex_color(s: &str) -> bool {
    let Some(hex_digits) = s.strip_prefix('#') else {
        return false;
    };
    matches!(hex_digits.len(), 3 | 6 | 8) && hex_digits.bytes().all(|b| b.is_ascii_hexdigit())
}

fn validate_theme_value(value: &serde_json::Value) -> Result<(), ThemeLoadError> {
    let root = value
        .as_object()
        .ok_or_else(|| ThemeLoadError::InvalidTheme("root must be a JSON object".to_owned()))?;
    if root.len() > MAX_THEME_OBJECT_ENTRIES {
        return Err(ThemeLoadError::InvalidTheme(
            "root object exceeds maximum entry limit".to_owned(),
        ));
    }

    for section in ["palette", "light", "dark"] {
        if let Some(sec_val) = root.get(section) {
            let obj = sec_val.as_object().ok_or_else(|| {
                ThemeLoadError::InvalidTheme(format!("{section:?} must be a JSON object"))
            })?;
            if obj.len() > MAX_THEME_OBJECT_ENTRIES {
                return Err(ThemeLoadError::InvalidTheme(format!(
                    "{section:?} exceeds maximum entry limit"
                )));
            }
            for (k, v) in obj {
                let Some(s) = v.as_str() else {
                    continue;
                };
                if (section == "palette" || s.starts_with('#')) && !is_valid_ascii_hex_color(s) {
                    return Err(ThemeLoadError::InvalidTheme(format!(
                        "invalid hex color for token {k:?}"
                    )));
                }
            }
        }
    }

    if let Some(nums) = root.get("numbers") {
        let obj = nums.as_object().ok_or_else(|| {
            ThemeLoadError::InvalidTheme("\"numbers\" must be a JSON object".to_owned())
        })?;
        if obj.len() > MAX_THEME_OBJECT_ENTRIES {
            return Err(ThemeLoadError::InvalidTheme(
                "\"numbers\" exceeds maximum entry limit".to_owned(),
            ));
        }
        for (k, v) in obj {
            let Some(n) = v.as_f64() else {
                return Err(ThemeLoadError::InvalidTheme(format!(
                    "non-numeric value for token {k:?}"
                )));
            };
            #[allow(clippy::cast_possible_truncation)]
            let n32 = n as f32;
            if !n.is_finite() || !n32.is_finite() {
                return Err(ThemeLoadError::InvalidTheme(format!(
                    "non-finite number for token {k:?}"
                )));
            }
        }
    }

    Ok(())
}

/// Active theme state supporting live preset switching and custom JSON overrides.
#[derive(Clone, Debug)]
pub struct ThemeState {
    preset: Option<ThemePreset>,
    active: DesktopTheme,
}

impl Default for ThemeState {
    fn default() -> Self {
        Self::new(ThemePreset::Dark)
    }
}

impl ThemeState {
    /// Construct a theme manager initialized to `preset`.
    #[must_use]
    pub fn new(preset: ThemePreset) -> Self {
        Self {
            preset: Some(preset),
            active: DesktopTheme::from_preset(preset),
        }
    }

    /// Currently active built-in preset, or `None` when a custom JSON theme is active.
    #[must_use]
    pub const fn preset(&self) -> Option<ThemePreset> {
        self.preset
    }

    /// Active display label for the theme selector.
    #[must_use]
    pub fn active_label(&self) -> &str {
        match self.preset {
            Some(p) => p.label(),
            None => &self.active.name,
        }
    }

    /// Reference to the resolved [`DesktopTheme`].
    #[must_use]
    pub const fn theme(&self) -> &DesktopTheme {
        &self.active
    }

    /// Build a [`Kit`] for the current theme.
    #[must_use]
    pub fn kit(&self) -> Kit {
        self.active.kit()
    }

    /// Switch immediately to a built-in preset.
    pub fn set_preset(&mut self, preset: ThemePreset) {
        self.preset = Some(preset);
        self.active = DesktopTheme::from_preset(preset);
    }

    /// Switch immediately to a validated custom JSON theme.
    ///
    /// # Errors
    /// Returns [`ThemeLoadError`] without modifying the active theme if validation fails.
    pub fn apply_json(&mut self, src: &str, dark: bool) -> Result<(), ThemeLoadError> {
        let loaded = load_theme_json(src, dark)?;
        self.preset = None;
        self.active = loaded;
        Ok(())
    }
}
