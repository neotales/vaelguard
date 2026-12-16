//! Shared tactile skins over Rune Kit's native button behavior and accessibility.
use rune::{Color, El, Icon, Shadow, Tx, oklch};
use rune_kit::{ButtonVariant, ControlSize, Kit};

/// Inset-well [`Kit`] clone for field controls: `bg_base` becomes the inset
/// input surface so `SelectAppearance::Field` triggers (which fill from
/// `bg_base`) match [`TextInput`] wells instead of the page background.
pub(crate) fn inset_well(k: &Kit) -> Kit {
    let mut well = k.clone();
    well.c.bg_base = k.c.surface_base;
    well
}

/// Keeps Kit's disabled/keyboard/tooltip semantics; adds crisp desktop control edges.
pub(crate) struct Button {
    inner: rune_kit::Button,
    variant: ButtonVariant,
    disabled: bool,
    chip: Option<bool>,
    size: ControlSize,
}

impl Button {
    pub(crate) fn new(label: impl Into<String>) -> Self {
        Self {
            inner: rune_kit::Button::new(label).control_size(ControlSize::Large),
            variant: ButtonVariant::Neutral,
            disabled: false,
            chip: None,
            size: ControlSize::Large,
        }
    }
    pub(crate) fn variant(mut self, variant: ButtonVariant) -> Self {
        self.variant = variant;
        self.inner = self.inner.variant(variant);
        self
    }
    pub(crate) fn control_size(mut self, size: ControlSize) -> Self {
        // WCAG 2.2 SC 2.5.8 floor: Mini and Small dense actions keep a
        // 24pt (Regular) hit target instead of dropping to 16/20pt, while
        // Regular (24), Large (28), and ExtraLarge (36) stay distinct.
        let effective = match size {
            ControlSize::Mini | ControlSize::Small => ControlSize::Regular,
            other => other,
        };
        self.size = effective;
        self.inner = self.inner.control_size(effective);
        self
    }
    pub(crate) fn disabled(mut self, disabled: bool) -> Self {
        self.disabled = disabled;
        self.inner = self.inner.disabled(disabled);
        self
    }
    /// Quiet 28-point selection chip, without action-button elevation.
    pub(crate) fn chip(mut self, selected: bool) -> Self {
        self.chip = Some(selected);
        self.size = ControlSize::Regular;
        self.inner = self.inner.control_size(ControlSize::Regular);
        self
    }
    pub(crate) fn icon(mut self, icon: &'static Icon) -> Self {
        self.inner = self.inner.icon(icon);
        self
    }
    pub(crate) fn shortcut(mut self, shortcut: impl Into<String>) -> Self {
        self.inner = self.inner.shortcut(shortcut);
        self
    }
    pub(crate) fn on_press<S: 'static>(mut self, f: impl Fn(&mut S) + 'static) -> Self {
        self.inner = self.inner.on_press(f);
        self
    }
    pub(crate) fn on_press_tx<S: 'static>(mut self, f: impl Fn(&mut S, &mut Tx) + 'static) -> Self {
        self.inner = self.inner.on_press_tx(f);
        self
    }
    pub(crate) fn build(self, k: &Kit) -> El {
        let mut skin = k.clone();
        skin.elevation.button_neutral.clear();
        skin.elevation.button_contrast.clear();
        // Size metrics follow rune-kit's control sizes, floored at Regular
        // (24pt) so no button drops below the WCAG 2.2 SC 2.5.8 minimum.
        let (height, pad_x) = match self.size {
            ControlSize::Mini | ControlSize::Small | ControlSize::Regular => (24.0, 12.0),
            ControlSize::Large => (28.0, 14.0),
            ControlSize::ExtraLarge => (36.0, 18.0),
            _ => (28.0, 14.0),
        };
        let edge_width = if k.forced.is_some() { 2.0 } else { 1.0 };
        if self.disabled {
            skin.c.text_base = k.c.text_muted;
            return self
                .inner
                .variant(ButtonVariant::Neutral)
                .build(&skin)
                .opacity(1.0)
                .h(height)
                .px(pad_x)
                .radius(4.0)
                .fill(k.c.surface_disabled)
                .border(edge_width, k.c.border_disabled);
        }
        if let Some(selected) = self.chip {
            skin.c.text_base = if selected {
                k.c.text_accent
            } else {
                k.c.text_muted
            };
            return self
                .inner
                .variant(ButtonVariant::Ghost)
                .build(&skin)
                .h(28.0)
                .px(8.0)
                .radius(12.0)
                .fill(if selected {
                    k.on(k.c.bg_accent.alpha(0.16), k.c.layer_02)
                } else {
                    k.c.layer_02
                })
                .border(
                    edge_width,
                    if selected {
                        k.c.border_focus
                    } else {
                        k.c.border_muted
                    },
                )
                .checked(selected)
                .hover_fill(k.c.layer_03)
                .press_fill(k.c.bg_deep)
                .focus_ring(2.0, 1.0, k.c.border_focus);
        }
        let primary = matches!(
            self.variant,
            ButtonVariant::Contrast | ButtonVariant::Submit
        );
        let subtle = matches!(
            self.variant,
            ButtonVariant::Ghost | ButtonVariant::GhostMuted | ButtonVariant::GhostFaint
        );
        let outline = self.variant == ButtonVariant::Outline;
        let danger = self.variant == ButtonVariant::Danger;
        let edge = if danger {
            k.c.danger.border
        } else if primary {
            k.c.border_focus
        } else {
            k.c.border_base
        };
        // Rest/hover/pressed must all read differently, with press darker
        // (lower) than hover and rest. Dark neutral: rest 0.245 (the
        // `bg_button_neutral` control token), hover 0.275, pressed 0.17.
        // High Contrast neutral: rest 0.14, hover 0.22, pressed 0.05.
        // Light: rest white, hover `layer_02`, pressed `layer_03`.
        // Disabled uses the distinct `surface_disabled` token (see theme).
        let stone = |l: f32| oklch(l, if k.forced.is_some() { 0.0 } else { 0.008 }, 62.0);
        let (neutral_hover, neutral_pressed) = if k.forced.is_some() {
            (stone(0.22), stone(0.05))
        } else if k.dark {
            (stone(0.275), stone(0.17))
        } else {
            (k.c.layer_02, k.c.layer_03)
        };
        let (surface_hover, surface_pressed) = if k.forced.is_some() {
            (stone(0.22), stone(0.05))
        } else if k.dark {
            (
                k.on(k.c.hover, k.c.layer_01),
                k.on(k.c.pressed, k.c.layer_01),
            )
        } else {
            (k.c.layer_02, k.c.layer_03)
        };
        let (rest_fill, hover_fill, press_fill) = match self.variant {
            ButtonVariant::Contrast | ButtonVariant::Submit => (
                None,
                None,
                Some(k.on(k.c.contrast_pressed, k.c.bg_contrast)),
            ),
            ButtonVariant::Danger => (
                Some(k.c.danger.bg),
                Some(k.on(k.c.hover, k.c.danger.bg)),
                Some(k.on(k.c.pressed, k.c.danger.bg)),
            ),
            ButtonVariant::Warning => (
                Some(k.c.warning.bg),
                Some(k.on(k.c.hover, k.c.warning.bg)),
                Some(k.on(k.c.pressed, k.c.warning.bg)),
            ),
            // Ghost variants are borderless and transparent at rest; only
            // hover/press gain a surface fill. Outline shares that flat
            // rest but keeps its edge, cleanly separating it from the
            // solid-filled Neutral button.
            ButtonVariant::Ghost
            | ButtonVariant::GhostMuted
            | ButtonVariant::GhostFaint
            | ButtonVariant::Outline => (
                Some(Color::TRANSPARENT),
                Some(surface_hover),
                Some(surface_pressed),
            ),
            ButtonVariant::Loading => (
                Some(k.c.layer_02),
                Some(neutral_hover),
                Some(neutral_pressed),
            ),
            ButtonVariant::Neutral => (
                Some(k.c.bg_button_neutral),
                Some(neutral_hover),
                Some(neutral_pressed),
            ),
        };
        let mut e = self
            .inner
            .build(&skin)
            .radius(4.0)
            .h(height)
            .px(if subtle {
                (pad_x - 4.0).max(8.0)
            } else {
                pad_x
            })
            .border(if subtle { 0.0 } else { edge_width }, edge);
        if let Some(fill) = rest_fill {
            e = e.fill(fill);
        }
        if !subtle && !outline {
            // Solid fill plus a 1px drop shadow: tactile elevation without decoration.
            e = e.box_shadow(Shadow {
                y: 1.0,
                blur: 2.0,
                color: Color::BLACK.alpha(if k.dark { 0.30 } else { 0.18 }),
                ..Shadow::default()
            });
        }
        if !self.disabled {
            e = e
                .press_offset(0.0, 1.0)
                .focus_ring(2.0, 2.0, k.c.border_focus);
            if !subtle {
                e = e
                    .hover_border(k.c.border_strong)
                    .press_border(k.c.border_focus);
            }
            if let Some(hover) = hover_fill {
                e = e.hover_fill(hover);
            }
            if let Some(press) = press_fill {
                e = e.press_fill(press);
            }
        }
        e
    }
}

/// Selection is a rail, not another nested card. Widths are top/right/bottom/left.
pub(crate) fn selection_row(e: El, k: &Kit, selected: bool) -> El {
    e.min_h(32.0)
        .radius(0.0)
        .fill(if selected {
            k.c.layer_03
        } else {
            Color::TRANSPARENT
        })
        .border_sides(
            [0.0, 0.0, 0.0, 3.0],
            if selected {
                k.c.border_focus
            } else {
                Color::TRANSPARENT
            },
        )
        .hover(k.c.hover)
        .press(k.c.pressed)
        .focus_ring(2.0, -2.0, k.c.border_focus)
}

macro_rules! inset_field {
    ($name:ident) => {
        pub(crate) struct $name(rune_kit::$name);
        impl $name {
            pub(crate) fn new(edit: &rune::TextEdit) -> Self {
                Self(rune_kit::$name::new(edit))
            }
            pub(crate) fn label(mut self, label: impl Into<String>) -> Self {
                self.0 = self.0.label(label);
                self
            }
            pub(crate) fn placeholder(mut self, hint: impl Into<String>) -> Self {
                self.0 = self.0.placeholder(hint);
                self
            }
            pub(crate) fn width(mut self, width: Option<f32>) -> Self {
                self.0 = self.0.width(width);
                self
            }
            pub(crate) fn secure(mut self) -> Self {
                self.0 = self.0.secure();
                self
            }
            pub(crate) fn on_edit<S: 'static>(
                mut self,
                f: impl for<'a> Fn(&'a mut S) -> &'a mut rune::TextEdit + 'static,
            ) -> Self {
                self.0 = self.0.on_edit(f);
                self
            }
            pub(crate) fn build(self, k: &Kit) -> El {
                let well = inset_well(k);
                self.0
                    .build(&well)
                    .min_h(32.0)
                    .border(if k.forced.is_some() { 2.0 } else { 1.0 }, k.c.border_base)
                    .focus_within_ring(2.0, 1.0, k.c.border_focus)
            }
        }
    };
}
inset_field!(TextInput);
inset_field!(TextArea);

impl TextInput {
    pub(crate) fn disabled(mut self, disabled: bool) -> Self {
        self.0 = self.0.disabled(disabled);
        self
    }
    pub(crate) fn invalid(mut self, invalid: bool) -> Self {
        self.0 = self.0.invalid(invalid);
        self
    }
    pub(crate) fn leading_icon(mut self, icon: &'static Icon) -> Self {
        self.0 = self.0.leading_icon(icon);
        self
    }
    pub(crate) fn on_change<S: 'static>(mut self, f: impl Fn(&mut S, &mut Tx) + 'static) -> Self {
        self.0 = self.0.on_change(f);
        self
    }
}
impl TextArea {
    pub(crate) fn rows(mut self, rows: usize) -> Self {
        self.0 = self.0.rows(rows);
        self
    }
}
