//! Shared tactile skins over Rune Kit's native button behavior and accessibility.
use rune::{Color, El, Icon, Shadow, Tx};
use rune_kit::{ButtonVariant, ControlSize, Kit};

/// Keeps Kit's disabled/keyboard/tooltip semantics; adds crisp desktop control edges.
pub(crate) struct Button {
    inner: rune_kit::Button,
    variant: ButtonVariant,
    disabled: bool,
    chip: Option<bool>,
}

impl Button {
    pub(crate) fn new(label: impl Into<String>) -> Self {
        Self {
            inner: rune_kit::Button::new(label).control_size(ControlSize::Large),
            variant: ButtonVariant::Neutral,
            disabled: false,
            chip: None,
        }
    }
    pub(crate) fn variant(mut self, variant: ButtonVariant) -> Self {
        self.variant = variant;
        self.inner = self.inner.variant(variant);
        self
    }
    pub(crate) fn control_size(mut self, _size: ControlSize) -> Self {
        // Even dense actions retain a 28pt target and readable label.
        self.inner = self.inner.control_size(ControlSize::Large);
        self
    }
    pub(crate) fn disabled(mut self, disabled: bool) -> Self {
        self.disabled = disabled;
        self.inner = self.inner.disabled(disabled);
        self
    }
    /// Quiet 24-point selection chip, without action-button elevation.
    pub(crate) fn chip(mut self, selected: bool) -> Self {
        self.chip = Some(selected);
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
        if self.disabled {
            skin.c.text_base = k.c.text_muted;
            return self
                .inner
                .variant(ButtonVariant::Neutral)
                .build(&skin)
                .opacity(1.0)
                .radius(4.0)
                .fill(k.c.surface_disabled)
                .border(1.0, k.c.border_disabled);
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
                .h(24.0)
                .px(8.0)
                .radius(12.0)
                .fill(if selected {
                    k.on(k.c.bg_accent.alpha(0.16), k.c.layer_02)
                } else {
                    k.c.layer_02
                })
                .border(
                    if k.forced.is_some() { 1.0 } else { 0.5 },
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
        let danger = self.variant == ButtonVariant::Danger;
        let edge = if danger {
            k.c.danger.border
        } else if primary {
            k.c.border_focus
        } else {
            k.c.border_base
        };
        let mut e = self
            .inner
            .build(&skin)
            .radius(4.0)
            .px(if subtle { 8.0 } else { 11.0 })
            .border(if k.forced.is_some() { 2.0 } else { 1.0 }, edge);
        if !primary {
            e = e.fill(if subtle {
                k.c.layer_01
            } else {
                k.c.bg_button_neutral
            });
        }
        if !subtle {
            e = e
                // Translucent sheen preserves the darker pressed fill beneath it.
                .gradient(Color::WHITE.alpha(0.025), Color::TRANSPARENT)
                .box_shadow(Shadow {
                    y: 1.0,
                    blur: 2.0,
                    color: Color::BLACK.alpha(if k.dark { 0.30 } else { 0.18 }),
                    ..Shadow::default()
                });
        }
        if !self.disabled {
            e = e
                .hover_border(k.c.border_strong)
                .press_border(k.c.border_focus)
                .press_offset(0.0, 1.0)
                .focus_ring(2.0, 2.0, k.c.border_focus);
            if !primary {
                e = e.hover_fill(k.c.layer_02).press_fill(k.c.layer_03);
            } else {
                e = e.press_fill(k.on(k.c.contrast_pressed, k.c.bg_contrast));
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
                let mut well = k.clone();
                well.c.bg_base = k.c.surface_base;
                self.0
                    .build(&well)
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
