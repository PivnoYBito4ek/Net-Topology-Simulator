//! Дизайн-система NTS New GUI (на базе методики unslop by Damir Sokolovsky, CC BY 4.0):
//! 3 нейтральные шкалы (Graphite / Warm / Ink) в тёмной и светлой темах,
//! встроенные шрифты IBM Plex Sans (Regular/Medium) + JetBrains Mono для идентичного
//! рендеринга на Windows и Linux.

use egui::{
    Color32, Context, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Frame, Margin,
    Shadow, Stroke, TextStyle, Visuals,
};
use std::sync::{Mutex, OnceLock};

#[derive(Clone, Copy)]
pub struct Palette {
    pub bg: Color32,
    pub deep: Color32,
    pub panel: Color32,
    pub panel2: Color32,
    pub panel3: Color32,
    pub border: Color32,
    pub hair_strong: Color32,
    pub text: Color32,
    pub sec: Color32,
    pub muted: Color32,
    pub accent: Color32,
    pub accent_ink: Color32,
    pub accent_fg: Color32,
    pub accent_dim: Color32,
    pub cta_bg: Color32,
    pub cta_fg: Color32,
    pub blue: Color32,
    pub ok: Color32,
    pub warn: Color32,
    pub err: Color32,
    pub canvas: Color32,
    pub dot: Color32,
    pub grid: Color32,
    pub grid_major: Color32,
    pub preset: u8,
    pub light: bool,
}

impl Palette {
    pub const fn graphite_dark(accent: Color32, accent_ink: Color32, accent_fg: Color32) -> Self {
        Self {
            bg: Color32::from_rgb(15, 15, 16),          // #0f0f10
            deep: Color32::from_rgb(15, 15, 16),        // #0f0f10
            panel: Color32::from_rgb(25, 25, 27),       // #19191b (card)
            panel2: Color32::from_rgb(35, 35, 37),      // #232325 (raised)
            panel3: Color32::from_rgb(42, 42, 45),      // #2a2a2d (hover)
            border: Color32::from_rgb(38, 38, 42),      // ~8% hairline on #19191b
            hair_strong: Color32::from_rgb(56, 56, 62), // ~14% hairline on #19191b
            text: Color32::from_rgb(237, 237, 237),     // #ededed
            sec: Color32::from_rgb(161, 161, 166),      // #a1a1a6
            muted: Color32::from_rgb(133, 133, 139),    // #85858b
            accent,
            accent_ink,
            accent_fg,
            accent_dim: dim(accent),
            cta_bg: Color32::from_rgb(237, 237, 237),
            cta_fg: Color32::from_rgb(20, 20, 21),
            blue: Color32::from_rgb(96, 165, 250),
            ok: Color32::from_rgb(76, 195, 138),        // #4cc38a
            warn: Color32::from_rgb(224, 159, 62),      // #e09f3e
            err: Color32::from_rgb(229, 72, 77),        // #e5484d
            canvas: Color32::from_rgb(20, 20, 21),      // #141415
            dot: Color32::from_rgb(44, 44, 48),
            grid: Color32::from_rgb(28, 28, 31),
            grid_major: Color32::from_rgb(38, 38, 42),
            preset: 0,
            light: false,
        }
    }

    pub const fn graphite_light(accent: Color32, accent_ink: Color32, accent_fg: Color32) -> Self {
        Self {
            bg: Color32::from_rgb(244, 244, 245),
            deep: Color32::from_rgb(244, 244, 245),     // #f4f4f5
            panel: Color32::from_rgb(255, 255, 255),    // #ffffff
            panel2: Color32::from_rgb(244, 244, 245),   // #f4f4f5
            panel3: Color32::from_rgb(234, 234, 236),   // #eaeaec
            border: Color32::from_rgb(224, 224, 227),
            hair_strong: Color32::from_rgb(206, 206, 211),
            text: Color32::from_rgb(23, 23, 23),        // #171717
            sec: Color32::from_rgb(82, 82, 82),         // #525252
            muted: Color32::from_rgb(115, 115, 115),    // #737373
            accent,
            accent_ink,
            accent_fg,
            accent_dim: dim(accent),
            cta_bg: Color32::from_rgb(23, 23, 23),
            cta_fg: Color32::from_rgb(255, 255, 255),
            blue: Color32::from_rgb(37, 99, 235),
            ok: Color32::from_rgb(22, 163, 74),         // #16a34a
            warn: Color32::from_rgb(180, 83, 9),
            err: Color32::from_rgb(220, 38, 38),        // #dc2626
            canvas: Color32::from_rgb(250, 250, 250),   // #fafafa
            dot: Color32::from_rgb(212, 212, 216),
            grid: Color32::from_rgb(232, 232, 235),
            grid_major: Color32::from_rgb(218, 218, 222),
            preset: 0,
            light: true,
        }
    }

    pub const fn warm_dark(accent: Color32, accent_ink: Color32, accent_fg: Color32) -> Self {
        Self {
            bg: Color32::from_rgb(18, 17, 15),          // #12110f
            deep: Color32::from_rgb(18, 17, 15),
            panel: Color32::from_rgb(28, 26, 24),       // #1c1a18
            panel2: Color32::from_rgb(38, 36, 33),      // #262421
            panel3: Color32::from_rgb(47, 44, 40),      // #2f2c28
            border: Color32::from_rgb(48, 45, 41),
            hair_strong: Color32::from_rgb(64, 60, 54),
            text: Color32::from_rgb(239, 233, 222),     // #efe9de
            sec: Color32::from_rgb(170, 163, 152),      // #aaa398
            muted: Color32::from_rgb(138, 132, 122),    // #8a847a
            accent,
            accent_ink,
            accent_fg,
            accent_dim: dim(accent),
            cta_bg: Color32::from_rgb(239, 233, 222),
            cta_fg: Color32::from_rgb(22, 21, 19),
            blue: Color32::from_rgb(96, 165, 250),
            ok: Color32::from_rgb(76, 195, 138),
            warn: Color32::from_rgb(229, 144, 86),
            err: Color32::from_rgb(229, 72, 77),
            canvas: Color32::from_rgb(22, 21, 19),      // #161513
            dot: Color32::from_rgb(47, 44, 40),
            grid: Color32::from_rgb(32, 30, 27),
            grid_major: Color32::from_rgb(42, 39, 35),
            preset: 1,
            light: false,
        }
    }

    pub const fn warm_light(accent: Color32, accent_ink: Color32, accent_fg: Color32) -> Self {
        Self {
            bg: Color32::from_rgb(239, 233, 223),
            deep: Color32::from_rgb(239, 233, 223),     // #efe9df
            panel: Color32::from_rgb(253, 251, 247),    // #fdfbf7
            panel2: Color32::from_rgb(239, 233, 223),   // #efe9df
            panel3: Color32::from_rgb(229, 223, 212),
            border: Color32::from_rgb(221, 214, 202),
            hair_strong: Color32::from_rgb(200, 192, 179),
            text: Color32::from_rgb(31, 27, 22),        // #1f1b16
            sec: Color32::from_rgb(94, 85, 74),         // #5e554a
            muted: Color32::from_rgb(123, 114, 102),    // #7b7266
            accent,
            accent_ink,
            accent_fg,
            accent_dim: dim(accent),
            cta_bg: Color32::from_rgb(31, 27, 22),
            cta_fg: Color32::from_rgb(253, 251, 247),
            blue: Color32::from_rgb(37, 99, 235),
            ok: Color32::from_rgb(21, 128, 61),
            warn: Color32::from_rgb(180, 83, 9),
            err: Color32::from_rgb(220, 38, 38),
            canvas: Color32::from_rgb(247, 244, 238),   // #f7f4ee
            dot: Color32::from_rgb(210, 203, 191),
            grid: Color32::from_rgb(232, 226, 216),
            grid_major: Color32::from_rgb(216, 209, 198),
            preset: 1,
            light: true,
        }
    }

    pub const fn ink_dark(accent: Color32, accent_ink: Color32, accent_fg: Color32) -> Self {
        Self {
            bg: Color32::from_rgb(7, 8, 13),            // #07080d
            deep: Color32::from_rgb(7, 8, 13),
            panel: Color32::from_rgb(17, 20, 28),       // #11141c
            panel2: Color32::from_rgb(26, 30, 40),      // #1a1e28
            panel3: Color32::from_rgb(34, 39, 52),      // #222734
            border: Color32::from_rgb(36, 42, 56),
            hair_strong: Color32::from_rgb(52, 60, 78),
            text: Color32::from_rgb(238, 240, 245),     // #eef0f5
            sec: Color32::from_rgb(163, 169, 184),      // #a3a9b8
            muted: Color32::from_rgb(122, 130, 150),    // #7a8296
            accent,
            accent_ink,
            accent_fg,
            accent_dim: dim(accent),
            cta_bg: Color32::from_rgb(238, 240, 245),
            cta_fg: Color32::from_rgb(11, 13, 20),
            blue: Color32::from_rgb(96, 165, 250),
            ok: Color32::from_rgb(76, 195, 138),
            warn: Color32::from_rgb(224, 164, 66),
            err: Color32::from_rgb(229, 72, 77),
            canvas: Color32::from_rgb(11, 13, 20),      // #0b0d14
            dot: Color32::from_rgb(34, 39, 52),
            grid: Color32::from_rgb(20, 24, 34),
            grid_major: Color32::from_rgb(30, 36, 50),
            preset: 2,
            light: false,
        }
    }

    pub const fn ink_light(accent: Color32, accent_ink: Color32, accent_fg: Color32) -> Self {
        Self {
            bg: Color32::from_rgb(236, 239, 244),
            deep: Color32::from_rgb(236, 239, 244),     // #eceff4
            panel: Color32::from_rgb(255, 255, 255),
            panel2: Color32::from_rgb(236, 239, 244),
            panel3: Color32::from_rgb(226, 230, 238),
            border: Color32::from_rgb(214, 219, 228),
            hair_strong: Color32::from_rgb(193, 200, 212),
            text: Color32::from_rgb(17, 24, 39),        // #111827
            sec: Color32::from_rgb(75, 85, 101),        // #4b5565
            muted: Color32::from_rgb(107, 116, 135),    // #6b7487
            accent,
            accent_ink,
            accent_fg,
            accent_dim: dim(accent),
            cta_bg: Color32::from_rgb(17, 24, 39),
            cta_fg: Color32::from_rgb(255, 255, 255),
            blue: Color32::from_rgb(37, 99, 235),
            ok: Color32::from_rgb(22, 163, 74),
            warn: Color32::from_rgb(180, 83, 9),
            err: Color32::from_rgb(220, 38, 38),
            canvas: Color32::from_rgb(245, 247, 250),   // #f5f7fa
            dot: Color32::from_rgb(203, 210, 221),
            grid: Color32::from_rgb(227, 232, 240),
            grid_major: Color32::from_rgb(211, 218, 228),
            preset: 2,
            light: true,
        }
    }

    pub const fn contrast(accent: Color32) -> Self {
        Self {
            bg: Color32::BLACK,
            deep: Color32::BLACK,
            panel: Color32::from_rgb(12, 12, 13),
            panel2: Color32::from_rgb(22, 22, 24),
            panel3: Color32::from_rgb(34, 34, 38),
            border: Color32::from_rgb(92, 92, 96),
            hair_strong: Color32::from_rgb(140, 140, 146),
            text: Color32::WHITE,
            sec: Color32::from_rgb(210, 210, 214),
            muted: Color32::from_rgb(176, 176, 182),
            accent,
            accent_ink: accent,
            accent_fg: Color32::BLACK,
            accent_dim: dim(accent),
            cta_bg: Color32::WHITE,
            cta_fg: Color32::BLACK,
            blue: Color32::from_rgb(110, 196, 255),
            ok: Color32::from_rgb(110, 236, 150),
            warn: Color32::from_rgb(255, 214, 96),
            err: Color32::from_rgb(255, 108, 108),
            canvas: Color32::BLACK,
            dot: Color32::from_rgb(56, 56, 60),
            grid: Color32::from_rgb(35, 35, 38),
            grid_major: Color32::from_rgb(58, 58, 62),
            preset: 0,
            light: false,
        }
    }
}

const fn dim(c: Color32) -> Color32 {
    Color32::from_rgb(
        (c.r() as u32 * 56 / 100) as u8,
        (c.g() as u32 * 56 / 100) as u8,
        (c.b() as u32 * 56 / 100) as u8,
    )
}

fn resolve_accent(preset: u8, accent: u8, light: bool) -> (Color32, Color32, Color32) {
    let eff = if accent == 0 {
        match preset {
            1 => 2, // Warm -> Ember
            2 => 3, // Ink -> Teal
            _ => 1, // Graphite -> Cobalt
        }
    } else {
        accent
    };
    match (eff, light) {
        // 1: Cobalt
        (1, false) => (
            Color32::from_rgb(59, 130, 246),
            Color32::from_rgb(96, 165, 250),
            Color32::WHITE,
        ),
        (1, true) => (
            Color32::from_rgb(37, 99, 235),
            Color32::from_rgb(29, 78, 216),
            Color32::WHITE,
        ),
        // 2: Ember / Amber
        (2, false) => (
            Color32::from_rgb(217, 119, 54),
            Color32::from_rgb(229, 144, 86),
            Color32::from_rgb(18, 17, 15),
        ),
        (2, true) => (
            Color32::from_rgb(184, 92, 34),
            Color32::from_rgb(156, 74, 23),
            Color32::WHITE,
        ),
        // 3: Teal
        (3, false) => (
            Color32::from_rgb(13, 148, 136),
            Color32::from_rgb(45, 212, 191),
            Color32::WHITE,
        ),
        (3, true) => (
            Color32::from_rgb(15, 118, 110),
            Color32::from_rgb(15, 118, 110),
            Color32::WHITE,
        ),
        // 4: Emerald
        (4, false) => (
            Color32::from_rgb(46, 160, 108),
            Color32::from_rgb(76, 195, 138),
            Color32::from_rgb(15, 15, 16),
        ),
        (4, true) => (
            Color32::from_rgb(22, 163, 74),
            Color32::from_rgb(21, 128, 61),
            Color32::WHITE,
        ),
        // 5: Red
        (_, false) => (
            Color32::from_rgb(214, 72, 77),
            Color32::from_rgb(235, 102, 107),
            Color32::WHITE,
        ),
        (_, true) => (
            Color32::from_rgb(200, 44, 48),
            Color32::from_rgb(185, 28, 28),
            Color32::WHITE,
        ),
    }
}

pub fn palette_full(theme: u8, preset: u8, accent: u8) -> Palette {
    let light = theme == 1;
    let (acc, ink, fg) = resolve_accent(preset, accent, light);
    if theme == 2 {
        return Palette::contrast(acc);
    }
    match (preset, light) {
        (1, false) => Palette::warm_dark(acc, ink, fg),
        (1, true) => Palette::warm_light(acc, ink, fg),
        (2, false) => Palette::ink_dark(acc, ink, fg),
        (2, true) => Palette::ink_light(acc, ink, fg),
        (_, true) => Palette::graphite_light(acc, ink, fg),
        _ => Palette::graphite_dark(acc, ink, fg),
    }
}

/// Обратная совместимость для вызовов без preset.
pub fn palette(theme: u8, accent: u8) -> Palette {
    palette_full(theme, 0, accent)
}

static PALETTE: OnceLock<Mutex<Palette>> = OnceLock::new();

fn store() -> &'static Mutex<Palette> {
    PALETTE.get_or_init(|| Mutex::new(palette_full(0, 0, 0)))
}

pub fn set_palette(p: Palette) {
    if let Ok(mut g) = store().lock() {
        *g = p;
    }
}

macro_rules! getters {
    ($($name:ident => $field:ident : $ty:ty),* $(,)?) => {
        $(
            pub fn $name() -> $ty {
                store().lock().map(|p| p.$field).unwrap_or_else(|_| palette_full(0, 0, 0).$field)
            }
        )*
    };
}

getters!(
    bg => bg : Color32,
    deep => deep : Color32,
    panel => panel : Color32,
    panel2 => panel2 : Color32,
    panel3 => panel3 : Color32,
    border => border : Color32,
    hair_strong => hair_strong : Color32,
    text => text : Color32,
    sec => sec : Color32,
    muted => muted : Color32,
    accent => accent : Color32,
    accent_ink => accent_ink : Color32,
    accent_fg => accent_fg : Color32,
    accent_dim => accent_dim : Color32,
    cta_bg => cta_bg : Color32,
    cta_fg => cta_fg : Color32,
    blue => blue : Color32,
    ok => ok : Color32,
    warn => warn : Color32,
    err => err : Color32,
    canvas => canvas : Color32,
    dot => dot : Color32,
    grid => grid : Color32,
    grid_major => grid_major : Color32,
    current_preset => preset : u8,
    is_light => light : bool,
);

pub fn font_medium(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name("medium".into()))
}

static GLASS: OnceLock<Mutex<Option<u8>>> = OnceLock::new();

fn glass_slot() -> &'static Mutex<Option<u8>> {
    GLASS.get_or_init(|| Mutex::new(None))
}

pub fn set_glass(alpha: Option<u8>) {
    if let Ok(mut g) = glass_slot().lock() {
        *g = alpha;
    }
}

pub fn glass_alpha() -> Option<u8> {
    glass_slot().lock().ok().and_then(|g| *g)
}

fn alpha(c: Color32, a: u8) -> Color32 {
    Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), a)
}

pub fn surface() -> Color32 {
    match glass_alpha() {
        Some(a) => alpha(panel(), a),
        None => panel(),
    }
}

pub fn surface2() -> Color32 {
    match glass_alpha() {
        Some(a) => alpha(panel2(), a),
        None => panel2(),
    }
}

/// Единый стиль плавающего острова поверх холста (unslop: radius 14–16, hairline, мягкая нейтральная тень).
pub fn floating_frame(radius: u8, pad_x: i8, pad_y: i8) -> Frame {
    let shadow = if is_light() {
        Shadow {
            offset: [0, 6],
            blur: 20,
            spread: 0,
            color: Color32::from_black_alpha(18),
        }
    } else {
        Shadow {
            offset: [0, 10],
            blur: 28,
            spread: 0,
            color: Color32::from_black_alpha(115),
        }
    };
    Frame::new()
        .fill(surface())
        .corner_radius(CornerRadius::same(radius))
        .stroke(Stroke::new(1.0, hair_strong()))
        .inner_margin(Margin::symmetric(pad_x, pad_y))
        .shadow(shadow)
}

/// Вложенная карточка внутри панели (nested radius: 10px, тихая граница).
pub fn recessed_frame() -> Frame {
    Frame::new()
        .fill(deep())
        .corner_radius(CornerRadius::same(10))
        .stroke(Stroke::new(1.0, border()))
        .inner_margin(Margin::symmetric(10, 8))
}

pub fn install_full(
    ctx: &Context,
    theme: u8,
    preset: u8,
    accent: u8,
    scale: f32,
    density: f32,
) {
    install_fonts(ctx);
    ctx.options_mut(|o| {
        o.theme_preference = if theme == 1 {
            egui::ThemePreference::Light
        } else {
            egui::ThemePreference::Dark
        };
    });
    let p = palette_full(theme, preset, accent);
    set_palette(p);

    let mut style = (*ctx.style()).clone();
    style.visuals = visuals(p, theme == 1);
    style.spacing.item_spacing = egui::vec2(8.0 * density, 8.0 * density);
    style.spacing.button_padding = egui::vec2(10.0 * density, 6.0 * density);
    style.spacing.window_margin = Margin::same(16);
    style.spacing.menu_margin = Margin::same(6);
    style.spacing.scroll = egui::style::ScrollStyle::thin();
    let s = scale.clamp(0.8, 1.5);
    style.text_styles = [
        (TextStyle::Heading, font_medium(16.0 * s)),
        (TextStyle::Body, FontId::proportional(13.5 * s)),
        (TextStyle::Monospace, FontId::monospace(12.0 * s)),
        (TextStyle::Button, font_medium(13.0 * s)),
        (TextStyle::Small, FontId::proportional(11.5 * s)),
    ]
    .into();
    ctx.set_style(style);
}

pub fn install(ctx: &Context, theme: u8, accent: u8, scale: f32, density: f32) {
    install_full(ctx, theme, 0, accent, scale, density);
}

pub fn apply(ctx: &Context, theme: u8, accent: u8, scale: f32, density: f32) {
    install_full(ctx, theme, current_preset(), accent, scale, density);
}

pub fn apply_full(ctx: &Context, theme: u8, preset: u8, accent: u8, scale: f32, density: f32) {
    install_full(ctx, theme, preset, accent, scale, density);
}

pub fn refresh_glass(ctx: &Context) {
    let p = match store().lock() {
        Ok(g) => *g,
        Err(_) => return,
    };
    let fill = match glass_alpha() {
        Some(a) => alpha(p.panel, a),
        None => p.panel,
    };
    let faint = match glass_alpha() {
        Some(a) => alpha(p.panel2, a),
        None => p.panel2,
    };
    let mut style = (*ctx.style()).clone();
    style.visuals.panel_fill = fill;
    style.visuals.window_fill = fill;
    style.visuals.faint_bg_color = faint;
    ctx.set_style(style);
}

fn install_fonts(ctx: &Context) {
    use std::sync::atomic::{AtomicBool, Ordering};
    static FONTS_READY: AtomicBool = AtomicBool::new(false);
    if FONTS_READY.load(Ordering::Relaxed) {
        return;
    }
    FONTS_READY.store(true, Ordering::Relaxed);
    let mut fonts = FontDefinitions::default();

    // Встроенные OFL-шрифты IBM Plex Sans (Regular / Medium) и JetBrains Mono:
    // одинаковый, чёткий рендеринг кириллицы и табличных цифр на Windows и Linux.
    fonts.font_data.insert(
        "nts_ui".to_string(),
        std::sync::Arc::new(FontData::from_static(include_bytes!(
            "../../assets/fonts/IBMPlexSans-Regular.ttf"
        ))),
    );
    fonts.font_data.insert(
        "nts_ui_medium".to_string(),
        std::sync::Arc::new(FontData::from_static(include_bytes!(
            "../../assets/fonts/IBMPlexSans-Medium.ttf"
        ))),
    );
    fonts.font_data.insert(
        "nts_mono".to_string(),
        std::sync::Arc::new(FontData::from_static(include_bytes!(
            "../../assets/fonts/JetBrainsMono-Regular.ttf"
        ))),
    );

    if let Some(list) = fonts.families.get_mut(&FontFamily::Proportional) {
        list.insert(0, "nts_ui".to_string());
    }
    if let Some(list) = fonts.families.get_mut(&FontFamily::Monospace) {
        list.insert(0, "nts_mono".to_string());
    }
    fonts.families.insert(
        FontFamily::Name("medium".into()),
        vec![
            "nts_ui_medium".to_string(),
            "nts_ui".to_string(),
            "Ubuntu-Light".to_string(),
        ],
    );
    ctx.set_fonts(fonts);
}

fn visuals(p: Palette, light: bool) -> Visuals {
    let mut v = if light { Visuals::light() } else { Visuals::dark() };
    let fill = match glass_alpha() {
        Some(a) => alpha(p.panel, a),
        None => p.panel,
    };
    v.panel_fill = fill;
    v.window_fill = fill;
    v.extreme_bg_color = p.deep;
    v.faint_bg_color = p.deep;
    v.override_text_color = None;
    v.window_stroke = Stroke::new(1.0, p.hair_strong);
    v.window_shadow = if light {
        Shadow {
            offset: [0, 8],
            blur: 24,
            spread: 0,
            color: Color32::from_black_alpha(18),
        }
    } else {
        Shadow {
            offset: [0, 12],
            blur: 32,
            spread: 0,
            color: Color32::from_black_alpha(120),
        }
    };
    v.popup_shadow = v.window_shadow;
    v.selection.bg_fill = p.panel2;
    v.selection.stroke = Stroke::new(1.0, p.accent);
    v.hyperlink_color = p.accent_ink;

    let r = CornerRadius::same(8);
    v.widgets.noninteractive.bg_fill = p.panel;
    v.widgets.noninteractive.weak_bg_fill = p.panel;
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, p.border);
    v.widgets.noninteractive.fg_stroke = Stroke::new(1.0, p.text);
    v.widgets.noninteractive.corner_radius = r;

    v.widgets.inactive.bg_fill = p.panel2;
    v.widgets.inactive.weak_bg_fill = Color32::TRANSPARENT;
    v.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, p.border);
    v.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, p.sec);
    v.widgets.inactive.corner_radius = r;

    v.widgets.hovered.bg_fill = p.panel3;
    v.widgets.hovered.weak_bg_fill = p.panel2;
    v.widgets.hovered.bg_stroke = Stroke::new(1.0, p.hair_strong);
    v.widgets.hovered.fg_stroke = Stroke::new(1.0, p.text);
    v.widgets.hovered.corner_radius = r;
    v.widgets.hovered.expansion = 0.0;

    v.widgets.active.bg_fill = p.panel3;
    v.widgets.active.weak_bg_fill = p.panel2;
    v.widgets.active.bg_stroke = Stroke::new(1.0, p.accent);
    v.widgets.active.fg_stroke = Stroke::new(1.0, p.text);
    v.widgets.active.corner_radius = r;
    v.widgets.active.expansion = 0.0;

    v.widgets.open.bg_fill = p.panel2;
    v.widgets.open.weak_bg_fill = p.panel2;
    v.widgets.open.bg_stroke = Stroke::new(1.0, p.hair_strong);
    v.widgets.open.fg_stroke = Stroke::new(1.0, p.text);
    v.widgets.open.corner_radius = r;

    v.window_corner_radius = CornerRadius::same(14);
    v.menu_corner_radius = CornerRadius::same(10);
    v
}

/// Цвет строки терминала по типу.
pub fn term_color(kind: crate::cli::LineKind) -> Color32 {
    use crate::cli::LineKind::*;
    match kind {
        Normal => text(),
        Command => {
            if is_light() {
                Color32::from_rgb(21, 128, 61)
            } else {
                ok()
            }
        }
        Info => accent_ink(),
        Error => err(),
        Ok => ok(),
    }
}
