//! Тёмная/светлая/контрастная тема, акцентные цвета и загрузка
//! системных шрифтов (Segoe UI / Consolas) для кириллицы.

use egui::{
    Color32, Context, FontData, FontDefinitions, FontFamily, FontId, Stroke, TextStyle, Visuals,
};
use std::sync::{Mutex, OnceLock};

#[derive(Clone, Copy)]
pub struct Palette {
    pub bg: Color32,
    pub panel: Color32,
    pub panel2: Color32,
    pub panel3: Color32,
    pub border: Color32,
    pub text: Color32,
    pub muted: Color32,
    pub accent: Color32,
    pub accent_dim: Color32,
    pub blue: Color32,
    pub ok: Color32,
    pub warn: Color32,
    pub err: Color32,
    pub canvas: Color32,
    pub grid: Color32,
    pub grid_major: Color32,
}

impl Palette {
    pub const fn dark(accent: Color32) -> Self {
        Self {
            bg: Color32::from_rgb(15, 16, 19),
            panel: Color32::from_rgb(23, 24, 28),
            panel2: Color32::from_rgb(30, 32, 37),
            panel3: Color32::from_rgb(38, 40, 46),
            border: Color32::from_rgb(52, 55, 62),
            text: Color32::from_rgb(232, 234, 238),
            muted: Color32::from_rgb(150, 154, 162),
            accent,
            accent_dim: dim(accent),
            blue: Color32::from_rgb(64, 156, 255),
            ok: Color32::from_rgb(90, 200, 120),
            warn: Color32::from_rgb(240, 190, 70),
            err: Color32::from_rgb(240, 96, 96),
            canvas: Color32::from_rgb(12, 13, 15),
            grid: Color32::from_rgb(26, 28, 33),
            grid_major: Color32::from_rgb(34, 37, 43),
        }
    }

    pub const fn light(accent: Color32) -> Self {
        Self {
            bg: Color32::from_rgb(245, 246, 248),
            panel: Color32::from_rgb(255, 255, 255),
            panel2: Color32::from_rgb(243, 245, 248),
            panel3: Color32::from_rgb(233, 236, 240),
            border: Color32::from_rgb(210, 214, 220),
            text: Color32::from_rgb(24, 28, 34),
            muted: Color32::from_rgb(105, 112, 122),
            accent,
            accent_dim: dim(accent),
            blue: Color32::from_rgb(30, 110, 210),
            ok: Color32::from_rgb(40, 150, 80),
            warn: Color32::from_rgb(190, 130, 20),
            err: Color32::from_rgb(200, 50, 50),
            canvas: Color32::from_rgb(250, 251, 253),
            grid: Color32::from_rgb(226, 231, 238),
            grid_major: Color32::from_rgb(208, 215, 225),
        }
    }

    pub const fn contrast(accent: Color32) -> Self {
        Self {
            bg: Color32::from_rgb(0, 0, 0),
            panel: Color32::from_rgb(10, 10, 10),
            panel2: Color32::from_rgb(20, 20, 20),
            panel3: Color32::from_rgb(30, 30, 30),
            border: Color32::from_rgb(90, 90, 90),
            text: Color32::WHITE,
            muted: Color32::from_rgb(190, 190, 190),
            accent,
            accent_dim: dim(accent),
            blue: Color32::from_rgb(90, 190, 255),
            ok: Color32::from_rgb(120, 255, 150),
            warn: Color32::from_rgb(255, 220, 90),
            err: Color32::from_rgb(255, 110, 110),
            canvas: Color32::from_rgb(0, 0, 0),
            grid: Color32::from_rgb(35, 35, 35),
            grid_major: Color32::from_rgb(55, 55, 55),
        }
    }
}

const fn dim(c: Color32) -> Color32 {
    Color32::from_rgb(
        (c.r() as u32 * 66 / 100) as u8,
        (c.g() as u32 * 66 / 100) as u8,
        (c.b() as u32 * 66 / 100) as u8,
    )
}

/// 0 — тёмная, 1 — светлая, 2 — контрастная.
pub fn palette(theme: u8, accent: u8) -> Palette {
    let a = match accent {
        1 => Color32::from_rgb(46, 134, 222),
        2 => Color32::from_rgb(64, 190, 120),
        3 => Color32::from_rgb(168, 120, 240),
        4 => Color32::from_rgb(230, 86, 86),
        _ => Color32::from_rgb(240, 124, 30),
    };
    match theme {
        1 => Palette::light(a),
        2 => Palette::contrast(a),
        _ => Palette::dark(a),
    }
}

static PALETTE: OnceLock<Mutex<Palette>> = OnceLock::new();

fn store() -> &'static Mutex<Palette> {
    PALETTE.get_or_init(|| Mutex::new(Palette::dark(Color32::from_rgb(240, 124, 30))))
}

pub fn set_palette(p: Palette) {
    if let Ok(mut g) = store().lock() {
        *g = p;
    }
}

macro_rules! getters {
    ($($name:ident => $field:ident),* $(,)?) => {
        $(
            pub fn $name() -> Color32 {
                store().lock().map(|p| p.$field).unwrap_or(Color32::WHITE)
            }
        )*
    };
}

getters!(
    bg => bg,
    panel => panel,
    panel2 => panel2,
    panel3 => panel3,
    border => border,
    text => text,
    muted => muted,
    accent => accent,
    accent_dim => accent_dim,
    blue => blue,
    ok => ok,
    warn => warn,
    err => err,
    canvas => canvas,
    grid => grid,
    grid_major => grid_major,
);

static GLASS: OnceLock<Mutex<Option<u8>>> = OnceLock::new();

fn glass_slot() -> &'static Mutex<Option<u8>> {
    GLASS.get_or_init(|| Mutex::new(None))
}

/// Включает полупрозрачные поверхности (0–85 % прозрачности).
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

/// Поверхность панели с учётом режима «стекло».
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

pub fn install(ctx: &Context, theme: u8, accent: u8, scale: f32, density: f32) {
    install_fonts(ctx);
    // Отключаем наследование системной темы ОС (KDE Plasma / Windows),
    // чтобы дизайн NTS был единым на Linux и Windows.
    ctx.options_mut(|o| {
        o.theme_preference = if theme == 1 {
            egui::ThemePreference::Light
        } else {
            egui::ThemePreference::Dark
        };
    });
    let p = palette(theme, accent);
    set_palette(p);

    let mut style = (*ctx.style()).clone();
    style.visuals = visuals(p, theme == 1);
    style.spacing.item_spacing = egui::vec2(8.0 * density, 8.0 * density);
    style.spacing.button_padding = egui::vec2(10.0 * density, 6.0 * density);
    style.spacing.scroll = egui::style::ScrollStyle::solid();
    let s = scale.clamp(0.8, 1.5);
    style.text_styles = [
        (TextStyle::Heading, FontId::proportional(19.0 * s)),
        (TextStyle::Body, FontId::proportional(13.5 * s)),
        (TextStyle::Monospace, FontId::monospace(13.0 * s)),
        (TextStyle::Button, FontId::proportional(13.5 * s)),
        (TextStyle::Small, FontId::proportional(11.0 * s)),
    ]
    .into();
    ctx.set_style(style);
}

pub fn apply(ctx: &Context, theme: u8, accent: u8, scale: f32, density: f32) {
    install(ctx, theme, accent, scale, density);
}

/// Обновляет только прозрачность поверхностей (без перезагрузки шрифтов).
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
    let mut add = |name: &str, path: &str| {
        if let Ok(bytes) = std::fs::read(path) {
            fonts
                .font_data
                .insert(name.to_string(), std::sync::Arc::new(FontData::from_owned(bytes)));
            return true;
        }
        false
    };

    #[cfg(windows)]
    let (ui_ok, mono_ok) = {
        let win = std::env::var("WINDIR").unwrap_or_else(|_| "C:\\Windows".to_string());
        let ui = add("nts_ui", &format!("{win}\\Fonts\\segoeui.ttf"))
            || add("nts_ui", &format!("{win}\\Fonts\\tahoma.ttf"))
            || add("nts_ui", &format!("{win}\\Fonts\\arial.ttf"));
        let mono = add("nts_mono", &format!("{win}\\Fonts\\consola.ttf"))
            || add("nts_mono", &format!("{win}\\Fonts\\lucon.ttf"))
            || add("nts_mono", &format!("{win}\\Fonts\\cour.ttf"));
        (ui, mono)
    };

    #[cfg(not(windows))]
    let (ui_ok, mono_ok) = {
        // Единые системные sans/mono шрифты для Fedora KDE Plasma, Ubuntu, Arch, Debian
        let ui_paths = [
            "/usr/share/fonts/google-noto/NotoSans-Regular.ttf",
            "/usr/share/fonts/google-noto-vf/NotoSans[wght].ttf",
            "/usr/share/fonts/noto/NotoSans-Regular.ttf",
            "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf",
            "/usr/share/fonts/dejavu-sans-fonts/DejaVuSans.ttf",
            "/usr/share/fonts/TTF/DejaVuSans.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
            "/usr/share/fonts/liberation-sans/LiberationSans-Regular.ttf",
            "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
        ];
        let mono_paths = [
            "/usr/share/fonts/jetbrains-mono-fonts/JetBrainsMono-Regular.ttf",
            "/usr/share/fonts/hack-fonts/Hack-Regular.ttf",
            "/usr/share/fonts/google-noto/NotoSansMono-Regular.ttf",
            "/usr/share/fonts/dejavu-sans-mono-fonts/DejaVuSansMono.ttf",
            "/usr/share/fonts/TTF/DejaVuSansMono.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
            "/usr/share/fonts/liberation-mono/LiberationMono-Regular.ttf",
            "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf",
        ];
        let ui = ui_paths.iter().any(|p| add("nts_ui", p));
        let mono = mono_paths.iter().any(|p| add("nts_mono", p));
        (ui, mono)
    };

    if ui_ok {
        if let Some(list) = fonts.families.get_mut(&FontFamily::Proportional) {
            list.insert(0, "nts_ui".to_string());
        }
    }
    if mono_ok {
        if let Some(list) = fonts.families.get_mut(&FontFamily::Monospace) {
            list.insert(0, "nts_mono".to_string());
        }
    }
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
    v.extreme_bg_color = p.canvas;
    v.faint_bg_color = p.panel2;
    v.override_text_color = None;
    v.window_stroke = Stroke::new(1.0, p.border);
    v.selection.bg_fill = p.accent_dim;
    v.selection.stroke = Stroke::new(1.0, p.text);
    v.hyperlink_color = p.blue;

    let r = egui::CornerRadius::same(8);
    v.widgets.noninteractive.bg_fill = p.panel2;
    v.widgets.noninteractive.weak_bg_fill = p.panel2;
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, p.border);
    v.widgets.noninteractive.fg_stroke = Stroke::new(1.0, p.text);
    v.widgets.noninteractive.corner_radius = r;

    v.widgets.inactive.bg_fill = p.panel3;
    v.widgets.inactive.weak_bg_fill = p.panel3;
    v.widgets.inactive.bg_stroke = Stroke::new(1.0, p.border);
    v.widgets.inactive.fg_stroke = Stroke::new(1.0, p.text);
    v.widgets.inactive.corner_radius = r;

    v.widgets.hovered.bg_fill = if light {
        Color32::from_rgb(226, 230, 236)
    } else {
        Color32::from_rgb(46, 49, 57)
    };
    v.widgets.hovered.weak_bg_fill = v.widgets.hovered.bg_fill;
    v.widgets.hovered.bg_stroke = Stroke::new(1.0, p.accent);
    v.widgets.hovered.fg_stroke = Stroke::new(1.0, p.text);
    v.widgets.hovered.corner_radius = r;

    v.widgets.active.bg_fill = p.accent_dim;
    v.widgets.active.weak_bg_fill = p.accent_dim;
    v.widgets.active.bg_stroke = Stroke::new(1.0, p.accent);
    v.widgets.active.fg_stroke = Stroke::new(1.0, if light { p.text } else { Color32::WHITE });
    v.widgets.active.corner_radius = r;

    v.widgets.open.bg_fill = p.panel3;
    v.widgets.open.corner_radius = r;

    v.window_corner_radius = egui::CornerRadius::same(10);
    v.menu_corner_radius = egui::CornerRadius::same(8);
    v
}

/// Цвет строки терминала по типу.
pub fn term_color(kind: crate::cli::LineKind) -> Color32 {
    use crate::cli::LineKind::*;
    match kind {
        Normal => text(),
        Command => {
            let p = store().lock().map(|p| p).ok();
            match p {
                Some(p) if p.canvas.r() > 200 => Color32::from_rgb(30, 100, 55),
                _ => Color32::from_rgb(170, 220, 180),
            }
        }
        Info => Color32::from_rgb(130, 160, 200),
        Error => err(),
        Ok => ok(),
    }
}
