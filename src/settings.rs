//! Настройки внешнего вида и поведения (NTS New GUI), сохраняются отдельно в
//! %APPDATA%\NTS\settings_new_gui.ini, чтобы не затрагивать старый билд NTS.

use std::path::PathBuf;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BgMode {
    Theme,
    Image,
}

impl BgMode {
    pub fn key(self) -> u8 {
        match self {
            BgMode::Theme => 0,
            BgMode::Image => 2,
        }
    }
    pub fn from_key(v: u8) -> Self {
        match v {
            2 => BgMode::Image,
            _ => BgMode::Theme,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Settings {
    /// 0 — тёмная, 1 — светлая, 2 — контрастная
    pub theme: u8,
    /// 0 — Spatial Canvas (Graphite/Cobalt), 1 — Field Instrument (Warm/Ember), 2 — Security Ops (Ink/Teal)
    pub style_preset: u8,
    /// 0 — Cisco IOS / PuTTY, 1 — Windows Terminal, 2 — Linux Konsole / tmux, 3 — macOS Terminal
    pub cli_skin: u8,
    /// 0 — из пресета, 1 — кобальт, 2 — янтарь, 3 — бирюза, 4 — изумруд, 5 — красный
    pub accent: u8,
    pub ui_scale: f32,
    pub icon_scale: f32,
    pub grid: bool,
    pub grid_step: f32,
    pub labels: bool,
    pub show_model: bool,
    pub show_ip: bool,
    /// Подпись справа от плитки узла (true — как в Spatial Canvas) или снизу (false).
    pub label_side: bool,
    pub curved_links: bool,
    pub ports: bool,
    /// Подписи интерфейсов у линий связи и панель портов при наведении.
    pub port_labels: bool,
    /// Показывать контуры подсетей и зон доверия (ИБ) поверх холста.
    pub show_zones: bool,
    /// Показывать бейджи критических/высоких рисков ИБ на плитках устройств.
    pub show_sec_badges: bool,
    /// Показывать правую плавающую панель (Симуляция / Устройство / ИБ).
    pub show_inspector: bool,
    /// Ширина правой плавающей панели (drag-resize 280..520).
    pub right_panel_w: f32,
    /// Показывать выдвижную нижнюю панель консоли / CLI.
    pub show_bottom: bool,
    /// Высота нижней выдвижной панели (drag-resize 180..480).
    pub bottom_drawer_h: f32,
    /// Фон: тема или изображение.
    pub bg_mode: BgMode,
    pub bg_image: String,
    /// Сила размытия фона (0–30).
    pub bg_blur: u8,
    /// Затемнение фона (0–70 %).
    pub bg_dim: u8,
    /// Прозрачность панелей (0 — непрозрачные, 70 — полупрозрачные).
    pub panel_alpha: u8,
    /// Плотность интерфейса: 0.8 — компактно, 1.2 — просторно.
    pub density: f32,
    pub anim_speed: f32,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            theme: 0,
            style_preset: 0,
            cli_skin: 0,
            accent: 0,
            ui_scale: 1.0,
            icon_scale: 1.0,
            grid: true,
            grid_step: 24.0,
            labels: true,
            show_model: false,
            show_ip: true,
            label_side: false,
            curved_links: true,
            ports: true,
            port_labels: false,
            show_zones: false,
            show_sec_badges: true,
            show_inspector: true,
            right_panel_w: 336.0,
            show_bottom: false,
            bottom_drawer_h: 288.0,
            bg_mode: BgMode::Theme,
            bg_image: String::new(),
            bg_blur: 14,
            bg_dim: 35,
            panel_alpha: 0,
            density: 1.0,
            anim_speed: 1.4,
        }
    }
}

fn config_path() -> PathBuf {
    #[cfg(windows)]
    if let Ok(appdata) = std::env::var("APPDATA") {
        return PathBuf::from(appdata).join("NTS").join("settings_new_gui.ini");
    }
    #[cfg(not(windows))]
    {
        if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
            if !xdg.is_empty() {
                let p = PathBuf::from(xdg).join("nts").join("settings_new_gui.ini");
                if let Some(parent) = p.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                return p;
            }
        }
        if let Ok(home) = std::env::var("HOME") {
            if !home.is_empty() {
                let p = PathBuf::from(home)
                    .join(".config")
                    .join("nts")
                    .join("settings_new_gui.ini");
                if let Some(parent) = p.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                return p;
            }
        }
    }
    std::env::current_dir()
        .unwrap_or_else(|_| PathBuf::from("."))
        .join("nts_new_gui_settings.ini")
}

impl Settings {
    pub fn load() -> Self {
        let mut s = Self::default();
        let Ok(text) = std::fs::read_to_string(config_path()) else {
            return s;
        };
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let (k, v) = (k.trim(), v.trim());
            match k {
                "theme" => s.theme = v.parse().unwrap_or(s.theme),
                "style_preset" => {
                    let parsed: u8 = v.parse().unwrap_or(s.style_preset);
                    s.style_preset = if parsed == 2 { 2 } else { 0 };
                }
                "cli_skin" => s.cli_skin = v.parse().unwrap_or(s.cli_skin),
                "accent" => s.accent = v.parse().unwrap_or(s.accent),
                "ui_scale" => s.ui_scale = v.parse().unwrap_or(s.ui_scale),
                "icon_scale" => s.icon_scale = v.parse().unwrap_or(s.icon_scale),
                "grid" => s.grid = v == "1",
                "grid_step" => s.grid_step = v.parse().unwrap_or(s.grid_step),
                "labels" => s.labels = v == "1",
                "show_model" => s.show_model = v == "1",
                "show_ip" => s.show_ip = v == "1",
                "label_side" => s.label_side = v == "1",
                "curved_links" => s.curved_links = v == "1",
                "ports" => s.ports = v == "1",
                "port_labels" => s.port_labels = v == "1",
                "show_zones" => s.show_zones = v == "1",
                "show_sec_badges" => s.show_sec_badges = v == "1",
                "show_inspector" => s.show_inspector = v == "1",
                "right_panel_w" => s.right_panel_w = v.parse::<f32>().unwrap_or(s.right_panel_w).clamp(280.0, 520.0),
                "show_bottom" => s.show_bottom = v == "1",
                "bottom_drawer_h" => s.bottom_drawer_h = v.parse::<f32>().unwrap_or(s.bottom_drawer_h).clamp(180.0, 480.0),
                "bg_mode" => s.bg_mode = BgMode::from_key(v.parse().unwrap_or(0)),
                "bg_image" => s.bg_image = v.to_string(),
                "bg_blur" => s.bg_blur = v.parse().unwrap_or(s.bg_blur),
                "bg_dim" => s.bg_dim = v.parse().unwrap_or(s.bg_dim),
                "panel_alpha" => s.panel_alpha = v.parse().unwrap_or(s.panel_alpha),
                "density" => s.density = v.parse().unwrap_or(s.density),
                "anim_speed" => s.anim_speed = v.parse().unwrap_or(s.anim_speed),
                _ => {}
            }
        }
        s
    }

    pub fn save(&self) {
        let path = config_path();
        if let Some(dir) = path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let text = format!(
            "# Net Topology Simulator (NTS New GUI) settings\ntheme={}\nstyle_preset={}\ncli_skin={}\naccent={}\nui_scale={}\nicon_scale={}\ngrid={}\ngrid_step={}\nlabels={}\nshow_model={}\nshow_ip={}\nlabel_side={}\ncurved_links={}\nports={}\nport_labels={}\nshow_zones={}\nshow_sec_badges={}\nshow_inspector={}\nright_panel_w={}\nshow_bottom={}\nbottom_drawer_h={}\nbg_mode={}\nbg_image={}\nbg_blur={}\nbg_dim={}\npanel_alpha={}\ndensity={}\nanim_speed={}\n",
            self.theme,
            self.style_preset,
            self.cli_skin,
            self.accent,
            self.ui_scale,
            self.icon_scale,
            self.grid as u8,
            self.grid_step,
            self.labels as u8,
            self.show_model as u8,
            self.show_ip as u8,
            self.label_side as u8,
            self.curved_links as u8,
            self.ports as u8,
            self.port_labels as u8,
            self.show_zones as u8,
            self.show_sec_badges as u8,
            self.show_inspector as u8,
            self.right_panel_w,
            self.show_bottom as u8,
            self.bottom_drawer_h,
            self.bg_mode.key(),
            self.bg_image.replace(['\n', '\r'], " "),
            self.bg_blur,
            self.bg_dim,
            self.panel_alpha,
            self.density,
            self.anim_speed
        );
        let _ = std::fs::write(path, text);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_sane() {
        let s = Settings::default();
        assert_eq!(s.theme, 0);
        assert!(s.grid);
        assert!(s.ui_scale >= 0.8);
    }
}
