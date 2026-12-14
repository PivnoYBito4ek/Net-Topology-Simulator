//! Настройки внешнего вида и поведения, сохраняются в
//! %APPDATA%\NTS\settings.ini.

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
    /// 0 — оранжевый, 1 — синий, 2 — зелёный, 3 — фиолетовый, 4 — красный
    pub accent: u8,
    pub ui_scale: f32,
    pub icon_scale: f32,
    pub grid: bool,
    pub grid_step: f32,
    pub labels: bool,
    pub show_model: bool,
    pub show_ip: bool,
    pub curved_links: bool,
    pub ports: bool,
    /// Подписи интерфейсов у линий связи и панель портов на устройстве.
    pub port_labels: bool,
    /// Показывать инспектор (панель настроек справа).
    pub show_inspector: bool,
    /// Показывать нижнюю панель конфигурации/CLI.
    pub show_bottom: bool,
    /// Фон: тема или изображение.
    pub bg_mode: BgMode,
    pub bg_image: String,
    /// Сила размытия фона (0–30).
    pub bg_blur: u8,
    /// Затемнение фона (0–70 %).
    pub bg_dim: u8,
    /// Прозрачность панелей (0 — непрозрачные, 85 — стекло).
    pub panel_alpha: u8,
    /// Плотность интерфейса: 0.8 — компактно, 1.2 — просторно.
    pub density: f32,
    pub anim_speed: f32,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            theme: 0,
            accent: 0,
            ui_scale: 1.0,
            icon_scale: 1.0,
            grid: true,
            grid_step: 40.0,
            labels: true,
            show_model: true,
            show_ip: true,
            curved_links: false,
            ports: true,
            port_labels: true,
            show_inspector: true,
            show_bottom: true,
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
        return PathBuf::from(appdata).join("NTS").join("settings.ini");
    }
    #[cfg(not(windows))]
    {
        if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
            if !xdg.is_empty() {
                let p = PathBuf::from(xdg).join("nts").join("settings.ini");
                if let Some(parent) = p.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                return p;
            }
        }
        if let Ok(home) = std::env::var("HOME") {
            if !home.is_empty() {
                let p = PathBuf::from(home).join(".config").join("nts").join("settings.ini");
                if let Some(parent) = p.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                return p;
            }
        }
    }
    std::env::current_dir()
        .unwrap_or_else(|_| PathBuf::from("."))
        .join("nts_settings.ini")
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
                "accent" => s.accent = v.parse().unwrap_or(s.accent),
                "ui_scale" => s.ui_scale = v.parse().unwrap_or(s.ui_scale),
                "icon_scale" => s.icon_scale = v.parse().unwrap_or(s.icon_scale),
                "grid" => s.grid = v == "1",
                "grid_step" => s.grid_step = v.parse().unwrap_or(s.grid_step),
                "labels" => s.labels = v == "1",
                "show_model" => s.show_model = v == "1",
                "show_ip" => s.show_ip = v == "1",
                "curved_links" => s.curved_links = v == "1",
                "ports" => s.ports = v == "1",
                "port_labels" => s.port_labels = v == "1",
                "show_inspector" => s.show_inspector = v == "1",
                "show_bottom" => s.show_bottom = v == "1",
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
            "# Net Topology Simulator (NTS) settings\ntheme={}\naccent={}\nui_scale={}\nicon_scale={}\ngrid={}\ngrid_step={}\nlabels={}\nshow_model={}\nshow_ip={}\ncurved_links={}\nports={}\nport_labels={}\nshow_inspector={}\nshow_bottom={}\nbg_mode={}\nbg_image={}\nbg_blur={}\nbg_dim={}\npanel_alpha={}\ndensity={}\nanim_speed={}\n",
            self.theme,
            self.accent,
            self.ui_scale,
            self.icon_scale,
            self.grid as u8,
            self.grid_step,
            self.labels as u8,
            self.show_model as u8,
            self.show_ip as u8,
            self.curved_links as u8,
            self.ports as u8,
            self.port_labels as u8,
            self.show_inspector as u8,
            self.show_bottom as u8,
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
