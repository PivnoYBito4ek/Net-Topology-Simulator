//! Векторные stroke-1.5 иконки оборудования и интерфейса NTS (в стиле Lucide / unslop):
//! единая толщина линии, чистые геометрические плитки 48×48 без свечений и эмодзи.

use crate::model::{CableType, Category, DevKind};
use egui::{Color32, CornerRadius, Painter, Pos2, Rect, Stroke, StrokeKind, Vec2};
use std::f32::consts::PI;

use super::theme;

pub fn accent(kind: DevKind) -> Color32 {
    let (r, g, b) = kind.accent();
    Color32::from_rgb(r, g, b)
}

pub fn cable_color(c: CableType) -> Color32 {
    match c {
        CableType::Straight => theme::hair_strong(),
        CableType::Crossover => theme::warn(),
        CableType::Fiber => theme::accent_ink(),
    }
}

pub fn device_rect(center: Pos2, zoom: f32) -> Rect {
    Rect::from_center_size(center, Vec2::splat(48.0 * zoom))
}

/// Рисует плитку узла (48×48, радиус 12) + монохромный stroke-1.5 глиф внутри.
pub fn draw(
    painter: &Painter,
    rect: Rect,
    kind: DevKind,
    selected: bool,
    hovered: bool,
    zoom: f32,
) {
    let s = zoom.clamp(0.45, 2.2);
    let side = rect.width().min(rect.height());
    let tile = Rect::from_center_size(rect.center(), Vec2::splat(side));
    let cr = CornerRadius::same((12.0 * (side / 48.0)).clamp(6.0, 18.0).round() as u8);

    // Тонкая нейтральная тень под плиткой только в светлой теме (в тёмной — шаг поверхности).
    if theme::is_light() {
        painter.rect_filled(
            tile.translate(Vec2::new(0.0, 2.0 * s)),
            cr,
            Color32::from_black_alpha(14),
        );
    }

    let (fill, stroke_col, stroke_w, icon_col) = if selected {
        (theme::accent(), theme::accent(), 1.5 * s.min(1.3), theme::accent_fg())
    } else if hovered {
        (theme::panel2(), theme::hair_strong(), 1.25, theme::text())
    } else {
        (theme::panel(), theme::hair_strong(), 1.0, theme::sec())
    };

    painter.rect_filled(tile, cr, fill);
    painter.rect_stroke(tile, cr, Stroke::new(stroke_w, stroke_col), StrokeKind::Inside);

    // Тонкий верхний блик материала на тёмных карточках (как inset 0 1px 0 rgba(255,255,255,0.08)).
    if !theme::is_light() && !selected {
        let inset_y = tile.top() + 1.0;
        let pad = (side * 0.2).max(6.0);
        painter.line_segment(
            [Pos2::new(tile.left() + pad, inset_y), Pos2::new(tile.right() - pad, inset_y)],
            Stroke::new(1.0, Color32::from_white_alpha(18)),
        );
    }

    // Сам глиф оборудования (20px на масштабе 1.0)
    let glyph_size = side * 0.42;
    draw_device_glyph(painter, tile.center(), kind, glyph_size, icon_col);

    // Маленькая 4px точка-индикатор для СЗИ-устройств в углу плитки
    if matches!(
        kind,
        DevKind::Ngfw | DevKind::CryptoGateway | DevKind::IdsIps | DevKind::SiemServer | DevKind::AaaServer
    ) {
        let dot_col = if selected { theme::accent_fg() } else { theme::accent_ink() };
        painter.circle_filled(
            Pos2::new(tile.right() - 7.0 * (side / 48.0), tile.top() + 7.0 * (side / 48.0)),
            (2.5 * (side / 48.0)).clamp(1.8, 3.5),
            dot_col,
        );
    }
}

/// Компактная иконка для нижнего лотка / палитры.
pub fn palette_icon(painter: &Painter, rect: Rect, kind: DevKind) {
    let side = rect.width().min(rect.height());
    draw_device_glyph(painter, rect.center(), kind, side * 0.56, theme::sec());
}

fn st(size: f32, col: Color32) -> Stroke {
    Stroke::new((size / 18.0 * 1.5).clamp(1.15, 2.2), col)
}

pub fn draw_device_glyph(painter: &Painter, c: Pos2, kind: DevKind, size: f32, col: Color32) {
    let r = size * 0.5;
    let stroke = st(size, col);

    match kind {
        // Маршрутизаторы (круг + 4 направленные стрелки)
        DevKind::Esr10
        | DevKind::Esr12v
        | DevKind::Esr20
        | DevKind::Esr100
        | DevKind::Esr200
        | DevKind::Esr1000
        | DevKind::Esr1200
        | DevKind::Esr1500
        | DevKind::Esr1700 => {
            painter.circle_stroke(c, r * 0.92, stroke);
            let d = r * 0.48;
            painter.line_segment([Pos2::new(c.x - d, c.y - r * 0.24), Pos2::new(c.x + d, c.y - r * 0.24)], stroke);
            painter.line_segment([Pos2::new(c.x + d - r * 0.22, c.y - r * 0.42), Pos2::new(c.x + d, c.y - r * 0.24)], stroke);
            painter.line_segment([Pos2::new(c.x + d, c.y + r * 0.24), Pos2::new(c.x - d, c.y + r * 0.24)], stroke);
            painter.line_segment([Pos2::new(c.x - d + r * 0.22, c.y + r * 0.42), Pos2::new(c.x - d, c.y + r * 0.24)], stroke);
        }
        // Коммутаторы (1U корпус + 4 портовые точки)
        DevKind::Mes2308
        | DevKind::Mes2408
        | DevKind::Mes2412
        | DevKind::Mes2424
        | DevKind::Mes2324
        | DevKind::Mes2308p
        | DevKind::Mes2408p
        | DevKind::Mes2412p
        | DevKind::Mes2424p
        | DevKind::Mes2324p => {
            let box_r = Rect::from_center_size(c, Vec2::new(size * 0.96, size * 0.52));
            painter.rect_stroke(box_r, CornerRadius::same(3), stroke, StrokeKind::Inside);
            for i in 0..4 {
                let x = box_r.left() + box_r.width() * (0.2 + i as f32 * 0.2);
                painter.circle_filled(Pos2::new(x, c.y), (size * 0.065).max(1.2), col);
            }
        }
        // Wi-Fi AP / Роутер
        DevKind::Wep2ac | DevKind::Wep3ax | DevKind::Wep2acSmart | DevKind::WifiRouter | DevKind::HomeGateway => {
            let base = Pos2::new(c.x, c.y + r * 0.58);
            painter.circle_filled(base, (size * 0.09).max(1.5), col);
            for k in 1..=3 {
                let rad = r * (0.36 * k as f32);
                let mut pts = Vec::with_capacity(13);
                for i in 0..=12 {
                    let a = -PI * 0.78 + (PI * 0.56) * (i as f32 / 12.0);
                    pts.push(Pos2::new(base.x + rad * a.cos(), base.y + rad * a.sin()));
                }
                painter.add(egui::Shape::line(pts, stroke));
            }
        }
        // ПК (монитор + подставка)
        DevKind::Pc => {
            let mon = Rect::from_center_size(Pos2::new(c.x, c.y - r * 0.14), Vec2::new(size * 0.92, size * 0.64));
            painter.rect_stroke(mon, CornerRadius::same(2), stroke, StrokeKind::Inside);
            painter.line_segment([Pos2::new(c.x, mon.bottom()), Pos2::new(c.x, c.y + r * 0.84)], stroke);
            painter.line_segment([Pos2::new(c.x - r * 0.42, c.y + r * 0.84), Pos2::new(c.x + r * 0.42, c.y + r * 0.84)], stroke);
        }
        // Ноутбук
        DevKind::Laptop => {
            let scr = Rect::from_center_size(Pos2::new(c.x, c.y - r * 0.12), Vec2::new(size * 0.8, size * 0.56));
            painter.rect_stroke(scr, CornerRadius::same(2), stroke, StrokeKind::Inside);
            painter.line_segment([Pos2::new(c.x - r * 0.95, scr.bottom() + r * 0.28), Pos2::new(c.x + r * 0.95, scr.bottom() + r * 0.28)], stroke);
        }
        // Сервер (два 1U блока)
        DevKind::Server => {
            let top = Rect::from_center_size(Pos2::new(c.x, c.y - r * 0.42), Vec2::new(size * 0.88, size * 0.36));
            let bot = Rect::from_center_size(Pos2::new(c.x, c.y + r * 0.42), Vec2::new(size * 0.88, size * 0.36));
            painter.rect_stroke(top, CornerRadius::same(2), stroke, StrokeKind::Inside);
            painter.rect_stroke(bot, CornerRadius::same(2), stroke, StrokeKind::Inside);
            painter.circle_filled(Pos2::new(top.left() + r * 0.34, top.center().y), 1.3, col);
            painter.circle_filled(Pos2::new(bot.left() + r * 0.34, bot.center().y), 1.3, col);
        }
        // Принтер
        DevKind::Printer => {
            let body = Rect::from_center_size(Pos2::new(c.x, c.y + r * 0.08), Vec2::new(size * 0.88, size * 0.46));
            let paper = Rect::from_center_size(Pos2::new(c.x, c.y - r * 0.45), Vec2::new(size * 0.52, size * 0.34));
            painter.rect_stroke(body, CornerRadius::same(2), stroke, StrokeKind::Inside);
            painter.rect_stroke(paper, CornerRadius::same(1), stroke, StrokeKind::Inside);
        }
        // Смартфон
        DevKind::Smartphone => {
            let body = Rect::from_center_size(c, Vec2::new(size * 0.56, size * 0.92));
            painter.rect_stroke(body, CornerRadius::same(3), stroke, StrokeKind::Inside);
            painter.circle_filled(Pos2::new(c.x, body.bottom() - r * 0.25), 1.2, col);
        }
        // IP-телефон / АТС
        DevKind::IpPhone | DevKind::Pbx => {
            let body = Rect::from_center_size(c, Vec2::new(size * 0.82, size * 0.72));
            painter.rect_stroke(body, CornerRadius::same(3), stroke, StrokeKind::Inside);
            painter.line_segment([Pos2::new(body.left() + r * 0.32, body.top() + r * 0.2), Pos2::new(body.left() + r * 0.32, body.bottom() - r * 0.2)], stroke);
            painter.circle_filled(Pos2::new(c.x + r * 0.22, c.y - r * 0.14), 1.2, col);
            painter.circle_filled(Pos2::new(c.x + r * 0.22, c.y + r * 0.18), 1.2, col);
        }
        // IoT-камера
        DevKind::IotCamera => {
            let body = Rect::from_center_size(Pos2::new(c.x, c.y + r * 0.08), Vec2::new(size * 0.92, size * 0.62));
            painter.rect_stroke(body, CornerRadius::same(3), stroke, StrokeKind::Inside);
            painter.circle_stroke(body.center(), r * 0.32, stroke);
            painter.line_segment([Pos2::new(c.x - r * 0.32, body.top()), Pos2::new(c.x - r * 0.18, body.top() - r * 0.24)], stroke);
            painter.line_segment([Pos2::new(c.x - r * 0.18, body.top() - r * 0.24), Pos2::new(c.x + r * 0.18, body.top() - r * 0.24)], stroke);
            painter.line_segment([Pos2::new(c.x + r * 0.18, body.top() - r * 0.24), Pos2::new(c.x + r * 0.32, body.top())], stroke);
        }
        // IoT-датчик / термостат / лампа
        DevKind::IotSensor | DevKind::IotThermostat => {
            painter.circle_stroke(c, r * 0.8, stroke);
            painter.circle_filled(c, r * 0.18, col);
            painter.line_segment([c, Pos2::new(c.x + r * 0.45, c.y - r * 0.38)], stroke);
        }
        DevKind::IotLight => {
            painter.circle_stroke(Pos2::new(c.x, c.y - r * 0.18), r * 0.56, stroke);
            painter.line_segment([Pos2::new(c.x - r * 0.28, c.y + r * 0.56), Pos2::new(c.x + r * 0.28, c.y + r * 0.56)], stroke);
            painter.line_segment([Pos2::new(c.x - r * 0.18, c.y + r * 0.82), Pos2::new(c.x + r * 0.18, c.y + r * 0.82)], stroke);
        }
        // СЗИ: NGFW / IDS-IPS (щит)
        DevKind::Ngfw | DevKind::IdsIps => {
            let pts = vec![
                Pos2::new(c.x, c.y - r * 0.92),
                Pos2::new(c.x + r * 0.78, c.y - r * 0.52),
                Pos2::new(c.x + r * 0.68, c.y + r * 0.34),
                Pos2::new(c.x, c.y + r * 0.94),
                Pos2::new(c.x - r * 0.68, c.y + r * 0.34),
                Pos2::new(c.x - r * 0.78, c.y - r * 0.52),
                Pos2::new(c.x, c.y - r * 0.92),
            ];
            painter.add(egui::Shape::line(pts, stroke));
            if kind == DevKind::Ngfw {
                painter.line_segment([Pos2::new(c.x - r * 0.28, c.y), Pos2::new(c.x + r * 0.28, c.y)], stroke);
                painter.line_segment([Pos2::new(c.x, c.y - r * 0.28), Pos2::new(c.x, c.y + r * 0.28)], stroke);
            } else {
                painter.circle_stroke(c, r * 0.22, stroke);
            }
        }
        // СЗИ: СКЗИ ГОСТ-шлюз (замок)
        DevKind::CryptoGateway => {
            let body = Rect::from_center_size(Pos2::new(c.x, c.y + r * 0.3), Vec2::new(size * 0.76, size * 0.52));
            painter.rect_stroke(body, CornerRadius::same(2), stroke, StrokeKind::Inside);
            let mut shackle = Vec::with_capacity(11);
            let sr = r * 0.42;
            let sc = Pos2::new(c.x, body.top());
            for i in 0..=10 {
                let a = PI + PI * (i as f32 / 10.0);
                shackle.push(Pos2::new(sc.x + sr * a.cos(), sc.y + sr * a.sin()));
            }
            painter.add(egui::Shape::line(shackle, stroke));
            painter.circle_filled(body.center(), (size * 0.08).max(1.3), col);
        }
        // СЗИ: SIEM (глаз / аналитика)
        DevKind::SiemServer => {
            let mut top = Vec::with_capacity(11);
            let mut bot = Vec::with_capacity(11);
            for i in 0..=10 {
                let t = i as f32 / 10.0;
                let x = c.x - r * 0.9 + r * 1.8 * t;
                let h = (t * PI).sin() * r * 0.56;
                top.push(Pos2::new(x, c.y - h));
                bot.push(Pos2::new(x, c.y + h));
            }
            painter.add(egui::Shape::line(top, stroke));
            painter.add(egui::Shape::line(bot, stroke));
            painter.circle_stroke(c, r * 0.28, stroke);
        }
        // СЗИ: AAA (ключ)
        DevKind::AaaServer => {
            let head = Pos2::new(c.x - r * 0.36, c.y);
            painter.circle_stroke(head, r * 0.4, stroke);
            painter.line_segment([Pos2::new(head.x + r * 0.4, c.y), Pos2::new(c.x + r * 0.88, c.y)], stroke);
            painter.line_segment([Pos2::new(c.x + r * 0.54, c.y), Pos2::new(c.x + r * 0.54, c.y + r * 0.34)], stroke);
            painter.line_segment([Pos2::new(c.x + r * 0.84, c.y), Pos2::new(c.x + r * 0.84, c.y + r * 0.34)], stroke);
        }
    }
}

/// Иконки для панелей, тулбаров и плавающих островов (stroke 1.5, единый стиль).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum UiIcon {
    BrandWave,
    Layers,
    Clock,
    Stopwatch,
    Cursor,
    Cable,
    Packet,
    Shield,
    Trash,
    ZoomIn,
    ZoomOut,
    Fit,
    Undo,
    Redo,
    Terminal,
    Sun,
    Moon,
    Play,
    Pause,
    StepBack,
    StepFwd,
    Eye,
    PanelRight,
    Reset,
    Cat(Category),
}

pub fn draw_ui_icon(painter: &Painter, c: Pos2, icon: UiIcon, size: f32, col: Color32) {
    let r = size * 0.5;
    let stroke = st(size, col);

    match icon {
        UiIcon::BrandWave => {
            let bars = [0.38_f32, 0.72, 1.0, 0.72, 0.38];
            let accent = super::theme::accent();
            // Горизонтальная шина маршрутизации
            painter.line_segment(
                [Pos2::new(c.x - r * 0.85, c.y), Pos2::new(c.x + r * 0.85, c.y)],
                Stroke::new((size * 0.08).clamp(1.0, 2.0), super::theme::hair_strong()),
            );
            for (i, h) in bars.iter().enumerate() {
                let x = c.x + (i as f32 - 2.0) * (size * 0.2);
                let dy = r * 0.82 * *h;
                let bar_col = if i >= 1 && i <= 3 { accent } else { col };
                let bar_st = Stroke::new((size * 0.13).clamp(1.5, 2.6), bar_col);
                painter.line_segment([Pos2::new(x, c.y - dy), Pos2::new(x, c.y + dy)], bar_st);
            }
        }
        UiIcon::Layers => {
            let pts = |dy: f32| {
                vec![
                    Pos2::new(c.x, c.y - r * 0.45 + dy),
                    Pos2::new(c.x + r * 0.82, c.y + dy),
                    Pos2::new(c.x, c.y + r * 0.45 + dy),
                    Pos2::new(c.x - r * 0.82, c.y + dy),
                    Pos2::new(c.x, c.y - r * 0.45 + dy),
                ]
            };
            painter.add(egui::Shape::line(pts(-r * 0.32), stroke));
            painter.add(egui::Shape::line(
                vec![
                    Pos2::new(c.x - r * 0.82, c.y + r * 0.25),
                    Pos2::new(c.x, c.y + r * 0.7),
                    Pos2::new(c.x + r * 0.82, c.y + r * 0.25),
                ],
                stroke,
            ));
        }
        UiIcon::Clock => {
            painter.circle_stroke(c, r * 0.86, stroke);
            painter.line_segment([c, Pos2::new(c.x, c.y - r * 0.46)], stroke);
            painter.line_segment([c, Pos2::new(c.x + r * 0.36, c.y + r * 0.2)], stroke);
        }
        UiIcon::Stopwatch => {
            let cc = Pos2::new(c.x, c.y + r * 0.1);
            painter.circle_stroke(cc, r * 0.76, stroke);
            painter.line_segment([Pos2::new(c.x - r * 0.3, c.y - r * 0.88), Pos2::new(c.x + r * 0.3, c.y - r * 0.88)], stroke);
            painter.line_segment([cc, Pos2::new(cc.x + r * 0.34, cc.y - r * 0.34)], stroke);
        }
        UiIcon::Cursor => {
            let pts = vec![
                Pos2::new(c.x - r * 0.55, c.y - r * 0.78),
                Pos2::new(c.x - r * 0.55, c.y + r * 0.72),
                Pos2::new(c.x - r * 0.08, c.y + r * 0.26),
                Pos2::new(c.x + r * 0.62, c.y + r * 0.26),
                Pos2::new(c.x - r * 0.55, c.y - r * 0.78),
            ];
            painter.add(egui::Shape::line(pts, stroke));
        }
        UiIcon::Cable => {
            let a = Pos2::new(c.x - r * 0.62, c.y + r * 0.62);
            let b = Pos2::new(c.x + r * 0.62, c.y - r * 0.62);
            painter.circle_stroke(a, r * 0.24, stroke);
            painter.circle_stroke(b, r * 0.24, stroke);
            painter.line_segment([Pos2::new(a.x + r * 0.18, a.y - r * 0.18), Pos2::new(b.x - r * 0.18, b.y + r * 0.18)], stroke);
        }
        UiIcon::Packet => {
            let box_r = Rect::from_center_size(c, Vec2::new(size * 0.92, size * 0.66));
            painter.rect_stroke(box_r, CornerRadius::same(2), stroke, StrokeKind::Inside);
            painter.add(egui::Shape::line(
                vec![box_r.left_top() + Vec2::new(1.0, 1.5), Pos2::new(c.x, c.y + r * 0.12), box_r.right_top() + Vec2::new(-1.0, 1.5)],
                stroke,
            ));
        }
        UiIcon::Shield => {
            draw_device_glyph(painter, c, DevKind::Ngfw, size * 0.92, col);
        }
        UiIcon::Trash => {
            painter.line_segment([Pos2::new(c.x - r * 0.75, c.y - r * 0.45), Pos2::new(c.x + r * 0.75, c.y - r * 0.45)], stroke);
            painter.line_segment([Pos2::new(c.x - r * 0.3, c.y - r * 0.78), Pos2::new(c.x + r * 0.3, c.y - r * 0.78)], stroke);
            let body = Rect::from_min_max(Pos2::new(c.x - r * 0.54, c.y - r * 0.45), Pos2::new(c.x + r * 0.54, c.y + r * 0.82));
            painter.rect_stroke(body, CornerRadius::same(2), stroke, StrokeKind::Inside);
        }
        UiIcon::ZoomIn => {
            let mc = Pos2::new(c.x - r * 0.12, c.y - r * 0.12);
            painter.circle_stroke(mc, r * 0.62, stroke);
            painter.line_segment([Pos2::new(mc.x + r * 0.44, mc.y + r * 0.44), Pos2::new(c.x + r * 0.82, c.y + r * 0.82)], stroke);
            painter.line_segment([Pos2::new(mc.x - r * 0.28, mc.y), Pos2::new(mc.x + r * 0.28, mc.y)], stroke);
            painter.line_segment([Pos2::new(mc.x, mc.y - r * 0.28), Pos2::new(mc.x, mc.y + r * 0.28)], stroke);
        }
        UiIcon::ZoomOut => {
            let mc = Pos2::new(c.x - r * 0.12, c.y - r * 0.12);
            painter.circle_stroke(mc, r * 0.62, stroke);
            painter.line_segment([Pos2::new(mc.x + r * 0.44, mc.y + r * 0.44), Pos2::new(c.x + r * 0.82, c.y + r * 0.82)], stroke);
            painter.line_segment([Pos2::new(mc.x - r * 0.28, mc.y), Pos2::new(mc.x + r * 0.28, mc.y)], stroke);
        }
        UiIcon::Fit => {
            let d = r * 0.76;
            let k = r * 0.36;
            for (sx, sy) in [(-1.0_f32, -1.0_f32), (1.0, -1.0), (-1.0, 1.0), (1.0, 1.0)] {
                let corner = Pos2::new(c.x + sx * d, c.y + sy * d);
                painter.line_segment([corner, Pos2::new(corner.x - sx * k, corner.y)], stroke);
                painter.line_segment([corner, Pos2::new(corner.x, corner.y - sy * k)], stroke);
            }
        }
        UiIcon::Undo => {
            painter.add(egui::Shape::line(
                vec![
                    Pos2::new(c.x - r * 0.35, c.y - r * 0.56),
                    Pos2::new(c.x - r * 0.76, c.y - r * 0.18),
                    Pos2::new(c.x - r * 0.35, c.y + r * 0.2),
                ],
                stroke,
            ));
            painter.add(egui::Shape::line(
                vec![
                    Pos2::new(c.x - r * 0.72, c.y - r * 0.18),
                    Pos2::new(c.x + r * 0.4, c.y - r * 0.18),
                    Pos2::new(c.x + r * 0.72, c.y + r * 0.12),
                    Pos2::new(c.x + r * 0.72, c.y + r * 0.56),
                ],
                stroke,
            ));
        }
        UiIcon::Redo => {
            painter.add(egui::Shape::line(
                vec![
                    Pos2::new(c.x + r * 0.35, c.y - r * 0.56),
                    Pos2::new(c.x + r * 0.76, c.y - r * 0.18),
                    Pos2::new(c.x + r * 0.35, c.y + r * 0.2),
                ],
                stroke,
            ));
            painter.add(egui::Shape::line(
                vec![
                    Pos2::new(c.x + r * 0.72, c.y - r * 0.18),
                    Pos2::new(c.x - r * 0.4, c.y - r * 0.18),
                    Pos2::new(c.x - r * 0.72, c.y + r * 0.12),
                    Pos2::new(c.x - r * 0.72, c.y + r * 0.56),
                ],
                stroke,
            ));
        }
        UiIcon::Terminal => {
            painter.add(egui::Shape::line(
                vec![
                    Pos2::new(c.x - r * 0.72, c.y - r * 0.44),
                    Pos2::new(c.x - r * 0.16, c.y),
                    Pos2::new(c.x - r * 0.72, c.y + r * 0.44),
                ],
                stroke,
            ));
            painter.line_segment([Pos2::new(c.x + r * 0.05, c.y + r * 0.46), Pos2::new(c.x + r * 0.78, c.y + r * 0.46)], stroke);
        }
        UiIcon::Sun => {
            painter.circle_stroke(c, r * 0.42, stroke);
            for i in 0..8 {
                let a = i as f32 * PI / 4.0;
                painter.line_segment(
                    [
                        Pos2::new(c.x + r * 0.65 * a.cos(), c.y + r * 0.65 * a.sin()),
                        Pos2::new(c.x + r * 0.9 * a.cos(), c.y + r * 0.9 * a.sin()),
                    ],
                    stroke,
                );
            }
        }
        UiIcon::Moon => {
            let mut pts = Vec::with_capacity(17);
            for i in 0..=16 {
                let a = -PI * 0.35 + PI * 1.45 * (i as f32 / 16.0);
                pts.push(Pos2::new(c.x + r * 0.76 * a.cos(), c.y + r * 0.76 * a.sin()));
            }
            painter.add(egui::Shape::line(pts, stroke));
        }
        UiIcon::Play => {
            let pts = vec![
                Pos2::new(c.x - r * 0.44, c.y - r * 0.62),
                Pos2::new(c.x + r * 0.64, c.y),
                Pos2::new(c.x - r * 0.44, c.y + r * 0.62),
            ];
            painter.add(egui::Shape::convex_polygon(pts, col, Stroke::NONE));
        }
        UiIcon::Pause => {
            let w = (size * 0.18).max(2.5);
            let h = size * 0.64;
            painter.rect_filled(Rect::from_center_size(Pos2::new(c.x - r * 0.32, c.y), Vec2::new(w, h)), CornerRadius::same(1), col);
            painter.rect_filled(Rect::from_center_size(Pos2::new(c.x + r * 0.32, c.y), Vec2::new(w, h)), CornerRadius::same(1), col);
        }
        UiIcon::StepBack => {
            painter.line_segment([Pos2::new(c.x - r * 0.56, c.y - r * 0.56), Pos2::new(c.x - r * 0.56, c.y + r * 0.56)], stroke);
            let pts = vec![
                Pos2::new(c.x + r * 0.56, c.y - r * 0.54),
                Pos2::new(c.x - r * 0.28, c.y),
                Pos2::new(c.x + r * 0.56, c.y + r * 0.54),
                Pos2::new(c.x + r * 0.56, c.y - r * 0.54),
            ];
            painter.add(egui::Shape::line(pts, stroke));
        }
        UiIcon::StepFwd => {
            painter.line_segment([Pos2::new(c.x + r * 0.56, c.y - r * 0.56), Pos2::new(c.x + r * 0.56, c.y + r * 0.56)], stroke);
            let pts = vec![
                Pos2::new(c.x - r * 0.56, c.y - r * 0.54),
                Pos2::new(c.x + r * 0.28, c.y),
                Pos2::new(c.x - r * 0.56, c.y + r * 0.54),
                Pos2::new(c.x - r * 0.56, c.y - r * 0.54),
            ];
            painter.add(egui::Shape::line(pts, stroke));
        }
        UiIcon::Eye => {
            draw_device_glyph(painter, c, DevKind::SiemServer, size * 0.92, col);
        }
        UiIcon::PanelRight => {
            let box_r = Rect::from_center_size(c, Vec2::splat(size * 0.88));
            painter.rect_stroke(box_r, CornerRadius::same(2), stroke, StrokeKind::Inside);
            painter.line_segment([Pos2::new(c.x + r * 0.28, box_r.top()), Pos2::new(c.x + r * 0.28, box_r.bottom())], stroke);
        }
        UiIcon::Reset => {
            let mut pts = Vec::with_capacity(15);
            for i in 0..=14 {
                let a = -PI * 0.2 + PI * 1.65 * (i as f32 / 14.0);
                pts.push(Pos2::new(c.x + r * 0.72 * a.cos(), c.y + r * 0.72 * a.sin()));
            }
            painter.add(egui::Shape::line(pts, stroke));
            let tip = Pos2::new(c.x + r * 0.72, c.y - r * 0.36);
            painter.line_segment([tip, Pos2::new(tip.x - r * 0.36, tip.y - r * 0.1)], stroke);
            painter.line_segment([tip, Pos2::new(tip.x - r * 0.08, tip.y + r * 0.36)], stroke);
        }
        UiIcon::Cat(cat) => {
            let k = match cat {
                Category::Routers => DevKind::Esr100,
                Category::Switches => DevKind::Mes2324,
                Category::Security => DevKind::CryptoGateway,
                Category::Wireless => DevKind::Wep3ax,
                Category::EndDevices => DevKind::Pc,
                Category::Telephony => DevKind::IpPhone,
                Category::Iot => DevKind::IotCamera,
            };
            draw_device_glyph(painter, c, k, size * 0.96, col);
        }
    }
}
