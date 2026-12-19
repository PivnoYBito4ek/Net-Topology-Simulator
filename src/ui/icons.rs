//! Векторные иконки оборудования NTS — без внешних изображений,
//! чтобы приложение оставалось компактным.

use crate::model::DevKind;
use egui::{Color32, CornerRadius, Painter, Pos2, Rect, Stroke, StrokeKind, Vec2};

use super::theme;

pub fn accent(kind: DevKind) -> Color32 {
    let (r, g, b) = kind.accent();
    Color32::from_rgb(r, g, b)
}

pub fn device_rect(center: Pos2, zoom: f32) -> Rect {
    Rect::from_center_size(center, Vec2::new(96.0, 74.0) * zoom)
}

pub fn draw(
    painter: &Painter,
    rect: Rect,
    kind: DevKind,
    selected: bool,
    hovered: bool,
    zoom: f32,
) {
    let c = accent(kind);
    let s = zoom.clamp(0.5, 2.0);
    // Тень
    let sh = rect.translate(Vec2::new(0.0, 2.0 * s));
    painter.rect_filled(sh, CornerRadius::same(9), Color32::from_black_alpha(70));

    if selected {
        painter.rect_stroke(
            rect.expand(4.0 * s),
            CornerRadius::same(11),
            Stroke::new(2.0 * s, theme::accent()),
            StrokeKind::Outside,
        );
    } else if hovered {
        painter.rect_stroke(
            rect.expand(3.0 * s),
            CornerRadius::same(10),
            Stroke::new(1.2 * s, theme::border()),
            StrokeKind::Outside,
        );
    }

    match kind {
        DevKind::Esr10
        | DevKind::Esr12v
        | DevKind::Esr20
        | DevKind::Esr100
        | DevKind::Esr200
        | DevKind::Esr1000
        | DevKind::Esr1200
        | DevKind::Esr1500
        | DevKind::Esr1700 => draw_router(painter, rect, c, s),
        DevKind::Mes2308
        | DevKind::Mes2408
        | DevKind::Mes2412
        | DevKind::Mes2424
        | DevKind::Mes2324
        | DevKind::Mes2308p
        | DevKind::Mes2408p
        | DevKind::Mes2412p
        | DevKind::Mes2424p
        | DevKind::Mes2324p => draw_switch(painter, rect, c, s),
        DevKind::Wep2ac | DevKind::Wep3ax | DevKind::Wep2acSmart => {
            draw_ap(painter, rect, c, s)
        }
        DevKind::Pc => draw_pc(painter, rect, c, s),
        DevKind::Laptop => draw_laptop(painter, rect, c, s),
        DevKind::Server => draw_server(painter, rect, c, s),
        DevKind::Printer => draw_printer(painter, rect, c, s),
        DevKind::Smartphone => draw_smartphone(painter, rect, c, s),
        DevKind::IpPhone => draw_phone(painter, rect, c, s),
        DevKind::Pbx => draw_pbx(painter, rect, c, s),
        DevKind::IotCamera => draw_camera(painter, rect, c, s),
        DevKind::IotSensor => draw_sensor(painter, rect, c, s),
        DevKind::IotThermostat => draw_thermostat(painter, rect, c, s),
        DevKind::IotLight => draw_light(painter, rect, c, s),
        DevKind::HomeGateway => draw_gateway(painter, rect, c, s),
        DevKind::WifiRouter => draw_ap(painter, rect, c, s),
        DevKind::Ngfw => draw_security_box(painter, rect, c, s, "NGFW"),
        DevKind::CryptoGateway => draw_security_box(painter, rect, c, s, "ГОСТ"),
        DevKind::IdsIps => draw_security_box(painter, rect, c, s, "IPS"),
        DevKind::SiemServer => draw_security_box(painter, rect, c, s, "SIEM"),
        DevKind::AaaServer => draw_security_box(painter, rect, c, s, "AAA"),
    }
}

fn draw_security_box(painter: &Painter, rect: Rect, c: Color32, s: f32, tag: &str) {
    let body = rect.shrink2(Vec2::new(6.0 * s, 8.0 * s));
    painter.rect_filled(body, CornerRadius::same(8), Color32::from_rgb(32, 36, 48));
    painter.rect_stroke(body, CornerRadius::same(8), Stroke::new(1.8 * s, c), StrokeKind::Inside);
    // Контур щита внутри
    let cx = body.center().x;
    let cy = body.center().y - 3.0 * s;
    let w = 13.0 * s;
    let h = 15.0 * s;
    let shield = vec![
        Pos2::new(cx, cy - h),
        Pos2::new(cx + w, cy - h * 0.55),
        Pos2::new(cx + w * 0.78, cy + h * 0.45),
        Pos2::new(cx, cy + h),
        Pos2::new(cx - w * 0.78, cy + h * 0.45),
        Pos2::new(cx - w, cy - h * 0.55),
    ];
    painter.add(egui::Shape::convex_polygon(
        shield,
        c.gamma_multiply(0.28),
        Stroke::new(1.5 * s, c),
    ));
    painter.text(
        Pos2::new(cx, body.bottom() - 9.0 * s),
        egui::Align2::CENTER_CENTER,
        tag,
        egui::FontId::proportional((10.5 * s).clamp(8.0, 14.0)),
        Color32::WHITE,
    );
}

fn draw_router(painter: &Painter, rect: Rect, c: Color32, s: f32) {
    let center = rect.center();
    let r = rect.height() * 0.40;
    painter.circle_filled(center, r, Color32::from_rgb(35, 41, 52));
    painter.circle_stroke(center, r, Stroke::new(1.6 * s, c));
    painter.circle_filled(center, r * 0.72, Color32::from_rgb(26, 31, 40));

    let a = r * 0.55;
    let st = Stroke::new(1.8 * s, c);
    // Горизонтальные стрелки
    painter.arrow(
        Pos2::new(center.x - a, center.y - r * 0.26),
        Vec2::new(a * 2.0, 0.0),
        st,
    );
    painter.arrow(
        Pos2::new(center.x + a, center.y + r * 0.26),
        Vec2::new(-a * 2.0, 0.0),
        st,
    );
    // Вертикальные стрелки
    painter.arrow(
        Pos2::new(center.x - r * 0.26, center.y + a),
        Vec2::new(0.0, -a * 2.0),
        st,
    );
    painter.arrow(
        Pos2::new(center.x + r * 0.26, center.y - a),
        Vec2::new(0.0, a * 2.0),
        st,
    );
}

fn draw_switch(painter: &Painter, rect: Rect, c: Color32, s: f32) {
    let body = Rect::from_center_size(
        rect.center(),
        Vec2::new(rect.width() * 0.86, rect.height() * 0.62),
    );
    painter.rect_filled(body, CornerRadius::same(6), Color32::from_rgb(32, 38, 48));
    painter.rect_stroke(
        body,
        CornerRadius::same(6),
        Stroke::new(1.5 * s, c),
        StrokeKind::Inside,
    );
    // Порты
    let n = 6;
    let w = body.width() / (n as f32 + 1.0);
    for i in 0..n {
        let x = body.left() + w * (i as f32 + 0.8);
        let pr = Rect::from_center_size(
            Pos2::new(x, body.bottom() - 6.0 * s),
            Vec2::new(4.0 * s, 5.0 * s),
        );
        painter.rect_filled(pr, CornerRadius::same(1), Color32::from_rgb(120, 200, 150));
    }
    // Стрелки обмена
    let st = Stroke::new(1.6 * s, c);
    painter.arrow(
        Pos2::new(body.left() + 8.0 * s, body.top() + 11.0 * s),
        Vec2::new(body.width() * 0.45, 0.0),
        st,
    );
    painter.arrow(
        Pos2::new(body.right() - 8.0 * s, body.top() + 11.0 * s),
        Vec2::new(-body.width() * 0.45, 0.0),
        st,
    );
}

fn draw_ap(painter: &Painter, rect: Rect, c: Color32, s: f32) {
    let body = Rect::from_center_size(
        Pos2::new(rect.center().x, rect.center().y + 6.0 * s),
        Vec2::new(rect.width() * 0.70, rect.height() * 0.46),
    );
    painter.rect_filled(body, CornerRadius::same(7), Color32::from_rgb(32, 38, 48));
    painter.rect_stroke(
        body,
        CornerRadius::same(7),
        Stroke::new(1.5 * s, c),
        StrokeKind::Inside,
    );
    // Антенна
    let top = Pos2::new(body.center().x, body.top() - 14.0 * s);
    painter.line_segment(
        [Pos2::new(body.center().x, body.top()), top],
        Stroke::new(1.5 * s, c),
    );
    painter.circle_filled(top, 2.0 * s, c);
    // Волны
    for i in 1..=2 {
        let r = 6.0 * s * i as f32;
        let mut pts = Vec::new();
        for k in 0..=12 {
            let ang = std::f32::consts::PI * (0.15 + 0.7 * k as f32 / 12.0);
            pts.push(Pos2::new(
                top.x - r * ang.cos(),
                top.y - r * ang.sin() * 0.7,
            ));
        }
        painter.add(egui::Shape::line(pts, Stroke::new(1.2 * s, c)));
    }
    // Индикатор
    painter.circle_filled(
        Pos2::new(body.right() - 8.0 * s, body.center().y),
        2.2 * s,
        theme::ok(),
    );
}

fn draw_pc(painter: &Painter, rect: Rect, c: Color32, s: f32) {
    let monitor = Rect::from_center_size(
        Pos2::new(rect.center().x, rect.center().y - 4.0 * s),
        Vec2::new(rect.width() * 0.80, rect.height() * 0.58),
    );
    painter.rect_filled(monitor, CornerRadius::same(4), Color32::from_rgb(30, 36, 46));
    painter.rect_stroke(
        monitor,
        CornerRadius::same(4),
        Stroke::new(1.5 * s, c),
        StrokeKind::Inside,
    );
    let screen = monitor.shrink2(Vec2::new(4.0 * s, 4.0 * s));
    painter.rect_filled(screen, CornerRadius::same(2), Color32::from_rgb(18, 44, 62));
    // Блик
    painter.rect_filled(
        Rect::from_min_size(screen.min, Vec2::new(screen.width() * 0.45, 2.0 * s)),
        CornerRadius::same(1),
        Color32::from_rgb(40, 90, 120),
    );
    // Подставка
    painter.line_segment(
        [
            Pos2::new(monitor.center().x, monitor.bottom()),
            Pos2::new(monitor.center().x, monitor.bottom() + 7.0 * s),
        ],
        Stroke::new(2.0 * s, c),
    );
    painter.line_segment(
        [
            Pos2::new(monitor.center().x - 10.0 * s, monitor.bottom() + 7.0 * s),
            Pos2::new(monitor.center().x + 10.0 * s, monitor.bottom() + 7.0 * s),
        ],
        Stroke::new(2.0 * s, c),
    );
}

fn draw_server(painter: &Painter, rect: Rect, c: Color32, s: f32) {
    let body = Rect::from_center_size(
        rect.center(),
        Vec2::new(rect.width() * 0.56, rect.height() * 0.78),
    );
    painter.rect_filled(body, CornerRadius::same(4), Color32::from_rgb(32, 38, 48));
    painter.rect_stroke(
        body,
        CornerRadius::same(4),
        Stroke::new(1.5 * s, c),
        StrokeKind::Inside,
    );
    for i in 0..4 {
        let y = body.top() + 7.0 * s + i as f32 * 8.0 * s;
        painter.line_segment(
            [
                Pos2::new(body.left() + 5.0 * s, y),
                Pos2::new(body.right() - 5.0 * s, y),
            ],
            Stroke::new(1.0 * s, Color32::from_rgb(70, 80, 95)),
        );
        painter.circle_filled(
            Pos2::new(body.right() - 8.0 * s, y + 3.0 * s),
            1.8 * s,
            if i == 0 { theme::ok() } else { c },
        );
    }
}

fn draw_gateway(painter: &Painter, rect: Rect, c: Color32, s: f32) {
    let body = Rect::from_center_size(
        Pos2::new(rect.center().x, rect.center().y + 5.0 * s),
        Vec2::new(rect.width() * 0.62, rect.height() * 0.48),
    );
    painter.rect_filled(body, CornerRadius::same(5), Color32::from_rgb(30, 38, 46));
    painter.rect_stroke(
        body,
        CornerRadius::same(5),
        Stroke::new(1.5 * s, c),
        StrokeKind::Inside,
    );
    // антенна
    painter.line_segment(
        [
            Pos2::new(rect.center().x, body.top()),
            Pos2::new(rect.center().x, body.top() - 12.0 * s),
        ],
        Stroke::new(1.4 * s, c),
    );
    painter.circle_filled(
        Pos2::new(rect.center().x, body.top() - 13.0 * s),
        2.2 * s,
        c,
    );
    // индикаторы
    for i in 0..3 {
        painter.circle_filled(
            Pos2::new(body.left() + 8.0 * s + i as f32 * 7.0 * s, body.center().y),
            1.8 * s,
            if i == 0 { theme::ok() } else { c },
        );
    }
}

/// Мини-иконка для палитры.
pub fn palette_icon(painter: &Painter, rect: Rect, kind: DevKind) {    draw(painter, rect, kind, false, false, 0.62);
}

pub fn cable_color(kind: crate::model::CableType) -> Color32 {
    use crate::model::CableType::*;
    match kind {
        Straight => Color32::from_rgb(120, 132, 150),
        Crossover => Color32::from_rgb(214, 140, 60),
        Fiber => Color32::from_rgb(80, 200, 190),
    }
}

fn draw_laptop(painter: &Painter, rect: Rect, c: Color32, s: f32) {
    let screen = Rect::from_center_size(
        Pos2::new(rect.center().x, rect.center().y - 7.0 * s),
        Vec2::new(rect.width() * 0.74, rect.height() * 0.42),
    );
    painter.rect_filled(screen, CornerRadius::same(3), Color32::from_rgb(30, 36, 46));
    painter.rect_stroke(
        screen,
        CornerRadius::same(3),
        Stroke::new(1.4 * s, c),
        StrokeKind::Inside,
    );
    let inner = screen.shrink2(Vec2::new(3.0 * s, 3.0 * s));
    painter.rect_filled(inner, CornerRadius::same(2), Color32::from_rgb(20, 48, 66));
    let base = Rect::from_center_size(
        Pos2::new(rect.center().x, screen.bottom() + 7.0 * s),
        Vec2::new(rect.width() * 0.88, 6.0 * s),
    );
    painter.rect_filled(base, CornerRadius::same(3), Color32::from_rgb(40, 47, 58));
    painter.rect_stroke(
        base,
        CornerRadius::same(3),
        Stroke::new(1.2 * s, c),
        StrokeKind::Inside,
    );
}

fn draw_printer(painter: &Painter, rect: Rect, c: Color32, s: f32) {
    let paper = Rect::from_center_size(
        Pos2::new(rect.center().x, rect.top() + 12.0 * s),
        Vec2::new(rect.width() * 0.42, rect.height() * 0.26),
    );
    painter.rect_filled(paper, CornerRadius::same(1), Color32::from_rgb(225, 228, 232));
    let body = Rect::from_center_size(
        Pos2::new(rect.center().x, rect.center().y + 6.0 * s),
        Vec2::new(rect.width() * 0.74, rect.height() * 0.44),
    );
    painter.rect_filled(body, CornerRadius::same(4), Color32::from_rgb(38, 44, 55));
    painter.rect_stroke(
        body,
        CornerRadius::same(4),
        Stroke::new(1.4 * s, c),
        StrokeKind::Inside,
    );
    painter.circle_filled(
        Pos2::new(body.right() - 9.0 * s, body.top() + 7.0 * s),
        2.2 * s,
        theme::ok(),
    );
    painter.rect_filled(
        Rect::from_center_size(
            Pos2::new(body.center().x, body.bottom() - 5.0 * s),
            Vec2::new(body.width() * 0.6, 3.0 * s),
        ),
        CornerRadius::same(1),
        Color32::from_rgb(220, 222, 226),
    );
}

fn draw_smartphone(painter: &Painter, rect: Rect, c: Color32, s: f32) {
    let body = Rect::from_center_size(
        rect.center(),
        Vec2::new(rect.width() * 0.36, rect.height() * 0.76),
    );
    painter.rect_filled(body, CornerRadius::same(6), Color32::from_rgb(30, 36, 46));
    painter.rect_stroke(
        body,
        CornerRadius::same(6),
        Stroke::new(1.4 * s, c),
        StrokeKind::Inside,
    );
    let screen = body.shrink2(Vec2::new(3.0 * s, 6.0 * s));
    painter.rect_filled(screen, CornerRadius::same(3), Color32::from_rgb(26, 70, 92));
    painter.line_segment(
        [
            Pos2::new(screen.center().x - 6.0 * s, screen.center().y + 6.0 * s),
            Pos2::new(screen.center().x + 6.0 * s, screen.center().y + 6.0 * s),
        ],
        Stroke::new(1.0 * s, Color32::from_rgb(120, 200, 230)),
    );
}

fn draw_phone(painter: &Painter, rect: Rect, c: Color32, s: f32) {
    let body = Rect::from_center_size(
        Pos2::new(rect.center().x, rect.center().y + 5.0 * s),
        Vec2::new(rect.width() * 0.60, rect.height() * 0.50),
    );
    painter.rect_filled(body, CornerRadius::same(4), Color32::from_rgb(36, 42, 52));
    painter.rect_stroke(
        body,
        CornerRadius::same(4),
        Stroke::new(1.4 * s, c),
        StrokeKind::Inside,
    );
    // экран
    let screen = Rect::from_min_size(
        Pos2::new(body.left() + 4.0 * s, body.top() + 4.0 * s),
        Vec2::new(body.width() * 0.52, body.height() * 0.34),
    );
    painter.rect_filled(screen, CornerRadius::same(1), Color32::from_rgb(22, 64, 78));
    // клавиши
    for row in 0..2 {
        for col in 0..3 {
            painter.rect_filled(
                Rect::from_min_size(
                    Pos2::new(
                        body.left() + 5.0 * s + col as f32 * 7.0 * s,
                        screen.bottom() + 4.0 * s + row as f32 * 5.0 * s,
                    ),
                    Vec2::new(4.5 * s, 3.5 * s),
                ),
                CornerRadius::same(1),
                Color32::from_rgb(90, 98, 110),
            );
        }
    }
    // трубка
    let handset = Rect::from_min_size(
        Pos2::new(body.right() - 9.0 * s, body.top() - 4.0 * s),
        Vec2::new(6.0 * s, 20.0 * s),
    );
    painter.rect_filled(handset, CornerRadius::same(3), c);
}

fn draw_pbx(painter: &Painter, rect: Rect, c: Color32, s: f32) {
    let body = Rect::from_center_size(
        rect.center(),
        Vec2::new(rect.width() * 0.62, rect.height() * 0.74),
    );
    painter.rect_filled(body, CornerRadius::same(4), Color32::from_rgb(32, 38, 48));
    painter.rect_stroke(
        body,
        CornerRadius::same(4),
        Stroke::new(1.5 * s, c),
        StrokeKind::Inside,
    );
    for i in 0..5 {
        let y = body.top() + 8.0 * s + i as f32 * 8.0 * s;
        painter.line_segment(
            [
                Pos2::new(body.left() + 5.0 * s, y),
                Pos2::new(body.right() - 12.0 * s, y),
            ],
            Stroke::new(1.0 * s, Color32::from_rgb(80, 90, 104)),
        );
        painter.circle_filled(
            Pos2::new(body.right() - 7.0 * s, y),
            1.7 * s,
            if i % 2 == 0 { theme::ok() } else { c },
        );
    }
}

fn draw_camera(painter: &Painter, rect: Rect, c: Color32, s: f32) {
    let dome = Rect::from_center_size(
        Pos2::new(rect.center().x, rect.center().y + 4.0 * s),
        Vec2::new(rect.width() * 0.62, rect.height() * 0.50),
    );
    painter.rect_filled(dome, CornerRadius::same(12), Color32::from_rgb(34, 40, 50));
    painter.rect_stroke(
        dome,
        CornerRadius::same(12),
        Stroke::new(1.4 * s, c),
        StrokeKind::Inside,
    );
    painter.circle_filled(
        Pos2::new(dome.center().x, dome.center().y),
        7.0 * s,
        Color32::from_rgb(20, 26, 34),
    );
    painter.circle_stroke(
        Pos2::new(dome.center().x, dome.center().y),
        7.0 * s,
        Stroke::new(1.4 * s, c),
    );
    painter.circle_filled(
        Pos2::new(dome.center().x + 2.0 * s, dome.center().y - 2.0 * s),
        2.0 * s,
        Color32::from_rgb(90, 190, 230),
    );
    painter.line_segment(
        [
            Pos2::new(rect.center().x, dome.top() - 6.0 * s),
            Pos2::new(rect.center().x, dome.top()),
        ],
        Stroke::new(1.4 * s, c),
    );
}

fn draw_sensor(painter: &Painter, rect: Rect, c: Color32, s: f32) {
    let body = Rect::from_center_size(
        Pos2::new(rect.center().x, rect.center().y + 8.0 * s),
        Vec2::new(rect.width() * 0.46, rect.height() * 0.38),
    );
    painter.rect_filled(body, CornerRadius::same(4), Color32::from_rgb(34, 42, 50));
    painter.rect_stroke(
        body,
        CornerRadius::same(4),
        Stroke::new(1.4 * s, c),
        StrokeKind::Inside,
    );
    painter.circle_filled(
        Pos2::new(body.center().x, body.center().y),
        3.0 * s,
        c,
    );
    let top = Pos2::new(body.center().x, body.top() - 12.0 * s);
    painter.line_segment(
        [Pos2::new(body.center().x, body.top()), top],
        Stroke::new(1.4 * s, c),
    );
    for i in 1..=2 {
        let r = 5.0 * s * i as f32;
        let mut pts = Vec::new();
        for k in 0..=10 {
            let ang = std::f32::consts::PI * (0.15 + 0.7 * k as f32 / 10.0);
            pts.push(Pos2::new(top.x - r * ang.cos(), top.y - r * ang.sin() * 0.8));
        }
        painter.add(egui::Shape::line(pts, Stroke::new(1.1 * s, c)));
    }
}

fn draw_thermostat(painter: &Painter, rect: Rect, c: Color32, s: f32) {
    let center = rect.center();
    let r = rect.height() * 0.34;
    painter.circle_filled(center, r, Color32::from_rgb(34, 40, 50));
    painter.circle_stroke(center, r, Stroke::new(2.0 * s, c));
    // шкала
    for i in 0..12 {
        let ang = std::f32::consts::TAU * i as f32 / 12.0;
        let a = Pos2::new(center.x + (r - 4.0 * s) * ang.cos(), center.y + (r - 4.0 * s) * ang.sin());
        let b = Pos2::new(center.x + (r - 8.0 * s) * ang.cos(), center.y + (r - 8.0 * s) * ang.sin());
        painter.line_segment([a, b], Stroke::new(1.0 * s, Color32::from_rgb(90, 100, 116)));
    }
    painter.line_segment(
        [center, Pos2::new(center.x + r * 0.55, center.y - r * 0.35)],
        Stroke::new(2.0 * s, theme::accent()),
    );
    painter.circle_filled(center, 2.5 * s, theme::accent());
}

fn draw_light(painter: &Painter, rect: Rect, c: Color32, s: f32) {
    let center = Pos2::new(rect.center().x, rect.center().y - 5.0 * s);
    let r = rect.height() * 0.26;
    painter.circle_filled(center, r, Color32::from_rgb(52, 48, 30));
    painter.circle_stroke(center, r, Stroke::new(1.6 * s, c));
    // лучи
    for i in 0..8 {
        let ang = std::f32::consts::TAU * i as f32 / 8.0;
        let a = Pos2::new(center.x + (r + 2.0 * s) * ang.cos(), center.y + (r + 2.0 * s) * ang.sin());
        let b = Pos2::new(center.x + (r + 6.0 * s) * ang.cos(), center.y + (r + 6.0 * s) * ang.sin());
        painter.line_segment([a, b], Stroke::new(1.1 * s, c));
    }
    // цоколь
    painter.rect_filled(
        Rect::from_center_size(
            Pos2::new(center.x, center.y + r + 9.0 * s),
            Vec2::new(12.0 * s, 5.0 * s),
        ),
        CornerRadius::same(1),
        Color32::from_rgb(120, 128, 140),
    );
}