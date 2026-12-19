//! Рабочая область: сетка, устройства, кабели, порты, анимация пакетов,
//! перемещение и соединение устройств.

use super::icons;
use super::theme;
use super::{App, Tool};
use crate::model::*;
use egui::{
    Align2, Color32, FontId, Pos2, Rect, RichText, Sense, Stroke, StrokeKind, Ui, Vec2,
};

pub fn show(app: &mut App, ui: &mut Ui) {
    let (resp, painter) = ui.allocate_painter(ui.available_size(), Sense::click_and_drag());
    let rect = resp.rect;
    app.canvas_rect = rect;
    if app.fit_pending {
        app.fit_pending = false;
        app.fit_view();
    }
    if app.settings.bg_mode == crate::settings::BgMode::Theme {
        painter.rect_filled(rect, 0, theme::canvas());
    } else {
        // фон рисуется отдельным слоем под панелями — холст оставляем прозрачным
        painter.rect_filled(
            rect,
            0,
            egui::Color32::from_rgba_unmultiplied(0, 0, 0, 110),
        );
    }

    if app.settings.grid {
        draw_grid(&painter, rect, app);
    }

    // ----- связи -----
    for l in &app.topo.links {
        let (Some(da), Some(db)) = (app.topo.device(l.a.dev), app.topo.device(l.b.dev)) else {
            continue;
        };
        let a = w2s(app, rect, da.pos);
        let b = w2s(app, rect, db.pos);
        let sel = app.selected_link == Some(l.id);
        let color = icons::cable_color(l.cable);
        let width = if sel { 3.6 } else { 2.2 } * app.zoom.clamp(0.6, 1.6);
        let pts = link_points(a, b, app.settings.curved_links);
        if sel {
            painter.add(egui::Shape::line(
                pts.clone(),
                Stroke::new(width + 4.0, theme::accent().gamma_multiply(0.35)),
            ));
        }
        painter.add(egui::Shape::line(pts.clone(), Stroke::new(width, color)));
        // маркер середины
        let mid = pts[pts.len() / 2];
        painter.circle_filled(mid, (2.5 * app.zoom).clamp(1.5, 4.0), color);
    }

    // ----- беспроводной сигнал: зона покрытия, радиоканал, процент -----
    draw_wireless(app, &painter, rect);

    // ----- ожидающее соединение -----
    if let Some(ep) = app.pending {
        if let Some(d) = app.topo.device(ep.dev) {
            let p = port_screen(app, rect, d, ep.port);
            if let Some(mouse) = resp.hover_pos() {
                painter.line_segment(
                    [p, mouse],
                    Stroke::new(1.6, theme::accent().gamma_multiply(0.9)),
                );
                painter.circle_filled(mouse, 3.0, theme::accent());
            }
            painter.circle_filled(p, 4.0, theme::accent());
        }
    }

    // ----- устройства -----
    let mut hovered_dev = None;
    let mut hovered_link = None;
    if let Some(pos) = resp.hover_pos() {
        hovered_dev = hit_device(app, pos);
        if hovered_dev.is_none() {
            hovered_link = hit_link(app, pos);
        }
    }
    if hovered_dev.is_some() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    } else if hovered_link.is_some() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }

    for d in app.topo.devices.values() {
        let center = w2s(app, rect, d.pos);
        let icon_rect = Rect::from_center_size(
            center,
            Vec2::new(96.0, 74.0) * app.zoom * app.settings.icon_scale,
        );
        if !rect.intersects(icon_rect.expand(80.0)) {
            continue;
        }
        let selected = app.selected == Some(d.id);
        let hovered = hovered_dev == Some(d.id);
        icons::draw(&painter, icon_rect, d.kind, selected, hovered, app.zoom);

        // порты
        if app.settings.ports {
            for (i, p) in d.ports.iter().enumerate() {
                let pp = port_screen(app, rect, d, i);
                let linked = app.topo.link_at_port(d.id, i).is_some();
                let color = if !p.enabled {
                    theme::err()
                } else if linked {
                    theme::ok()
                } else {
                    Color32::from_rgb(110, 120, 136)
                };
                painter.circle_filled(pp, (2.6 * app.zoom).clamp(1.6, 4.0), color);
            }
        }

        // подписи
        if app.settings.labels {
            let fs = (13.0 * app.zoom).clamp(9.0, 17.0);
            painter.text(
                Pos2::new(center.x, icon_rect.bottom() + 10.0 * app.zoom),
                Align2::CENTER_TOP,
                &d.name,
                FontId::proportional(fs),
                theme::text(),
            );
            let mut parts: Vec<String> = Vec::new();
            if app.settings.show_model {
                parts.push(d.model().to_string());
            }
            if app.settings.show_ip {
                if let Some(ip) = d.ports.iter().find_map(|p| p.ip.map(|n| n.addr.to_string())) {
                    parts.push(ip);
                }
            }
            if !parts.is_empty() {
                painter.text(
                    Pos2::new(center.x, icon_rect.bottom() + 26.0 * app.zoom),
                    Align2::CENTER_TOP,
                    parts.join(" · "),
                    FontId::proportional(fs * 0.82),
                    theme::muted(),
                );
            }
        }
    }

    // ----- призрак нового устройства в режиме постановки -----
    if let Some(kind) = app.placing {
        if let Some(mouse) = resp.hover_pos() {
            let wpos = snapped_world(app, rect, mouse);
            let center = w2s(app, rect, (wpos.x, wpos.y));
            let icon_rect = Rect::from_center_size(
                center,
                Vec2::new(96.0, 74.0) * app.zoom * app.settings.icon_scale,
            );
            painter.rect_filled(
                icon_rect.expand(6.0),
                8.0,
                theme::accent().gamma_multiply(0.22),
            );
            painter.rect_stroke(
                icon_rect.expand(6.0),
                8.0,
                Stroke::new(1.5, theme::accent()),
                StrokeKind::Inside,
            );
            icons::draw(&painter, icon_rect, kind, false, true, app.zoom);
            painter.text(
                Pos2::new(center.x, icon_rect.bottom() + 8.0),
                Align2::CENTER_TOP,
                kind.title_ru(),
                FontId::proportional((12.0 * app.zoom).clamp(9.0, 15.0)),
                theme::accent(),
            );
            ui.ctx().set_cursor_icon(egui::CursorIcon::Crosshair);
        }
    }

    // ----- подписи интерфейсов -----
    if app.settings.port_labels && app.zoom > 0.45 {
        draw_interface_labels(app, &painter, rect, hovered_dev);
    }

    // ----- анимация пакета -----
    draw_anim(app, &painter, rect);

    // ----- выбор интерфейса (диалог как в примере INT-TAKE) -----
    draw_iface_picker(app, ui);

    // ----- подсказка на пустом поле -----
    if app.topo.devices.is_empty() {
        painter.text(
            rect.center(),
            Align2::CENTER_CENTER,
            "Добавьте оборудование из палитры слева\nили нажмите F5 для демо-топологии",
            FontId::proportional(17.0),
            theme::muted(),
        );
    }

    // ----- ввод -----
    if resp.clicked() {
        if let Some(pos) = resp.interact_pointer_pos() {
            if app.placing.is_some() {
                let kind = app.placing.take().unwrap();
                let wpos = snapped_world(app, rect, pos);
                let id = app.topo.add_device(kind, (wpos.x, wpos.y));
                app.dirty = true;
                app.select(Some(id));
                if let Some(d) = app.topo.device(id) {
                    let msg = format!("Размещено: {} ({})", d.name, d.model());
                    app.log_line(msg);
                }
            } else if app.simulation
                && app
                    .anim_env
                    .map(|(ep, _)| ep.distance(pos) <= 20.0)
                    .unwrap_or(false)
            {
                let hop = app.anim_env.map(|(_, h)| h).unwrap_or(0);
                let path = app.anim.as_ref().map(|a| a.path.clone()).unwrap_or_default();
                let ri = app.pdu_records.len().saturating_sub(1);
                app.open_packet_info(ri, hop, &path);
            } else {
            match app.tool {
                Tool::Select => {
                    if let Some(id) = hovered_dev {
                        app.select(Some(id));
                        app.selected_link = None;
                    } else if let Some(lid) = hovered_link {
                        app.selected = None;
                        app.selected_link = Some(lid);
                        app.name_for = None;
                    } else {
                        app.select(None);
                        app.selected_link = None;
                    }
                }
                Tool::Connect => handle_connect_click(app, pos),
                Tool::SimplePdu => handle_simple_pdu_click(app, pos),
                Tool::Delete => {
                    if let Some(id) = hovered_dev {
                        app.select(Some(id));
                        app.delete_selected();
                    } else if let Some(lid) = hovered_link {
                        app.topo.disconnect(lid);
                        app.dirty = true;
                        app.log_line("Связь удалена");
                    }
                }
            }
            }
        }
    }

    if resp.double_clicked() {
        if let Some(id) = hovered_dev {
            super::device::open(app, id);
        }
    }

    // Контекстное меню: цель фиксируется в момент правого клика и не
    // зависит от того, куда потом ушёл курсор.
    if resp.secondary_clicked() {
        if let Some(pos) = resp.interact_pointer_pos() {
            let target = if let Some(id) = hit_device(app, pos) {
                app.select(Some(id));
                super::CtxTarget::Device(id)
            } else if let Some(lid) = hit_link(app, pos) {
                app.selected = None;
                app.selected_link = Some(lid);
                super::CtxTarget::Link(lid)
            } else {
                super::CtxTarget::Canvas
            };
            app.ctx_menu = Some(super::CtxMenu {
                pos,
                target,
                opened_at: app.time,
            });
        }
    }

    // перетаскивание
    if resp.drag_started() {
        if let Some(pos) = resp.interact_pointer_pos() {
            if app.tool == Tool::Select {
                if let Some(id) = hit_device(app, pos) {
                    app.select(Some(id));
                    app.drag = Some(super::DragState {
                        dev: Some(id),
                        last: pos,
                    });
                } else {
                    app.drag = Some(super::DragState { dev: None, last: pos });
                }
            }
        }
    }
    if resp.dragged() {
        if let Some(st) = app.drag {
            if let Some(pos) = resp.interact_pointer_pos() {
                let delta = pos - st.last;
                match st.dev {
                    Some(id) => {
                        if let Some(d) = app.topo.device_mut(id) {
                            d.pos.0 += delta.x / app.zoom;
                            d.pos.1 += delta.y / app.zoom;
                        }
                        app.dirty = true;
                    }
                    None => app.pan += delta,
                }
                app.drag = Some(super::DragState {
                    dev: st.dev,
                    last: pos,
                });
            }
        }
    }
    if resp.drag_stopped() {
        app.drag = None;
    }

    // зум колесом
    if resp.hovered() {
        let scroll = ui.input(|i| i.raw_scroll_delta.y);
        if scroll.abs() > 0.01 {
            if let Some(p) = resp.hover_pos() {
                let before = s2w(app, rect, p);
                let nz = (app.zoom * (1.0 + scroll * 0.0016)).clamp(0.3, 2.5);
                app.zoom = nz;
                app.pan = p - rect.min - Vec2::new(before.x, before.y) * nz;
            }
        }
    }

    // подсветка выбранной связи
    if let Some(lid) = app.selected_link {
        if let Some(l) = app.topo.links.iter().find(|l| l.id == lid) {
            if let (Some(da), Some(db)) = (app.topo.device(l.a.dev), app.topo.device(l.b.dev)) {
                let a = w2s(app, rect, da.pos);
                let b = w2s(app, rect, db.pos);
                let pts = link_points(a, b, app.settings.curved_links);
                painter.circle_filled(pts[pts.len() / 2], 4.0, theme::accent());
            }
        }
    }

    draw_context_menu(app, ui);
}

enum CtxAct {
    OpenCli(DevId),
    Config(DevId),
    Program(DevId),
    Select(DevId),
    DeleteDev(DevId),
    DeleteLink(LinkId),
    Demo,
    NewTopo,
    Settings,
    Fit,
}

fn draw_context_menu(app: &mut App, ui: &mut Ui) {
    let Some(menu) = app.ctx_menu else {
        return;
    };
    let mut act: Option<CtxAct> = None;
    let area = egui::Area::new(egui::Id::new("canvas_ctx_menu"))
        .order(egui::Order::Foreground)
        .fixed_pos(menu.pos)
        .show(ui.ctx(), |ui| {
            egui::Frame::popup(ui.style()).show(ui, |ui| {
                ui.set_min_width(210.0);
                ui.spacing_mut().button_padding = egui::vec2(10.0, 5.0);
                match menu.target {
                    super::CtxTarget::Device(id) => {
                        if let Some(d) = app.topo.device(id) {
                            ui.label(
                                RichText::new(format!("{} · {}", d.name, d.model())).strong(),
                            );
                            if d.kind.is_phone() {
                                ui.label(
                                    RichText::new(format!(
                                        "{} · номер {}",
                                        d.voip.protocol.to_uppercase(),
                                        if d.voip.number.is_empty() {
                                            "—"
                                        } else {
                                            &d.voip.number
                                        }
                                    ))
                                    .small()
                                    .color(theme::muted()),
                                );
                            }
                            ui.separator();
                        }
                        if ui.button("Открыть CLI").clicked() {
                            act = Some(CtxAct::OpenCli(id));
                        }
                        if ui.button("Конфигурация").clicked() {
                            act = Some(CtxAct::Config(id));
                        }
                        let programmable = app
                            .topo
                            .device(id)
                            .map(|d| d.kind.is_programmable())
                            .unwrap_or(false);
                        if programmable && ui.button("Программа").clicked() {
                            act = Some(CtxAct::Program(id));
                        }
                        if ui.button("Свойства / переименовать").clicked() {
                            act = Some(CtxAct::Select(id));
                        }
                        ui.separator();
                        if ui.button("Удалить устройство").clicked() {
                            act = Some(CtxAct::DeleteDev(id));
                        }
                    }
                    super::CtxTarget::Link(lid) => {
                        if let Some(l) = app.topo.links.iter().find(|l| l.id == lid) {
                            if let (Some(da), Some(db)) =
                                (app.topo.device(l.a.dev), app.topo.device(l.b.dev))
                            {
                                ui.label(
                                    RichText::new(format!("{} ↔ {}", da.name, db.name)).strong(),
                                );
                                ui.label(
                                    RichText::new(l.cable.title_ru())
                                        .small()
                                        .color(theme::muted()),
                                );
                                ui.separator();
                            }
                        }
                        if ui.button("Удалить связь").clicked() {
                            act = Some(CtxAct::DeleteLink(lid));
                        }
                    }
                    super::CtxTarget::Canvas => {
                        ui.label(RichText::new("Рабочая область").strong());
                        ui.separator();
                        if ui.button("Демо-топология").clicked() {
                            act = Some(CtxAct::Demo);
                        }
                        if ui.button("Новая топология").clicked() {
                            act = Some(CtxAct::NewTopo);
                        }
                        ui.separator();
                        if ui.button("Внешний вид…").clicked() {
                            act = Some(CtxAct::Settings);
                        }
                        if ui.button("Вписать всё").clicked() {
                            act = Some(CtxAct::Fit);
                        }
                    }
                }
            });
        });
    let rect = area.response.rect;
    let clicked_outside = ui.input(|i| i.pointer.any_click())
        && ui
            .input(|i| i.pointer.interact_pos())
            .map(|p| !rect.contains(p))
            .unwrap_or(false)
        && app.time > menu.opened_at + 0.15;
    let esc = ui.input(|i| i.key_pressed(egui::Key::Escape));
    match act {
        Some(CtxAct::OpenCli(id)) => app.open_cli(id),
        Some(CtxAct::Config(id)) => {
            app.cli_dev = Some(id);
            app.bottom_tab = super::BottomTab::Config;
            app.select(Some(id));
        }
        Some(CtxAct::Program(id)) => {
            app.select(Some(id));
            app.bottom_tab = super::BottomTab::Program;
        }
        Some(CtxAct::Select(id)) => app.select(Some(id)),
        Some(CtxAct::DeleteDev(id)) => {
            app.select(Some(id));
            app.delete_selected();
        }
        Some(CtxAct::DeleteLink(lid)) => {
            app.topo.disconnect(lid);
            app.selected_link = None;
            app.dirty = true;
            app.log_line("Связь удалена");
        }
        Some(CtxAct::Demo) => app.load_demo(),
        Some(CtxAct::NewTopo) => app.new_topology(),
        Some(CtxAct::Settings) => app.dialog = super::Dialog::Settings,
        Some(CtxAct::Fit) => app.fit_view(),
        None => {}
    }
    if act.is_some() || clicked_outside || esc {
        app.ctx_menu = None;
    }
}

fn link_points(a: Pos2, b: Pos2, curved: bool) -> Vec<Pos2> {
    if !curved {
        return vec![a, b];
    }
    let d = b - a;
    let len = d.length();
    if len < 1.0 {
        return vec![a, b];
    }
    let normal = Vec2::new(-d.y, d.x) / len;
    let ctrl = a.lerp(b, 0.5) + normal * (len * 0.12).min(36.0);
    let mut pts = Vec::with_capacity(17);
    let (av, cv, bv) = (a.to_vec2(), ctrl.to_vec2(), b.to_vec2());
    for i in 0..=16 {
        let t = i as f32 / 16.0;
        let it = 1.0 - t;
        pts.push((av * (it * it) + cv * (2.0 * it * t) + bv * (t * t)).to_pos2());
    }
    pts
}

fn edge_point(center: Pos2, half: Vec2, toward: Pos2) -> Pos2 {
    let d = toward - center;
    let ax = if d.x.abs() > 0.01 {
        half.x / d.x.abs()
    } else {
        f32::MAX
    };
    let ay = if d.y.abs() > 0.01 {
        half.y / d.y.abs()
    } else {
        f32::MAX
    };
    let t = ax.min(ay);
    center + d * t
}

/// Подписи подключённых интерфейсов у концов кабелей (как в Packet Tracer)
/// и панель всех портов при наведении/выборе устройства.
fn draw_interface_labels(
    app: &App,
    painter: &egui::Painter,
    rect: Rect,
    hovered: Option<DevId>,
) {
    let z = app.zoom.clamp(0.45, 2.5);
    let fs = (12.5 * z).clamp(9.5, 13.5);
    let font = FontId::monospace(fs);
    let half_base = Vec2::new(48.0, 37.0) * app.settings.icon_scale * app.zoom;

    for l in &app.topo.links {
        let (Some(da), Some(db)) = (app.topo.device(l.a.dev), app.topo.device(l.b.dev)) else {
            continue;
        };
        let ca = w2s(app, rect, da.pos);
        let cb = w2s(app, rect, db.pos);
        let sel = app.selected_link == Some(l.id);
        for (d, my_center, other_center, port_idx) in [
            (da, ca, cb, l.a.port),
            (db, cb, ca, l.b.port),
        ] {
            let Some(p) = d.ports.get(port_idx) else {
                continue;
            };
            let anchor = edge_point(my_center, half_base, other_center);
            let dir = (other_center - my_center).normalized();
            if !dir.x.is_finite() || !dir.y.is_finite() {
                continue;
            }
            let perp = Vec2::new(-dir.y, dir.x) * (9.0 * z);
            let lp = anchor + dir * (16.0 * z) + perp;
            let active = sel || hovered == Some(d.id) || app.selected == Some(d.id);
            let color = if !p.enabled {
                theme::err()
            } else if active {
                theme::accent()
            } else {
                theme::text()
            };
            let text = p.name.clone();
            let w = text.chars().count() as f32 * fs * 0.64 + 9.0;
            let h = fs + 6.0;
            let r = Rect::from_center_size(lp, Vec2::new(w, h));
            painter.rect_filled(
                r.translate(Vec2::new(0.0, 1.0)),
                3.0,
                Color32::from_black_alpha(70),
            );
            painter.rect_filled(r, 3.0, theme::panel3().gamma_multiply(0.97));
            painter.rect_stroke(
                r,
                3.0,
                Stroke::new(1.0, color.gamma_multiply(0.7)),
                StrokeKind::Inside,
            );
            painter.text(
                r.center(),
                Align2::CENTER_CENTER,
                &text,
                font.clone(),
                color,
            );
            // маркер подключённого порта на границе иконки
            painter.circle_filled(
                anchor,
                (2.3 * z).clamp(1.4, 3.6),
                if p.enabled { theme::ok() } else { theme::err() },
            );
        }
    }

    // Панель всех интерфейсов устройства.
    if let Some(id) = hovered.or(app.selected) {
        let Some(d) = app.topo.device(id) else {
            return;
        };
        let center = w2s(app, rect, d.pos);
        let icon = Rect::from_center_size(
            center,
            Vec2::new(96.0, 74.0) * app.zoom * app.settings.icon_scale,
        );
        let mut lines: Vec<(String, Color32)> = Vec::new();
        let max_lines = 13usize;
        for (i, p) in d.ports.iter().enumerate() {
            if lines.len() >= max_lines {
                lines.push((
                    format!("… ещё {} портов", d.ports.len() - max_lines),
                    theme::muted(),
                ));
                break;
            }
            let link = app.topo.link_at_port(id, i);
            let linked = link.is_some();
            let peer = link
                .and_then(|l| {
                    let (od, op) = if l.a.dev == id {
                        (l.b.dev, l.b.port)
                    } else {
                        (l.a.dev, l.a.port)
                    };
                    app.topo.device(od).map(|x| {
                        format!(
                            "{}:{}",
                            x.name,
                            x.ports.get(op).map(|q| q.name.clone()).unwrap_or_default()
                        )
                    })
                })
                .unwrap_or_else(|| match &p.mode {
                    PortMode::Routed => p
                        .ip
                        .map(|n| format!("{}/{}", n.addr, n.prefix))
                        .unwrap_or_else(|| "routed".to_string()),
                    PortMode::Access(v) => format!("access {v}"),
                    PortMode::Trunk { native, .. } => format!("trunk {native}"),
                });
            let color = if !p.enabled {
                theme::err()
            } else if linked {
                theme::ok()
            } else {
                theme::muted()
            };
            lines.push((
                format!(
                    "{:<9} {:<20} {}",
                    p.name,
                    truncate(&peer, 20),
                    if linked { "●" } else { "○" }
                ),
                color,
            ));
        }
        if lines.is_empty() {
            return;
        }
        let fs2 = (11.0 * z).clamp(9.0, 12.0);
        let line_h = fs2 + 5.0;
        let cols = lines
            .iter()
            .map(|(s, _)| s.chars().count())
            .max()
            .unwrap_or(12) as f32;
        let w = cols * fs2 * 0.63 + 16.0;
        let h = lines.len() as f32 * line_h + 10.0;
        let mut pos = Pos2::new(icon.right() + 12.0 * z, icon.top());
        if pos.x + w > rect.right() - 4.0 {
            pos.x = icon.left() - w - 12.0 * z;
        }
        pos.x = pos.x.max(rect.left() + 4.0);
        pos.y = pos
            .y
            .clamp(rect.top() + 4.0, (rect.bottom() - h - 4.0).max(rect.top() + 4.0));
        let panel = Rect::from_min_size(pos, Vec2::new(w, h));
        painter.rect_filled(panel, 5.0, theme::panel3().gamma_multiply(0.97));
        painter.rect_stroke(
            panel,
            5.0,
            Stroke::new(1.0, theme::border()),
            StrokeKind::Inside,
        );
        painter.text(
            Pos2::new(panel.left() + 8.0, panel.top() + 4.0),
            Align2::LEFT_TOP,
            format!("{} · {} портов", d.model(), d.ports.len()),
            FontId::proportional((fs2 + 1.0).min(12.0)),
            theme::muted(),
        );
        for (k, (s, c)) in lines.iter().enumerate() {
            painter.text(
                Pos2::new(panel.left() + 8.0, panel.top() + 4.0 + (k as f32 + 1.3) * line_h),
                Align2::LEFT_TOP,
                s,
                FontId::monospace(fs2),
                *c,
            );
        }
    }
}

fn truncate(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(n.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

fn arc_points(center: Pos2, r: f32, a0: f32, a1: f32) -> Vec<Pos2> {
    let n = 24;
    (0..=n)
        .map(|i| {
            let a = a0 + (a1 - a0) * i as f32 / n as f32;
            Pos2::new(center.x + r * a.cos(), center.y + r * a.sin())
        })
        .collect()
}

fn signal_color(signal: u8) -> Color32 {
    if signal >= 60 {
        theme::ok()
    } else if signal >= 35 {
        theme::accent()
    } else {
        Color32::from_rgb(232, 197, 71)
    }
}

fn draw_wireless(app: &App, painter: &egui::Painter, rect: Rect) {
    use crate::engine::wireless_peer;
    use std::f32::consts::PI;

    let zoom = app.zoom.clamp(0.4, 1.8);
    let centers: std::collections::BTreeMap<DevId, Pos2> = app
        .topo
        .devices
        .values()
        .map(|d| (d.id, w2s(app, rect, d.pos)))
        .collect();
    let any = app
        .topo
        .devices
        .values()
        .any(|d| d.kind.has_wireless() && d.wireless.enabled);
    if !any {
        return;
    }
    // Анимация пунктира радиоканала.
    let time = painter.ctx().input(|i| i.time) as f32;

    // 1) Зона покрытия и дуги вещания для точек доступа в режиме AP.
    for d in app.topo.devices.values() {
        if !d.kind.is_ap() || !d.wireless.enabled || d.wireless.mode == "client-bridge" {
            continue;
        }
        let Some(center) = centers.get(&d.id).copied() else {
            continue;
        };
        if !rect.intersects(Rect::from_center_size(center, Vec2::new(420.0, 340.0))) {
            continue;
        }
        let col = d.kind.accent();
        let base = Color32::from_rgb(col.0, col.1, col.2);
        for (k, alpha) in [(0, 66u8), (1, 44), (2, 24)] {
            let r = (58.0 + 52.0 * k as f32) * zoom;
            painter.circle_stroke(
                center,
                r,
                Stroke::new(1.2, Color32::from_rgba_unmultiplied(base.r(), base.g(), base.b(), alpha)),
            );
        }
        // Дуги радиосигнала вверх от устройства (пульсация по времени).
        let pulse = 1.0 + 0.06 * (time * 2.4).sin();
        for k in 0..3 {
            let r = (16.0 + 10.0 * k as f32) * zoom * pulse;
            let pts = arc_points(center, r, -PI * 0.82, -PI * 0.18);
            painter.add(egui::Shape::line(
                pts,
                Stroke::new(2.2, Color32::from_rgba_unmultiplied(
                    base.r(), base.g(), base.b(),
                    235 - k as u8 * 55,
                )),
            ));
        }
        painter.circle_filled(center, 3.0 * zoom, base);
        if app.settings.labels && zoom > 0.45 {
            let lock = match d.wireless.security.to_lowercase().as_str() {
                "open" => "открытая",
                "wpa3" => "WPA3",
                _ => "WPA2",
            };
            let label = if d.wireless.ssid.is_empty() {
                format!("Wi-Fi · {lock}")
            } else if d.wireless.hidden {
                format!("Wi-Fi скрытая · {lock}")
            } else {
                format!("Wi-Fi «{}» · {lock}", d.wireless.ssid)
            };
            painter.text(
                Pos2::new(center.x, center.y - 52.0 * zoom),
                Align2::CENTER_BOTTOM,
                label,
                FontId::proportional((11.5 * zoom).clamp(9.0, 14.0)),
                base,
            );
        }
    }

    // 2) Пунктирный радиоканал между клиентом/мостом и точкой доступа + процент.
    for d in app.topo.devices.values() {
        let Some(peer) = wireless_peer(&app.topo, d.id) else {
            continue;
        };
        let (Some(a), Some(b)) = (centers.get(&d.id).copied(), centers.get(&peer.ap).copied()) else {
            continue;
        };
        let col = signal_color(peer.signal);
        let dash = 11.0 * zoom;
        let gap = 7.0 * zoom;
        let total = a.distance(b);
        if total < 20.0 {
            continue;
        }
        let dir = (b - a) / total;
        let offset = (time * 26.0) % (dash + gap);
        let mut s = -offset;
        while s < total {
            let s0 = s.max(0.0);
            let s1 = (s + dash).min(total);
            if s1 > s0 {
                painter.line_segment([a + dir * s0, a + dir * s1], Stroke::new(2.0 * zoom, col));
            }
            s += dash + gap;
        }
        // Точка-маркер и подпись процента у середины канала.
        let mid = a + dir * (total * 0.5);
        painter.circle_filled(mid, 2.6 * zoom, col);
        if app.settings.labels && zoom > 0.45 {
            let text = format!("{}%", peer.signal);
            let pos = FontId::monospace((11.0 * zoom).clamp(9.0, 13.0));
            let galley = painter.layout_no_wrap(text.clone(), pos.clone(), col);
            let tw = galley.size().x;
            let th = galley.size().y;
            let bg = Rect::from_center_size(
                Pos2::new(mid.x, mid.y - 14.0 * zoom),
                Vec2::new(tw + 10.0, th + 6.0),
            );
            painter.rect_filled(bg, 4.0, Color32::from_rgba_unmultiplied(10, 12, 16, 190));
            painter.rect_stroke(bg, 4.0, Stroke::new(1.0, col), StrokeKind::Inside);
            painter.text(
                bg.center(),
                Align2::CENTER_CENTER,
                text,
                pos,
                col,
            );
        }
    }
    painter.ctx().request_repaint_after(std::time::Duration::from_millis(50));
}

fn draw_grid(painter: &egui::Painter, rect: Rect, app: &App) {    let step = app.settings.grid_step * app.zoom;
    if step < 8.0 {
        return;
    }
    let ox = app.pan.x.rem_euclid(step);
    let oy = app.pan.y.rem_euclid(step);
    let mut x = rect.left() + ox;
    let mut i = 0;
    while x < rect.right() {
        let major = ((x - rect.left() - ox) / step).round() as i32 % 5 == 0;
        painter.line_segment(
            [Pos2::new(x, rect.top()), Pos2::new(x, rect.bottom())],
            Stroke::new(1.0, if major { theme::grid_major() } else { theme::grid() }),
        );
        x += step;
        i += 1;
        if i > 400 {
            break;
        }
    }
    let mut y = rect.top() + oy;
    i = 0;
    while y < rect.bottom() {
        painter.line_segment(
            [Pos2::new(rect.left(), y), Pos2::new(rect.right(), y)],
            Stroke::new(1.0, theme::grid()),
        );
        y += step;
        i += 1;
        if i > 400 {
            break;
        }
    }
}

fn draw_anim(app: &mut App, painter: &egui::Painter, rect: Rect) {
    if app.sec_ui.open {
        if let Some(atk) = &app.sec_ui.last_attack {
            let col = if atk.blocked {
                Color32::from_rgb(76, 196, 120)
            } else {
                Color32::from_rgb(232, 62, 62)
            };
            for pair in atk.path.windows(2) {
                if let (Some(a), Some(b)) = (app.topo.device(pair[0]), app.topo.device(pair[1])) {
                    let pa = w2s(app, rect, a.pos);
                    let pb = w2s(app, rect, b.pos);
                    painter.line_segment([pa, pb], Stroke::new(3.2_f32 * app.zoom.clamp(0.6, 1.8), col));
                }
            }
            if let Some(last_id) = atk.path.last() {
                if let Some(d) = app.topo.device(*last_id) {
                    let p = w2s(app, rect, d.pos) + Vec2::new(0.0, -34.0 * app.zoom);
                    painter.circle_filled(p, 7.0 * app.zoom.clamp(0.6, 1.5), col);
                }
            }
        }
    }
    let Some(anim) = &app.anim else { return };
    if anim.path.len() < 2 {
        // Пакет отброшен на первом же устройстве: конверт с крестом у источника.
        if !anim.success {
            if let Some(d) = anim.path.first().and_then(|id| app.topo.device(*id)) {
                let p = w2s(app, rect, d.pos);
                let env = Rect::from_center_size(p + Vec2::new(0.0, -16.0), Vec2::new(20.0, 13.0));
                app.anim_env = Some((env.center(), 0));
                painter.rect_filled(env, egui::CornerRadius::same(2), Color32::from_rgb(250, 245, 230));
                painter.rect_stroke(env, egui::CornerRadius::same(2), Stroke::new(1.0, theme::err()), StrokeKind::Inside);
                let inset = 3.0;
                painter.line_segment(
                    [env.left_top() + Vec2::new(inset, inset), env.right_bottom() - Vec2::new(inset, inset)],
                    Stroke::new(2.2, theme::err()),
                );
                painter.line_segment(
                    [env.right_top() + Vec2::new(-inset, inset), env.left_bottom() + Vec2::new(inset, -inset)],
                    Stroke::new(2.2, theme::err()),
                );
            }
        }
        return;
    }
    let hops = (anim.path.len() - 1) as f32;
    let t = anim.t.clamp(0.0, hops);
    let seg = (t.floor() as usize).min(anim.path.len() - 2);
    let frac = t - seg as f32;
    let (Some(da), Some(db)) = (
        app.topo.device(anim.path[seg]),
        app.topo.device(anim.path[seg + 1]),
    ) else {
        return;
    };
    let a = w2s(app, rect, da.pos);
    let b = w2s(app, rect, db.pos);
    let p = a.lerp(b, frac);
    let color = if anim.label.starts_with("ARP") {
        Color32::from_rgb(168, 85, 247)
    } else if anim.success {
        theme::ok()
    } else {
        theme::err()
    };
    painter.circle_filled(p, 9.0, color.gamma_multiply(0.28));
    painter.circle_filled(p, 5.0, color);
    // конверт
    let env = Rect::from_center_size(p + Vec2::new(0.0, -16.0), Vec2::new(20.0, 13.0));
    app.anim_env = Some((env.center(), seg + 1));
    painter.rect_filled(env, egui::CornerRadius::same(2), Color32::from_rgb(250, 245, 230));
    painter.rect_stroke(
        env,
        egui::CornerRadius::same(2),
        Stroke::new(1.0, color),
        StrokeKind::Inside,
    );
    painter.line_segment(
        [env.left_top(), env.center_bottom() - Vec2::new(0.0, 3.0)],
        Stroke::new(0.8, Color32::from_rgb(150, 150, 150)),
    );
    painter.line_segment(
        [env.right_top(), env.center_bottom() - Vec2::new(0.0, 3.0)],
        Stroke::new(0.8, Color32::from_rgb(150, 150, 150)),
    );
    // Красный крестик: пакет отброшен на принимающем устройстве этого хопа.
    if !anim.success
        && anim
            .fail_hop
            .map(|fh| seg + 1 >= fh)
            .unwrap_or(false)
    {
        let inset = 3.0;
        painter.line_segment(
            [env.left_top() + Vec2::new(inset, inset), env.right_bottom() - Vec2::new(inset, inset)],
            Stroke::new(2.2, theme::err()),
        );
        painter.line_segment(
            [env.right_top() + Vec2::new(-inset, inset), env.left_bottom() + Vec2::new(inset, -inset)],
            Stroke::new(2.2, theme::err()),
        );
    }
    painter.text(
        p + Vec2::new(0.0, 16.0),
        Align2::CENTER_TOP,
        &anim.label,
        FontId::proportional(11.0),
        color,
    );
}

fn handle_simple_pdu_click(app: &mut App, pos: Pos2) {
    let Some(dev_id) = hit_device(app, pos) else {
        app.simple_src = None;
        return;
    };
    match app.simple_src.take() {
        None => {
            app.simple_src = Some(dev_id);
            app.select(Some(dev_id));
            app.status = "Simple PDU: теперь кликните устройство-получатель".to_string();
        }
        Some(src) => {
            if src == dev_id {
                app.status = "Simple PDU отменён (получатель совпадает с отправителем)".to_string();
                return;
            }
            let dst_ip = app.topo.device(dev_id).and_then(|d| {
                d.ports
                    .iter()
                    .find_map(|p| p.ip)
                    .map(|n| n.addr)
                    .or_else(|| d.vlans.values().find_map(|v| v.ip).map(|n| n.addr))
            });
            match dst_ip {
                Some(ip) => app.run_ping(src, ip),
                None => app.log_line("У устройства-получателя нет IP-адреса".to_string()),
            }
        }
    }
}

fn handle_connect_click(app: &mut App, pos: Pos2) {
    // Подключение только через диалог выбора интерфейса: клик по устройству
    // открывает список его портов. Точки портов на канвасе больше не участвуют
    // в соединении (остаются индикаторами состояния).
    let Some(dev_id) = hit_device(app, pos) else {
        app.pending = None;
        app.iface_picker = None;
        return;
    };
    app.iface_picker = Some(dev_id);
    app.select(Some(dev_id));
}

fn draw_iface_picker(app: &mut App, ui: &mut Ui) {
    let Some(dev_id) = app.iface_picker else {
        return;
    };
    if app.tool != Tool::Connect {
        app.iface_picker = None;
        return;
    }
    let Some(dev) = app.topo.device(dev_id).cloned() else {
        app.iface_picker = None;
        return;
    };
    let mut chosen: Option<usize> = None;
    let mut cancel = false;
    egui::Window::new(format!("Выбор интерфейса — {}", dev.name))
        .id(egui::Id::new(("iface_picker", dev_id)))
        .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
        .collapsible(false)
        .resizable(false)
        .show(ui.ctx(), |ui| {
            ui.horizontal(|ui| {
                // Левая колонка: устройство (как на примере INT-TAKE).
                ui.vertical(|ui| {
                    ui.set_width(150.0);
                    ui.label(RichText::new(&dev.name).strong().size(16.0));
                    ui.label(RichText::new(dev.model()).small().color(theme::muted()));
                    ui.label(RichText::new(dev.kind.title_ru()).small().color(theme::muted()));
                    ui.separator();
                    ui.label(format!("Портов: {}", dev.ports.len()));
                    match app.pending {
                        None => {
                            ui.label(RichText::new("Первый интерфейс").small().color(theme::accent()));
                        }
                        Some(ep) if ep.dev == dev_id => {
                            ui.label(RichText::new("Повторный клик отменит соединение").small().color(theme::err()));
                        }
                        Some(_) => {
                            ui.label(RichText::new("Второй интерфейс").small().color(theme::accent()));
                        }
                    }
                });
                ui.separator();
                // Правая колонка: список интерфейсов.
                ui.vertical(|ui| {
                    egui::ScrollArea::vertical()
                        .id_salt(("iface_picker_list", dev_id))
                        .max_height(260.0)
                        .auto_shrink([false, true])
                        .show(ui, |ui| {
                            for (i, p) in dev.ports.iter().enumerate() {
                                let free = app.topo.port_is_free(dev_id, i);
                                let media_ok = match app.cable {
                                    CableType::Fiber => p.media == PortMedia::Fiber,
                                    _ => p.media != PortMedia::Fiber,
                                };
                                let can_use = free && p.enabled && media_ok;
                                let media_ru = match p.media {
                                    PortMedia::Copper => "медь",
                                    PortMedia::Fiber => "оптика",
                                    PortMedia::Wireless => "Wi-Fi",
                                };
                                let status = if !p.enabled {
                                    "выключен"
                                } else if !free {
                                    "занят"
                                } else if !media_ok {
                                    "не подходит для кабеля"
                                } else {
                                    "свободен"
                                };
                                let ip = p.ip.map(|n| n.to_string()).unwrap_or_default();
                                let label = format!(
                                    "{} · {} · {}{}",
                                    p.name,
                                    media_ru,
                                    status,
                                    if ip.is_empty() { String::new() } else { format!(" · {ip}") }
                                );
                                if ui
                                    .add_enabled(can_use, egui::Button::new(RichText::new(label).monospace()))
                                    .clicked()
                                {
                                    chosen = Some(i);
                                }
                                if !p.desc.is_empty() {
                                    ui.label(RichText::new(&p.desc).small().color(theme::muted()));
                                }
                            }
                        });
                });
            });
            ui.separator();
            if ui.button("Отмена").clicked() {
                cancel = true;
            }
        });

    if cancel {
        app.iface_picker = None;
        app.pending = None;
        app.status = "Соединение отменено".to_string();
        return;
    }
    if let Some(port) = chosen {
        app.iface_picker = None;
        match app.pending {
            None => {
                app.pending = Some(Endpoint { dev: dev_id, port });
                app.status = "Выберите второе устройство (Esc — отмена)".to_string();
            }
            Some(pending) if pending.dev == dev_id => {
                app.pending = None;
                app.status = "Соединение отменено".to_string();
            }
            Some(pending) => {
                match app.topo.connect(pending, Endpoint { dev: dev_id, port }, app.cable) {
                    Ok(id) => {
                        app.dirty = true;
                        app.selected_link = Some(id);
                        app.pending = None;
                        let a = app
                            .topo
                            .device(pending.dev)
                            .map(|d| d.name.clone())
                            .unwrap_or_default();
                        let b = app
                            .topo
                            .device(dev_id)
                            .map(|d| d.name.clone())
                            .unwrap_or_default();
                        app.log_line(format!("Соединено: {a} ↔ {b}"));
                    }
                    Err(e) => {
                        app.log_line(format!("Ошибка соединения: {e}"));
                        app.pending = None;
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Геометрия
// ---------------------------------------------------------------------------

fn snapped_world(app: &App, rect: Rect, pos: Pos2) -> Pos2 {
    let w = s2w(app, rect, pos);
    if app.settings.grid && app.settings.grid_step > 1.0 {
        let step = app.settings.grid_step;
        Pos2::new((w.x / step).round() * step, (w.y / step).round() * step)
    } else {
        w
    }
}

pub fn w2s(app: &App, rect: Rect, p: (f32, f32)) -> Pos2 {
    rect.min + app.pan + Vec2::new(p.0, p.1) * app.zoom
}

pub fn s2w(app: &App, rect: Rect, p: Pos2) -> Pos2 {
    ((p - rect.min - app.pan) / app.zoom).to_pos2()
}

fn hit_device(app: &App, pos: Pos2) -> Option<DevId> {
    let rect = app.canvas_rect;
    let mut best: Option<(DevId, f32)> = None;
    for d in app.topo.devices.values() {
        let center = w2s(app, rect, d.pos);
        let r = Rect::from_center_size(center, Vec2::new(96.0, 74.0) * app.zoom * app.settings.icon_scale);
        if r.contains(pos) {
            let dist = center.distance(pos);
            if best.map(|(_, bd)| dist < bd).unwrap_or(true) {
                best = Some((d.id, dist));
            }
        }
    }
    best.map(|(id, _)| id)
}

fn hit_link(app: &App, pos: Pos2) -> Option<LinkId> {
    let rect = app.canvas_rect;
    let mut best: Option<(LinkId, f32)> = None;
    for l in &app.topo.links {
        let (Some(da), Some(db)) = (app.topo.device(l.a.dev), app.topo.device(l.b.dev)) else {
            continue;
        };
        let a = w2s(app, rect, da.pos);
        let b = w2s(app, rect, db.pos);
        let pts = link_points(a, b, app.settings.curved_links);
        let mut d = f32::MAX;
        for w in pts.windows(2) {
            d = d.min(dist_to_segment(pos, w[0], w[1]));
        }
        if d < 7.0 && best.map(|(_, bd)| d < bd).unwrap_or(true) {
            best = Some((l.id, d));
        }
    }
    best.map(|(id, _)| id)
}

fn dist_to_segment(p: Pos2, a: Pos2, b: Pos2) -> f32 {
    let ab = b - a;
    let len2 = ab.length_sq();
    if len2 < 0.0001 {
        return p.distance(a);
    }
    let t = ((p - a).dot(ab) / len2).clamp(0.0, 1.0);
    p.distance(a + ab * t)
}

pub fn port_world(d: &Device, idx: usize) -> (f32, f32) {
    let n = d.ports.len().max(1) as f32;
    let x = d.pos.0 - 48.0 + 8.0 + (idx as f32 + 0.5) * ((96.0 - 16.0) / n);
    let y = d.pos.1 + 37.0 - 4.0;
    (x, y)
}

fn port_screen(app: &App, rect: Rect, d: &Device, idx: usize) -> Pos2 {
    w2s(app, rect, port_world(d, idx))
}

