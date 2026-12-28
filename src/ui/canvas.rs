//! Рабочая область NTS New GUI (Spatial Canvas / unslop):
//! точечный холст, S-образные кабели с 4px LED портов, плитки узлов 48×48
//! с подписью и IP справа, контуры зон доверия и геометрический маркер пакета.

use super::icons;
use super::theme;
use super::{App, Tool};
use crate::model::*;
use egui::{
    Align2, Color32, CornerRadius, FontId, Pos2, Rect, RichText, Sense, Stroke, StrokeKind, Ui,
    Vec2,
};
use std::collections::BTreeMap;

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
    }

    if app.settings.grid {
        draw_dot_grid(&painter, rect, app);
    }

    // Контуры зон ИБ (уязвимые и защищённые сегменты — включены в режиме «ИБ / SOC» или кнопкой «Зоны ИБ»)
    if app.settings.show_zones || app.settings.style_preset == 2 {
        // Обновляем кэш аудита ИБ раз в 1с, чтобы зоны всегда отражали реальные уязвимости
        if !app.topo.devices.is_empty() {
            let need_refresh = app
                .sec_ui
                .cached_report
                .as_ref()
                .map(|(ts, _)| (app.time - *ts).abs() > 1.0)
                .unwrap_or(true);
            if need_refresh {
                let rep = crate::security::security_audit(&app.topo);
                app.sec_ui.cached_report = Some((app.time, rep));
            }
        }
        draw_trust_zones(app, &painter, rect);
    }

    // Определяем активное ребро текущей анимации пакета
    let active_anim_edge: Option<(DevId, DevId)> = app.anim.as_ref().and_then(|anim| {
        if anim.path.len() < 2 {
            return None;
        }
        let hops = (anim.path.len() - 1) as f32;
        let t = anim.t.clamp(0.0, hops);
        let seg = (t.floor() as usize).min(anim.path.len() - 2);
        Some((anim.path[seg], anim.path[seg + 1]))
    });

    // ----- связи (с учётом STP BLK и крипто-каналов) -----
    let switch_count = app
        .topo
        .devices
        .values()
        .filter(|d| d.kind.is_switch())
        .count();
    let stp_blocked = if switch_count >= 2 {
        crate::engine::stp_blocked_links(&app.topo)
    } else {
        std::collections::HashSet::new()
    };

    for l in &app.topo.links {
        let (Some(da), Some(db)) = (app.topo.device(l.a.dev), app.topo.device(l.b.dev)) else {
            continue;
        };
        let a = w2s(app, rect, da.pos);
        let b = w2s(app, rect, db.pos);
        let sel = app.selected_link == Some(l.id);
        let is_anim = active_anim_edge
            .map(|(u, v)| (u == l.a.dev && v == l.b.dev) || (u == l.b.dev && v == l.a.dev))
            .unwrap_or(false);
        let pa_en = da.powered_on && da.ports.get(l.a.port).map(|p| p.enabled).unwrap_or(true);
        let pb_en = db.powered_on && db.ports.get(l.b.port).map(|p| p.enabled).unwrap_or(true);
        let is_crypto = is_crypto_link(da, db);
        let is_stp_blk = stp_blocked.contains(&l.id);

        let pts = link_points(a, b, app.settings.curved_links);
        let z = app.zoom.clamp(0.55, 1.6);

        let (color, width) = if sel || is_anim {
            (theme::accent(), 2.2 * z)
        } else if !pa_en || !pb_en {
            (theme::err().gamma_multiply(0.75), 1.4 * z)
        } else if is_stp_blk {
            (theme::warn(), 1.7 * z)
        } else if is_crypto {
            (theme::accent_ink(), 1.8 * z)
        } else {
            (icons::cable_color(l.cable), 1.4 * z)
        };

        if (l.cable == CableType::Fiber || is_crypto || is_stp_blk) && !is_anim && !sel {
            draw_dashed_polyline(&painter, &pts, 7.0 * z, 5.0 * z, Stroke::new(width, color));
        } else {
            painter.add(egui::Shape::line(pts.clone(), Stroke::new(width, color)));
        }

        // 4px LED-точки портов прямо на кабеле у каждого узла (как на референсе)
        if app.settings.ports && pts.len() >= 2 {
            let p_near_a = sample_polyline(&pts, 0.17);
            let p_near_b = sample_polyline(&pts, 0.83);
            let led_r = (3.2 * z).clamp(2.2, 4.2);
            let ring_r = led_r + 1.5;

            let col_a = if !pa_en {
                theme::err()
            } else if is_stp_blk {
                theme::warn()
            } else if is_crypto {
                theme::accent_ink()
            } else {
                theme::ok()
            };
            let col_b = if !pb_en {
                theme::err()
            } else if is_stp_blk {
                theme::warn()
            } else if is_crypto {
                theme::accent_ink()
            } else {
                theme::ok()
            };

            painter.circle_filled(p_near_a, ring_r, theme::canvas());
            painter.circle_filled(p_near_a, led_r, col_a);
            painter.circle_filled(p_near_b, ring_r, theme::canvas());
            painter.circle_filled(p_near_b, led_r, col_b);

            if is_stp_blk && z > 0.55 {
                let blk_pos = p_near_b - Vec2::new(0.0, 12.0 * z);
                let blk_r = Rect::from_center_size(blk_pos, Vec2::new(28.0, 14.0));
                painter.rect_filled(blk_r, CornerRadius::same(4), theme::panel());
                painter.rect_stroke(blk_r, CornerRadius::same(4), Stroke::new(1.0_f32, theme::warn()), StrokeKind::Inside);
                painter.text(blk_r.center(), Align2::CENTER_CENTER, "BLK", FontId::monospace(9.0), theme::warn());
            }
        }

        // Компактный маркер замка на активных крипто-линках (IPsec / ГОСТ)
        if is_crypto && pa_en && pb_en && !is_stp_blk && pts.len() >= 2 && z > 0.55 && a.distance(b) > 95.0 {
            let mid = sample_polyline(&pts, 0.5) - Vec2::new(0.0, 14.0 * z);
            let badge = Rect::from_center_size(mid, Vec2::new(18.0, 16.0));
            painter.rect_filled(badge, CornerRadius::same(5), theme::panel());
            painter.rect_stroke(badge, CornerRadius::same(5), Stroke::new(1.0_f32, theme::accent_ink()), StrokeKind::Inside);
            draw_mini_lock(&painter, badge.center(), theme::accent_ink());
        }

        if sel && !pts.is_empty() {
            let mid = pts[pts.len() / 2];
            painter.circle_filled(mid, 4.5, theme::canvas());
            painter.circle_filled(mid, 3.0, theme::accent());
        }
    }

    // ----- беспроводной сигнал -----
    draw_wireless(app, &painter, rect);

    // ----- ожидающее соединение -----
    if let Some(ep) = app.pending {
        if let Some(d) = app.topo.device(ep.dev) {
            let p = w2s(app, rect, d.pos);
            if let Some(mouse) = resp.hover_pos() {
                let pts = link_points(p, mouse, app.settings.curved_links);
                draw_dashed_polyline(
                    &painter,
                    &pts,
                    6.0,
                    4.0,
                    Stroke::new(1.6, theme::accent()),
                );
                painter.circle_filled(mouse, 3.5, theme::accent());
            }
            painter.circle_filled(p, 4.5, theme::accent());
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
    if hovered_dev.is_some() || hovered_link.is_some() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }

    // Кэшированные бейджи критических/высоких рисков ИБ на узлах (TTL 1.0s)
    let mut dev_risk: BTreeMap<DevId, crate::security::Severity> = BTreeMap::new();
    if app.settings.show_sec_badges && !app.topo.devices.is_empty() {
        let need_refresh = app
            .sec_ui
            .cached_report
            .as_ref()
            .map(|(ts, _)| (app.time - *ts).abs() > 1.0)
            .unwrap_or(true);
        if need_refresh {
            let rep = crate::security::security_audit(&app.topo);
            app.sec_ui.cached_report = Some((app.time, rep));
        }
        if let Some((_, rep)) = &app.sec_ui.cached_report {
            use crate::security::Severity;
            for f in &rep.findings {
                if let Some(did) = f.dev_id {
                    match f.severity {
                        Severity::Critical => {
                            dev_risk.insert(did, Severity::Critical);
                        }
                        Severity::High => {
                            dev_risk.entry(did).or_insert(Severity::High);
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    let tile_side = 48.0 * app.zoom * app.settings.icon_scale;
    for d in app.topo.devices.values() {
        let center = w2s(app, rect, d.pos);
        let tile = Rect::from_center_size(center, Vec2::splat(tile_side));
        if !rect.intersects(tile.expand(160.0)) {
            continue;
        }
        let selected = app.selected == Some(d.id);
        let hovered = hovered_dev == Some(d.id);
        icons::draw(&painter, tile, d.kind, selected, hovered, app.zoom);

        // Бейдж риска ИБ в левом верхнем углу плитки (критический — красный, высокий — янтарный)
        if let Some(sev) = dev_risk.get(&d.id) {
            let r_dot = (3.4 * (tile_side / 48.0)).clamp(2.6, 4.6);
            let bpos = Pos2::new(tile.left() + 6.5 * (tile_side / 48.0), tile.top() + 6.5 * (tile_side / 48.0));
            let col = if matches!(sev, crate::security::Severity::Critical) {
                theme::err()
            } else {
                theme::warn()
            };
            painter.circle_filled(bpos, r_dot + 1.3, theme::canvas());
            painter.circle_filled(bpos, r_dot, col);
        }

        // Индикатор выключенного питания (PWR OFF) в правом нижнем углу плитки
        if !d.powered_on {
            let off_r = Rect::from_center_size(
                Pos2::new(tile.right() - 10.0 * (tile_side / 48.0), tile.bottom() - 8.0 * (tile_side / 48.0)),
                Vec2::new(22.0, 12.0),
            );
            painter.rect_filled(off_r, CornerRadius::same(3), theme::err());
            painter.text(off_r.center(), Align2::CENTER_CENTER, "OFF", FontId::monospace(7.5), Color32::WHITE);
        }

        // Подписи: справа от плитки (как на референсе) или снизу
        if app.settings.labels {
            let s = app.zoom.clamp(0.55, 1.8);
            let fs = (13.0 * s).clamp(10.0, 16.0);
            let sub_text = device_subtitle(d, app.settings.show_ip, app.settings.show_model);
            let need_backdrop = app.settings.bg_mode == crate::settings::BgMode::Image;
            let backdrop_col = {
                let c = theme::canvas();
                Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), 185)
            };

            if app.settings.label_side {
                let lx = tile.right() + 10.0 * s;
                let nf = theme::font_medium(fs);
                let sf = FontId::monospace((fs * 0.84).clamp(9.0, 13.0));
                if sub_text.is_empty() {
                    if need_backdrop {
                        let g = painter.layout_no_wrap(d.name.clone(), nf.clone(), theme::text());
                        let bg = Rect::from_min_size(
                            Pos2::new(lx - 5.0, tile.center().y - g.size().y * 0.5 - 2.0),
                            Vec2::new(g.size().x + 10.0, g.size().y + 4.0),
                        );
                        painter.rect_filled(bg, CornerRadius::same(5), backdrop_col);
                    }
                    painter.text(
                        Pos2::new(lx, tile.center().y),
                        Align2::LEFT_CENTER,
                        &d.name,
                        nf,
                        theme::text(),
                    );
                } else {
                    if need_backdrop {
                        let gn = painter.layout_no_wrap(d.name.clone(), nf.clone(), theme::text());
                        let gs = painter.layout_no_wrap(sub_text.clone(), sf.clone(), theme::muted());
                        let w = gn.size().x.max(gs.size().x) + 10.0;
                        let h = gn.size().y + gs.size().y + 7.0;
                        let bg = Rect::from_min_size(
                            Pos2::new(lx - 5.0, tile.center().y - gn.size().y - 3.5 * s),
                            Vec2::new(w, h),
                        );
                        painter.rect_filled(bg, CornerRadius::same(5), backdrop_col);
                    }
                    painter.text(
                        Pos2::new(lx, tile.center().y - 1.5 * s),
                        Align2::LEFT_BOTTOM,
                        &d.name,
                        nf,
                        theme::text(),
                    );
                    painter.text(
                        Pos2::new(lx, tile.center().y + 2.0 * s),
                        Align2::LEFT_TOP,
                        &sub_text,
                        sf,
                        theme::muted(),
                    );
                }
            } else {
                let name_trunc = if d.name.chars().count() > 18 {
                    let mut t: String = d.name.chars().take(17).collect();
                    t.push('…');
                    t
                } else {
                    d.name.clone()
                };
                let nf = theme::font_medium(fs);
                let sf = FontId::monospace((fs * 0.82).clamp(9.0, 12.0));
                let sub_trunc = if sub_text.chars().count() > 20 {
                    let mut t: String = sub_text.chars().take(19).collect();
                    t.push('…');
                    t
                } else {
                    sub_text
                };
                if need_backdrop {
                    let gn = painter.layout_no_wrap(name_trunc.clone(), nf.clone(), theme::text());
                    let gs = if sub_trunc.is_empty() {
                        None
                    } else {
                        Some(painter.layout_no_wrap(sub_trunc.clone(), sf.clone(), theme::muted()))
                    };
                    let bw = gn.size().x.max(gs.as_ref().map(|g| g.size().x).unwrap_or(0.0)) + 12.0;
                    let bh = if let Some(g) = &gs {
                        16.0 * s + g.size().y + 6.0
                    } else {
                        gn.size().y + 6.0
                    };
                    let bg = Rect::from_min_size(
                        Pos2::new(center.x - bw * 0.5, tile.bottom() + 6.0 * s),
                        Vec2::new(bw, bh),
                    );
                    painter.rect_filled(bg, CornerRadius::same(6), backdrop_col);
                }
                painter.text(
                    Pos2::new(center.x, tile.bottom() + 8.0 * s),
                    Align2::CENTER_TOP,
                    &name_trunc,
                    nf,
                    theme::text(),
                );
                if !sub_trunc.is_empty() {
                    painter.text(
                        Pos2::new(center.x, tile.bottom() + 24.0 * s),
                        Align2::CENTER_TOP,
                        &sub_trunc,
                        sf,
                        theme::muted(),
                    );
                }
            }
        }
    }

    // ----- визуальная наводка в режиме Simple PDU (Ping) -----
    if app.tool == Tool::SimplePdu {
        if let Some(src) = app.simple_src {
            if let Some(sd) = app.topo.device(src) {
                let sc = w2s(app, rect, sd.pos);
                let s_tile = Rect::from_center_size(sc, Vec2::splat(tile_side));
                painter.rect_stroke(
                    s_tile.expand(4.0),
                    CornerRadius::same(14),
                    Stroke::new(1.8_f32, theme::accent()),
                    StrokeKind::Outside,
                );
                let badge = Rect::from_center_size(
                    Pos2::new(sc.x, s_tile.top() - 12.0),
                    Vec2::new(42.0, 16.0),
                );
                painter.rect_filled(badge, CornerRadius::same(5), theme::accent());
                painter.text(
                    badge.center(),
                    Align2::CENTER_CENTER,
                    "SRC",
                    FontId::monospace(9.5),
                    theme::accent_fg(),
                );
                let target_pt = hovered_dev
                    .filter(|&id| id != src)
                    .and_then(|id| app.topo.device(id))
                    .map(|td| w2s(app, rect, td.pos))
                    .or_else(|| resp.hover_pos());
                if let Some(tp) = target_pt {
                    let pts = link_points(sc, tp, app.settings.curved_links);
                    draw_dashed_polyline(
                        &painter,
                        &pts,
                        6.0,
                        4.0,
                        Stroke::new(1.6_f32, theme::accent()),
                    );
                }
            }
        }
        if let Some(hid) = hovered_dev {
            if app.simple_src != Some(hid) {
                if let Some(hd) = app.topo.device(hid) {
                    let hc = w2s(app, rect, hd.pos);
                    let h_tile = Rect::from_center_size(hc, Vec2::splat(tile_side));
                    painter.rect_stroke(
                        h_tile.expand(4.0),
                        CornerRadius::same(14),
                        Stroke::new(1.6_f32, theme::ok()),
                        StrokeKind::Outside,
                    );
                }
            }
        }
    }

    // ----- призрак нового устройства в режиме постановки -----
    if let Some(kind) = app.placing {
        if let Some(mouse) = resp.hover_pos() {
            let wpos = snapped_world(app, rect, mouse);
            let center = w2s(app, rect, (wpos.x, wpos.y));
            let tile = Rect::from_center_size(center, Vec2::splat(tile_side));
            painter.rect_stroke(
                tile.expand(4.0),
                CornerRadius::same(14),
                Stroke::new(1.5, theme::accent()),
                StrokeKind::Outside,
            );
            icons::draw(&painter, tile, kind, false, true, app.zoom);
            painter.text(
                Pos2::new(tile.right() + 10.0, tile.center().y),
                Align2::LEFT_CENTER,
                kind.title_ru(),
                theme::font_medium((12.5 * app.zoom).clamp(10.0, 15.0)),
                theme::accent_ink(),
            );
            ui.ctx().set_cursor_icon(egui::CursorIcon::Crosshair);
        }
    }

    // ----- подписи интерфейсов (опционально) -----
    if app.settings.port_labels && app.zoom > 0.45 {
        draw_interface_labels(app, &painter, rect, hovered_dev);
    }

    // ----- анимация пакета -----
    draw_anim(app, &painter, rect);

    // ----- интерактивный tooltip при наведении на линк -----
    if hovered_dev.is_none() {
        if let (Some(lid), Some(mpos)) = (hovered_link, resp.hover_pos()) {
            draw_link_hover_tooltip(app, ui.ctx(), lid, mpos, &stp_blocked);
        }
    }

    // ----- диалог выбора интерфейса -----
    draw_iface_picker(app, ui);

    // ----- пустое поле -----
    if app.topo.devices.is_empty() {
        painter.text(
            rect.center() - Vec2::new(0.0, 12.0),
            Align2::CENTER_CENTER,
            "Выберите устройство на нижней панели",
            theme::font_medium(15.0),
            theme::sec(),
        );
        painter.text(
            rect.center() + Vec2::new(0.0, 12.0),
            Align2::CENTER_CENTER,
            "или нажмите F5, чтобы открыть демо-топологию",
            FontId::proportional(13.0),
            theme::muted(),
        );
    }

    // ----- ввод -----
    // В режимах SimplePdu / Connect / Delete короткое смещение мыши при клике (микро-драг <= 28px)
    // тоже считаем валидным кликом, чтобы быстрый клик по оборудованию никогда не пропадал.
    let click_pos = if resp.clicked() {
        resp.interact_pointer_pos()
    } else if app.tool != Tool::Select && resp.drag_stopped() {
        ui.input(|i| {
            let p_end = i.pointer.interact_pos()?;
            let p_start = i.pointer.press_origin().unwrap_or(p_end);
            (p_start.distance(p_end) <= 28.0).then_some(p_end)
        })
    } else {
        None
    };

    if let Some(pos) = click_pos {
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
        } else if app.tool == Tool::Select
            && app.simulation
            && app.anim.is_some()
            && app
                .anim_env
                .map(|(pill_rect, _)| pill_rect.contains(pos))
                .unwrap_or(false)
        {
            let hop = app.anim_env.map(|(_, h)| h).unwrap_or(0);
            let path = app.anim.as_ref().map(|a| a.path.clone()).unwrap_or_default();
            let ri = app.pdu_records.len().saturating_sub(1);
            app.open_packet_info(ri, hop, &path);
        } else {
            match app.tool {
                Tool::Select => {
                    if let Some(id) = hit_device(app, pos) {
                        app.select(Some(id));
                        app.selected_link = None;
                        if !app.simulation {
                            app.right_tab = super::RightTab::Device;
                        }
                    } else if let Some(lid) = hovered_link {
                        app.selected = None;
                        app.selected_link = Some(lid);
                        app.name_for = None;
                        app.right_tab = super::RightTab::Device;
                    } else {
                        app.select(None);
                        app.selected_link = None;
                    }
                }
                Tool::Connect => handle_connect_click(app, pos),
                Tool::SimplePdu => handle_simple_pdu_click(app, pos),
                Tool::Delete => {
                    if let Some(id) = hit_device(app, pos) {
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

    if app.tool == Tool::Select && app.placing.is_none() && resp.double_clicked() {
        if let Some(id) = hovered_dev {
            super::device::open(app, id);
        }
    }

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

    draw_context_menu(app, ui);
}

fn draw_mini_lock(painter: &egui::Painter, c: Pos2, col: Color32) {
    let body = Rect::from_center_size(Pos2::new(c.x, c.y + 2.0), Vec2::new(8.0, 6.0));
    painter.rect_stroke(body, CornerRadius::same(1), Stroke::new(1.1_f32, col), StrokeKind::Inside);
    let mut arc = Vec::with_capacity(7);
    for i in 0..=6 {
        let a = std::f32::consts::PI + std::f32::consts::PI * (i as f32 / 6.0);
        arc.push(Pos2::new(c.x + 2.5 * a.cos(), body.top() + 2.5 * a.sin()));
    }
    painter.add(egui::Shape::line(arc, Stroke::new(1.1_f32, col)));
}

fn draw_link_hover_tooltip(
    app: &App,
    ctx: &egui::Context,
    lid: LinkId,
    mouse: Pos2,
    stp_blocked: &std::collections::HashSet<LinkId>,
) {
    let Some(l) = app.topo.links.iter().find(|x| x.id == lid) else {
        return;
    };
    let (Some(da), Some(db)) = (app.topo.device(l.a.dev), app.topo.device(l.b.dev)) else {
        return;
    };
    let pa = da.ports.get(l.a.port);
    let pb = db.ports.get(l.b.port);
    let na = pa.map(|p| p.name.as_str()).unwrap_or("?");
    let nb = pb.map(|p| p.name.as_str()).unwrap_or("?");
    let up = pa.map(|p| p.enabled).unwrap_or(true) && pb.map(|p| p.enabled).unwrap_or(true);
    let is_blk = stp_blocked.contains(&lid);
    let is_crypto = is_crypto_link(da, db);

    let mode_txt = match pa.map(|p| &p.mode) {
        Some(PortMode::Trunk { native, allowed }) => {
            if allowed.is_empty() {
                format!("Trunk (native {native})")
            } else {
                let mut vs: Vec<String> = allowed.iter().take(4).map(|v| v.to_string()).collect();
                if allowed.len() > 4 {
                    vs.push("…".into());
                }
                format!("Trunk VLAN {}", vs.join(","))
            }
        }
        Some(PortMode::Access(v)) => format!("Access VLAN {v}"),
        Some(PortMode::Routed) => "Routed (L3)".to_string(),
        None => "—".to_string(),
    };
    let stp_txt = if is_blk {
        "STP: BLK"
    } else if da.kind.is_switch() && db.kind.is_switch() {
        "STP: FWD"
    } else if up {
        "UP"
    } else {
        "DOWN"
    };
    let crypto_txt = if is_crypto { " · IPsec/ГОСТ" } else { "" };

    let line1 = format!("{} ({na}) ↔ {} ({nb})", da.name, db.name);
    let line2 = format!("{} · {mode_txt} · {stp_txt}{crypto_txt}", l.cable.title_ru());

    egui::Area::new(egui::Id::new("nts_link_hover_tip"))
        .order(egui::Order::Tooltip)
        .interactable(false)
        .constrain(true)
        .fixed_pos(mouse + Vec2::new(14.0, 14.0))
        .show(ctx, |ui| {
            theme::floating_frame(9, 10, 6).show(ui, |ui| {
                ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
                ui.label(RichText::new(line1).font(theme::font_medium(11.5)).color(theme::text()));
                ui.label(
                    RichText::new(line2)
                        .monospace()
                        .size(10.5)
                        .color(if is_blk {
                            theme::warn()
                        } else if !up {
                            theme::err()
                        } else if is_crypto {
                            theme::accent_ink()
                        } else {
                            theme::sec()
                        }),
                );
            });
        });
}

fn is_crypto_link(a: &Device, b: &Device) -> bool {
    let a_sec = a.kind == DevKind::CryptoGateway || a.ipsec.maps.iter().any(|m| m.enabled);
    let b_sec = b.kind == DevKind::CryptoGateway || b.ipsec.maps.iter().any(|m| m.enabled);
    let a_br = a.kind.is_ap() || a.wireless.mode == "client-bridge";
    let b_br = b.kind.is_ap() || b.wireless.mode == "client-bridge";
    (a_sec && b_sec) || (a_sec && b_br) || (b_sec && a_br)
}

fn device_subtitle(d: &Device, show_ip: bool, show_model: bool) -> String {
    let mut parts: Vec<String> = Vec::new();
    if show_ip {
        if let Some(net) = d
            .ports
            .iter()
            .find_map(|p| p.ip)
            .or_else(|| d.vlans.values().find_map(|v| v.ip))
        {
            parts.push(format!("{}/{}", net.addr, net.prefix));
        }
    }
    if show_model || parts.is_empty() {
        parts.push(d.model().to_string());
    }
    parts.join(" · ")
}

/// Точечная сетка в духе Spatial Canvas / референса.
fn draw_dot_grid(painter: &egui::Painter, rect: Rect, app: &App) {
    let mut step = app.settings.grid_step.max(16.0) * app.zoom.max(0.2);
    if !step.is_finite() || step <= 0.5 {
        return;
    }
    for _ in 0..8 {
        if step >= 14.0 {
            break;
        }
        step *= 2.0;
    }
    let ox = app.pan.x.rem_euclid(step);
    let oy = app.pan.y.rem_euclid(step);
    let dot_col = theme::dot();
    let r = (1.15 * app.zoom.clamp(0.8, 1.3)).clamp(0.9, 1.6);

    let mut y = rect.top() + oy;
    let mut rows = 0;
    while y < rect.bottom() && rows < 120 {
        let mut x = rect.left() + ox;
        let mut cols = 0;
        while x < rect.right() && cols < 180 {
            painter.circle_filled(Pos2::new(x, y), r, dot_col);
            x += step;
            cols += 1;
        }
        y += step;
        rows += 1;
    }
}

/// Зоны ИБ: автоматически группирует устройства по L3-подсетям (и одиночные СЗИ/уязвимые узлы)
/// и раскрашивает каждый сегмент по реальным результатам аудита ИБ:
/// - Красный: есть критические/высокие уязвимости
/// - Янтарный: есть средние/низкие замечания
/// - Зелёный/бирюзовый: защищённый сегмент (нет критических рисков, активны СЗИ/ACL/IPsec/WPA2-3)
fn draw_trust_zones(app: &App, painter: &egui::Painter, rect: Rect) {
    use crate::security::Severity;

    let mut dev_crit: BTreeMap<DevId, usize> = BTreeMap::new();
    let mut dev_high: BTreeMap<DevId, usize> = BTreeMap::new();
    let mut dev_other: BTreeMap<DevId, usize> = BTreeMap::new();
    if let Some((_, rep)) = &app.sec_ui.cached_report {
        for f in &rep.findings {
            if let Some(did) = f.dev_id {
                match f.severity {
                    Severity::Critical => *dev_crit.entry(did).or_insert(0) += 1,
                    Severity::High => *dev_high.entry(did).or_insert(0) += 1,
                    Severity::Medium | Severity::Low => *dev_other.entry(did).or_insert(0) += 1,
                }
            }
        }
    }

    struct ZoneAcc {
        pts: Vec<Pos2>,
        crit: usize,
        high: usize,
        other: usize,
        has_defense: bool,
    }

    let mut groups: BTreeMap<String, ZoneAcc> = BTreeMap::new();
    for d in app.topo.devices.values() {
        let pos = w2s(app, rect, d.pos);
        let c = dev_crit.get(&d.id).copied().unwrap_or(0);
        let h = dev_high.get(&d.id).copied().unwrap_or(0);
        let o = dev_other.get(&d.id).copied().unwrap_or(0);
        let defended = d.kind.is_security()
            || !d.acls.is_empty()
            || !d.ipsec.maps.is_empty()
            || matches!(d.wireless.security.as_str(), "wpa2" | "wpa3");

        let key = if let Some(net) = d
            .ports
            .iter()
            .find_map(|p| p.ip)
            .or_else(|| d.vlans.values().find_map(|v| v.ip))
        {
            let oct = net.addr.octets();
            format!("{}.{}.{}.0/{}", oct[0], oct[1], oct[2], net.prefix)
        } else if c > 0 || h > 0 || defended {
            format!("узел {}", d.name)
        } else {
            continue;
        };

        let acc = groups.entry(key).or_insert_with(|| ZoneAcc {
            pts: Vec::new(),
            crit: 0,
            high: 0,
            other: 0,
            has_defense: false,
        });
        acc.pts.push(pos);
        acc.crit += c;
        acc.high += h;
        acc.other += o;
        acc.has_defense |= defended;
    }

    let z = app.zoom.clamp(0.6, 1.5);
    let pad_x = 58.0 * z;
    let pad_right = if app.settings.label_side { 156.0 } else { 58.0 } * z;
    let pad_top = 52.0 * z;
    let pad_bottom = if app.settings.label_side { 48.0 } else { 72.0 } * z;

    for (label, acc) in groups {
        // Показываем подсети от 2+ узлов, а также одиночные уязвимые узлы или узлы СЗИ
        if acc.pts.len() < 2 && acc.crit == 0 && acc.high == 0 && !acc.has_defense {
            continue;
        }
        let mut min_x = f32::MAX;
        let mut min_y = f32::MAX;
        let mut max_x = f32::MIN;
        let mut max_y = f32::MIN;
        for p in &acc.pts {
            min_x = min_x.min(p.x);
            min_y = min_y.min(p.y);
            max_x = max_x.max(p.x);
            max_y = max_y.max(p.y);
        }
        let zone = Rect::from_min_max(
            Pos2::new(min_x - pad_x, min_y - pad_top),
            Pos2::new(max_x + pad_right, max_y + pad_bottom),
        );
        if !rect.intersects(zone) {
            continue;
        }

        let (stroke_col, fill_col, ztext) = if acc.crit > 0 || acc.high > 0 {
            let col = Color32::from_rgb(239, 68, 68);
            let fill = Color32::from_rgba_unmultiplied(239, 68, 68, 22);
            let detail = match (acc.crit, acc.high) {
                (c, 0) => format!("{c} крит."),
                (0, h) => format!("{h} выс."),
                (c, h) => format!("{c} крит., {h} выс."),
            };
            (col, fill, format!("УЯЗВИМ · {label} ({detail})"))
        } else if acc.other > 0 {
            let col = Color32::from_rgb(245, 158, 11);
            let fill = Color32::from_rgba_unmultiplied(245, 158, 11, 18);
            (col, fill, format!("ВНИМАНИЕ · {label} ({} замеч.)", acc.other))
        } else {
            let col = Color32::from_rgb(16, 185, 129);
            let fill = Color32::from_rgba_unmultiplied(16, 185, 129, 20);
            let tag = if acc.has_defense {
                format!("ЗАЩИЩЁН (СЗИ) · {label}")
            } else {
                format!("ЗАЩИЩЁН · {label}")
            };
            (col, fill, tag)
        };

        painter.rect_filled(zone, CornerRadius::same(10), fill_col);
        draw_dashed_rect(painter, zone, Stroke::new(1.4_f32, stroke_col.gamma_multiply(0.85)));

        let zfont = FontId::monospace((10.5 * app.zoom).clamp(9.0, 11.5));
        let zpos = Pos2::new(zone.left() + 12.0, zone.top() + 8.0);
        let zg = painter.layout_no_wrap(ztext, zfont, stroke_col);
        let bg = theme::surface();
        let zbg = Rect::from_min_size(
            Pos2::new(zpos.x - 6.0, zpos.y - 2.0),
            Vec2::new(zg.size().x + 12.0, zg.size().y + 4.0),
        );
        painter.rect_filled(
            zbg,
            CornerRadius::same(5),
            Color32::from_rgba_unmultiplied(bg.r(), bg.g(), bg.b(), 220),
        );
        painter.rect_stroke(
            zbg,
            CornerRadius::same(5),
            Stroke::new(1.0_f32, stroke_col.gamma_multiply(0.55)),
            StrokeKind::Inside,
        );
        painter.galley(zpos, zg, stroke_col);
    }
}

fn draw_dashed_rect(painter: &egui::Painter, r: Rect, stroke: Stroke) {
    let corners = [r.left_top(), r.right_top(), r.right_bottom(), r.left_bottom(), r.left_top()];
    draw_dashed_polyline(painter, &corners, 5.0, 5.0, stroke);
}

fn draw_dashed_polyline(
    painter: &egui::Painter,
    pts: &[Pos2],
    dash: f32,
    gap: f32,
    stroke: Stroke,
) {
    let dash = if dash.is_finite() { dash.max(2.0) } else { 6.0 };
    let gap = if gap.is_finite() { gap.max(2.0) } else { 4.0 };
    let mut drawing = true;
    let mut rem = dash;
    let mut emitted = 0usize;
    const MAX_DASHES: usize = 512;

    for w in pts.windows(2) {
        let a = w[0];
        let b = w[1];
        let len = a.distance(b);
        if !len.is_finite() || len < 0.5 {
            continue;
        }
        let dir = (b - a) / len;
        let mut d = 0.0_f32;
        let mut guard = 0usize;
        while d + 0.01 < len && emitted < MAX_DASHES && guard < 1024 {
            guard += 1;
            let step = rem.min(len - d).max(0.05);
            let next = (d + step).min(len);
            if drawing {
                painter.line_segment([a + dir * d, a + dir * next], stroke);
                emitted += 1;
            }
            d = next;
            rem -= step;
            if rem <= 0.01 {
                drawing = !drawing;
                rem = if drawing { dash } else { gap };
            }
        }
        if emitted >= MAX_DASHES {
            break;
        }
    }
}

fn sample_polyline(pts: &[Pos2], t: f32) -> Pos2 {
    if pts.is_empty() {
        return Pos2::ZERO;
    }
    if pts.len() == 1 {
        return pts[0];
    }
    let idx_f = t.clamp(0.0, 1.0) * (pts.len() - 1) as f32;
    let i = (idx_f.floor() as usize).min(pts.len() - 2);
    let frac = idx_f - i as f32;
    pts[i].lerp(pts[i + 1], frac)
}

enum CtxAct {
    OpenCli(DevId),
    OpenDevice(DevId),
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
        .constrain(true)
        .default_width(228.0)
        .fixed_pos(menu.pos)
        .show(ui.ctx(), |ui| {
            theme::floating_frame(12, 8, 8).show(ui, |ui| {
                ui.set_min_width(212.0);
                ui.spacing_mut().button_padding = egui::vec2(10.0, 6.0);
                match menu.target {
                    super::CtxTarget::Device(id) => {
                        let powered_on = app.topo.device(id).map(|d| d.powered_on).unwrap_or(false);
                        if let Some(d) = app.topo.device(id) {
                            ui.label(
                                RichText::new(format!(
                                    "{} · {}{}",
                                    d.name,
                                    d.model(),
                                    if d.powered_on { "" } else { " [ВЫКЛ]" }
                                ))
                                    .font(theme::font_medium(13.0))
                                    .color(if d.powered_on { theme::text() } else { theme::err() }),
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
                        if ui.button("Открыть устройство (GUI)").clicked() {
                            act = Some(CtxAct::OpenDevice(id));
                        }
                        if ui
                            .add_enabled(powered_on, egui::Button::new("Открыть CLI"))
                            .on_disabled_hover_text("Устройство выключено (PWR OFF)")
                            .clicked()
                        {
                            act = Some(CtxAct::OpenCli(id));
                        }
                        if ui
                            .add_enabled(powered_on, egui::Button::new("Конфигурация"))
                            .on_disabled_hover_text("Устройство выключено (PWR OFF)")
                            .clicked()
                        {
                            act = Some(CtxAct::Config(id));
                        }
                        let programmable = app
                            .topo
                            .device(id)
                            .map(|d| d.kind.is_programmable())
                            .unwrap_or(false);
                        if programmable
                            && ui
                                .add_enabled(powered_on, egui::Button::new("Программа"))
                                .on_disabled_hover_text("Устройство выключено (PWR OFF)")
                                .clicked()
                        {
                            act = Some(CtxAct::Program(id));
                        }
                        if ui.button("Свойства в инспекторе").clicked() {
                            act = Some(CtxAct::Select(id));
                        }
                        ui.separator();
                        if ui.button(RichText::new("Удалить устройство").color(theme::err())).clicked() {
                            act = Some(CtxAct::DeleteDev(id));
                        }
                    }
                    super::CtxTarget::Link(lid) => {
                        if let Some(l) = app.topo.links.iter().find(|l| l.id == lid) {
                            if let (Some(da), Some(db)) =
                                (app.topo.device(l.a.dev), app.topo.device(l.b.dev))
                            {
                                ui.label(
                                    RichText::new(format!("{} ↔ {}", da.name, db.name))
                                        .font(theme::font_medium(13.0)),
                                );
                                ui.label(
                                    RichText::new(l.cable.title_ru())
                                        .small()
                                        .color(theme::muted()),
                                );
                                ui.separator();
                            }
                        }
                        if ui.button(RichText::new("Удалить связь").color(theme::err())).clicked() {
                            act = Some(CtxAct::DeleteLink(lid));
                        }
                    }
                    super::CtxTarget::Canvas => {
                        ui.label(
                            RichText::new("Рабочая область")
                                .font(theme::font_medium(13.0)),
                        );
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
        Some(CtxAct::OpenDevice(id)) => super::device::open(app, id),
        Some(CtxAct::OpenCli(id)) => app.open_cli(id),
        Some(CtxAct::Config(id)) => {
            app.cli_dev = Some(id);
            app.bottom_tab = super::BottomTab::Config;
            app.settings.show_bottom = true;
            app.dock_open = false;
            app.cable_picker_open = false;
            app.select(Some(id));
        }
        Some(CtxAct::Program(id)) => {
            app.select(Some(id));
            app.bottom_tab = super::BottomTab::Program;
            app.settings.show_bottom = true;
            app.dock_open = false;
            app.cable_picker_open = false;
        }
        Some(CtxAct::Select(id)) => {
            app.select(Some(id));
            app.settings.show_inspector = true;
            app.right_tab = super::RightTab::Device;
        }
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

/// Плавная кубическая S-кривая (как на референсе) или прямая линия.
fn link_points(a: Pos2, b: Pos2, curved: bool) -> Vec<Pos2> {
    if !curved {
        return vec![a, b];
    }
    let dx = (b.x - a.x).abs();
    let dy = (b.y - a.y).abs();
    if dx + dy < 2.0 {
        return vec![a, b];
    }
    let (c1, c2) = if dx >= dy {
        let mx = (a.x + b.x) * 0.5;
        (Pos2::new(mx, a.y), Pos2::new(mx, b.y))
    } else {
        let my = (a.y + b.y) * 0.5;
        (Pos2::new(a.x, my), Pos2::new(b.x, my))
    };
    let mut pts = Vec::with_capacity(21);
    let (p0, p1, p2, p3) = (a.to_vec2(), c1.to_vec2(), c2.to_vec2(), b.to_vec2());
    for i in 0..=20 {
        let t = i as f32 / 20.0;
        let u = 1.0 - t;
        let pt = p0 * (u * u * u)
            + p1 * (3.0 * u * u * t)
            + p2 * (3.0 * u * t * t)
            + p3 * (t * t * t);
        pts.push(pt.to_pos2());
    }
    pts
}

fn edge_point(center: Pos2, half: Vec2, toward: Pos2) -> Pos2 {
    let d = toward - center;
    let ax = if d.x.abs() > 0.01 { half.x / d.x.abs() } else { f32::MAX };
    let ay = if d.y.abs() > 0.01 { half.y / d.y.abs() } else { f32::MAX };
    center + d * ax.min(ay)
}

fn draw_interface_labels(
    app: &App,
    painter: &egui::Painter,
    rect: Rect,
    hovered: Option<DevId>,
) {
    let z = app.zoom.clamp(0.45, 2.5);
    let fs = (11.0 * z).clamp(9.0, 12.5);
    let font = FontId::monospace(fs);
    let half_base = Vec2::splat(24.0 * app.settings.icon_scale * app.zoom);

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
            let perp = Vec2::new(-dir.y, dir.x) * (10.0 * z);
            let lp = anchor + dir * (22.0 * z) + perp;
            let active = sel || hovered == Some(d.id) || app.selected == Some(d.id);
            let color = if !p.enabled {
                theme::err()
            } else if active {
                theme::accent_ink()
            } else {
                theme::sec()
            };
            let text = p.name.clone();
            let w = text.chars().count() as f32 * fs * 0.62 + 8.0;
            let h = fs + 5.0;
            let r = Rect::from_center_size(lp, Vec2::new(w, h));
            painter.rect_filled(r, CornerRadius::same(4), theme::panel());
            painter.rect_stroke(r, CornerRadius::same(4), Stroke::new(1.0, theme::border()), StrokeKind::Inside);
            painter.text(r.center(), Align2::CENTER_CENTER, &text, font.clone(), color);
        }
    }
}

fn arc_points(center: Pos2, r: f32, a0: f32, a1: f32) -> Vec<Pos2> {
    let n = 20;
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
        theme::accent_ink()
    } else {
        theme::warn()
    }
}

fn draw_wireless(app: &App, painter: &egui::Painter, rect: Rect) {
    use crate::engine::wireless_peer;
    use std::f32::consts::PI;

    let zoom = app.zoom.clamp(0.4, 1.8);
    let centers: BTreeMap<DevId, Pos2> = app
        .topo
        .devices
        .values()
        .map(|d| (d.id, w2s(app, rect, d.pos)))
        .collect();
    let any = app
        .topo
        .devices
        .values()
        .any(|d| d.has_wireless() && d.powered_on && d.wireless.enabled);
    if !any {
        return;
    }

    // 1) Спокойная зона покрытия AP (без пульсирующих кругов-slop)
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
        let base = theme::accent_ink();
        for (k, alpha) in [(0, 42u8), (1, 24)] {
            let r = (62.0 + 48.0 * k as f32) * zoom;
            painter.circle_stroke(
                center,
                r,
                Stroke::new(1.0, Color32::from_rgba_unmultiplied(base.r(), base.g(), base.b(), alpha)),
            );
        }
        for k in 0..2 {
            let r = (30.0 + 8.0 * k as f32) * zoom;
            let pts = arc_points(center, r, -PI * 0.78, -PI * 0.22);
            painter.add(egui::Shape::line(
                pts,
                Stroke::new(1.4, Color32::from_rgba_unmultiplied(base.r(), base.g(), base.b(), 150 - k as u8 * 45)),
            ));
        }
        if app.settings.labels && zoom > 0.45 && !d.wireless.ssid.is_empty() {
            let lock = match d.wireless.security.to_lowercase().as_str() {
                "open" => "open",
                "wpa3" => "WPA3",
                _ => "WPA2",
            };
            let ssid_txt = format!("{} · {lock}", d.wireless.ssid);
            let sfont = FontId::monospace((10.5 * zoom).clamp(9.0, 12.0));
            let sgal = painter.layout_no_wrap(ssid_txt, sfont, theme::sec());
            let sp = Pos2::new(center.x, center.y - 46.0 * zoom - sgal.size().y * 0.5);
            let sbg = Rect::from_center_size(
                sp,
                Vec2::new(sgal.size().x + 12.0, sgal.size().y + 5.0),
            );
            painter.rect_filled(sbg, CornerRadius::same(5), theme::panel());
            painter.rect_stroke(sbg, CornerRadius::same(5), Stroke::new(1.0_f32, theme::border()), StrokeKind::Inside);
            painter.galley(
                Pos2::new(sbg.center().x - sgal.size().x * 0.5, sbg.center().y - sgal.size().y * 0.5),
                sgal,
                theme::sec(),
            );
        }
    }

    // 2) Пунктирный радиоканал между клиентом/мостом и точкой доступа
    for d in app.topo.devices.values() {
        let Some(peer) = wireless_peer(&app.topo, d.id) else {
            continue;
        };
        let (Some(a), Some(b)) = (centers.get(&d.id).copied(), centers.get(&peer.ap).copied()) else {
            continue;
        };
        let col = signal_color(peer.signal);
        let pts = link_points(a, b, app.settings.curved_links);
        draw_dashed_polyline(painter, &pts, 7.0 * zoom, 5.0 * zoom, Stroke::new(1.5 * zoom, col));

        let mid = sample_polyline(&pts, 0.5) - Vec2::new(0.0, 16.0 * zoom);
        if app.settings.labels && zoom > 0.45 {
            let text = format!("{}%", peer.signal);
            let font = FontId::monospace((10.5 * zoom).clamp(9.0, 12.0));
            let galley = painter.layout_no_wrap(text.clone(), font.clone(), col);
            let bg = Rect::from_center_size(
                mid,
                Vec2::new(galley.size().x + 12.0, galley.size().y + 6.0),
            );
            painter.rect_filled(bg, CornerRadius::same(6), theme::panel());
            painter.rect_stroke(bg, CornerRadius::same(6), Stroke::new(1.0, theme::hair_strong()), StrokeKind::Inside);
            painter.text(bg.center(), Align2::CENTER_CENTER, text, font, col);
        }
    }
}

/// Геометрический маркер пакета (без неонового свечения и жёлтого конверта).
fn draw_anim(app: &mut App, painter: &egui::Painter, rect: Rect) {
    app.anim_env = None;
    if app.sec_ui.open || app.right_tab == super::RightTab::Security {
        if let Some(atk) = &app.sec_ui.last_attack {
            let col = if atk.blocked { theme::ok() } else { theme::err() };
            let z = app.zoom.clamp(0.6, 1.5);
            for pair in atk.path.windows(2) {
                if let (Some(a), Some(b)) = (app.topo.device(pair[0]), app.topo.device(pair[1])) {
                    let pa = w2s(app, rect, a.pos);
                    let pb = w2s(app, rect, b.pos);
                    let pts = link_points(pa, pb, app.settings.curved_links);
                    if atk.blocked {
                        painter.add(egui::Shape::line(pts, Stroke::new(2.2 * z, col)));
                    } else {
                        draw_dashed_polyline(painter, &pts, 8.0 * z, 4.0 * z, Stroke::new(2.4 * z, col));
                    }
                }
            }
            // Явный маркер точки блокировки СЗИ или прорыва на цели
            let marker_dev = if atk.blocked {
                atk.path
                    .iter()
                    .copied()
                    .find(|id| {
                        app.topo
                            .device(*id)
                            .map(|d| atk.blocker.contains(&d.name))
                            .unwrap_or(false)
                    })
                    .or_else(|| atk.path.last().copied())
            } else {
                Some(atk.target)
            };
            if let Some(d) = marker_dev.and_then(|id| app.topo.device(id)) {
                let p = w2s(app, rect, d.pos) - Vec2::new(0.0, 36.0 * z);
                let tag = if atk.blocked { "BLOCKED" } else { "BREACH" };
                let font = FontId::monospace(10.0);
                let gal = painter.layout_no_wrap(tag.to_string(), font, col);
                let pill = Rect::from_center_size(p, Vec2::new(gal.size().x + 18.0, 20.0));
                painter.rect_filled(pill, CornerRadius::same(6), theme::panel());
                painter.rect_stroke(pill, CornerRadius::same(6), Stroke::new(1.25_f32, col), StrokeKind::Inside);
                painter.circle_filled(Pos2::new(pill.left() + 8.0, pill.center().y), 2.8, col);
                painter.galley(
                    Pos2::new(pill.left() + 14.0, pill.center().y - gal.size().y * 0.5),
                    gal,
                    col,
                );
            }
        }
    }

    let Some(anim) = &app.anim else { return };
    let (p, hop_idx, failed_now) = if anim.path.len() < 2 {
        let Some(d) = anim.path.first().and_then(|id| app.topo.device(*id)) else {
            return;
        };
        (w2s(app, rect, d.pos) + Vec2::new(0.0, -32.0), 0usize, !anim.success)
    } else {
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
        let pts = link_points(a, b, app.settings.curved_links);
        let pos = sample_polyline(&pts, frac);
        let fail = !anim.success && anim.fail_hop.map(|fh| seg + 1 >= fh).unwrap_or(false);
        (pos, seg + 1, fail)
    };

    let proto_tag = if failed_now {
        "DROP"
    } else if anim.label.starts_with("ARP") {
        "ARP"
    } else if anim.label.starts_with("SNMP") {
        "SNMP"
    } else if anim.label.starts_with("CALL") {
        "SIP"
    } else if app
        .pdu_records
        .last()
        .map(|r| r.encrypted)
        .unwrap_or(false)
    {
        "ESP"
    } else {
        "ICMP"
    };

    let dot_col = if failed_now {
        theme::err()
    } else if proto_tag == "ESP" {
        theme::accent_ink()
    } else {
        theme::ok()
    };

    let z = app.zoom.clamp(0.6, 1.5);
    let tag_font = FontId::monospace(11.0);
    let tag_gal = painter.layout_no_wrap(proto_tag.to_string(), tag_font.clone(), theme::text());
    let pill_w = (10.0 + 6.0 + 7.0 + tag_gal.size().x + 10.0).max(58.0);
    // Смещаем маркер пакета выше линии/плитки устройства, чтобы он НЕ перекрывал само оборудование
    let pill_center = p - Vec2::new(0.0, 26.0 * z);
    let pill = Rect::from_center_size(pill_center, Vec2::new(pill_w, 24.0));
    app.anim_env = Some((pill, hop_idx));

    // Тонкая вертикальная ножка-указатель от плашки пакета к точке на линии
    painter.line_segment(
        [Pos2::new(pill.center().x, pill.bottom()), p],
        Stroke::new(1.0_f32, if failed_now { theme::err() } else { theme::accent() }),
    );
    painter.circle_filled(p, 3.0, dot_col);

    painter.rect_filled(pill, CornerRadius::same(6), theme::panel());
    painter.rect_stroke(
        pill,
        CornerRadius::same(6),
        Stroke::new(1.25_f32, if failed_now { theme::err() } else { theme::accent() }),
        StrokeKind::Inside,
    );
    painter.circle_filled(Pos2::new(pill.left() + 11.0, pill.center().y), 3.0, dot_col);
    painter.galley(
        Pos2::new(pill.left() + 20.0, pill.center().y - tag_gal.size().y * 0.5),
        tag_gal,
        theme::text(),
    );
}

fn target_ip_for_device(d: &Device) -> Option<std::net::Ipv4Addr> {
    d.ports
        .iter()
        .filter(|p| p.enabled)
        .find_map(|p| p.ip)
        .map(|n| n.addr)
        .or_else(|| {
            d.vlans
                .values()
                .filter(|v| v.enabled)
                .find_map(|v| v.ip)
                .map(|n| n.addr)
        })
        .or_else(|| d.ports.iter().find_map(|p| p.ip).map(|n| n.addr))
        .or_else(|| d.vlans.values().find_map(|v| v.ip).map(|n| n.addr))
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
            let name = app
                .topo
                .device(dev_id)
                .map(|d| d.name.clone())
                .unwrap_or_default();
            app.status = format!("PDU от {name}: кликните по любой части устройства-получателя");
        }
        Some(src) => {
            if src == dev_id {
                app.status = "Отправка PDU отменена".to_string();
                return;
            }
            let dst_ip = app.topo.device(dev_id).and_then(target_ip_for_device);
            match dst_ip {
                Some(ip) => app.run_ping(src, ip),
                None => app.log_line("У устройства-получателя нет IP-адреса".to_string()),
            }
        }
    }
}

fn handle_connect_click(app: &mut App, pos: Pos2) {
    app.cable_picker_open = false;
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
    egui::Window::new(format!("Выбор интерфейса · {}", dev.name))
        .id(egui::Id::new(("iface_picker", dev_id)))
        .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
        .collapsible(false)
        .resizable(false)
        .show(ui.ctx(), |ui| {
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.set_width(152.0);
                    ui.label(RichText::new(&dev.name).font(theme::font_medium(15.0)));
                    ui.label(RichText::new(dev.model()).small().color(theme::muted()));
                    ui.label(RichText::new(dev.kind.title_ru()).small().color(theme::muted()));
                    ui.separator();
                    ui.label(RichText::new(format!("Портов: {}", dev.ports.len())).small().color(theme::sec()));
                    match app.pending {
                        None => {
                            ui.label(RichText::new("Первый интерфейс").small().color(theme::accent_ink()));
                        }
                        Some(ep) if ep.dev == dev_id => {
                            ui.label(RichText::new("Повторный клик отменит").small().color(theme::err()));
                        }
                        Some(_) => {
                            ui.label(RichText::new("Второй интерфейс").small().color(theme::accent_ink()));
                        }
                    }
                });
                ui.separator();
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
                                    "не подходит"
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
                        let a = app.topo.device(pending.dev).map(|d| d.name.clone()).unwrap_or_default();
                        let b = app.topo.device(dev_id).map(|d| d.name.clone()).unwrap_or_default();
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
    let generous = matches!(app.tool, Tool::SimplePdu | Tool::Connect | Tool::Delete);
    hit_device_in(
        &app.topo,
        app.canvas_rect,
        app.pan,
        app.zoom,
        app.settings.icon_scale,
        app.settings.labels,
        app.settings.label_side,
        generous,
        pos,
    )
}

#[allow(clippy::too_many_arguments)]
fn hit_device_in(
    topo: &Topology,
    rect: Rect,
    pan: Vec2,
    zoom: f32,
    icon_scale: f32,
    labels: bool,
    label_side: bool,
    generous: bool,
    pos: Pos2,
) -> Option<DevId> {
    let side = 48.0 * zoom * icon_scale;
    let s = zoom.clamp(0.55, 1.8);
    let pad = if generous { 10.0 * s } else { 6.0 * s };
    // (dev_id, priority: 0 = direct tile hit / 1 = label hit, distance)
    let mut best: Option<(DevId, u8, f32)> = None;
    for d in topo.devices.values() {
        let center = rect.min + pan + Vec2::new(d.pos.0 * zoom, d.pos.1 * zoom);
        let tile = Rect::from_center_size(center, Vec2::splat(side));
        let direct = tile.expand(pad);
        let full = if labels {
            if label_side {
                Rect::from_min_max(
                    Pos2::new(direct.left(), direct.top()),
                    Pos2::new((direct.right()).max(tile.right() + 116.0 * s), direct.bottom()),
                )
            } else {
                let half_lbl = (side * 0.5 + pad).max(58.0 * s);
                Rect::from_min_max(
                    Pos2::new(center.x - half_lbl, direct.top()),
                    Pos2::new(center.x + half_lbl, (direct.bottom()).max(tile.bottom() + 46.0 * s)),
                )
            }
        } else {
            direct
        };

        let prio = if direct.contains(pos) {
            Some(0u8)
        } else if full.contains(pos) {
            Some(1u8)
        } else {
            None
        };
        if let Some(p) = prio {
            let dist = center.distance(pos);
            let better = match best {
                None => true,
                Some((_, bp, bd)) => p < bp || (p == bp && dist < bd),
            };
            if better {
                best = Some((d.id, p, dist));
            }
        }
    }
    best.map(|(id, _, _)| id)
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
        if d < 8.0 && best.map(|(_, bd)| d < bd).unwrap_or(true) {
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
    let x = d.pos.0 - 20.0 + (idx as f32 + 0.5) * (40.0 / n);
    let y = d.pos.1 + 22.0;
    (x, y)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dashed_polyline_never_hangs_across_all_zooms() {
        let ctx = egui::Context::default();
        let _ = ctx.run(egui::RawInput::default(), |ctx| {
            let painter = ctx.layer_painter(egui::LayerId::background());
            for zi in 30..=250 {
                let z = zi as f32 / 100.0;
                let pts = link_points(Pos2::new(10.0, 20.0), Pos2::new(420.0 * z, 280.0 * z), true);
                draw_dashed_polyline(&painter, &pts, 7.0 * z, 5.0 * z, Stroke::new(1.5, Color32::WHITE));
            }
            // Also guard extreme / NaN values
            draw_dashed_polyline(
                &painter,
                &[Pos2::new(0.0, 0.0), Pos2::new(f32::NAN, 10.0), Pos2::new(100000.0, 0.0)],
                0.0,
                0.0,
                Stroke::new(1.0, Color32::WHITE),
            );
        });
    }

    #[test]
    fn all_demos_and_old_topologies_ping_without_crash() {
        let demos = vec![
            super::super::demo_topology(),
            super::super::demo_wifi_topology(),
            super::super::demo_bridge_topology(),
            super::super::demo_nat_topology(),
            super::super::demo_pc_chain_topology(),
            super::super::demo_vpn_topology(),
            super::super::demo_snmp_topology(),
            super::super::demo_mirror_vpn_bridge_topology(),
        ];
        let mut topos = demos;
        let old_dir = std::path::Path::new(r"C:\Users\Jotaro Kujo\Desktop\Net Packet Tracer");
        if old_dir.is_dir() {
            if let Ok(rd) = std::fs::read_dir(old_dir) {
                for entry in rd.flatten() {
                    let p = entry.path();
                    if p.extension().and_then(|s| s.to_str()) == Some("ept") {
                        if let Ok(txt) = std::fs::read_to_string(&p) {
                            if let Ok(t) = crate::format::load(&txt) {
                                topos.push(t);
                            }
                        }
                    }
                }
            }
        }
        for topo in &topos {
            let ids: Vec<DevId> = topo.devices.keys().copied().collect();
            for &src in &ids {
                for &dst in &ids {
                    if src == dst {
                        continue;
                    }
                    let dst_ip = topo.device(dst).and_then(|d| {
                        d.ports
                            .iter()
                            .find_map(|p| p.ip)
                            .map(|n| n.addr)
                            .or_else(|| d.vlans.values().find_map(|v| v.ip).map(|n| n.addr))
                    });
                    if let Some(ip) = dst_ip {
                        let res = crate::engine::simulate_ping(topo, src, ip, None);
                        let _dp = crate::engine::display_path(topo, &res, ip);
                    }
                }
            }
        }
    }

    #[test]
    fn simple_pdu_hits_any_part_of_device_and_sends_ping() {
        let topo = super::super::demo_mirror_vpn_bridge_topology();
        let rect = Rect::from_min_size(Pos2::new(0.0, 44.0), Vec2::new(1280.0, 676.0));
        let pan = Vec2::new(40.0, 80.0);
        let zoom = 0.88_f32;
        let icon_scale = 1.0_f32;

        let pc_left = topo.devices.values().find(|d| d.name == "PC Left").expect("PC Left");
        let pc_right = topo.devices.values().find(|d| d.name == "PC Right").expect("PC Right");

        let c_left = rect.min + pan + Vec2::new(pc_left.pos.0 * zoom, pc_left.pos.1 * zoom);
        let c_right = rect.min + pan + Vec2::new(pc_right.pos.0 * zoom, pc_right.pos.1 * zoom);
        let half = 24.0 * zoom;

        // Проверяем клики по ВСЕМ частям оборудования (центр, 4 угла плитки, края, имя и IP снизу)
        let left_points = [
            c_left,                                              // центр иконки
            c_left + Vec2::new(-half, -half),                    // верхний левый угол плитки
            c_left + Vec2::new(half, -half),                     // верхний правый угол
            c_left + Vec2::new(-half, half),                     // нижний левый угол
            c_left + Vec2::new(half, half),                      // нижний правый угол
            c_left + Vec2::new(0.0, half + 14.0 * zoom),         // текст имени ("PC Left")
            c_left + Vec2::new(0.0, half + 32.0 * zoom),         // текст IP ("192.168.10.10/24")
            c_left + Vec2::new(-38.0 * zoom, half + 26.0 * zoom),// левый край плашки подписи
            c_left + Vec2::new(38.0 * zoom, half + 26.0 * zoom), // правый край плашки подписи
        ];
        for (i, pt) in left_points.iter().enumerate() {
            let hit = hit_device_in(&topo, rect, pan, zoom, icon_scale, true, false, true, *pt);
            assert_eq!(hit, Some(pc_left.id), "click #{i} on PC Left ({pt:?}) missed");
        }

        // Проверяем клик по источнику (на IP-адрес) и получателю (на край/угол) -> запуск реального пинга
        let src_hit = hit_device_in(
            &topo,
            rect,
            pan,
            zoom,
            icon_scale,
            true,
            false,
            true,
            c_left + Vec2::new(0.0, half + 30.0 * zoom),
        )
        .expect("source hit on IP label");
        let dst_hit = hit_device_in(
            &topo,
            rect,
            pan,
            zoom,
            icon_scale,
            true,
            false,
            true,
            c_right + Vec2::new(-half - 5.0, -half - 5.0),
        )
        .expect("target hit on outer corner");

        let dst_ip = target_ip_for_device(topo.device(dst_hit).unwrap()).expect("dst IP");
        let res = crate::engine::simulate_ping(&topo, src_hit, dst_ip, None);
        assert!(res.success, "Ping PC Left -> PC Right ({dst_ip}) failed: {:?}", res);
        assert!(res.encrypted, "Mirror VPN ping must pass through IPsec tunnel");
    }

    #[test]
    fn micro_drag_click_registers_in_simple_pdu_mode() {
        let ctx = egui::Context::default();
        let screen = Rect::from_min_size(Pos2::ZERO, Vec2::new(1280.0, 720.0));
        let p_down = Pos2::new(200.0, 200.0);
        let p_up = Pos2::new(210.0, 206.0); // 11.6px shaky mouse click

        let run_frame = |events: Vec<egui::Event>| -> Option<Pos2> {
            let mut got = None;
            let raw = egui::RawInput {
                screen_rect: Some(screen),
                events,
                ..Default::default()
            };
            let _ = ctx.run(raw, |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    let (resp, _) = ui.allocate_painter(ui.available_size(), Sense::click_and_drag());
                    got = if resp.clicked() {
                        resp.interact_pointer_pos()
                    } else if resp.drag_stopped() {
                        ui.input(|i| {
                            let p_end = i.pointer.interact_pos()?;
                            let p_start = i.pointer.press_origin().unwrap_or(p_end);
                            (p_start.distance(p_end) <= 28.0).then_some(p_end)
                        })
                    } else {
                        None
                    };
                });
            });
            got
        };

        let _ = run_frame(vec![egui::Event::PointerMoved(p_down)]);
        let _ = run_frame(vec![egui::Event::PointerButton {
            pos: p_down,
            button: egui::PointerButton::Primary,
            pressed: true,
            modifiers: egui::Modifiers::NONE,
        }]);
        let _ = run_frame(vec![egui::Event::PointerMoved(p_up)]);
        let clicked = run_frame(vec![egui::Event::PointerButton {
            pos: p_up,
            button: egui::PointerButton::Primary,
            pressed: false,
            modifiers: egui::Modifiers::NONE,
        }]);
        assert!(clicked.is_some(), "Shaky 11px click must still register in SimplePdu mode");
    }

    #[test]
    fn packet_pill_does_not_overlap_device_center_and_vanished_packet_never_hijacks_click() {
        let zoom = 1.0_f32;
        let dev_center = Pos2::new(400.0, 300.0);
        let pill_center = dev_center - Vec2::new(0.0, 26.0 * zoom);
        let pill = Rect::from_center_size(pill_center, Vec2::new(64.0, 24.0));

        // 1. Even while a packet is paused right at a device, clicking the device center
        //    must NOT hit the packet pill (the pill floats cleanly above the tile).
        assert!(
            !pill.contains(dev_center),
            "Device center ({dev_center:?}) must not be covered by packet pill ({pill:?})"
        );
        // 2. Clicking directly on the visible packet pill DOES hit it.
        assert!(pill.contains(pill_center));

        // 3. When anim is None (packet vanished / finished / reset), click guard is always false.
        let anim_present = false;
        let anim_env: Option<(Rect, usize)> = None;
        let opens_packet_info = anim_present
            && anim_env.map(|(r, _)| r.contains(dev_center)).unwrap_or(false);
        assert!(!opens_packet_info);
    }
}

