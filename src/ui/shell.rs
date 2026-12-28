//! Пространственная оболочка NTS New GUI (Spatial Canvas / unslop):
//! - тонкая верхняя панель (44px) с пресетами Spatial / Instrument / SOC и переключением темы;
//! - плавающий переключатель «Реальное время | Симуляция»;
//! - левый вертикальный рельс инструментов с векторными иконками stroke-1.5;
//! - нижний плавающий док категорий оборудования с выдвижным лотком;
//! - правая плавающая карточка (Симуляция / Устройство + 1U-панель / ИБ-SOC);
//! - сворачиваемая плавающая панель CLI / Конфигурация / Программа / PDU / Журнал.

use super::icons::{self, UiIcon};
use super::theme;
use super::{App, BottomTab, Dialog, PacketCapture, RightTab, Tool};
use crate::model::*;
use crate::security::{self, AttackKind};
use egui::{
    Align, Align2, Color32, CornerRadius, FontId, Frame, Layout, Margin, Pos2, Rect, RichText,
    ScrollArea, Sense, Stroke, StrokeKind, Ui, Vec2,
};

// ---------------------------------------------------------------------------
// Компактные custom-виджеты в стиле unslop
// ---------------------------------------------------------------------------

fn icon_square_btn(
    ui: &mut Ui,
    size: Vec2,
    icon: UiIcon,
    active: bool,
    keycap: Option<&str>,
    tip: &str,
) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(size, Sense::click());
    let p = ui.painter();
    let cr = CornerRadius::same(8);
    let (fill, stroke, col) = if active {
        (theme::panel2(), Stroke::new(1.0, theme::hair_strong()), theme::text())
    } else if resp.hovered() {
        (theme::panel2(), Stroke::new(1.0, theme::border()), theme::text())
    } else {
        (Color32::TRANSPARENT, Stroke::NONE, theme::sec())
    };
    if fill != Color32::TRANSPARENT {
        p.rect_filled(rect, cr, fill);
    }
    if stroke != Stroke::NONE {
        p.rect_stroke(rect, cr, stroke, StrokeKind::Inside);
    }
    if active && !theme::is_light() {
        p.line_segment(
            [
                Pos2::new(rect.left() + 6.0, rect.top() + 1.0),
                Pos2::new(rect.right() - 6.0, rect.top() + 1.0),
            ],
            Stroke::new(1.0, Color32::from_white_alpha(20)),
        );
    }
    icons::draw_ui_icon(p, rect.center(), icon, 16.0, col);
    if let Some(k) = keycap {
        let kb = Rect::from_min_size(
            Pos2::new(rect.right() - 13.0, rect.bottom() - 13.0),
            Vec2::new(12.0, 12.0),
        );
        p.rect_filled(kb, CornerRadius::same(3), theme::deep());
        p.rect_stroke(kb, CornerRadius::same(3), Stroke::new(1.0, theme::border()), StrokeKind::Inside);
        p.text(
            kb.center(),
            Align2::CENTER_CENTER,
            k,
            FontId::monospace(8.5),
            theme::muted(),
        );
    }
    resp.on_hover_text(tip)
}

fn mode_seg_btn(ui: &mut Ui, icon: UiIcon, label: &str, active: bool) -> egui::Response {
    let font = theme::font_medium(12.5);
    let galley = ui.painter().layout_no_wrap(label.to_string(), font.clone(), theme::text());
    let w = 10.0 + 16.0 + 7.0 + galley.size().x + 12.0;
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(w, 30.0), Sense::click());
    let p = ui.painter();
    let cr = CornerRadius::same(8);
    if active {
        p.rect_filled(rect, cr, theme::panel2());
        p.rect_stroke(rect, cr, Stroke::new(1.0, theme::hair_strong()), StrokeKind::Inside);
        if !theme::is_light() {
            p.line_segment(
                [
                    Pos2::new(rect.left() + 8.0, rect.top() + 1.0),
                    Pos2::new(rect.right() - 8.0, rect.top() + 1.0),
                ],
                Stroke::new(1.0, Color32::from_white_alpha(20)),
            );
        }
    } else if resp.hovered() {
        p.rect_filled(rect, cr, theme::panel2().gamma_multiply(0.55));
    }
    let col = if active || resp.hovered() { theme::text() } else { theme::sec() };
    icons::draw_ui_icon(p, Pos2::new(rect.left() + 18.0, rect.center().y), icon, 15.0, col);
    p.text(
        Pos2::new(rect.left() + 33.0, rect.center().y),
        Align2::LEFT_CENTER,
        label,
        font,
        col,
    );
    resp
}

fn cta_button(ui: &mut Ui, label: &str, width: f32, height: f32) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, height), Sense::click());
    let p = ui.painter();
    let bg = if resp.hovered() {
        theme::cta_bg().gamma_multiply(0.92)
    } else {
        theme::cta_bg()
    };
    p.rect_filled(rect, CornerRadius::same(8), bg);
    p.text(
        rect.center(),
        Align2::CENTER_CENTER,
        label,
        theme::font_medium(12.5),
        theme::cta_fg(),
    );
    resp
}

fn preset_chip(ui: &mut Ui, label: &str, dot: Color32, active: bool) -> egui::Response {
    let font = theme::font_medium(11.5);
    let g = ui.painter().layout_no_wrap(label.to_string(), font.clone(), theme::text());
    let w = 8.0 + 6.0 + 6.0 + g.size().x + 8.0;
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(w, 24.0), Sense::click());
    let p = ui.painter();
    let cr = CornerRadius::same(6);
    if active {
        p.rect_filled(rect, cr, theme::panel2());
        p.rect_stroke(rect, cr, Stroke::new(1.0, theme::hair_strong()), StrokeKind::Inside);
    } else if resp.hovered() {
        p.rect_filled(rect, cr, theme::panel2().gamma_multiply(0.5));
    }
    p.circle_filled(Pos2::new(rect.left() + 10.0, rect.center().y), 3.0, dot);
    p.text(
        Pos2::new(rect.left() + 18.0, rect.center().y),
        Align2::LEFT_CENTER,
        label,
        font,
        if active || resp.hovered() { theme::text() } else { theme::muted() },
    );
    resp
}

// ---------------------------------------------------------------------------
// 1. Тонкая верхняя панель (44px)
// ---------------------------------------------------------------------------

pub fn top_bar(app: &mut App, ctx: &egui::Context) {
    let frame = Frame::new()
        .fill(theme::deep())
        .inner_margin(Margin::symmetric(14, 0))
        .stroke(Stroke::new(1.0, theme::border()));

    egui::TopBottomPanel::top("nts_topbar")
        .frame(frame)
        .exact_height(44.0)
        .show(ctx, |ui| {
            let full_rect = ui.max_rect();
            ui.horizontal_centered(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;

                // Бренд: новый значок шасси NTS (Warm Ink + Signal Amber + Link LED)
                let (br, _) = ui.allocate_exact_size(Vec2::new(24.0, 24.0), Sense::hover());
                let bp = ui.painter();
                bp.rect_filled(br, CornerRadius::same(6), theme::panel2());
                bp.rect_stroke(br, CornerRadius::same(6), Stroke::new(1.0_f32, theme::hair_strong()), StrokeKind::Inside);
                icons::draw_ui_icon(bp, br.center(), UiIcon::BrandWave, 15.0, theme::text());
                bp.circle_filled(Pos2::new(br.right() - 4.2, br.top() + 4.2), 1.8, theme::ok());
                ui.label(RichText::new("NTS").font(theme::font_medium(14.0)).color(theme::text()));
                ui.add_space(4.0);

                // Компактное меню без лишних рамок (quiet chrome)
                ui.scope(|ui| {
                    let w = &mut ui.style_mut().visuals.widgets;
                    w.inactive.bg_fill = Color32::TRANSPARENT;
                    w.inactive.weak_bg_fill = Color32::TRANSPARENT;
                    w.inactive.bg_stroke = Stroke::NONE;
                    w.hovered.bg_fill = theme::panel2();
                    w.hovered.weak_bg_fill = theme::panel2();
                    w.hovered.bg_stroke = Stroke::NONE;
                    w.open.bg_fill = theme::panel2();
                    w.open.weak_bg_fill = theme::panel2();
                    w.open.bg_stroke = Stroke::NONE;
                    ui.spacing_mut().button_padding = Vec2::new(8.0, 4.0);
                    top_menus(app, ui);
                });

                ui.add_space(4.0);
                // Переключатель слоя зон безопасности (работает поверх любого режима)
                let zones_on = app.settings.show_zones || app.settings.style_preset == 2;
                let view_label = if zones_on { "Зоны ИБ: вкл" } else { "Зоны ИБ" };
                if mode_seg_btn(ui, UiIcon::Layers, view_label, zones_on)
                    .on_hover_text("Показать на холсте уязвимые и защищённые сегменты сети")
                    .clicked()
                {
                    if app.settings.style_preset == 2 && zones_on {
                        app.settings.show_zones = false;
                        app.settings.style_preset = 0;
                        app.theme_dirty = true;
                    } else {
                        app.settings.show_zones = !app.settings.show_zones;
                        app.settings.save();
                    }
                }

                let left_end_x = ui.min_rect().right();
                let mut right_start_x = full_rect.right();

                // Правая часть: пресеты unslop + тема + CLI + правая панель
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;

                    if icon_square_btn(
                        ui,
                        Vec2::splat(30.0),
                        UiIcon::PanelRight,
                        app.settings.show_inspector,
                        None,
                        "Показать или скрыть правую панель",
                    )
                    .clicked()
                    {
                        app.settings.show_inspector = !app.settings.show_inspector;
                        app.settings.save();
                    }

                    let is_light = app.settings.theme == 1;
                    if icon_square_btn(
                        ui,
                        Vec2::splat(30.0),
                        if is_light { UiIcon::Moon } else { UiIcon::Sun },
                        false,
                        None,
                        if is_light { "Тёмная тема" } else { "Светлая тема" },
                    )
                    .clicked()
                    {
                        app.settings.theme = if is_light { 0 } else { 1 };
                        app.theme_dirty = true;
                    }

                    if icon_square_btn(
                        ui,
                        Vec2::splat(30.0),
                        UiIcon::Terminal,
                        app.settings.show_bottom,
                        None,
                        "Консоль CLI и журнал PDU",
                    )
                    .clicked()
                    {
                        app.settings.show_bottom = !app.settings.show_bottom;
                        if app.settings.show_bottom {
                            app.dock_open = false;
                            app.cable_picker_open = false;
                            if app.cli_dev.is_none() {
                                if let Some(id) = app.selected.or_else(|| app.topo.devices.keys().next().copied()) {
                                    app.open_cli(id);
                                }
                            } else if app.bottom_tab == BottomTab::Cli {
                                app.focus_cli = true;
                            }
                        }
                        app.settings.save();
                    }

                    // Переключатель 2 рабочих режимов: Проект / ИБ (Alt+1 / Alt+2)
                    Frame::new()
                        .fill(theme::panel())
                        .corner_radius(CornerRadius::same(8))
                        .stroke(Stroke::new(1.0, theme::border()))
                        .inner_margin(Margin::same(3))
                        .show(ui, |ui| {
                            ui.spacing_mut().item_spacing.x = 2.0;
                            if preset_chip(
                                ui,
                                "ИБ / SOC",
                                Color32::from_rgb(13, 148, 136),
                                app.settings.style_preset == 2,
                            )
                            .on_hover_text("ИБ / SOC (Alt+2) — аудит безопасности, уязвимые и защищённые сегменты сети")
                            .clicked()
                            {
                                app.set_workspace_mode(2);
                            }
                            if preset_chip(
                                ui,
                                "Проект",
                                Color32::from_rgb(59, 130, 246),
                                app.settings.style_preset != 2,
                            )
                            .on_hover_text("Проект (Alt+1) — проектирование топологии, расстановка и настройка оборудования")
                            .clicked()
                            {
                                app.set_workspace_mode(0);
                            }
                        });

                    // Компактный индикатор топологии (точная ширина, зелёная точка слева)
                    let (devs, links) = app.topo.stats();
                    let status_txt = format!("{devs} узл. · {links} связ.");
                    let sfont = FontId::monospace(11.5);
                    let sg = ui.painter().layout_no_wrap(status_txt.clone(), sfont.clone(), theme::sec());
                    let bw = 10.0 + 6.0 + 6.0 + sg.size().x + 10.0;
                    let (br, pill_resp) = ui.allocate_exact_size(Vec2::new(bw, 26.0), Sense::click());
                    let bp = ui.painter();
                    bp.rect_filled(br, CornerRadius::same(8), theme::panel());
                    bp.rect_stroke(br, CornerRadius::same(8), Stroke::new(1.0_f32, theme::border()), StrokeKind::Inside);
                    bp.circle_filled(
                        Pos2::new(br.left() + 12.0, br.center().y),
                        3.0,
                        if devs > 0 { theme::ok() } else { theme::muted() },
                    );
                    bp.text(
                        Pos2::new(br.left() + 21.0, br.center().y),
                        Align2::LEFT_CENTER,
                        status_txt,
                        sfont,
                        theme::sec(),
                    );
                    right_start_x = br.left();
                    if pill_resp.on_hover_text("Открыть Центр безопасности (ИБ)").clicked() {
                        app.sec_ui.open = !app.sec_ui.open;
                    }
                });

                // Центрированный заголовок рисуется строго в свободном окне между левой и правой группами
                let free_gap = right_start_x - left_end_x - 24.0;
                if free_gap > 110.0 {
                    let max_chars = ((free_gap / 7.2) as usize).clamp(10, 44);
                    let raw = if app.dirty {
                        format!("{} ·", app.topo.title)
                    } else {
                        app.topo.title.clone()
                    };
                    let title = truncate_chars(&raw, max_chars);
                    let mid_x = (left_end_x + right_start_x) * 0.5;
                    ui.painter().text(
                        Pos2::new(mid_x, full_rect.center().y),
                        Align2::CENTER_CENTER,
                        title,
                        FontId::monospace(12.0),
                        theme::muted(),
                    );
                }
            });
        });
}

fn top_menus(app: &mut App, ui: &mut Ui) {
    ui.menu_button(RichText::new("Файл").size(13.0).color(theme::sec()), |ui| {
        if ui.button("Новая топология · Ctrl+N").clicked() {
            app.new_topology();
            ui.close_menu();
        }
        if ui.button("Открыть… · Ctrl+O").clicked() {
            app.spawn_file_dialog(0, String::new());
            ui.close_menu();
        }
        if ui.button("Сохранить · Ctrl+S").clicked() {
            app.save_current();
            ui.close_menu();
        }
        if ui.button("Сохранить как…").clicked() {
            let name = super::default_path(&app.topo.title)
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_default();
            app.spawn_file_dialog(1, name);
            ui.close_menu();
        }
        ui.separator();
        if ui.button("Демо-топология · F5").clicked() {
            app.load_demo();
            ui.close_menu();
        }
        if ui.button("Зеркальный VPN + Media Bridge (IPsec/ACL)").clicked() {
            app.load_mirror_vpn_bridge_demo();
            ui.close_menu();
        }
        if ui.button("SNMP-демо: MIB Browser и Traps").clicked() {
            app.load_snmp_demo();
            ui.close_menu();
        }
        if ui.button("VPN-демо: ACL + IPsec + GRE").clicked() {
            app.load_vpn_demo();
            ui.close_menu();
        }
        if ui.button("NAT-демо: PAT на маршрутизаторе").clicked() {
            app.load_nat_demo();
            ui.close_menu();
        }
        if ui.button("Wi-Fi-демо: беспроводной маршрутизатор").clicked() {
            app.load_wifi_demo();
            ui.close_menu();
        }
        if ui.button("Media Bridge: AP-мост").clicked() {
            app.load_bridge_demo();
            ui.close_menu();
        }
        if ui.button("Media Bridge: цепочка ПК—роутер—мост—ПК").clicked() {
            app.load_pc_chain_demo();
            ui.close_menu();
        }
        ui.separator();
        if ui.button("Выход").clicked() {
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
        }
    });

    ui.menu_button(RichText::new("Правка").size(13.0).color(theme::sec()), |ui| {
        if ui.button("Отменить · Ctrl+Z").clicked() {
            app.undo();
            ui.close_menu();
        }
        if ui.button("Повторить · Ctrl+Y").clicked() {
            app.redo();
            ui.close_menu();
        }
        if ui.button("Дублировать · Ctrl+D").clicked() {
            app.duplicate_selected();
            ui.close_menu();
        }
        ui.separator();
        if ui.button("Удалить выделенное · Del").clicked() {
            app.delete_selected();
            ui.close_menu();
        }
        if ui.button("Снять выделение").clicked() {
            app.select(None);
            ui.close_menu();
        }
    });

    ui.menu_button(RichText::new("Вид").size(13.0).color(theme::sec()), |ui| {
        ui.checkbox(&mut app.settings.grid, "Точечная сетка");
        ui.checkbox(&mut app.settings.labels, "Подписи устройств");
        ui.checkbox(&mut app.settings.label_side, "Подпись справа от плитки");
        ui.checkbox(&mut app.settings.ports, "LED-точки портов");
        ui.checkbox(&mut app.settings.port_labels, "Подписи интерфейсов");
        ui.checkbox(&mut app.settings.curved_links, "Плавные S-кривые");
        ui.checkbox(&mut app.settings.show_zones, "Контуры зон ИБ");
        ui.checkbox(&mut app.settings.show_sec_badges, "Бейджи рисков ИБ");
        ui.separator();
        ui.menu_button("Стиль терминала (CLI)", |ui| {
            for (id, label) in [
                (0u8, "Cisco IOS / PuTTY Serial"),
                (1, "Windows Terminal (CMD / IOS)"),
                (2, "Linux Konsole / tmux (bash / IOS)"),
                (3, "macOS Terminal (zsh / IOS)"),
            ] {
                if ui.selectable_label(app.settings.cli_skin == id, label).clicked() {
                    app.settings.cli_skin = id;
                    app.settings.save();
                    ui.close_menu();
                }
            }
        });
        if ui.button("Внешний вид…").clicked() {
            app.dialog = Dialog::Settings;
            ui.close_menu();
        }
        ui.separator();
        if ui.button("Масштаб 100%").clicked() {
            app.zoom = 1.0;
            ui.close_menu();
        }
        if ui.button("Вписать топологию · F6").clicked() {
            app.fit_view();
            ui.close_menu();
        }
    });

    ui.menu_button(RichText::new("Инструменты").size(13.0).color(theme::sec()), |ui| {
        if ui.button("Быстрый поиск… · Ctrl+K").clicked() {
            app.cmd_palette_open = true;
            app.cmd_palette_query.clear();
            app.cmd_palette_focus = true;
            ui.close_menu();
        }
        if ui.button("Пинг…").clicked() {
            app.dialog = Dialog::Ping;
            ui.close_menu();
        }
        if ui.button("Центр безопасности (ИБ)").clicked() {
            app.sec_ui.open = true;
            ui.close_menu();
        }
        let has = app.selected.is_some();
        if ui.add_enabled(has, egui::Button::new("Открыть CLI")).clicked() {
            if let Some(id) = app.selected {
                app.open_cli(id);
            }
            ui.close_menu();
        }
        if ui.button("Проверить связность всех ПК").clicked() {
            app.check_all_pcs();
            ui.close_menu();
        }
        ui.separator();
        ui.menu_button("Неисправности", |ui| {
            if ui.button("Обрыв случайной связи").clicked() {
                app.inject_link_fault();
                ui.close_menu();
            }
            if ui.button("Случайная VLAN-ошибка").clicked() {
                app.inject_vlan_fault();
                ui.close_menu();
            }
            if ui.button("Удалить случайный маршрут").clicked() {
                app.inject_route_fault();
                ui.close_menu();
            }
            ui.separator();
            if ui.button("Отменить последнюю · Ctrl+Z").clicked() {
                app.undo();
                ui.close_menu();
            }
        });
        if ui.button("Сбросить анимацию").clicked() {
            app.anim = None;
            app.anim_env = None;
            ui.close_menu();
        }
    });

    ui.menu_button(RichText::new("Справка").size(13.0).color(theme::sec()), |ui| {
        if ui.button("Горячие клавиши и CLI").clicked() {
            app.dialog = Dialog::Help;
            ui.close_menu();
        }
        if ui.button("О программе").clicked() {
            app.dialog = Dialog::About;
            ui.close_menu();
        }
    });
}

// ---------------------------------------------------------------------------
// 2. Плавающий переключатель режима (верхний левый угол холста)
// ---------------------------------------------------------------------------

pub fn floating_mode_pill(app: &mut App, ctx: &egui::Context) {
    let pos = app.canvas_rect.left_top() + Vec2::new(16.0, 16.0);
    egui::Area::new(egui::Id::new("nts_float_mode"))
        .order(egui::Order::Middle)
        .fixed_pos(pos)
        .show(ctx, |ui| {
            theme::floating_frame(12, 4, 4).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 4.0;
                    if mode_seg_btn(ui, UiIcon::Clock, "Реальное время", !app.simulation).clicked() {
                        app.set_simulation(false);
                    }
                    if mode_seg_btn(ui, UiIcon::Stopwatch, "Симуляция", app.simulation).clicked() {
                        app.set_simulation(true);
                    }
                });
            });
        });
}

// ---------------------------------------------------------------------------
// 3. Плавающий левый рельс инструментов
// ---------------------------------------------------------------------------

pub fn floating_left_rail(app: &mut App, ctx: &egui::Context) {
    let pos = app.canvas_rect.left_top() + Vec2::new(16.0, 68.0);
    let show_keys = true;

    egui::Area::new(egui::Id::new("nts_float_rail"))
        .order(egui::Order::Middle)
        .fixed_pos(pos)
        .show(ctx, |ui| {
            theme::floating_frame(12, 4, 4).show(ui, |ui| {
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 4.0;
                    let sz = Vec2::splat(34.0);

                    if icon_square_btn(
                        ui,
                        sz,
                        UiIcon::Cursor,
                        app.tool == Tool::Select && app.placing.is_none(),
                        show_keys.then_some("V"),
                        "Выделение и перемещение (V)",
                    )
                    .clicked()
                    {
                        app.tool = Tool::Select;
                        app.placing = None;
                        app.cable_picker_open = false;
                    }

                    if icon_square_btn(
                        ui,
                        sz,
                        UiIcon::Cable,
                        app.tool == Tool::Connect,
                        show_keys.then_some("C"),
                        "Соединить кабелем (C · клик — выбор типа кабеля)",
                    )
                    .clicked()
                    {
                        let was_connect = app.tool == Tool::Connect;
                        app.tool = Tool::Connect;
                        app.placing = None;
                        app.cable_picker_open = if was_connect { !app.cable_picker_open } else { true };
                    }

                    if icon_square_btn(
                        ui,
                        sz,
                        UiIcon::Packet,
                        app.tool == Tool::SimplePdu,
                        show_keys.then_some("P"),
                        "Отправить Simple PDU (P)",
                    )
                    .clicked()
                    {
                        app.tool = Tool::SimplePdu;
                        app.placing = None;
                        app.cable_picker_open = false;
                    }

                    if icon_square_btn(
                        ui,
                        sz,
                        UiIcon::Shield,
                        app.sec_ui.open || app.right_tab == RightTab::Security,
                        show_keys.then_some("A"),
                        "Безопасность / SOC (A · повторный клик — полный Центр ИБ)",
                    )
                    .clicked()
                    {
                        if app.settings.show_inspector && app.right_tab == RightTab::Security {
                            app.sec_ui.open = !app.sec_ui.open;
                        } else {
                            app.settings.show_inspector = true;
                            app.right_tab = RightTab::Security;
                        }
                    }

                    if icon_square_btn(
                        ui,
                        sz,
                        UiIcon::Trash,
                        app.tool == Tool::Delete,
                        show_keys.then_some("D"),
                        "Удалить устройство или связь (D / Del)",
                    )
                    .clicked()
                    {
                        app.tool = Tool::Delete;
                        app.placing = None;
                        app.cable_picker_open = false;
                    }

                    rail_sep(ui);

                    if icon_square_btn(ui, sz, UiIcon::ZoomIn, false, None, "Приблизить").clicked() {
                        app.zoom = (app.zoom * 1.15).clamp(0.3, 2.5);
                    }
                    if icon_square_btn(ui, sz, UiIcon::ZoomOut, false, None, "Отдалить").clicked() {
                        app.zoom = (app.zoom * 0.85).clamp(0.3, 2.5);
                    }
                    if icon_square_btn(ui, sz, UiIcon::Fit, false, None, "Вписать топологию (F6)").clicked() {
                        app.fit_view();
                    }

                    rail_sep(ui);

                    if icon_square_btn(ui, sz, UiIcon::Undo, false, None, "Отменить (Ctrl+Z)").clicked() {
                        app.undo();
                    }
                    if icon_square_btn(ui, sz, UiIcon::Redo, false, None, "Повторить (Ctrl+Y)").clicked() {
                        app.redo();
                    }
                });
            });
        });

    // Всплывающий выбор типа кабеля рядом с кнопкой «Кабель» (скрывается после выбора или при открытом ящике)
    if app.tool == Tool::Connect && app.cable_picker_open && !app.settings.show_bottom {
        let cpos = pos + Vec2::new(50.0, 38.0);
        egui::Area::new(egui::Id::new("nts_cable_picker"))
            .order(egui::Order::Foreground)
            .constrain(true)
            .default_width(280.0)
            .fixed_pos(cpos)
            .show(ctx, |ui| {
                theme::floating_frame(10, 6, 4).show(ui, |ui| {
                    ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 4.0;
                        if ui.selectable_value(&mut app.cable, CableType::Straight, "Прямой UTP").clicked()
                            || ui.selectable_value(&mut app.cable, CableType::Crossover, "Кросс").clicked()
                            || ui.selectable_value(&mut app.cable, CableType::Fiber, "Оптика SFP").clicked()
                        {
                            app.cable_picker_open = false;
                            app.status = format!("Кабель: {} — кликните по двум устройствам", app.cable.title_ru());
                        }
                    });
                });
            });
    }
}

fn rail_sep(ui: &mut Ui) {
    let (r, _) = ui.allocate_exact_size(Vec2::new(26.0, 5.0), Sense::hover());
    ui.painter().line_segment(
        [Pos2::new(r.left() + 2.0, r.center().y), Pos2::new(r.right() - 2.0, r.center().y)],
        Stroke::new(1.0, theme::border()),
    );
}

// ---------------------------------------------------------------------------
// 4. Нижний плавающий док категорий + выдвижной лоток устройств
// ---------------------------------------------------------------------------

pub fn floating_bottom_dock(app: &mut App, ctx: &egui::Context) {
    let right_reserved = if app.settings.show_inspector {
        app.settings.right_panel_w.clamp(280.0, 520.0) + 20.0
    } else {
        16.0
    };
    let left_reserved = 68.0;
    let avail_center_w = (app.canvas_rect.width() - left_reserved - right_reserved).max(320.0);
    let center_x = app.canvas_rect.left() + left_reserved + avail_center_w * 0.5;
    let bottom_y = app.canvas_rect.bottom() - 16.0;

    let cats = Category::all();
    // Точная ширина дока: N плиток 38px + (N-1) интервалов 4px + поля Frame 12px
    let dock_w = cats.len() as f32 * 38.0 + (cats.len().saturating_sub(1)) as f32 * 4.0 + 12.0;
    let dock_h = 50.0;
    let dock_top_y = bottom_y - dock_h;
    let dock_left_x = center_x - dock_w * 0.5;

    // Метка активной категории / режима постановки строго в одну строку над доком
    let pill_text = if let Some(k) = app.placing {
        format!("Постановка: {} · Esc отмена", k.model())
    } else {
        category_ru(app.palette_cat).to_string()
    };
    let pill_bottom_y = dock_top_y - 8.0;
    let pill_h = 24.0;
    egui::Area::new(egui::Id::new("nts_dock_label"))
        .order(egui::Order::Middle)
        .pivot(Align2::CENTER_BOTTOM)
        .fixed_pos(Pos2::new(center_x, pill_bottom_y))
        .show(ctx, |ui| {
            paint_dock_label_pill(
                ui,
                &pill_text,
                app.placing.is_some(),
                (avail_center_w - 16.0).max(160.0),
                pill_h,
            );
        });

    // Выдвижной лоток устройств выбранной категории
    if app.dock_open {
        let kinds: Vec<DevKind> = DevKind::ALL
            .iter()
            .copied()
            .filter(|k| k.category() == app.palette_cat)
            .collect();
        let tray_y = pill_bottom_y - pill_h - 8.0;
        let max_w = (avail_center_w - 24.0).clamp(340.0, 700.0);
        let tile_w = 164.0_f32;
        let gap = 6.0_f32;
        let max_cols = (((max_w + gap) / (tile_w + gap)).floor() as usize).clamp(1, 4);
        let cols = kinds.len().clamp(1, max_cols);
        let tray_inner_w = (cols as f32 * tile_w + (cols.saturating_sub(1)) as f32 * gap).max(240.0);

        egui::Area::new(egui::Id::new("nts_dock_tray"))
            .order(egui::Order::Foreground)
            .constrain(true)
            .pivot(Align2::CENTER_BOTTOM)
            .fixed_pos(Pos2::new(center_x, tray_y))
            .show(ctx, |ui| {
                theme::floating_frame(14, 10, 10).show(ui, |ui| {
                    ui.set_width(tray_inner_w);
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(category_ru(app.palette_cat))
                                .font(theme::font_medium(12.5))
                                .color(theme::text()),
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui
                                .add(egui::Button::new(RichText::new("Скрыть").small().color(theme::muted())).frame(false))
                                .clicked()
                            {
                                app.dock_open = false;
                            }
                        });
                    });
                    ui.add_space(6.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing = Vec2::new(gap, gap);
                        for k in kinds {
                            if dock_device_tile(ui, k, app.placing == Some(k)).clicked() {
                                app.placing = Some(k);
                                app.tool = Tool::Select;
                                app.dock_open = false;
                                app.status = format!("Кликните по холсту, чтобы разместить {}", k.model());
                            }
                        }
                    });
                });
            });
    }

    // Сам док категорий (точно по центру по горизонтали и прижат к bottom_y)
    egui::Area::new(egui::Id::new("nts_float_dock"))
        .order(egui::Order::Middle)
        .pivot(Align2::CENTER_BOTTOM)
        .fixed_pos(Pos2::new(center_x, bottom_y))
        .show(ctx, |ui| {
            theme::floating_frame(14, 6, 5).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 4.0;
                    for (idx, cat) in cats.into_iter().enumerate() {
                        let active = app.palette_cat == cat;
                        let (rect, resp) = ui.allocate_exact_size(Vec2::splat(38.0), Sense::click());
                        let p = ui.painter();
                        let cr = CornerRadius::same(8);
                        if active {
                            p.rect_filled(rect, cr, theme::panel2());
                            p.rect_stroke(rect, cr, Stroke::new(1.0_f32, theme::hair_strong()), StrokeKind::Inside);
                            // Маленькая 10px полоска-индикатор акцента внизу плитки (как на референсе)
                            p.rect_filled(
                                Rect::from_center_size(
                                    Pos2::new(rect.center().x, rect.bottom() - 4.0),
                                    Vec2::new(10.0, 2.0),
                                ),
                                CornerRadius::same(1),
                                theme::accent(),
                            );
                        } else if resp.hovered() {
                            p.rect_filled(rect, cr, theme::panel2().gamma_multiply(0.6));
                        }
                        let col = if active || resp.hovered() { theme::text() } else { theme::sec() };
                        icons::draw_ui_icon(p, rect.center() - Vec2::new(0.0, 1.0), UiIcon::Cat(cat), 17.0, col);
                        let key_num = idx + 1;
                        p.text(
                            Pos2::new(rect.right() - 3.5, rect.top() + 2.5),
                            Align2::RIGHT_TOP,
                            format!("{key_num}"),
                            FontId::monospace(8.5),
                            if active { theme::accent_ink() } else { theme::muted() },
                        );
                        if resp.on_hover_text(format!("{} (клавиша {key_num})", category_ru(cat))).clicked() {
                            if app.palette_cat == cat {
                                app.dock_open = !app.dock_open;
                            } else {
                                app.palette_cat = cat;
                                app.dock_open = true;
                            }
                            if app.dock_open && app.settings.show_bottom {
                                app.settings.show_bottom = false;
                            }
                        }
                    }
                });
            });
        });

    // Тихий статусный индикатор в левом нижнем углу (строго в одну строку, выровнен по нижнему краю дока)
    let status_left_x = app.canvas_rect.left() + 16.0;
    let max_status_w = (dock_left_x - status_left_x - 16.0).max(0.0);
    if max_status_w > 130.0 {
        egui::Area::new(egui::Id::new("nts_status_pill"))
            .order(egui::Order::Middle)
            .pivot(Align2::LEFT_BOTTOM)
            .fixed_pos(Pos2::new(status_left_x, bottom_y))
            .show(ctx, |ui| {
                let zoom_txt = format!("{:.0}%", app.zoom * 100.0);
                let z_font = FontId::monospace(11.0);
                let m_font = FontId::proportional(11.5);
                let p = ui.painter();
                let z_gal = p.layout_no_wrap(zoom_txt, z_font, theme::muted());
                let avail_msg_w = (max_status_w - 20.0 - z_gal.size().x - 14.0).max(40.0);
                let msg = fit_text_width(p, &app.status, m_font.clone(), avail_msg_w);
                let m_gal = p.layout_no_wrap(msg, m_font, theme::sec());
                let pill_w = (10.0 + z_gal.size().x + 14.0 + m_gal.size().x + 10.0).min(max_status_w);
                let (rect, _) = ui.allocate_exact_size(Vec2::new(pill_w, 28.0), Sense::hover());
                let p = ui.painter();
                let cr = CornerRadius::same(8);
                p.rect_filled(rect, cr, theme::surface());
                p.rect_stroke(rect, cr, Stroke::new(1.0_f32, theme::border()), StrokeKind::Inside);
                let zx = rect.left() + 10.0;
                p.galley(Pos2::new(zx, rect.center().y - z_gal.size().y * 0.5), z_gal.clone(), theme::muted());
                let dot_x = zx + z_gal.size().x + 7.0;
                p.circle_filled(Pos2::new(dot_x, rect.center().y), 1.5, theme::hair_strong());
                p.galley(Pos2::new(dot_x + 7.0, rect.center().y - m_gal.size().y * 0.5), m_gal, theme::sec());
            });
    }
}

fn device_hotkey(kind: DevKind) -> Option<&'static str> {
    match kind {
        DevKind::Esr100 => Some("R"),
        DevKind::Mes2408 => Some("S"),
        DevKind::Pc => Some("H"),
        DevKind::Laptop => Some("L"),
        DevKind::Server => Some("N"),
        DevKind::WifiRouter => Some("W"),
        DevKind::Ngfw => Some("F"),
        DevKind::CryptoGateway => Some("G"),
        _ => None,
    }
}

fn dock_device_tile(ui: &mut Ui, kind: DevKind, active: bool) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(164.0, 44.0), Sense::click());
    let p = ui.painter();
    let cr = CornerRadius::same(8);
    let bg = if active || resp.hovered() { theme::panel2() } else { theme::deep() };
    let stroke_col = if active {
        theme::accent()
    } else if resp.hovered() {
        theme::hair_strong()
    } else {
        theme::border()
    };
    p.rect_filled(rect, cr, bg);
    p.rect_stroke(rect, cr, Stroke::new(1.0_f32, stroke_col), StrokeKind::Inside);

    let icon_r = Rect::from_center_size(Pos2::new(rect.left() + 20.0, rect.center().y), Vec2::splat(26.0));
    icons::palette_icon(p, icon_r, kind);

    let hk = device_hotkey(kind);
    let hk_reserve = if hk.is_some() { 22.0 } else { 0.0 };
    let text_max_w = (rect.width() - 46.0 - hk_reserve).max(52.0);
    let model_font = theme::font_medium(12.0);
    let model_txt = fit_text_width(p, kind.model(), model_font.clone(), text_max_w);
    p.text(
        Pos2::new(rect.left() + 38.0, rect.center().y - 7.0),
        Align2::LEFT_CENTER,
        model_txt,
        model_font,
        theme::text(),
    );
    let sub_font = FontId::proportional(10.5);
    let sub_txt = fit_text_width(p, kind.title_ru(), sub_font.clone(), text_max_w);
    p.text(
        Pos2::new(rect.left() + 38.0, rect.center().y + 8.0),
        Align2::LEFT_CENTER,
        sub_txt,
        sub_font,
        theme::muted(),
    );
    if let Some(key) = hk {
        let badge = Rect::from_min_size(Pos2::new(rect.right() - 21.0, rect.top() + 5.0), Vec2::new(16.0, 15.0));
        p.rect_filled(badge, CornerRadius::same(4), theme::panel());
        p.rect_stroke(badge, CornerRadius::same(4), Stroke::new(1.0_f32, theme::hair_strong()), StrokeKind::Inside);
        p.text(badge.center(), Align2::CENTER_CENTER, key, FontId::monospace(9.5), theme::accent_ink());
    }
    let tip = if let Some(key) = hk {
        format!("{} — {} (хоткей: {})", kind.model(), kind.title_ru(), key)
    } else {
        format!("{} — {}", kind.model(), kind.title_ru())
    };
    resp.on_hover_text(tip)
}

fn paint_dock_label_pill(ui: &mut Ui, text: &str, placing: bool, max_w: f32, pill_h: f32) -> Rect {
    let font = theme::font_medium(11.5);
    let col = if placing { theme::accent_ink() } else { theme::sec() };
    let fitted = fit_text_width(ui.painter(), text, font.clone(), (max_w - 22.0).max(60.0));
    let galley = ui.painter().layout_no_wrap(fitted, font, col);
    let pill_w = (galley.size().x + 22.0).min(max_w);
    let (rect, _) = ui.allocate_exact_size(Vec2::new(pill_w, pill_h), Sense::hover());
    let p = ui.painter();
    let cr = CornerRadius::same(7);
    p.rect_filled(rect, cr, theme::surface());
    p.rect_stroke(
        rect,
        cr,
        Stroke::new(1.0_f32, if placing { theme::accent() } else { theme::hair_strong() }),
        StrokeKind::Inside,
    );
    let text_pos = Pos2::new(
        rect.center().x - galley.size().x * 0.5,
        rect.center().y - galley.size().y * 0.5,
    );
    p.galley(text_pos, galley, col);
    rect
}

fn fit_text_width(painter: &egui::Painter, s: &str, font: FontId, max_w: f32) -> String {
    if painter.layout_no_wrap(s.to_string(), font.clone(), Color32::WHITE).size().x <= max_w {
        return s.to_string();
    }
    let chars: Vec<char> = s.chars().collect();
    let mut lo = 0usize;
    let mut hi = chars.len();
    while lo < hi {
        let mid = (lo + hi + 1) / 2;
        let mut cand: String = chars[..mid].iter().collect();
        cand.push('…');
        if painter.layout_no_wrap(cand, font.clone(), Color32::WHITE).size().x <= max_w {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    let mut out: String = chars[..lo].iter().collect();
    out.push('…');
    out
}

fn category_ru(cat: Category) -> &'static str {
    match cat {
        Category::Routers => "Маршрутизаторы",
        Category::Switches => "Коммутаторы",
        Category::Security => "СЗИ и ГОСТ",
        Category::Wireless => "Беспроводные",
        Category::EndDevices => "Конечные узлы",
        Category::Telephony => "Телефония",
        Category::Iot => "Устройства IoT",
    }
}

fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

// ---------------------------------------------------------------------------
// 5. Правая плавающая карточка (Симуляция / Устройство + 1U / ИБ-SOC)
// ---------------------------------------------------------------------------

pub fn floating_right_panel(app: &mut App, ctx: &egui::Context) {
    if !app.settings.show_inspector {
        return;
    }
    let max_allowed_w = (app.canvas_rect.width() - 420.0).clamp(280.0, 520.0);
    let panel_w = app.settings.right_panel_w.clamp(280.0, max_allowed_w);
    let panel_h = (app.canvas_rect.height() - 32.0).max(260.0);
    let pos = Pos2::new(
        app.canvas_rect.right() - panel_w - 16.0,
        app.canvas_rect.top() + 16.0,
    );

    // Незаметная зона drag-resize на левом ребре правой карточки
    egui::Area::new(egui::Id::new("nts_right_resize_handle"))
        .order(egui::Order::Foreground)
        .fixed_pos(Pos2::new(pos.x - 4.0, pos.y + 16.0))
        .show(ctx, |ui| {
            let (hr, hresp) = ui.allocate_exact_size(Vec2::new(8.0, (panel_h - 32.0).max(80.0)), Sense::drag());
            if hresp.hovered() || hresp.dragged() {
                ui.ctx().set_cursor_icon(egui::CursorIcon::ResizeHorizontal);
                ui.painter().line_segment(
                    [Pos2::new(hr.center().x, hr.top() + 12.0), Pos2::new(hr.center().x, hr.bottom() - 12.0)],
                    Stroke::new(2.0_f32, theme::accent()),
                );
            }
            if hresp.dragged() {
                app.settings.right_panel_w =
                    (app.settings.right_panel_w - hresp.drag_delta().x).clamp(280.0, 520.0);
            }
            if hresp.drag_stopped() {
                app.settings.save();
            }
        });

    egui::Area::new(egui::Id::new("nts_float_right"))
        .order(egui::Order::Middle)
        .fixed_pos(pos)
        .show(ctx, |ui| {
            theme::floating_frame(16, 14, 14).show(ui, |ui| {
                ui.set_min_size(Vec2::new(panel_w - 28.0, panel_h - 28.0));
                ui.set_max_size(Vec2::new(panel_w - 28.0, panel_h - 28.0));

                // Заголовок карточки
                let title = match app.right_tab {
                    RightTab::Simulation => "Панель симуляции".to_string(),
                    RightTab::Security => "Безопасность и SOC".to_string(),
                    RightTab::Device => app
                        .selected
                        .and_then(|id| app.topo.device(id))
                        .map(|d| format!("{} · {}", d.name, d.model()))
                        .unwrap_or_else(|| "Инспектор".to_string()),
                };
                ui.horizontal(|ui| {
                    ui.label(RichText::new(truncate_chars(&title, 28)).font(theme::font_medium(14.0)).color(theme::text()));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(
                            RichText::new(if app.simulation { "Sim" } else { "Live" })
                                .monospace()
                                .size(11.0)
                                .color(if app.simulation { theme::accent_ink() } else { theme::muted() }),
                        );
                    });
                });

                ui.add_space(6.0);

                // Сегментированный переключатель вкладок (вложенный радиус 10 -> 6)
                Frame::new()
                    .fill(theme::deep())
                    .corner_radius(CornerRadius::same(10))
                    .stroke(Stroke::new(1.0, theme::border()))
                    .inner_margin(Margin::same(3))
                    .show(ui, |ui| {
                        let w = (ui.available_width() - 6.0) / 3.0;
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 3.0;
                            for (tab, lbl) in [
                                (RightTab::Simulation, "Симуляция"),
                                (RightTab::Device, "Устройство"),
                                (RightTab::Security, "ИБ / SOC"),
                            ] {
                                let act = app.right_tab == tab;
                                let (r, resp) = ui.allocate_exact_size(Vec2::new(w, 26.0), Sense::click());
                                let p = ui.painter();
                                if act {
                                    p.rect_filled(r, CornerRadius::same(6), theme::panel2());
                                    p.rect_stroke(r, CornerRadius::same(6), Stroke::new(1.0, theme::hair_strong()), StrokeKind::Inside);
                                } else if resp.hovered() {
                                    p.rect_filled(r, CornerRadius::same(6), theme::panel2().gamma_multiply(0.45));
                                }
                                p.text(
                                    r.center(),
                                    Align2::CENTER_CENTER,
                                    lbl,
                                    theme::font_medium(12.0),
                                    if act || resp.hovered() { theme::text() } else { theme::sec() },
                                );
                                if resp.clicked() {
                                    app.right_tab = tab;
                                }
                            }
                        });
                    });

                ui.add_space(10.0);

                ScrollArea::vertical()
                    .id_salt(("right_card_scroll", app.right_tab))
                    .auto_shrink([false, false])
                    .show(ui, |ui| match app.right_tab {
                        RightTab::Simulation => right_simulation_tab(app, ui),
                        RightTab::Device => right_device_tab(app, ui),
                        RightTab::Security => right_security_tab(app, ui),
                    });
            });
        });
}

fn right_simulation_tab(app: &mut App, ui: &mut Ui) {
    // Управление воспроизведением (точно как в референсе, с векторными иконками)
    ui.horizontal(|ui| {
        ui.label(RichText::new("Управление шагами").size(12.0).color(theme::muted()));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if ui
                .add(egui::Button::new(RichText::new("Отправить ping").size(12.0).color(theme::accent_ink())).frame(false))
                .clicked()
            {
                app.dialog = Dialog::Ping;
            }
        });
    });

    ui.add_space(4.0);
    ui.horizontal(|ui| {
        let pad = (ui.available_width() - 144.0).max(0.0) * 0.5;
        ui.add_space(pad);
        ui.spacing_mut().item_spacing.x = 8.0;

        if icon_square_btn(ui, Vec2::new(40.0, 36.0), UiIcon::StepBack, false, None, "Шаг назад").clicked() {
            app.sim_paused = true;
            if let Some(anim) = &mut app.anim {
                anim.t = (anim.t.floor() - 1.0).max(0.0);
            }
        }

        // Главная CTA-кнопка Play/Pause (off-white на тёмном — правило unslop)
        let (pr, presp) = ui.allocate_exact_size(Vec2::new(48.0, 38.0), Sense::click());
        let p = ui.painter();
        p.rect_filled(pr, CornerRadius::same(8), theme::cta_bg());
        icons::draw_ui_icon(
            p,
            pr.center(),
            if app.sim_paused || !app.simulation { UiIcon::Play } else { UiIcon::Pause },
            16.0,
            theme::cta_fg(),
        );
        if presp.on_hover_text("Старт / пауза симуляции").clicked() {
            if !app.simulation {
                app.set_simulation(true);
                app.sim_paused = false;
            } else {
                app.sim_paused = !app.sim_paused;
            }
        }

        if icon_square_btn(ui, Vec2::new(40.0, 36.0), UiIcon::StepFwd, false, None, "Capture / Forward (шаг вперёд)").clicked() {
            if !app.simulation {
                app.set_simulation(true);
            }
            if let Some(anim) = &mut app.anim {
                app.sim_paused = true;
                anim.t = (anim.t.floor() + 1.0).min(anim.path.len().saturating_sub(1) as f32);
            } else {
                // Fallback: повторить последний PDU или открыть диалог Ping
                let replay = app.pdu_records.last().and_then(|r| {
                    let src_ip = r.src?;
                    let dst_ip = r.dst?;
                    let src_dev = app.topo.devices.values().find(|d| {
                        d.ports.iter().any(|p| p.ip.map(|n| n.addr) == Some(src_ip))
                            || d.vlans.values().any(|v| v.ip.map(|n| n.addr) == Some(src_ip))
                    })?;
                    Some((src_dev.id, dst_ip))
                });
                if let Some((src_id, dst_ip)) = replay {
                    app.sim_paused = true;
                    app.run_ping(src_id, dst_ip);
                } else {
                    app.dialog = Dialog::Ping;
                    app.status = "Выберите источник и цель для запуска пошаговой симуляции".to_string();
                }
            }
        }
    });

    ui.add_space(6.0);
    ui.horizontal(|ui| {
        ui.label(RichText::new("Скорость").size(12.0).color(theme::muted()));
        ui.add(egui::Slider::new(&mut app.settings.anim_speed, 0.2..=4.0).show_value(true).suffix("×"));
    });

    ui.add_space(10.0);
    ui.horizontal(|ui| {
        ui.label(RichText::new(format!("Список событий ({})", app.captures.len())).size(12.0).color(theme::muted()));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if ui
                .add(egui::Button::new(RichText::new("Сбросить").size(12.0).color(theme::accent_ink())).frame(false))
                .clicked()
            {
                app.captures.clear();
                app.anim = None;
                app.anim_env = None;
                app.sim_queue.clear();
                app.packet_info = None;
                ui.ctx().request_repaint();
            }
        });
    });

    // Таблица событий в утопленной карточке (референс Event List)
    theme::recessed_frame().show(ui, |ui| {
        ui.set_min_height(180.0);
        if app.captures.is_empty() {
            ui.add_space(16.0);
            ui.label(
                RichText::new("Нет захваченных пакетов.\nВключите «Симуляция» и отправьте ping или Simple PDU (P).")
                    .size(12.0)
                    .color(theme::muted()),
            );
        } else {
            let caps: Vec<PacketCapture> = app.captures.clone();
            let mut open: Option<(usize, usize)> = None;

            // Шапка таблицы
            ui.horizontal(|ui| {
                ui.add_space(18.0);
                ui.label(RichText::new("Время").size(11.0).color(theme::muted()));
                ui.add_space(12.0);
                ui.label(RichText::new("Узел").size(11.0).color(theme::muted()));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.label(RichText::new("Протокол").size(11.0).color(theme::muted()));
                });
            });
            ui.separator();

            ScrollArea::vertical()
                .id_salt("sim_card_events")
                .max_height(190.0)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    for cap in caps.iter().rev().take(40) {
                        if !app.capture_visible(cap) {
                            continue;
                        }
                        let (r, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 28.0), Sense::click());
                        let p = ui.painter();
                        if resp.hovered() {
                            p.rect_filled(r, CornerRadius::same(6), theme::panel());
                        }
                        icons::draw_ui_icon(p, Pos2::new(r.left() + 8.0, r.center().y), UiIcon::Eye, 13.0, theme::muted());
                        p.text(
                            Pos2::new(r.left() + 22.0, r.center().y),
                            Align2::LEFT_CENTER,
                            format!("{:.2}s", cap.time_sec),
                            FontId::monospace(11.0),
                            theme::muted(),
                        );
                        p.text(
                            Pos2::new(r.left() + 74.0, r.center().y),
                            Align2::LEFT_CENTER,
                            truncate_chars(&cap.device, 12),
                            FontId::proportional(12.0),
                            theme::text(),
                        );
                        let proto = cap.layers.last().map(|s| s.as_str()).unwrap_or("ICMP");
                        let dot_col = if proto.contains("ESP") {
                            theme::accent_ink()
                        } else if cap.text.contains("ОШИБКА") || cap.text.contains("отброшен") {
                            theme::err()
                        } else {
                            theme::ok()
                        };
                        p.circle_filled(Pos2::new(r.right() - 6.0, r.center().y), 3.0, dot_col);
                        p.text(
                            Pos2::new(r.right() - 14.0, r.center().y),
                            Align2::RIGHT_CENTER,
                            truncate_chars(proto, 10),
                            FontId::monospace(11.0),
                            theme::sec(),
                        );
                        if resp.on_hover_text(&cap.text).clicked() {
                            open = Some((cap.rec_index, cap.hop));
                        }
                    }
                });

            if let Some((ri, hop)) = open {
                let path = caps
                    .iter()
                    .find(|c| c.rec_index == ri && c.hop == hop)
                    .map(|c| c.path.clone())
                    .unwrap_or_default();
                app.open_packet_info(ri, hop, &path);
            }
        }
    });

    if let Some((sname, dst, ok)) = &app.scenario {
        ui.add_space(4.0);
        ui.label(
            RichText::new(format!(
                "{sname} → {dst} · {}",
                if *ok { "доставлен" } else { "ошибка" }
            ))
            .monospace()
            .size(11.5)
            .color(if *ok { theme::ok() } else { theme::err() }),
        );
    }

    // Фильтр протоколов в 3 колонки (как в референсе)
    ui.add_space(10.0);
    ui.horizontal(|ui| {
        ui.label(RichText::new("Фильтр протоколов").size(12.0).color(theme::muted()));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if ui
                .add(egui::Button::new(RichText::new("Показать все").size(11.5).color(theme::accent_ink())).frame(false))
                .clicked()
            {
                for (_, on) in app.sim_filters.iter_mut() {
                    *on = false;
                }
            }
        });
    });

    theme::recessed_frame().show(ui, |ui| {
        egui::Grid::new("sim_proto_grid")
            .num_columns(3)
            .spacing([8.0, 4.0])
            .show(ui, |ui| {
                for (idx, (name, on)) in app.sim_filters.iter_mut().enumerate() {
                    let short = name.split(' ').next().unwrap_or(name);
                    ui.checkbox(on, RichText::new(short).monospace().size(11.0));
                    if (idx + 1) % 3 == 0 {
                        ui.end_row();
                    }
                }
            });
    });
}

fn right_device_tab(app: &mut App, ui: &mut Ui) {
    if let Some(id) = app.selected {
        // 19" 1U интерактивная лицевая панель портов (ключевой предметный момент unslop)
        draw_1u_front_panel(app, ui, id);
        ui.add_space(8.0);

        // Главные кнопки действий (off-white CTA + тихая вторичная)
        let powered_on = app.topo.device(id).map(|d| d.powered_on).unwrap_or(false);
        ui.horizontal(|ui| {
            let w = (ui.available_width() - 8.0) * 0.6;
            if cta_button(ui, "Окно устройства", w, 32.0)
                .on_hover_text("Physical / Config / Desktop / Services / CLI / INFO")
                .clicked()
            {
                super::device::open(app, id);
            }
            let w2 = ui.available_width();
            if ui
                .add_enabled(
                    powered_on,
                    egui::Button::new("Консоль CLI").min_size(Vec2::new(w2, 32.0)),
                )
                .on_disabled_hover_text("Устройство выключено (PWR OFF) — включите питание во вкладке Physical")
                .clicked()
            {
                app.open_cli(id);
            }
        });

        ui.add_space(8.0);

        // Нормативная база РФ (INFO) прямо в карточке устройства (без молчаливого обрезания)
        if let Some(dev) = app.topo.device(id) {
            let acts = security::legal_info_for_device(dev);
            if !acts.is_empty() {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Нормативная база РФ").size(12.0).color(theme::muted()));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(
                            RichText::new(format!("{} акт.", acts.len()))
                                .monospace()
                                .size(10.5)
                                .color(theme::muted()),
                        );
                    });
                });
                theme::recessed_frame().show(ui, |ui| {
                    for act in acts.iter().take(2) {
                        ui.label(
                            RichText::new(act.doc_id)
                                .font(theme::font_medium(11.5))
                                .color(theme::text()),
                        );
                        ui.label(RichText::new(act.title).size(11.0).color(theme::sec()));
                        ui.add_space(3.0);
                    }
                    if acts.len() > 2 {
                        egui::CollapsingHeader::new(
                            RichText::new(format!("Показать все НПА (+{} ещё)", acts.len() - 2))
                                .size(11.0)
                                .color(theme::accent_ink()),
                        )
                        .id_salt(("rf_npa_more", id))
                        .show(ui, |ui| {
                            for act in &acts[2..] {
                                ui.label(
                                    RichText::new(act.doc_id)
                                        .font(theme::font_medium(11.5))
                                        .color(theme::text()),
                                );
                                ui.label(RichText::new(act.title).size(11.0).color(theme::sec()));
                                if !act.measures.is_empty() {
                                    ui.label(RichText::new(act.measures).size(10.5).color(theme::muted()));
                                }
                                ui.add_space(3.0);
                            }
                        });
                    }
                });
                ui.add_space(6.0);
            }
        }

        // Остальные поля инспектора (IP, порты, VLAN, маршруты, VoIP, IoT)
        app.inspector_device(ui, id);
    } else if let Some(lid) = app.selected_link {
        app.inspector_link(ui, lid);
    } else {
        app.inspector_empty(ui);
    }
}

/// Интерактивная 19" 1U лицевая панель устройства с кликабельными портами и 4px LED.
fn draw_1u_front_panel(app: &mut App, ui: &mut Ui, id: DevId) {
    let Some(dev) = app.topo.device(id).cloned() else {
        return;
    };
    if dev.ports.is_empty() {
        return;
    }
    if app.selected_rack_port >= dev.ports.len() {
        app.selected_rack_port = 0;
    }

    let has_crypto = dev.kind == DevKind::CryptoGateway || dev.ipsec.maps.iter().any(|m| m.enabled);

    ui.horizontal(|ui| {
        ui.label(RichText::new("Лицевая панель 1U").size(12.0).color(theme::muted()));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.label(RichText::new(format!("{} порт.", dev.ports.len())).monospace().size(11.0).color(theme::muted()));
        });
    });

    theme::recessed_frame().show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.label(RichText::new(&dev.name).monospace().size(11.0).color(theme::sec()));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if has_crypto {
                    ui.label(RichText::new("ГОСТ").monospace().size(10.0).color(theme::accent_ink()));
                    let (lr, _) = ui.allocate_exact_size(Vec2::splat(6.0), Sense::hover());
                    ui.painter().circle_filled(lr.center(), 2.3, theme::accent_ink());
                }
                let pwr_col = if dev.powered_on { theme::ok() } else { theme::err() };
                ui.label(
                    RichText::new(if dev.powered_on { "PWR" } else { "OFF" })
                        .monospace()
                        .size(10.0)
                        .color(if dev.powered_on { theme::muted() } else { theme::err() }),
                );
                let (pr, _) = ui.allocate_exact_size(Vec2::splat(6.0), Sense::hover());
                ui.painter().circle_filled(pr.center(), 2.3, pwr_col);
            });
        });

        ui.add_space(6.0);
        let page_size = 8usize;
        let total_pages = (dev.ports.len() + page_size - 1) / page_size;
        let cur_page = (app.selected_rack_port / page_size).min(total_pages.saturating_sub(1));
        if total_pages > 1 {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 4.0;
                for pg in 0..total_pages {
                    let from = pg * page_size + 1;
                    let to = ((pg + 1) * page_size).min(dev.ports.len());
                    if ui
                        .selectable_label(cur_page == pg, RichText::new(format!("{from}–{to}")).monospace().size(10.5))
                        .clicked()
                    {
                        app.selected_rack_port = pg * page_size;
                    }
                }
            });
            ui.add_space(4.0);
        }
        let page_start = (app.selected_rack_port / page_size) * page_size;
        let page_end = (page_start + page_size).min(dev.ports.len());
        let visible_ports = page_end - page_start;
        let gap = 5.0;
        let jack_w = ((ui.available_width() - gap * (visible_ports.saturating_sub(1) as f32)) / visible_ports.max(1) as f32).clamp(28.0, 44.0);

        let mut port_ctx_action: Option<(usize, u8)> = None; // 1=toggle, 2=connect, 3=cli
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = gap;
            for i in page_start..page_end {
                let port = &dev.ports[i];
                let linked = app.topo.link_at_port(id, i).is_some();
                let sel = app.selected_rack_port == i;
                let (r, resp) = ui.allocate_exact_size(Vec2::new(jack_w, 48.0), Sense::click());
                let p = ui.painter();
                let cr = CornerRadius::same(6);

                p.rect_filled(r, cr, if sel || resp.hovered() { theme::panel2() } else { theme::panel() });
                p.rect_stroke(
                    r,
                    cr,
                    Stroke::new(if sel { 1.25_f32 } else { 1.0_f32 }, if sel { theme::accent() } else { theme::border() }),
                    StrokeKind::Inside,
                );

                // 4px приборный LED сверху слева + мини-бейдж режима (T / L3 / V10) сверху справа
                let led = if !dev.powered_on || !port.enabled {
                    theme::err()
                } else if linked {
                    theme::ok()
                } else {
                    theme::border()
                };
                let mode_badge = if port.ip.is_some() {
                    Some(("L3".to_string(), theme::accent_ink()))
                } else {
                    match &port.mode {
                        PortMode::Routed => Some(("L3".to_string(), theme::muted())),
                        PortMode::Trunk { .. } => Some(("T".to_string(), theme::warn())),
                        PortMode::Access(v) if *v != 1 => Some((format!("V{v}"), theme::ok())),
                        PortMode::Access(_) => None,
                    }
                };
                if let Some((btxt, bcol)) = mode_badge {
                    p.circle_filled(Pos2::new(r.left() + 6.5, r.top() + 7.5), 2.1, led);
                    p.text(
                        Pos2::new(r.right() - 4.0, r.top() + 7.5),
                        Align2::RIGHT_CENTER,
                        btxt,
                        FontId::monospace(7.5),
                        bcol,
                    );
                } else {
                    p.circle_filled(Pos2::new(r.center().x, r.top() + 7.5), 2.2, led);
                }

                // Гнездо RJ-45 / SFP
                let cav = Rect::from_center_size(Pos2::new(r.center().x, r.center().y + 1.0), Vec2::new(14.0, 10.0));
                p.rect_filled(cav, CornerRadius::same(2), theme::deep());
                p.rect_stroke(
                    cav,
                    CornerRadius::same(2),
                    Stroke::new(1.0_f32, if port.media == PortMedia::Fiber { theme::accent_ink() } else { theme::hair_strong() }),
                    StrokeKind::Inside,
                );

                // Короткий номер порта
                let short = port.name.rsplit('/').next().unwrap_or(&port.name);
                p.text(
                    Pos2::new(r.center().x, r.bottom() - 7.0),
                    Align2::CENTER_CENTER,
                    truncate_chars(short, 5),
                    FontId::monospace(8.5),
                    if sel { theme::text() } else { theme::muted() },
                );

                let mode_tip = match &port.mode {
                    PortMode::Routed => "Routed (L3)".to_string(),
                    PortMode::Access(v) => format!("Access VLAN {v}"),
                    PortMode::Trunk { native, .. } => format!("Trunk (native {native})"),
                };
                let tip = format!(
                    "{} · {} · {}\nПКМ — быстрые действия",
                    port.name,
                    mode_tip,
                    if port.enabled { if linked { "UP" } else { "ON" } } else { "DOWN" }
                );
                let resp = resp.on_hover_text(tip);
                if resp.clicked() {
                    app.selected_rack_port = i;
                }
                let is_en = port.enabled;
                let dev_pwr = dev.powered_on;
                let pname_menu = port.name.clone();
                resp.context_menu(|ui| {
                    ui.label(RichText::new(&pname_menu).monospace().strong());
                    ui.separator();
                    if ui
                        .add_enabled(
                            dev_pwr,
                            egui::Button::new(if is_en {
                                "Выключить порт (shutdown)"
                            } else {
                                "Включить порт (no shutdown)"
                            }),
                        )
                        .on_disabled_hover_text("Устройство выключено (PWR OFF)")
                        .clicked()
                    {
                        port_ctx_action = Some((i, 1));
                        ui.close_menu();
                    }
                    if ui.button("Подключить кабель отсюда").clicked() {
                        port_ctx_action = Some((i, 2));
                        ui.close_menu();
                    }
                    if ui
                        .add_enabled(dev_pwr, egui::Button::new("Открыть CLI интерфейса"))
                        .on_disabled_hover_text("Устройство выключено (PWR OFF)")
                        .clicked()
                    {
                        port_ctx_action = Some((i, 3));
                        ui.close_menu();
                    }
                });
            }
        });
        if let Some((pidx, act)) = port_ctx_action {
            app.selected_rack_port = pidx;
            match act {
                1 => {
                    let new_en = app
                        .topo
                        .device(id)
                        .and_then(|d| d.ports.get(pidx))
                        .map(|p| !p.enabled)
                        .unwrap_or(true);
                    if let Some(d) = app.topo.device_mut(id) {
                        if let Some(p) = d.ports.get_mut(pidx) {
                            p.enabled = new_en;
                        }
                    }
                    let traps = crate::snmp::notify_port_state_change(&mut app.topo, id, pidx, new_en);
                    if traps > 0 {
                        app.log_line(format!("SNMP Trap: отправлено {traps} уведомл. о смене порта"));
                    }
                    app.dirty = true;
                }
                2 => {
                    app.tool = Tool::Connect;
                    app.placing = None;
                    app.cable_picker_open = false;
                    app.pending = Some(Endpoint { dev: id, port: pidx });
                    app.status = "Выберите второе устройство для подключения кабеля".to_string();
                }
                3 => {
                    let pname = app
                        .topo
                        .device(id)
                        .and_then(|d| d.ports.get(pidx))
                        .map(|p| p.name.clone())
                        .unwrap_or_default();
                    app.open_cli(id);
                    if !pname.is_empty() {
                        let skin = app.settings.cli_skin;
                        if let Some(ses) = app.sessions.get_mut(&id) {
                            ses.execute_with_skin(&mut app.topo, "enable", skin, false);
                            ses.execute_with_skin(&mut app.topo, "configure terminal", skin, false);
                            ses.execute_with_skin(&mut app.topo, &format!("interface {pname}"), skin, false);
                        }
                    }
                }
                _ => {}
            }
        }

        // Сводка выбранного порта + быстрый тумблер вкл/выкл (с отправкой SNMP Trap!)
        if let Some(p) = dev.ports.get(app.selected_rack_port) {
            ui.add_space(6.0);
            let linked = app.topo.link_at_port(id, app.selected_rack_port).is_some();
            let ip_txt = p
                .ip
                .map(|n| format!("{}/{}", n.addr, n.prefix))
                .unwrap_or_else(|| match &p.mode {
                    PortMode::Routed => "routed".into(),
                    PortMode::Access(v) => format!("access VLAN {v}"),
                    PortMode::Trunk { native, .. } => format!("trunk (native {native})"),
                });
            ui.horizontal(|ui| {
                ui.label(RichText::new(truncate_chars(&p.name, 20)).monospace().size(11.5).color(theme::text()));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let mut en = p.enabled;
                    let state_lbl = if !dev.powered_on {
                        "pwr off"
                    } else if p.enabled {
                        if linked { "up" } else { "on" }
                    } else {
                        "down"
                    };
                    if ui
                        .add_enabled(
                            dev.powered_on,
                            egui::Checkbox::new(&mut en, RichText::new(state_lbl).monospace().size(11.0)),
                        )
                        .on_disabled_hover_text("Устройство выключено (PWR OFF)")
                        .changed()
                    {
                        if let Some(d) = app.topo.device_mut(id) {
                            d.ports[app.selected_rack_port].enabled = en;
                        }
                        let traps = crate::snmp::notify_port_state_change(
                            &mut app.topo,
                            id,
                            app.selected_rack_port,
                            en,
                        );
                        if traps > 0 {
                            app.log_line(format!("SNMP Trap: отправлено {traps} уведомл. о смене порта"));
                        }
                        app.dirty = true;
                    }
                });
            });
            ui.label(RichText::new(ip_txt).monospace().size(11.0).color(theme::muted()));
        }
    });
}

fn right_security_tab(app: &mut App, ui: &mut Ui) {
    // Кэшированный аудит (TTL 0.6s)
    let need_refresh = app
        .sec_ui
        .cached_report
        .as_ref()
        .map(|(ts, _)| (app.time - *ts).abs() > 0.6)
        .unwrap_or(true);
    if need_refresh {
        let rep = security::security_audit(&app.topo);
        app.sec_ui.cached_report = Some((app.time, rep));
    }
    let Some((_, report)) = app.sec_ui.cached_report.clone() else {
        return;
    };

    let score_col = if report.score >= 80 {
        theme::ok()
    } else if report.score >= 50 {
        theme::warn()
    } else {
        theme::err()
    };

    ui.horizontal(|ui| {
        ui.label(RichText::new("Индекс защищённости").size(12.0).color(theme::muted()));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if ui
                .add(egui::Button::new(RichText::new("Полный Центр →").size(11.5).color(theme::accent_ink())).frame(false))
                .clicked()
            {
                app.sec_ui.open = true;
            }
            ui.label(RichText::new(format!("{} / 100", report.score)).monospace().size(14.0).color(score_col));
        });
    });

    theme::recessed_frame().show(ui, |ui| {
        egui::Grid::new("soc_mini_stats")
            .num_columns(2)
            .spacing([12.0, 5.0])
            .show(ui, |ui| {
                ui.label(RichText::new("СЗИ в топологии").size(12.0).color(theme::muted()));
                ui.label(RichText::new(format!("{}", report.szi_count)).monospace().size(12.0).color(theme::text()));
                ui.end_row();
                ui.label(RichText::new("Критические риски").size(12.0).color(theme::muted()));
                ui.label(
                    RichText::new(format!("{}", report.critical_count))
                        .monospace()
                        .size(12.0)
                        .color(if report.critical_count > 0 { theme::err() } else { theme::ok() }),
                );
                ui.end_row();
                ui.label(RichText::new("Высокие / средние").size(12.0).color(theme::muted()));
                ui.label(
                    RichText::new(format!("{} / {}", report.high_count, report.medium_count))
                        .monospace()
                        .size(12.0)
                        .color(theme::sec()),
                );
                ui.end_row();
            });
    });

    ui.add_space(10.0);
    ui.label(RichText::new("Быстрый тест атаки").size(12.0).color(theme::muted()));
    theme::recessed_frame().show(ui, |ui| {
        let devs: Vec<(DevId, String)> = app
            .topo
            .devices
            .values()
            .map(|d| (d.id, d.name.clone()))
            .collect();
        if app.sec_ui.attacker.is_none() {
            app.sec_ui.attacker = devs.first().map(|(i, _)| *i);
        }
        if app.sec_ui.target.is_none() {
            app.sec_ui.target = devs.last().map(|(i, _)| *i);
        }

        let name_of = |id: Option<DevId>| -> String {
            id.and_then(|x| app.topo.device(x).map(|d| d.name.clone()))
                .unwrap_or_else(|| "—".into())
        };

        egui::Grid::new("soc_quick_atk")
            .num_columns(2)
            .spacing([8.0, 6.0])
            .show(ui, |ui| {
                ui.label(RichText::new("Источник").size(12.0).color(theme::muted()));
                egui::ComboBox::from_id_salt("soc_atk_src")
                    .selected_text(name_of(app.sec_ui.attacker))
                    .width(172.0)
                    .show_ui(ui, |ui| {
                        for (id, n) in &devs {
                            ui.selectable_value(&mut app.sec_ui.attacker, Some(*id), n);
                        }
                    });
                ui.end_row();

                ui.label(RichText::new("Цель").size(12.0).color(theme::muted()));
                egui::ComboBox::from_id_salt("soc_atk_dst")
                    .selected_text(name_of(app.sec_ui.target))
                    .width(172.0)
                    .show_ui(ui, |ui| {
                        for (id, n) in &devs {
                            ui.selectable_value(&mut app.sec_ui.target, Some(*id), n);
                        }
                    });
                ui.end_row();

                ui.label(RichText::new("Сценарий").size(12.0).color(theme::muted()));
                egui::ComboBox::from_id_salt("soc_atk_kind")
                    .selected_text(app.sec_ui.attack_kind.title_ru())
                    .width(172.0)
                    .show_ui(ui, |ui| {
                        for k in AttackKind::ALL {
                            ui.selectable_value(&mut app.sec_ui.attack_kind, k, k.title_ru());
                        }
                    });
                ui.end_row();
            });

        ui.add_space(6.0);
        if cta_button(ui, "Запустить проверку", ui.available_width(), 32.0).clicked() {
            if let (Some(a), Some(t)) = (app.sec_ui.attacker, app.sec_ui.target) {
                let res = security::simulate_attack(&mut app.topo, a, t, app.sec_ui.attack_kind);
                app.sec_ui.last_attack = Some(res);
                app.sec_ui.cached_report = None;
            }
        }

        if let Some(res) = &app.sec_ui.last_attack {
            ui.add_space(6.0);
            let status_col = if res.blocked { theme::ok() } else { theme::err() };
            let head = if res.blocked {
                format!("Заблокировано · {}", res.blocker)
            } else {
                "Уязвимость подтверждена".to_string()
            };
            ui.label(RichText::new(head).font(theme::font_medium(12.0)).color(status_col));
            ui.label(RichText::new(&res.summary).size(11.5).color(theme::sec()));
        }
    });

    ui.add_space(10.0);
    ui.horizontal(|ui| {
        ui.label(RichText::new(format!("Журнал SIEM ({})", app.topo.siem_events.len())).size(12.0).color(theme::muted()));
    });
    theme::recessed_frame().show(ui, |ui| {
        if app.topo.siem_events.is_empty() {
            ui.label(RichText::new("Событий пока нет").size(12.0).color(theme::muted()));
        } else {
            for ev in app.topo.siem_events.iter().rev().take(6) {
                let col = if ev.blocked { theme::ok() } else { theme::err() };
                ui.label(
                    RichText::new(format!(
                        "#{} · {} → {} · {}",
                        ev.id,
                        ev.source_dev,
                        ev.target_dev,
                        truncate_chars(&ev.category, 20)
                    ))
                    .monospace()
                    .size(11.0)
                    .color(col),
                );
            }
        }
    });

    ui.add_space(10.0);
    if ui
        .add_sized(
            Vec2::new(ui.available_width(), 32.0),
            egui::Button::new("Открыть полный Центр ИБ"),
        )
        .clicked()
    {
        app.sec_ui.open = true;
    }
}

// ---------------------------------------------------------------------------
// 6. Плавающая сворачиваемая панель CLI / Конфигурация / Программа / PDU / Журнал
// ---------------------------------------------------------------------------

pub fn floating_bottom_drawer(app: &mut App, ctx: &egui::Context) {
    if !app.settings.show_bottom {
        return;
    }
    let left_x = app.canvas_rect.left() + 68.0;
    let right_margin = if app.settings.show_inspector {
        app.settings.right_panel_w.clamp(280.0, 520.0) + 32.0
    } else {
        16.0
    };
    let w = (app.canvas_rect.width() - 68.0 - right_margin).max(320.0);
    let desired_h: f32 = app.settings.bottom_drawer_h.clamp(180.0, 480.0);
    let max_drawer_h = (app.canvas_rect.bottom() - 108.0 - (app.canvas_rect.top() + 68.0)).max(168.0);
    let h = desired_h.min(max_drawer_h);
    let top_y = (app.canvas_rect.bottom() - 108.0 - h).max(app.canvas_rect.top() + 68.0);

    // Незаметная зона drag-resize на верхнем ребре нижнего ящика
    egui::Area::new(egui::Id::new("nts_bottom_resize_handle"))
        .order(egui::Order::Foreground)
        .fixed_pos(Pos2::new(left_x + 16.0, top_y - 4.0))
        .show(ctx, |ui| {
            let (hr, hresp) = ui.allocate_exact_size(Vec2::new((w - 32.0).max(80.0), 8.0), Sense::drag());
            if hresp.hovered() || hresp.dragged() {
                ui.ctx().set_cursor_icon(egui::CursorIcon::ResizeVertical);
                ui.painter().line_segment(
                    [Pos2::new(hr.left() + 24.0, hr.center().y), Pos2::new(hr.right() - 24.0, hr.center().y)],
                    Stroke::new(2.0_f32, theme::accent()),
                );
            }
            if hresp.dragged() {
                app.settings.bottom_drawer_h =
                    (app.settings.bottom_drawer_h - hresp.drag_delta().y).clamp(180.0, 480.0);
            }
            if hresp.drag_stopped() {
                app.settings.save();
            }
        });

    egui::Area::new(egui::Id::new("nts_float_bottom_drawer"))
        .order(egui::Order::Middle)
        .fixed_pos(Pos2::new(left_x, top_y))
        .show(ctx, |ui| {
            theme::floating_frame(14, 12, 10).show(ui, |ui| {
                ui.set_min_size(Vec2::new(w - 24.0, h - 20.0));
                ui.set_max_size(Vec2::new(w - 24.0, h - 20.0));

                ui.horizontal(|ui| {
                    if ui.selectable_value(&mut app.bottom_tab, BottomTab::Cli, "CLI").clicked() {
                        app.focus_cli = true;
                    }
                    ui.selectable_value(&mut app.bottom_tab, BottomTab::Config, "Конфигурация");
                    ui.selectable_value(&mut app.bottom_tab, BottomTab::Program, "Программа");
                    ui.selectable_value(&mut app.bottom_tab, BottomTab::Pdu, format!("PDU ({})", app.pdu.len()));
                    ui.selectable_value(&mut app.bottom_tab, BottomTab::Log, "Журнал");

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui
                            .add(egui::Button::new(RichText::new("Скрыть").small().color(theme::muted())).frame(false))
                            .clicked()
                        {
                            app.settings.show_bottom = false;
                            app.settings.save();
                        }
                        if app.bottom_tab == BottomTab::Cli {
                            let skin_short = match app.settings.cli_skin {
                                1 => "Win",
                                2 => "Linux",
                                3 => "macOS",
                                _ => "Cisco",
                            };
                            let prev_skin = app.settings.cli_skin;
                            egui::ComboBox::from_id_salt("drawer_cli_skin")
                                .selected_text(RichText::new(skin_short).size(11.0))
                                .width(78.0)
                                .show_ui(ui, |ui| {
                                    ui.selectable_value(&mut app.settings.cli_skin, 0, "Cisco IOS / PuTTY");
                                    ui.selectable_value(&mut app.settings.cli_skin, 1, "Windows Terminal");
                                    ui.selectable_value(&mut app.settings.cli_skin, 2, "Linux Konsole / tmux");
                                    ui.selectable_value(&mut app.settings.cli_skin, 3, "macOS Terminal");
                                });
                            if app.settings.cli_skin != prev_skin {
                                app.focus_cli = true;
                                app.settings.save();
                            }
                        } else if let Some(id) = app.cli_dev {
                            if let Some(d) = app.topo.device(id) {
                                ui.label(
                                    RichText::new(format!("{} · {}", truncate_chars(&d.name, 14), d.model()))
                                        .monospace()
                                        .size(11.0)
                                        .color(theme::muted()),
                                );
                            }
                        }
                    });
                });
                ui.separator();

                match app.bottom_tab {
                    BottomTab::Cli => super::terminal::cli_view(app, ui),
                    BottomTab::Config => app.config_view(ui),
                    BottomTab::Program => app.program_view(ui),
                    BottomTab::Log => app.log_view(ui),
                    BottomTab::Pdu => app.pdu_view(ui),
                    BottomTab::Simulation => app.simulation_view(ui),
                }
            });
        });
}

// ---------------------------------------------------------------------------
// 7. Быстрый поиск и палитра команд (Ctrl+K)
// ---------------------------------------------------------------------------

enum CmdItem {
    Device(DevId, String, String),
    Action(&'static str, &'static str, u8),
}

pub fn floating_command_palette(app: &mut App, ctx: &egui::Context) {
    if !app.cmd_palette_open {
        return;
    }
    let q = app.cmd_palette_query.trim().to_lowercase();

    let mut items: Vec<CmdItem> = Vec::new();
    for d in app.topo.devices.values() {
        let mut ips: Vec<String> = d
            .ports
            .iter()
            .filter_map(|p| p.ip.map(|n| n.addr.to_string()))
            .collect();
        for v in d.vlans.values() {
            if let Some(ip) = v.ip {
                ips.push(ip.addr.to_string());
            }
        }
        let macs: Vec<&str> = d.ports.iter().map(|p| p.mac.as_str()).collect();
        let vlans: Vec<String> = d.vlans.keys().map(|v| format!("vlan{v}")).collect();
        let hay = format!(
            "{} {} {} {} {}",
            d.name,
            d.model(),
            macs.join(" "),
            ips.join(" "),
            vlans.join(" ")
        )
        .to_lowercase();
        if q.is_empty() || hay.contains(&q) {
            let sub = if let Some(ip) = ips.first() {
                format!("{} · {}", d.model(), ip)
            } else if let Some(mac) = macs.first() {
                format!("{} · {}", d.model(), mac)
            } else {
                d.model().to_string()
            };
            items.push(CmdItem::Device(d.id, d.name.clone(), sub));
        }
    }

    let quick_actions: [(&str, &str, u8); 7] = [
        ("Центр безопасности (ИБ)", "Запустить аудит ИБ, атаки и SIEM", 1),
        ("Проверить связность всех ПК", "Групповой ping между конечными узлами", 2),
        ("Вписать топологию (F6)", "Центрировать схему на холсте", 3),
        ("Переключить режим Симуляция / Реальное время", "Shift+S", 4),
        ("Открыть консоль CLI выбранного узла", "Терминал устройства", 5),
        ("Внешний вид и настройки…", "Темы, пресеты, скины CLI", 6),
        ("Загрузить демо: Зеркальный VPN + Media Bridge", "IPsec + GRE + ACL + Wi-Fi Bridge", 7),
    ];
    for (title, sub, code) in quick_actions {
        if q.is_empty() || title.to_lowercase().contains(&q) || sub.to_lowercase().contains(&q) {
            items.push(CmdItem::Action(title, sub, code));
        }
    }

    let mut chosen_dev: Option<(DevId, bool)> = None; // (id, open_cli)
    let mut chosen_act: Option<u8> = None;
    let mut close = false;

    let screen = ctx.screen_rect();
    let pal_w = 480.0_f32.min(screen.width() - 32.0);
    let pos = Pos2::new(screen.center().x, screen.top() + 86.0);

    let area = egui::Area::new(egui::Id::new("nts_cmd_palette"))
        .order(egui::Order::Tooltip)
        .pivot(Align2::CENTER_TOP)
        .fixed_pos(pos)
        .show(ctx, |ui| {
            theme::floating_frame(14, 14, 12).show(ui, |ui| {
                ui.set_width(pal_w - 28.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Ctrl+K").monospace().size(11.0).color(theme::accent_ink()));
                    let input_id = egui::Id::new("nts_cmd_palette_input");
                    let resp = ui.add(
                        egui::TextEdit::singleline(&mut app.cmd_palette_query)
                            .id(input_id)
                            .desired_width((ui.available_width() - 48.0).max(160.0))
                            .hint_text("Поиск устройства, IP, MAC, VLAN или команды…"),
                    );
                    if app.cmd_palette_focus {
                        resp.request_focus();
                        app.cmd_palette_focus = false;
                    }
                    if ui.add(egui::Button::new(RichText::new("Esc").monospace().size(10.5).color(theme::muted())).frame(false)).clicked() {
                        close = true;
                    }
                });

                let enter = ctx.input(|i| i.key_pressed(egui::Key::Enter));
                if enter {
                    match items.first() {
                        Some(CmdItem::Device(id, _, _)) => chosen_dev = Some((*id, false)),
                        Some(CmdItem::Action(_, _, code)) => chosen_act = Some(*code),
                        None => {}
                    }
                }

                ui.add_space(6.0);
                ui.separator();

                ScrollArea::vertical()
                    .id_salt("cmd_palette_list")
                    .max_height(310.0)
                    .show(ui, |ui| {
                        if items.is_empty() {
                            ui.label(RichText::new("Ничего не найдено").small().color(theme::muted()));
                        }
                        for (idx, it) in items.iter().take(18).enumerate() {
                            match it {
                                CmdItem::Device(id, name, sub) => {
                                    ui.horizontal(|ui| {
                                        let row_w = (ui.available_width() - 46.0).max(120.0);
                                        let (r, resp) = ui.allocate_exact_size(Vec2::new(row_w, 30.0), Sense::click());
                                        let p = ui.painter();
                                        if resp.hovered() || idx == 0 {
                                            p.rect_filled(r, CornerRadius::same(7), theme::panel2());
                                        }
                                        p.text(
                                            Pos2::new(r.left() + 8.0, r.center().y),
                                            Align2::LEFT_CENTER,
                                            truncate_chars(name, 22),
                                            theme::font_medium(12.5),
                                            theme::text(),
                                        );
                                        p.text(
                                            Pos2::new(r.right() - 8.0, r.center().y),
                                            Align2::RIGHT_CENTER,
                                            truncate_chars(sub, 24),
                                            FontId::monospace(10.5),
                                            theme::muted(),
                                        );
                                        if resp.clicked() {
                                            chosen_dev = Some((*id, false));
                                        }
                                        let pwr = app.topo.device(*id).map(|d| d.powered_on).unwrap_or(false);
                                        if ui
                                            .add_enabled(pwr, egui::Button::new("CLI").small())
                                            .on_disabled_hover_text("Устройство выключено (PWR OFF)")
                                            .clicked()
                                        {
                                            chosen_dev = Some((*id, true));
                                        }
                                    });
                                }
                                CmdItem::Action(title, sub, code) => {
                                    let (r, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 30.0), Sense::click());
                                    let p = ui.painter();
                                    if resp.hovered() || idx == 0 {
                                        p.rect_filled(r, CornerRadius::same(7), theme::panel2());
                                    }
                                    p.text(
                                        Pos2::new(r.left() + 8.0, r.center().y),
                                        Align2::LEFT_CENTER,
                                        truncate_chars(title, 34),
                                        theme::font_medium(12.0),
                                        theme::accent_ink(),
                                    );
                                    p.text(
                                        Pos2::new(r.right() - 8.0, r.center().y),
                                        Align2::RIGHT_CENTER,
                                        truncate_chars(sub, 22),
                                        FontId::proportional(10.5),
                                        theme::muted(),
                                    );
                                    if resp.clicked() {
                                        chosen_act = Some(*code);
                                    }
                                }
                            }
                        }
                    });
            });
        });

    let clicked_outside = ctx.input(|i| i.pointer.any_click())
        && ctx
            .input(|i| i.pointer.interact_pos())
            .map(|p| !area.response.rect.contains(p))
            .unwrap_or(false);
    if clicked_outside {
        close = true;
    }

    if let Some((id, open_cli)) = chosen_dev {
        app.select(Some(id));
        app.settings.show_inspector = true;
        app.right_tab = RightTab::Device;
        if let Some(d) = app.topo.device(id) {
            let right_pad = if app.settings.show_inspector {
                app.settings.right_panel_w.clamp(280.0, 520.0) * 0.5
            } else {
                0.0
            };
            let target_center = Vec2::new(
                app.canvas_rect.width() * 0.5 - right_pad,
                app.canvas_rect.height() * 0.5,
            );
            app.pan = target_center - Vec2::new(d.pos.0 * app.zoom, d.pos.1 * app.zoom);
        }
        if open_cli {
            app.open_cli(id);
        }
        close = true;
    }
    if let Some(code) = chosen_act {
        match code {
            1 => app.sec_ui.open = true,
            2 => app.check_all_pcs(),
            3 => app.fit_view(),
            4 => app.set_simulation(!app.simulation),
            5 => {
                if let Some(id) = app.selected.or_else(|| app.topo.devices.keys().next().copied()) {
                    app.open_cli(id);
                }
            }
            6 => app.dialog = Dialog::Settings,
            7 => app.load_mirror_vpn_bridge_demo(),
            _ => {}
        }
        close = true;
    }
    if close {
        app.cmd_palette_open = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dock_category_label_stays_single_line_and_above_dock() {
        let ctx = egui::Context::default();
        theme::install_full(&ctx, 0, 0, 0, 1.0, 1.0);
        let center_x = 480.0_f32;
        let bottom_y = 704.0_f32;
        let dock_top_y = bottom_y - 50.0;
        let pill_bottom_y = dock_top_y - 8.0;

        let input = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1280.0, 720.0))),
            ..Default::default()
        };

        for (idx, cat) in Category::all().into_iter().enumerate() {
            let label = category_ru(cat);
            let mut pill_rect = Rect::NOTHING;
            for _ in 0..2 {
                let _ = ctx.run(input.clone(), |ctx| {
                    egui::Area::new(egui::Id::new(("test_dock_label", idx)))
                        .order(egui::Order::Middle)
                        .pivot(Align2::CENTER_BOTTOM)
                        .fixed_pos(Pos2::new(center_x, pill_bottom_y))
                        .show(ctx, |ui| {
                            pill_rect = paint_dock_label_pill(ui, label, false, 600.0, 24.0);
                        });
                });
            }
            assert!(
                pill_rect.height() <= 24.5,
                "category '{label}' wrapped vertically: {pill_rect:?}"
            );
            assert!(
                pill_rect.width() >= 70.0,
                "category '{label}' too narrow: {pill_rect:?}"
            );
            assert!(
                pill_rect.bottom() <= dock_top_y - 6.0,
                "category '{label}' ({pill_rect:?}) overlaps dock top ({dock_top_y})"
            );
            assert!(
                (pill_rect.center().x - center_x).abs() <= 1.5,
                "category '{label}' not centered: {} vs {center_x}",
                pill_rect.center().x
            );
        }
    }
}
