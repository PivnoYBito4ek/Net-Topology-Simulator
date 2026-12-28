//! Настоящий inline-терминал CLI для NTS-NEW-GUI (без отдельного поля чата):
//! 4 аутентичных скина (выбираются в «Вид → Внешний вид», меню «Вид» и в шапке CLI):
//! - 0: Cisco IOS / PuTTY Serial (COM1 9600 8-N-1, классический тёмный/светлый)
//! - 1: Windows Terminal (вкладки Windows 11, Campbell Dark/Light, C:\Users\Admin>)
//! - 2: Linux Konsole / tmux (Nord/Breeze, admin@host:~$, нижняя строка tmux)
//! - 3: macOS Terminal (светофор окна, Pro/Basic, host:~ admin%)
//!
//! Ввод происходит прямо за промптом внутри экрана терминала через бесшовный
//! frameless TextEdit (нативная поддержка клавиатуры/раскладок/курсора/буфера),
//! с мгновенным `?` без Enter, TAB-дополнением, постраничным `--More--`, Ctrl+L/Z/C и `ssh <ip>`.

use super::theme;
use super::App;
use crate::cli::{self, LineKind, TabResult};
use crate::model::{Category, DevId};
use egui::{
    text::LayoutJob, Align, Align2, Color32, CornerRadius, Event, FontId, Frame, Key, Layout,
    Margin, Modifiers, Pos2, RichText, ScrollArea, Sense, Stroke, TextFormat, Ui, Vec2,
};

#[derive(Clone, Copy)]
struct SkinPalette {
    bg: Color32,
    chrome: Color32,
    chrome2: Color32,
    border: Color32,
    fg: Color32,
    dim: Color32,
    prompt: Color32,
    ok: Color32,
    err: Color32,
    ip: Color32,
    warn: Color32,
    cursor: Color32,
}

fn skin_palette(skin: u8, light: bool) -> SkinPalette {
    match (skin, light) {
        // 1: Windows Terminal (Campbell Dark / Light)
        (1, false) => SkinPalette {
            bg: Color32::from_rgb(12, 12, 12),
            chrome: Color32::from_rgb(31, 31, 31),
            chrome2: Color32::from_rgb(42, 42, 42),
            border: Color32::from_rgb(60, 60, 60),
            fg: Color32::from_rgb(204, 204, 204),
            dim: Color32::from_rgb(118, 118, 118),
            prompt: Color32::from_rgb(242, 242, 242),
            ok: Color32::from_rgb(22, 198, 12),
            err: Color32::from_rgb(231, 72, 86),
            ip: Color32::from_rgb(97, 214, 214),
            warn: Color32::from_rgb(249, 241, 165),
            cursor: Color32::WHITE,
        },
        (1, true) => SkinPalette {
            bg: Color32::from_rgb(250, 250, 250),
            chrome: Color32::from_rgb(229, 232, 238),
            chrome2: Color32::from_rgb(214, 219, 228),
            border: Color32::from_rgb(201, 205, 212),
            fg: Color32::from_rgb(31, 35, 40),
            dim: Color32::from_rgb(110, 119, 129),
            prompt: Color32::from_rgb(9, 105, 218),
            ok: Color32::from_rgb(26, 127, 55),
            err: Color32::from_rgb(207, 34, 46),
            ip: Color32::from_rgb(5, 80, 174),
            warn: Color32::from_rgb(154, 103, 0),
            cursor: Color32::from_rgb(31, 35, 40),
        },
        // 2: Linux Konsole / tmux (Nord Dark / Light)
        (2, false) => SkinPalette {
            bg: Color32::from_rgb(26, 29, 36),
            chrome: Color32::from_rgb(35, 39, 50),
            chrome2: Color32::from_rgb(46, 52, 64),
            border: Color32::from_rgb(56, 63, 78),
            fg: Color32::from_rgb(216, 222, 233),
            dim: Color32::from_rgb(123, 136, 161),
            prompt: Color32::from_rgb(136, 192, 208),
            ok: Color32::from_rgb(163, 190, 140),
            err: Color32::from_rgb(191, 97, 106),
            ip: Color32::from_rgb(129, 161, 193),
            warn: Color32::from_rgb(235, 203, 139),
            cursor: Color32::from_rgb(136, 192, 208),
        },
        (2, true) => SkinPalette {
            bg: Color32::from_rgb(252, 252, 253),
            chrome: Color32::from_rgb(236, 239, 244),
            chrome2: Color32::from_rgb(223, 228, 238),
            border: Color32::from_rgb(198, 205, 217),
            fg: Color32::from_rgb(46, 52, 64),
            dim: Color32::from_rgb(112, 125, 148),
            prompt: Color32::from_rgb(2, 132, 199),
            ok: Color32::from_rgb(21, 128, 61),
            err: Color32::from_rgb(220, 38, 38),
            ip: Color32::from_rgb(37, 99, 235),
            warn: Color32::from_rgb(180, 83, 9),
            cursor: Color32::from_rgb(46, 52, 64),
        },
        // 3: macOS Terminal (Pro / Basic)
        (3, false) => SkinPalette {
            bg: Color32::from_rgb(22, 24, 29),
            chrome: Color32::from_rgb(31, 34, 41),
            chrome2: Color32::from_rgb(42, 46, 56),
            border: Color32::from_rgb(56, 59, 66),
            fg: Color32::from_rgb(229, 233, 240),
            dim: Color32::from_rgb(124, 132, 150),
            prompt: Color32::from_rgb(122, 162, 247),
            ok: Color32::from_rgb(158, 206, 106),
            err: Color32::from_rgb(247, 118, 142),
            ip: Color32::from_rgb(125, 207, 255),
            warn: Color32::from_rgb(224, 175, 104),
            cursor: Color32::from_rgb(192, 202, 245),
        },
        (3, true) => SkinPalette {
            bg: Color32::WHITE,
            chrome: Color32::from_rgb(243, 244, 246),
            chrome2: Color32::from_rgb(229, 231, 235),
            border: Color32::from_rgb(209, 213, 219),
            fg: Color32::from_rgb(29, 29, 31),
            dim: Color32::from_rgb(134, 134, 139),
            prompt: Color32::from_rgb(0, 113, 227),
            ok: Color32::from_rgb(30, 142, 62),
            err: Color32::from_rgb(217, 48, 37),
            ip: Color32::from_rgb(26, 115, 232),
            warn: Color32::from_rgb(176, 96, 0),
            cursor: Color32::from_rgb(29, 29, 31),
        },
        // 0: Cisco IOS / PuTTY Serial (Dark / Classic Light)
        (_, false) => SkinPalette {
            bg: Color32::from_rgb(12, 13, 16),
            chrome: Color32::from_rgb(23, 25, 31),
            chrome2: Color32::from_rgb(34, 37, 46),
            border: Color32::from_rgb(56, 60, 70),
            fg: Color32::from_rgb(226, 230, 236),
            dim: Color32::from_rgb(124, 133, 148),
            prompt: Color32::from_rgb(237, 240, 245),
            ok: Color32::from_rgb(92, 214, 141),
            err: Color32::from_rgb(248, 113, 113),
            ip: Color32::from_rgb(125, 211, 252),
            warn: Color32::from_rgb(251, 191, 36),
            cursor: Color32::from_rgb(226, 230, 236),
        },
        (_, true) => SkinPalette {
            bg: Color32::WHITE,
            chrome: Color32::from_rgb(241, 243, 246),
            chrome2: Color32::from_rgb(226, 230, 236),
            border: Color32::from_rgb(192, 198, 208),
            fg: Color32::from_rgb(17, 24, 39),
            dim: Color32::from_rgb(107, 114, 128),
            prompt: Color32::from_rgb(17, 24, 39),
            ok: Color32::from_rgb(21, 128, 61),
            err: Color32::from_rgb(185, 28, 28),
            ip: Color32::from_rgb(29, 78, 216),
            warn: Color32::from_rgb(180, 83, 9),
            cursor: Color32::from_rgb(17, 24, 39),
        },
    }
}

pub fn cli_skin_name(skin: u8) -> &'static str {
    match skin {
        1 => "Windows Terminal",
        2 => "Linux Konsole / tmux",
        3 => "macOS Terminal",
        _ => "Cisco IOS / PuTTY",
    }
}

pub fn cli_view(app: &mut App, ui: &mut Ui) {
    app.cli_tabs.retain(|id| app.topo.device(*id).is_some());
    if let Some(d) = app.cli_dev {
        if app.topo.device(d).is_none() {
            app.cli_dev = app.cli_tabs.last().copied();
        } else if !app.cli_tabs.contains(&d) {
            app.cli_tabs.push(d);
        }
    }

    let Some(dev) = app.cli_dev else {
        ui.add_space(12.0);
        ui.vertical_centered(|ui| {
            ui.label(
                RichText::new("Консоль не открыта")
                    .font(theme::font_medium(14.0))
                    .color(theme::sec()),
            );
            ui.add_space(4.0);
            ui.label(
                RichText::new("Выберите устройство на схеме или нажмите кнопку ниже")
                    .small()
                    .color(theme::muted()),
            );
            ui.add_space(8.0);
            let pick = app.selected.or_else(|| app.topo.devices.keys().next().copied());
            if let Some(id) = pick {
                let name = app
                    .topo
                    .device(id)
                    .map(|d| d.name.clone())
                    .unwrap_or_else(|| "устройство".into());
                if ui.button(format!("Открыть консоль {name}")).clicked() {
                    app.open_cli(id);
                }
            }
        });
        return;
    };
    cli_view_for(app, ui, dev);
}

/// Консоль устройства в одном из 4 скинов (используется и в доке, и в отдельном окне).
pub fn cli_view_for(app: &mut App, ui: &mut Ui, dev: DevId) {
    if !app.sessions.contains_key(&dev) {
        let s = cli::CliSession::new(&app.topo, dev);
        app.sessions.insert(dev, s);
    }
    if !app.cli_tabs.contains(&dev) && app.topo.device(dev).is_some() {
        app.cli_tabs.push(dev);
    }

    let skin = app.settings.cli_skin;
    let light = theme::is_light();
    let pal = skin_palette(skin, light);
    let font_size = app.cli_font.clamp(9.5, 20.0);

    let dev_name = app
        .topo
        .device(dev)
        .map(|d| d.name.clone())
        .unwrap_or_else(|| "device".to_string());
    let is_end = app
        .topo
        .device(dev)
        .map(|d| d.kind.category() == Category::EndDevices)
        .unwrap_or(false);

    let radius = match skin {
        3 => 12,
        1 | 2 => 9,
        _ => 7,
    };

    let mut switch_to: Option<DevId> = None;
    let mut close_tab: Option<DevId> = None;

    Frame::new()
        .fill(pal.bg)
        .corner_radius(CornerRadius::same(radius))
        .stroke(Stroke::new(1.0_f32, pal.border))
        .inner_margin(Margin::ZERO)
        .show(ui, |ui| {
            let total_avail = ui.available_size();
            let header_h = 32.0;
            let footer_h = if skin == 0 || skin == 2 { 28.0 } else { 0.0 };
            let tty_h = if total_avail.y.is_finite() {
                (total_avail.y - header_h - footer_h - 4.0).clamp(110.0, 800.0)
            } else {
                260.0
            };

            // 1. Шапка в стиле выбранной ОС / Cisco
            render_skin_header(
                app,
                ui,
                dev,
                &dev_name,
                is_end,
                skin,
                pal,
                &mut switch_to,
                &mut close_tab,
            );

            // 2. Полотно настоящего inline-терминала (бесшовный TextEdit прямо в строке)
            let powered_on = app
                .topo
                .device(dev)
                .map(|d| d.powered_on)
                .unwrap_or(false);
            if !powered_on {
                Frame::new()
                    .fill(pal.bg)
                    .inner_margin(Margin::symmetric(16, 14))
                    .show(ui, |ui| {
                        ui.set_min_height(tty_h);
                        ui.set_max_height(tty_h);
                        ui.set_min_width(ui.available_width());
                        ui.add_space(16.0);
                        ui.vertical_centered(|ui| {
                            ui.label(
                                RichText::new("NO CARRIER — Устройство выключено (PWR OFF)")
                                    .monospace()
                                    .strong()
                                    .size(font_size + 1.0)
                                    .color(pal.err),
                            );
                            ui.add_space(6.0);
                            ui.label(
                                RichText::new(format!(
                                    "Консоль {dev_name} недоступна: физическое питание устройства отключено."
                                ))
                                .size(12.0)
                                .color(pal.dim),
                            );
                            ui.add_space(10.0);
                            if ui.button("Открыть Physical / Включить питание").clicked() {
                                super::device::open(app, dev);
                            }
                        });
                    });
                return;
            }

            let term_id = egui::Id::new(("nts_inline_tty", dev));
            let prompt = app
                .sessions
                .get(&dev)
                .map(|s| s.os_prompt(&app.topo, skin))
                .unwrap_or_default();

            let mut clicked_screen = false;

            Frame::new()
                .fill(pal.bg)
                .inner_margin(Margin::symmetric(12, 8))
                .show(ui, |ui| {
                    ui.set_min_height(tty_h);
                    ui.set_max_height(tty_h);
                    ui.set_min_width(ui.available_width());

                    let scroll_out = ScrollArea::vertical()
                        .id_salt(("inline_tty_scroll", dev, skin))
                        .max_height(tty_h - 16.0)
                        .stick_to_bottom(true)
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            ui.spacing_mut().item_spacing.y = 1.5;

                            // История вывода
                            if let Some(session) = app.sessions.get(&dev) {
                                let start = session.output.len().saturating_sub(650);
                                for line in &session.output[start..] {
                                    let job = colorize_line(&line.text, line.kind, font_size, pal);
                                    ui.add(egui::Label::new(job).selectable(true));
                                }
                            }

                            // Активная строка ввода прямо внутри полотна терминала
                            let in_more = app
                                .sessions
                                .get(&dev)
                                .map(|s| !s.more_queue.is_empty())
                                .unwrap_or(false);

                            // Если фокус нигде не стоит и нет открытых модальных окон — ставим в строку
                            let no_modal = !app.cli_paste_open
                                && !app.cmd_palette_open
                                && app.dialog == super::Dialog::None;
                            if app.focus_cli || (no_modal && ui.memory(|m| m.focused()).is_none()) {
                                ui.memory_mut(|m| m.request_focus(term_id));
                                app.focus_cli = false;
                            }

                            let had_focus = ui.memory(|m| m.has_focus(term_id));

                            // Перехват спецклавиш ДО TextEdit (чтобы Enter/TAB/Up/Down/Ctrl+L/Z работали с 1 нажатия)
                            let mut enter = false;
                            let mut tab = false;
                            let mut up = false;
                            let mut down = false;
                            let mut ctrl_l = false;
                            let mut ctrl_z = false;
                            let mut ctrl_c = false;
                            let mut more_space = false;
                            let mut more_quit = false;
                            let mut pasted_multi: Option<String> = None;

                            if had_focus {
                                if in_more {
                                    more_space = ui.input_mut(|i| i.consume_key(Modifiers::NONE, Key::Space));
                                    enter = ui.input_mut(|i| i.consume_key(Modifiers::NONE, Key::Enter));
                                    more_quit = ui.input_mut(|i| {
                                        i.consume_key(Modifiers::NONE, Key::Q)
                                            || i.consume_key(Modifiers::NONE, Key::Escape)
                                            || i.consume_key(Modifiers::CTRL, Key::C)
                                    });
                                } else {
                                    enter = ui.input_mut(|i| i.consume_key(Modifiers::NONE, Key::Enter));
                                    tab = ui.input_mut(|i| i.consume_key(Modifiers::NONE, Key::Tab));
                                    up = ui.input_mut(|i| i.consume_key(Modifiers::NONE, Key::ArrowUp));
                                    down = ui.input_mut(|i| i.consume_key(Modifiers::NONE, Key::ArrowDown));
                                    ctrl_l = ui.input_mut(|i| i.consume_key(Modifiers::CTRL, Key::L));
                                    ctrl_z = !is_end
                                        && ui.input_mut(|i| i.consume_key(Modifiers::CTRL, Key::Z));
                                    ctrl_c = ui.input_mut(|i| i.consume_key(Modifiers::CTRL, Key::C));
                                    // Проверяем многострочную вставку (Ctrl+V конфига)
                                    let multi = ui.input(|i| {
                                        i.events.iter().find_map(|e| match e {
                                            Event::Paste(s) if s.contains('\n') || s.contains('\r') => {
                                                Some(s.clone())
                                            }
                                            _ => None,
                                        })
                                    });
                                    if multi.is_some() {
                                        pasted_multi = multi;
                                        ui.input_mut(|i| {
                                            i.events.retain(|e| !matches!(e, Event::Paste(_)));
                                        });
                                    }
                                }
                            }

                            if in_more {
                                ui.horizontal(|ui| {
                                    ui.label(
                                        RichText::new(" --More-- ")
                                            .monospace()
                                            .size(font_size)
                                            .color(pal.warn),
                                    );
                                    ui.label(
                                        RichText::new("(Space — далее, Enter — строка, q — выход)")
                                            .monospace()
                                            .size(font_size - 1.0)
                                            .color(pal.dim),
                                    );
                                });
                                // Невидимый 1px TextEdit удерживает фокус клавиатуры в режиме --More--
                                let mut dummy = String::new();
                                ui.add(
                                    egui::TextEdit::singleline(&mut dummy)
                                        .id(term_id)
                                        .frame(false)
                                        .desired_width(4.0)
                                        .lock_focus(true),
                                );
                                if let Some(session) = app.sessions.get_mut(&dev) {
                                    if more_space {
                                        session.advance_more(12);
                                    } else if enter {
                                        session.advance_more(1);
                                    } else if more_quit {
                                        session.more_queue.clear();
                                    }
                                }
                                ui.memory_mut(|m| m.request_focus(term_id));
                            } else {
                                // Настоящая inline-строка: промпт + бесшовный прозрачный TextEdit
                                let prev_input = app
                                    .sessions
                                    .get(&dev)
                                    .map(|s| s.input.clone())
                                    .unwrap_or_default();

                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 6.0;
                                    ui.label(
                                        RichText::new(&prompt)
                                            .monospace()
                                            .size(font_size)
                                            .color(pal.prompt),
                                    );

                                    let avail_w = ui.available_width().max(80.0);
                                    let session = app.sessions.get_mut(&dev).unwrap();

                                    ui.scope(|ui| {
                                        let v = ui.visuals_mut();
                                        v.extreme_bg_color = Color32::TRANSPARENT;
                                        v.override_text_color = Some(pal.fg);
                                        v.selection.stroke = Stroke::new(1.5_f32, pal.cursor);
                                        v.text_cursor.stroke = Stroke::new(2.0_f32, pal.cursor);

                                        let resp = ui.add(
                                            egui::TextEdit::singleline(&mut session.input)
                                                .id(term_id)
                                                .frame(false)
                                                .font(FontId::monospace(font_size))
                                                .text_color(pal.fg)
                                                .desired_width(avail_w)
                                                .lock_focus(true),
                                        );
                                        if resp.clicked() {
                                            resp.request_focus();
                                        }
                                    });
                                });

                                // Мгновенный `?` в Cisco IOS: если пользователь только что ввёл `?`,
                                // сразу выводим справку и оставляем недописанную команду в строке!
                                if !is_end {
                                    let just_typed_q = app
                                        .sessions
                                        .get(&dev)
                                        .map(|s| {
                                            s.input.ends_with('?')
                                                && s.input.len() == prev_input.len() + 1
                                                && s.input.starts_with(&prev_input)
                                        })
                                        .unwrap_or(false);
                                    if just_typed_q {
                                        if let Some(session) = app.sessions.get_mut(&dev) {
                                            session.input.pop(); // убираем `?`, сохраняя недописанный ввод
                                            let partial = session.input.clone();
                                            session.push(LineKind::Command, format!("{prompt} {partial}?"));
                                            if partial.trim().is_empty() {
                                                session.show_help(&app.topo);
                                            } else {
                                                let helps = cli::question_help(
                                                    session,
                                                    &app.topo,
                                                    &format!("{partial}?"),
                                                );
                                                if helps.is_empty() {
                                                    session.push(LineKind::Error, "% Нет подсказок для этой команды");
                                                } else {
                                                    for h in helps {
                                                        session.push(LineKind::Info, format!("  {h}"));
                                                    }
                                                }
                                            }
                                            set_cursor_end(ui.ctx(), term_id, &session.input);
                                        }
                                    }
                                }

                                // Многострочная вставка конфига (Ctrl+V)
                                if let Some(script) = pasted_multi {
                                    for raw_line in script.lines() {
                                        let l = raw_line.trim();
                                        if l.is_empty() || l.starts_with('!') {
                                            continue;
                                        }
                                        if let Some(session) = app.sessions.get_mut(&dev) {
                                            session.execute_with_skin(&mut app.topo, l, skin, false);
                                            app.dirty = true;
                                        }
                                    }
                                    ui.memory_mut(|m| m.request_focus(term_id));
                                }

                                if ctrl_l {
                                    if let Some(session) = app.sessions.get_mut(&dev) {
                                        session.output.clear();
                                        session.more_queue.clear();
                                    }
                                }
                                if ctrl_c {
                                    if let Some(session) = app.sessions.get_mut(&dev) {
                                        let cur = std::mem::take(&mut session.input);
                                        session.push(LineKind::Info, format!("{prompt} {cur}^C"));
                                    }
                                }
                                if ctrl_z {
                                    if let Some(session) = app.sessions.get_mut(&dev) {
                                        session.input.clear();
                                        session.execute_with_skin(&mut app.topo, "end", skin, false);
                                    }
                                }

                                if tab {
                                    if let Some(session) = app.sessions.get_mut(&dev) {
                                        session.input = session.input.replace('\t', "");
                                        let cur = session.input.clone();
                                        match cli::tab_complete(session, &app.topo, &cur) {
                                            TabResult::Insert(s) => {
                                                session.input = s;
                                                set_cursor_end(ui.ctx(), term_id, &session.input);
                                            }
                                            TabResult::List(items) => {
                                                session.push(LineKind::Command, format!("{prompt} {cur}"));
                                                session.push(LineKind::Info, format!("  {}", items.join("   ")));
                                            }
                                            TabResult::None => {}
                                        }
                                    }
                                    ui.memory_mut(|m| m.request_focus(term_id));
                                }

                                if up {
                                    if let Some(session) = app.sessions.get_mut(&dev) {
                                        session.history_prev();
                                        set_cursor_end(ui.ctx(), term_id, &session.input);
                                    }
                                }
                                if down {
                                    if let Some(session) = app.sessions.get_mut(&dev) {
                                        session.history_next();
                                        set_cursor_end(ui.ctx(), term_id, &session.input);
                                    }
                                }

                                if enter {
                                    execute_inline_enter(app, dev, &prompt, skin, is_end, &mut switch_to);
                                    ui.memory_mut(|m| m.request_focus(term_id));
                                }
                            }

                            // Заполняем оставшееся пространство экрана кликабельной областью (клик в пустое место ставит фокус в ввод!)
                            let rem_h = (ui.available_height()).max(24.0);
                            let (_, empty_resp) = ui.allocate_exact_size(
                                Vec2::new(ui.available_width().max(60.0), rem_h),
                                Sense::click(),
                            );
                            if empty_resp.clicked() {
                                clicked_screen = true;
                            }
                        });
                    let _ = scroll_out;
                });

            if clicked_screen {
                ui.memory_mut(|m| m.request_focus(term_id));
            }

            // 3. Нижняя полоса для Cisco (Copy/Paste/Clear) и Linux (tmux)
            if skin == 0 {
                Frame::new()
                    .fill(pal.chrome)
                    .inner_margin(Margin::symmetric(10, 4))
                    .show(ui, |ui| {
                        let narrow = ui.available_width() < 560.0;
                        let hint = if narrow {
                            "? справка · TAB · ↑/↓ · Ctrl+L"
                        } else {
                            "? без Enter · TAB дополнить · ↑/↓ история · Ctrl+Z end · Ctrl+L очистить"
                        };
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(hint).size(11.0).color(pal.dim));
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if ui.small_button("Clear").clicked() {
                                    if let Some(s) = app.sessions.get_mut(&dev) {
                                        s.output.clear();
                                        s.more_queue.clear();
                                    }
                                    app.focus_cli = true;
                                }
                                if ui.small_button("Paste").on_hover_text("Пакетная вставка команд").clicked() {
                                    app.cli_paste_open = true;
                                }
                                if ui.small_button("Copy").on_hover_text("Скопировать весь вывод").clicked() {
                                    copy_session_output(app, ui.ctx(), dev);
                                }
                            });
                        });
                    });
            } else if skin == 2 {
                let tabs = visible_cli_tabs(&app.cli_tabs, dev, 5);
                Frame::new()
                    .fill(pal.chrome2)
                    .inner_margin(Margin::symmetric(10, 3))
                    .show(ui, |ui| {
                        let show_right = ui.available_width() >= 480.0;
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("[nts]").monospace().size(11.0).color(pal.ok));
                            for (idx, tid) in tabs.iter().enumerate() {
                                let name = app
                                    .topo
                                    .device(*tid)
                                    .map(|d| short_tab_name(&d.name, 11))
                                    .unwrap_or_else(|| format!("dev{tid}"));
                                let mark = if *tid == dev { "*" } else { "" };
                                let lbl = format!("{idx}:{name}{mark}");
                                if ui
                                    .add(
                                        egui::Button::new(
                                            RichText::new(lbl)
                                                .monospace()
                                                .size(11.0)
                                                .color(if *tid == dev { pal.prompt } else { pal.fg }),
                                        )
                                        .frame(false),
                                    )
                                    .clicked()
                                {
                                    switch_to = Some(*tid);
                                }
                            }
                            if show_right {
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    ui.label(
                                        RichText::new(format!("COM1 · {} · UTF-8", short_tab_name(&dev_name, 14)))
                                            .monospace()
                                            .size(11.0)
                                            .color(pal.dim),
                                    );
                                });
                            }
                        });
                    });
            }
        });

    if let Some(cid) = close_tab {
        app.cli_tabs.retain(|&x| x != cid);
        if app.cli_dev == Some(cid) {
            app.cli_dev = app.cli_tabs.last().copied();
        }
    }
    if let Some(tid) = switch_to {
        app.open_cli(tid);
    }

    render_paste_modal(app, ui.ctx(), dev);
}

fn set_cursor_end(ctx: &egui::Context, id: egui::Id, text: &str) {
    let n = text.chars().count();
    let mut st = egui::widgets::text_edit::TextEditState::load(ctx, id).unwrap_or_default();
    st.cursor.set_char_range(Some(egui::text_selection::CCursorRange::one(
        egui::text::CCursor::new(n),
    )));
    st.store(ctx, id);
}

fn execute_inline_enter(
    app: &mut App,
    dev: DevId,
    prompt: &str,
    skin: u8,
    is_end: bool,
    switch_to: &mut Option<DevId>,
) {
    let line = app
        .sessions
        .get(&dev)
        .map(|s| s.input.trim().to_string())
        .unwrap_or_default();
    if line.is_empty() {
        if let Some(session) = app.sessions.get_mut(&dev) {
            session.push(LineKind::Command, prompt.to_string());
            session.input.clear();
        }
    } else if line == "?" {
        if let Some(session) = app.sessions.get_mut(&dev) {
            session.show_help(&app.topo);
            session.input.clear();
        }
    } else if line.ends_with('?') {
        if let Some(session) = app.sessions.get_mut(&dev) {
            let helps = cli::question_help(session, &app.topo, &line);
            session.push(LineKind::Command, format!("{prompt} {line}"));
            if helps.is_empty() {
                session.push(LineKind::Error, "% Нет подсказок для этой команды");
            } else {
                for h in helps {
                    session.push(LineKind::Info, format!("  {h}"));
                }
            }
            session.input.clear();
        }
    } else if app.simulation && line.to_ascii_lowercase().starts_with("ping") {
        if let Some(session) = app.sessions.get_mut(&dev) {
            let tokens: Vec<&str> = line.split_whitespace().collect();
            let ip = tokens.iter().find_map(|w| w.parse::<std::net::Ipv4Addr>().ok());
            session.push(LineKind::Command, format!("{prompt} {line}"));
            match ip {
                Some(ip) => {
                    let count = tokens
                        .iter()
                        .position(|w| w.eq_ignore_ascii_case("repeat"))
                        .and_then(|i| tokens.get(i + 1))
                        .and_then(|s| s.parse::<u32>().ok())
                        .unwrap_or(if is_end { 4 } else { 5 })
                        .clamp(1, 20);
                    session.push(
                        LineKind::Normal,
                        format!("Отправка {count} ICMP-пакетов (туда-обратно) на {ip}..."),
                    );
                    session.queued_sim_ping = Some((ip, count));
                }
                None => session.push(LineKind::Error, "% Синтаксис: ping <ip-адрес>"),
            }
            session.input.clear();
            app.dirty = true;
        }
    } else if let Some(session) = app.sessions.get_mut(&dev) {
        session.execute_with_skin(&mut app.topo, &line, skin, true);
        if let Some(target) = session.ssh_target.take() {
            *switch_to = Some(target);
        }
        app.dirty = true;
    }
}

#[allow(clippy::too_many_arguments)]
fn render_skin_header(
    app: &mut App,
    ui: &mut Ui,
    dev: DevId,
    dev_name: &str,
    is_end: bool,
    skin: u8,
    pal: SkinPalette,
    switch_to: &mut Option<DevId>,
    close_tab: &mut Option<DevId>,
) {
    let tabs = visible_cli_tabs(&app.cli_tabs, dev, 4);
    let header_margin = if skin == 1 {
        Margin { left: 10, right: 10, top: 5, bottom: 0 }
    } else {
        Margin::symmetric(10, 5)
    };
    Frame::new()
        .fill(pal.chrome)
        .inner_margin(header_margin)
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                match skin {
                    3 => {
                        let (r, _) = ui.allocate_exact_size(Vec2::new(46.0, 14.0), Sense::hover());
                        let p = ui.painter();
                        for (i, col) in [
                            Color32::from_rgb(255, 95, 86),
                            Color32::from_rgb(255, 189, 46),
                            Color32::from_rgb(39, 201, 63),
                        ]
                        .iter()
                        .enumerate()
                        {
                            p.circle_filled(
                                Pos2::new(r.left() + 6.0 + i as f32 * 16.0, r.center().y),
                                4.8,
                                *col,
                            );
                        }
                        let title = if is_end {
                            format!("{} — zsh", short_tab_name(dev_name, 14))
                        } else {
                            format!("{} — serial", short_tab_name(dev_name, 14))
                        };
                        ui.label(RichText::new(title).size(12.0).color(pal.fg));
                        ui.add_space(6.0);
                        render_tab_pills(app, ui, dev, &tabs, pal, switch_to, close_tab);
                    }
                    1 => {
                        for &tid in &tabs {
                            let (tname, tend) = app
                                .topo
                                .device(tid)
                                .map(|d| (short_tab_name(&d.name, 11), d.kind.category() == Category::EndDevices))
                                .unwrap_or_else(|| (format!("dev{tid}"), false));
                            let active = tid == dev;
                            let prefix = if tend { "C:\\" } else { ">_" };
                            let txt = format!("{prefix} {tname}");
                            let resp = Frame::new()
                                .fill(if active { pal.bg } else { Color32::TRANSPARENT })
                                .corner_radius(CornerRadius { nw: 6, ne: 6, sw: 0, se: 0 })
                                .inner_margin(Margin::symmetric(9, 4))
                                .show(ui, |ui| {
                                    ui.horizontal(|ui| {
                                        ui.label(
                                            RichText::new(txt)
                                                .size(11.5)
                                                .color(if active { pal.fg } else { pal.dim }),
                                        );
                                        if tabs.len() > 1
                                            && ui
                                                .add(egui::Button::new(RichText::new("×").size(11.0).color(pal.dim)).frame(false))
                                                .clicked()
                                        {
                                            *close_tab = Some(tid);
                                        }
                                    });
                                })
                                .response
                                .interact(Sense::click());
                            if resp.clicked() {
                                *switch_to = Some(tid);
                            }
                        }
                    }
                    2 => {
                        let cmdline = if is_end {
                            format!("konsole — admin@{}: ~", short_tab_name(&dev_name.to_lowercase(), 14))
                        } else {
                            format!("konsole — picocom /dev/ttyS0 ({})", short_tab_name(dev_name, 14))
                        };
                        ui.label(RichText::new(cmdline).monospace().size(11.5).color(pal.fg));
                    }
                    _ => {
                        let title = if is_end {
                            format!("{} — Command Prompt", short_tab_name(dev_name, 14))
                        } else if tabs.len() > 1 {
                            format!("{} · COM1", short_tab_name(dev_name, 14))
                        } else {
                            format!("{} — Cisco IOS Console (COM1 9600)", short_tab_name(dev_name, 16))
                        };
                        ui.label(RichText::new(title).font(theme::font_medium(12.0)).color(pal.fg));
                        ui.add_space(6.0);
                        render_tab_pills(app, ui, dev, &tabs, pal, switch_to, close_tab);
                    }
                }

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if skin == 1 {
                        ui.label(RichText::new("—   □   ×").size(11.0).color(pal.dim));
                        ui.add_space(6.0);
                    } else if skin == 3 {
                        ui.label(
                            RichText::new(if theme::is_light() { "Basic" } else { "Pro" })
                                .monospace()
                                .size(11.0)
                                .color(pal.dim),
                        );
                    }
                    if app.cli_window.is_none()
                        && ui
                            .add(egui::Button::new(RichText::new("В окно").size(11.0).color(pal.dim)).frame(false))
                            .on_hover_text("Открыть терминал в отдельном окне")
                            .clicked()
                    {
                        app.cli_window = Some(dev);
                        app.settings.show_bottom = false;
                    }
                    if skin != 0 {
                        if ui
                            .add(egui::Button::new(RichText::new("Paste").size(11.0).color(pal.dim)).frame(false))
                            .on_hover_text("Пакетная вставка команд")
                            .clicked()
                        {
                            app.cli_paste_open = true;
                        }
                        if ui
                            .add(egui::Button::new(RichText::new("Copy").size(11.0).color(pal.dim)).frame(false))
                            .on_hover_text("Скопировать вывод")
                            .clicked()
                        {
                            copy_session_output(app, ui.ctx(), dev);
                        }
                    }
                });
            });
        });
}

fn short_tab_name(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max_chars.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

fn visible_cli_tabs(tabs: &[DevId], active: DevId, max_tabs: usize) -> Vec<DevId> {
    if tabs.len() <= max_tabs {
        return tabs.to_vec();
    }
    let mut out: Vec<DevId> = tabs.iter().rev().take(max_tabs).copied().collect();
    out.reverse();
    if !out.contains(&active) {
        if let Some(first) = out.first_mut() {
            *first = active;
        }
    }
    out
}

fn render_tab_pills(
    app: &App,
    ui: &mut Ui,
    dev: DevId,
    tabs: &[DevId],
    pal: SkinPalette,
    switch_to: &mut Option<DevId>,
    close_tab: &mut Option<DevId>,
) {
    if tabs.len() <= 1 {
        return;
    }
    for &tid in tabs {
        let tname = app
            .topo
            .device(tid)
            .map(|d| short_tab_name(&d.name, 10))
            .unwrap_or_else(|| format!("dev{tid}"));
        let active = tid == dev;
        let resp = Frame::new()
            .fill(if active { pal.chrome2 } else { Color32::TRANSPARENT })
            .corner_radius(CornerRadius::same(6))
            .inner_margin(Margin::symmetric(7, 2))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(tname)
                            .size(11.0)
                            .color(if active { pal.fg } else { pal.dim }),
                    );
                    if ui
                        .add(egui::Button::new(RichText::new("×").size(10.5).color(pal.dim)).frame(false))
                        .clicked()
                    {
                        *close_tab = Some(tid);
                    }
                });
            })
            .response
            .interact(Sense::click());
        if resp.clicked() {
            *switch_to = Some(tid);
        }
    }
}

fn colorize_line(text: &str, kind: LineKind, font_size: f32, pal: SkinPalette) -> LayoutJob {
    let mut job = LayoutJob::default();
    let mono = FontId::monospace(font_size);

    let base_col = match kind {
        LineKind::Command => pal.prompt,
        LineKind::Error => pal.err,
        LineKind::Ok => pal.ok,
        LineKind::Info => pal.dim,
        LineKind::Normal => pal.fg,
    };

    if matches!(kind, LineKind::Error | LineKind::Ok | LineKind::Command) {
        job.append(
            text,
            0.0,
            TextFormat {
                font_id: mono,
                color: base_col,
                ..Default::default()
            },
        );
        return job;
    }

    let mut i = 0;
    let bytes = text.as_bytes();
    while i < bytes.len() {
        if bytes[i].is_ascii_whitespace() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            job.append(
                &text[start..i],
                0.0,
                TextFormat { font_id: mono.clone(), color: base_col, ..Default::default() },
            );
        } else {
            let start = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            let tok = &text[start..i];
            let clean = tok.trim_matches(|c: char| matches!(c, ',' | ';' | ':' | '(' | ')' | '[' | ']'));
            let col = if is_ipv4_token(clean) {
                pal.ip
            } else if matches!(clean, "up" | "UP" | "ACTIVE" | "active" | "OK" | "YES") {
                pal.ok
            } else if matches!(clean, "down" | "DOWN" | "DENY" | "ERROR" | "Failed" | "ОШИБКА") {
                pal.err
            } else if clean.contains("ESP") || clean.contains("IPsec") || clean.contains("ГОСТ") {
                pal.warn
            } else {
                base_col
            };
            job.append(
                tok,
                0.0,
                TextFormat { font_id: mono.clone(), color: col, ..Default::default() },
            );
        }
    }
    job
}

fn is_ipv4_token(s: &str) -> bool {
    let base = s.split('/').next().unwrap_or(s);
    base.parse::<std::net::Ipv4Addr>().is_ok()
}

fn copy_session_output(app: &App, ctx: &egui::Context, dev: DevId) {
    if let Some(s) = app.sessions.get(&dev) {
        let joined = s
            .output
            .iter()
            .map(|l| l.text.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        ctx.copy_text(joined);
    }
}

fn render_paste_modal(app: &mut App, ctx: &egui::Context, dev: DevId) {
    if !app.cli_paste_open {
        return;
    }
    let mut open = true;
    let mut run = false;
    egui::Window::new("Пакетная вставка команд (Script Paste)")
        .id(egui::Id::new("cli_paste_modal"))
        .open(&mut open)
        .collapsible(false)
        .resizable(true)
        .default_size(Vec2::new(460.0, 260.0))
        .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
        .show(ctx, |ui| {
            ui.label(
                RichText::new("Вставьте конфигурацию (по одной команде на строку) и нажмите «Выполнить»:")
                    .small()
                    .color(theme::muted()),
            );
            ui.add_space(4.0);
            ScrollArea::vertical().max_height(170.0).show(ui, |ui| {
                ui.add(
                    egui::TextEdit::multiline(&mut app.cli_paste_buf)
                        .code_editor()
                        .desired_width(f32::INFINITY)
                        .desired_rows(8)
                        .hint_text("configure terminal\ninterface ge0/1\nip address 10.0.0.1 255.255.255.0\nno shutdown\nend\nwrite memory"),
                );
            });
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if ui.button("Выполнить построчно").clicked() {
                    run = true;
                }
                if ui.button("Очистить").clicked() {
                    app.cli_paste_buf.clear();
                }
            });
        });
    if run {
        let script = app.cli_paste_buf.clone();
        let skin = app.settings.cli_skin;
        for raw_line in script.lines() {
            let l = raw_line.trim();
            if l.is_empty() || l.starts_with('!') {
                continue;
            }
            if let Some(session) = app.sessions.get_mut(&dev) {
                session.execute_with_skin(&mut app.topo, l, skin, false);
                app.dirty = true;
            }
        }
        app.cli_paste_open = false;
    }
    if !open {
        app.cli_paste_open = false;
    }
}

/// Отдельное плавающее окно CLI (с выбором всех 4 скинов и размера шрифта).
pub fn cli_window(app: &mut App, ctx: &egui::Context) {
    let Some(dev) = app.cli_window else {
        return;
    };
    let name = app
        .topo
        .device(dev)
        .map(|d| d.name.clone())
        .unwrap_or_else(|| "device".to_string());
    let win_w = app.cli_w.clamp(480.0, 1400.0);
    let win_h = app.cli_h.clamp(320.0, 860.0);
    let mut open = true;
    let mut close = false;

    let resp = egui::Window::new(format!("Терминал · {name} ({})", cli_skin_name(app.settings.cli_skin)))
        .id(egui::Id::new(("cli_window", dev, app.cli_rev)))
        .default_size(egui::vec2(win_w, win_h))
        .min_size(egui::vec2(480.0, 320.0))
        .max_size(egui::vec2(1400.0, 900.0))
        .resizable(true)
        .open(&mut open)
        .show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("Стиль:").small().color(theme::muted()));
                for (id, lbl) in [(0u8, "Cisco"), (1, "Windows"), (2, "Linux"), (3, "macOS")] {
                    if ui.selectable_label(app.settings.cli_skin == id, lbl).clicked() {
                        app.settings.cli_skin = id;
                        app.focus_cli = true;
                        app.settings.save();
                    }
                }
                ui.separator();
                ui.label(RichText::new("Шрифт:").small().color(theme::muted()));
                if ui.small_button("−").clicked() {
                    app.cli_font = (app.cli_font - 1.0).clamp(9.5, 20.0);
                }
                ui.label(RichText::new(format!("{:.0} pt", app.cli_font)).monospace().size(11.0));
                if ui.small_button("+").clicked() {
                    app.cli_font = (app.cli_font + 1.0).clamp(9.5, 20.0);
                }

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.button("Закрыть").clicked() {
                        close = true;
                    }
                    if ui.button("В док").clicked() {
                        app.open_cli(dev);
                        close = true;
                    }
                });
            });
            ui.add_space(4.0);
            cli_view_for(app, ui, dev);
        });

    if close || !open {
        app.cli_window = None;
    } else if let Some(r) = resp {
        let sz = r.response.rect.size();
        if sz.x > 1.0 && sz.y > 1.0 {
            app.cli_w = sz.x;
            app.cli_h = sz.y;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw_input() -> egui::RawInput {
        egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(960.0, 640.0),
            )),
            ..Default::default()
        }
    }

    #[test]
    fn frameless_inline_text_edit_accepts_text_and_enter_on_first_press() {
        let ctx = egui::Context::default();
        let id = egui::Id::new(("nts_inline_tty", 1u32));
        let mut buf = String::new();

        let _ = ctx.run(raw_input(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                let r = ui.add(
                    egui::TextEdit::singleline(&mut buf)
                        .id(id)
                        .frame(false)
                        .lock_focus(true),
                );
                r.request_focus();
            });
        });

        let mut input = raw_input();
        input.events.push(Event::Text("enable".to_string()));
        input.events.push(Event::Key {
            key: Key::Enter,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: Modifiers::NONE,
        });

        let mut enter_caught = false;
        let _ = ctx.run(input, |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                let had_focus = ui.memory(|m| m.has_focus(id));
                enter_caught = had_focus
                    && ui.input_mut(|i| i.consume_key(Modifiers::NONE, Key::Enter));
                ui.add(
                    egui::TextEdit::singleline(&mut buf)
                        .id(id)
                        .frame(false)
                        .lock_focus(true),
                );
            });
        });

        assert_eq!(buf, "enable");
        assert!(enter_caught, "Enter must trigger immediately while frameless TextEdit is focused");
    }

    #[test]
    fn all_four_cli_skins_have_valid_palettes() {
        for skin in 0..=3 {
            let dark = skin_palette(skin, false);
            let light = skin_palette(skin, true);
            assert_ne!(dark.bg, dark.fg);
            assert_ne!(light.bg, light.fg);
        }
    }

    #[test]
    fn os_commands_and_ssh_work_in_cli_session() {
        let mut topo = crate::ui::demo_mirror_vpn_bridge_topology();
        let pc_id = topo
            .devices
            .values()
            .find(|d| d.name == "PC Left")
            .expect("PC Left")
            .id;
        let r1_id = topo
            .devices
            .values()
            .find(|d| d.name.starts_with("Router 1"))
            .expect("Router 1")
            .id;

        let mut ses = cli::CliSession::new(&topo, pc_id);
        assert_eq!(ses.os_prompt(&topo, 1), "C:\\Users\\Admin>");
        assert!(ses.os_prompt(&topo, 2).starts_with("admin@"));
        assert!(ses.os_prompt(&topo, 3).ends_with("admin%"));

        ses.execute_with_skin(&mut topo, "ipconfig", 1, false);
        assert!(ses.output.iter().any(|l| l.text.contains("192.168.10.10")));

        ses.execute_with_skin(&mut topo, "ssh admin@192.168.10.1", 2, false);
        assert_eq!(ses.ssh_target, Some(r1_id));

        ses.execute_with_skin(&mut topo, "clear", 2, false);
        assert!(ses.output.is_empty());
    }
}
