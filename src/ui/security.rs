//! Окно «Центр безопасности (ИБ)»:
//! 1. Мониторинг ИБ (Security Posture Dashboard + Hardening Advisor)
//! 2. Аналитика трафика (счётчики устройств, STP BLK, NetFlow-сессии)
//! 3. Имитация атак (Attack Simulator) и журнал SIEM

use crate::model::DevId;
use crate::security::{self, AttackKind, AttackResult, Severity};
use egui::{Color32, RichText, ScrollArea};

use super::{theme, App};

pub struct SecurityCenterUi {
    pub open: bool,
    /// 0 = Мониторинг ИБ, 1 = Аналитика трафика, 2 = Имитация атак и SIEM
    pub tab: usize,
    pub attacker: Option<DevId>,
    pub target: Option<DevId>,
    pub attack_kind: AttackKind,
    pub last_attack: Option<AttackResult>,
    pub status_msg: String,
    /// Кэш отчёта SecurityPostureReport (обновляется не чаще раза в 0.6 сек или по кнопке).
    pub cached_report: Option<(f32, security::SecurityPostureReport)>,
}

impl Default for SecurityCenterUi {
    fn default() -> Self {
        Self {
            open: false,
            tab: 0,
            attacker: None,
            target: None,
            attack_kind: AttackKind::ArpSpoofing,
            last_attack: None,
            status_msg: String::new(),
            cached_report: None,
        }
    }
}

pub fn draw_security_center(app: &mut App, ctx: &egui::Context) {
    if !app.sec_ui.open {
        return;
    }
    let mut open = app.sec_ui.open;
    egui::Window::new("🛡 Центр безопасности (ИБ) — Security Design")
        .open(&mut open)
        .default_size([860.0, 560.0])
        .resizable(true)
        .show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.selectable_value(&mut app.sec_ui.tab, 0, "Мониторинг ИБ и рекомендации");
                ui.selectable_value(&mut app.sec_ui.tab, 1, "Аналитика трафика (NetFlow)");
                ui.selectable_value(&mut app.sec_ui.tab, 2, "Имитация атак и SIEM");
            });
            ui.separator();

            match app.sec_ui.tab {
                0 => draw_posture_tab(app, ui),
                1 => draw_analytics_tab(app, ui),
                _ => draw_attack_tab(app, ui),
            }
        });
    app.sec_ui.open = open;
}

fn draw_posture_tab(app: &mut App, ui: &mut egui::Ui) {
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
    let score_color = if report.score >= 80 {
        Color32::from_rgb(76, 196, 120)
    } else if report.score >= 50 {
        Color32::from_rgb(236, 178, 56)
    } else {
        Color32::from_rgb(228, 78, 78)
    };

    ui.horizontal_wrapped(|ui| {
        ui.label(
            RichText::new(format!("Индекс защищённости: {} / 100", report.score))
                .strong()
                .size(16.0)
                .color(score_color),
        );
        ui.separator();
        ui.label(format!("СЗИ в топологии: {}", report.szi_count));
        ui.separator();
        ui.label(
            RichText::new(format!("Крит.: {}", report.critical_count))
                .color(Color32::from_rgb(228, 78, 78)),
        );
        ui.label(
            RichText::new(format!("Выс.: {}", report.high_count))
                .color(Color32::from_rgb(236, 140, 56)),
        );
        ui.label(
            RichText::new(format!("Средн.: {}", report.medium_count))
                .color(Color32::from_rgb(236, 198, 68)),
        );
        ui.label(
            RichText::new(format!("Низк.: {}", report.low_count))
                .color(theme::muted()),
        );
    });

    if !app.sec_ui.status_msg.is_empty() {
        ui.label(RichText::new(&app.sec_ui.status_msg).color(Color32::from_rgb(76, 196, 120)));
    }
    ui.add_space(6.0);

    ScrollArea::vertical().id_salt("sec_posture_scroll").show(ui, |ui| {
        ui.collapsing(
            format!("Активные протоколы и поверхность атак ({})", report.protocols.len()),
            |ui| {
                egui::Grid::new("sec_proto_grid")
                    .striped(true)
                    .spacing([12.0, 4.0])
                    .show(ui, |ui| {
                        ui.strong("Уровень");
                        ui.strong("Протокол");
                        ui.strong("Узлов");
                        ui.strong("Шифрование");
                        ui.strong("Примечание");
                        ui.end_row();
                        for p in &report.protocols {
                            ui.label(p.layer);
                            ui.label(&p.name);
                            ui.label(p.devices_count.to_string());
                            if p.encrypted {
                                ui.label(RichText::new("Да").color(Color32::from_rgb(76, 196, 120)));
                            } else {
                                ui.label(RichText::new("Открытый").color(Color32::from_rgb(236, 140, 56)));
                            }
                            ui.label(&p.status_note);
                            ui.end_row();
                        }
                    });
            },
        );

        ui.add_space(6.0);
        ui.strong(format!(
            "Выявленные уязвимости и рекомендации Hardening Advisor ({})",
            report.findings.len()
        ));
        if report.findings.is_empty() {
            ui.label(
                RichText::new("Критических замечаний не обнаружено — конфигурация соответствует рекомендациям ИБ.")
                    .color(Color32::from_rgb(76, 196, 120)),
            );
        }
        let mut pending_fix = None;
        for f in &report.findings {
            let col = match f.severity {
                Severity::Critical => Color32::from_rgb(228, 78, 78),
                Severity::High => Color32::from_rgb(236, 140, 56),
                Severity::Medium => Color32::from_rgb(236, 198, 68),
                Severity::Low => theme::muted(),
            };
            ui.group(|ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(format!("[{}]", f.severity.label_ru())).strong().color(col));
                    ui.label(RichText::new(&f.dev_name).strong());
                    ui.label(RichText::new(format!("· {} · {}", f.protocol, f.npa_ref)).color(theme::muted()));
                    if let Some(fix) = &f.fix {
                        if ui.button("Применить").clicked() {
                            pending_fix = Some(fix.clone());
                        }
                    }
                });
                ui.label(&f.title);
                ui.label(RichText::new(format!("Рекомендация: {}", f.recommendation)).small());
                ui.label(RichText::new(format!("CLI: {}", f.cli_hint)).monospace().small().color(theme::muted()));
            });
        }
        if let Some(fix) = pending_fix {
            let msg = security::apply_hardening_fix(&mut app.topo, &fix);
            app.sec_ui.status_msg = msg.clone();
            app.sec_ui.cached_report = None;
            app.log_line(format!("[ИБ Hardening] {msg}"));
        }
    });
}

fn draw_analytics_tab(app: &mut App, ui: &mut egui::Ui) {
    let rows = security::device_traffic_summary(&app.topo);
    ScrollArea::vertical().id_salt("sec_analytics_scroll").show(ui, |ui| {
        ui.strong("Счётчики оборудования (трафик, ACL, NAT, IPsec, STP)");
        egui::Grid::new("sec_dev_counters")
            .striped(true)
            .spacing([12.0, 4.0])
            .show(ui, |ui| {
                ui.strong("Устройство");
                ui.strong("Модель");
                ui.strong("RX");
                ui.strong("TX");
                ui.strong("ACL/IPS Drop");
                ui.strong("NAT");
                ui.strong("IPsec (Б)");
                ui.strong("STP BLK");
                ui.end_row();
                for r in &rows {
                    ui.label(&r.name);
                    ui.label(&r.model);
                    ui.label(r.rx_packets.to_string());
                    ui.label(r.tx_packets.to_string());
                    ui.label(r.acl_drops.to_string());
                    ui.label(r.nat_translations.to_string());
                    ui.label(r.ipsec_encrypted_bytes.to_string());
                    ui.label(r.stp_blocked_ports.to_string());
                    ui.end_row();
                }
            });

        ui.add_space(10.0);
        ui.horizontal(|ui| {
            ui.strong(format!("Таблица сессий / NetFlow ({})", app.topo.flow_log.len()));
            if ui.button("Очистить журнал").clicked() {
                app.topo.flow_log.clear();
            }
        });
        if app.topo.flow_log.is_empty() {
            ui.label(RichText::new("Пока нет записанных сетевых потоков. Запустите пинг или имитацию атаки.").color(theme::muted()));
        } else {
            egui::Grid::new("sec_netflow_grid")
                .striped(true)
                .spacing([10.0, 4.0])
                .show(ui, |ui| {
                    ui.strong("#");
                    ui.strong("Источник");
                    ui.strong("Назначение");
                    ui.strong("Протокол");
                    ui.strong("Действие");
                    ui.strong("Хопов");
                    ui.strong("Байт");
                    ui.end_row();
                    for f in app.topo.flow_log.iter().rev().take(80) {
                        ui.label(f.id.to_string());
                        ui.label(format!("{} ({})", f.src_name, f.src_ip));
                        ui.label(format!("{} ({})", f.dst_name, f.dst_ip));
                        ui.label(match f.port {
                            Some(p) => format!("{}:{}", f.proto, p),
                            None => f.proto.clone(),
                        });
                        let col = match f.action.as_str() {
                            "AttackSuccess" => Color32::from_rgb(228, 78, 78),
                            "AttackBlocked" | "Deny" => Color32::from_rgb(236, 178, 56),
                            "Encrypt" => Color32::from_rgb(138, 120, 232),
                            _ => Color32::from_rgb(76, 196, 120),
                        };
                        ui.label(RichText::new(&f.action).color(col));
                        ui.label(f.hops.to_string());
                        ui.label(f.bytes.to_string());
                        ui.end_row();
                    }
                });
        }
    });
}

fn draw_attack_tab(app: &mut App, ui: &mut egui::Ui) {
    let devs: Vec<(DevId, String)> = app
        .topo
        .devices
        .values()
        .map(|d| (d.id, format!("{} ({})", d.name, d.kind.model())))
        .collect();

    if app.sec_ui.attacker.is_none() {
        app.sec_ui.attacker = devs.first().map(|(id, _)| *id);
    }
    if app.sec_ui.target.is_none() {
        app.sec_ui.target = devs.get(1).or_else(|| devs.first()).map(|(id, _)| *id);
    }

    ui.horizontal_wrapped(|ui| {
        ui.label("Нарушитель:");
        let atk_label = app
            .sec_ui
            .attacker
            .and_then(|id| devs.iter().find(|(i, _)| *i == id).map(|(_, n)| n.clone()))
            .unwrap_or_else(|| "—".into());
        egui::ComboBox::from_id_salt("sec_atk_src")
            .selected_text(atk_label)
            .show_ui(ui, |ui| {
                for (id, label) in &devs {
                    ui.selectable_value(&mut app.sec_ui.attacker, Some(*id), label);
                }
            });

        ui.label("Цель:");
        let tgt_label = app
            .sec_ui
            .target
            .and_then(|id| devs.iter().find(|(i, _)| *i == id).map(|(_, n)| n.clone()))
            .unwrap_or_else(|| "—".into());
        egui::ComboBox::from_id_salt("sec_atk_dst")
            .selected_text(tgt_label)
            .show_ui(ui, |ui| {
                for (id, label) in &devs {
                    ui.selectable_value(&mut app.sec_ui.target, Some(*id), label);
                }
            });
    });

    ui.horizontal_wrapped(|ui| {
        ui.label("Сценарий атаки:");
        egui::ComboBox::from_id_salt("sec_atk_kind")
            .selected_text(app.sec_ui.attack_kind.title_ru())
            .show_ui(ui, |ui| {
                for k in AttackKind::ALL {
                    ui.selectable_value(&mut app.sec_ui.attack_kind, k, k.title_ru());
                }
            });

        if ui.button("▶ Запустить атаку").clicked() {
            if let (Some(a), Some(t)) = (app.sec_ui.attacker, app.sec_ui.target) {
                let res = security::simulate_attack(&mut app.topo, a, t, app.sec_ui.attack_kind);
                app.log_line(format!("[АТАКА] {}", res.summary));
                app.sec_ui.last_attack = Some(res);
            }
        }
    });

    if let Some(res) = &app.sec_ui.last_attack {
        ui.add_space(6.0);
        let col = if res.blocked {
            Color32::from_rgb(76, 196, 120)
        } else {
            Color32::from_rgb(228, 78, 78)
        };
        ui.group(|ui| {
            ui.label(
                RichText::new(if res.blocked {
                    format!("🛡 ЗАБЛОКИРОВАНО ({})", res.blocker)
                } else {
                    "⚠ АТАКА УСПЕШНА — ЗАЩИТА НЕ СРАБОТАЛА".to_string()
                })
                .strong()
                .color(col),
            );
            ui.label(&res.summary);
            ui.label(RichText::new(format!("Контрмера: {}", res.countermeasure_hint)).small().color(theme::muted()));
        });
    }

    ui.add_space(8.0);
    ui.horizontal(|ui| {
        ui.strong(format!("Журнал инцидентов SIEM ({})", app.topo.siem_events.len()));
        if ui.button("Очистить SIEM").clicked() {
            app.topo.siem_events.clear();
        }
    });

    ScrollArea::vertical().id_salt("sec_siem_scroll").show(ui, |ui| {
        if app.topo.siem_events.is_empty() {
            ui.label(RichText::new("Инциденты пока не зарегистрированы.").color(theme::muted()));
        } else {
            egui::Grid::new("sec_siem_grid")
                .striped(true)
                .spacing([10.0, 4.0])
                .show(ui, |ui| {
                    ui.strong("#");
                    ui.strong("Уровень");
                    ui.strong("Источник → Цель");
                    ui.strong("Категория");
                    ui.strong("Статус СЗИ");
                    ui.end_row();
                    for ev in app.topo.siem_events.iter().rev().take(100) {
                        ui.label(ev.id.to_string());
                        let scol = if ev.blocked {
                            Color32::from_rgb(76, 196, 120)
                        } else {
                            Color32::from_rgb(228, 78, 78)
                        };
                        ui.label(RichText::new(&ev.severity).color(scol));
                        ui.label(format!("{} → {}", ev.source_dev, ev.target_dev));
                        ui.label(&ev.category);
                        ui.label(if ev.blocked {
                            format!("Blocked: {}", ev.blocker)
                        } else {
                            "ВЗЛОМ / ПРОПУЩЕНО".into()
                        });
                        ui.end_row();
                    }
                });
        }
    });
}
