//! Окно устройства: вкладки Physical / Config / Desktop / Services / CLI /
//! Attributes, приложения ПК и серверные сервисы.

use crate::engine;
use crate::model::*;
use egui::{Align, FontId, Layout, RichText, TextEdit, Vec2};
use std::net::Ipv4Addr;

use super::{theme, App};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DesktopApp {
    Menu,
    Browser,
    IpConfig,
    Email,
    Tftp,
    MibBrowser,
    SnmpManager,
    IotMonitor,
    Cli,
    Wifi,
}

pub struct DeviceUi {
    pub dev: DevId,
    pub tab: usize,
    pub services_tab: usize,
    pub desk: DesktopApp,
    pub browser_url: String,
    pub browser_title: String,
    pub browser_body: String,
    pub browser_iot: bool,
    pub browser_err: Option<String>,
    pub ip_buf: String,
    pub mask_buf: String,
    pub gw_buf: String,
    pub dns_buf: String,
    pub ip_msg: String,
    pub email_to: String,
    pub email_subject: String,
    pub email_body: String,
    pub email_msg: String,
    pub dns_name: String,
    pub dns_ip: String,
    pub dhcp_net: String,
    pub dhcp_mask: String,
    pub dhcp_start: String,
    pub dhcp_size: String,
    pub dhcp_gw: String,
    pub dhcp_dns: String,
    pub http_body: String,
    pub http_path: String,
    pub tftp_name: String,
    pub tftp_body: String,
    pub ftp_name: String,
    pub ftp_body: String,
    pub aaa_user: String,
    pub aaa_pass: String,
    pub iot_server: Option<DevId>,
    pub iot_msg: String,
    pub thing_kind: usize,
    pub thing_name: String,
    pub thing_remote: bool,
    pub thing_msg: String,
    pub phone_target: String,
    pub phone_msg: String,
    pub pbx_num: String,
    pub pbx_ip: String,
    pub port_ips: Vec<(String, String)>,
    pub route_dest: String,
    pub route_mask: String,
    pub route_via: String,
    pub new_vlan: String,
    pub mgmt_vlan: String,
    // MIB Browser & SNMP Manager UI state
    pub mib_addr: String,
    pub mib_port: String,
    pub mib_read_comm: String,
    pub mib_write_comm: String,
    pub mib_version: String,
    pub mib_advanced_open: bool,
    pub mib_oid: String,
    /// 0=Get, 1=Get Next, 2=Get Bulk, 3=Walk, 4=Set
    pub mib_op: usize,
    pub mib_set_type: String,
    pub mib_set_val: String,
    pub mib_selected_desc: Option<(String, String, String, String, String)>,
    pub mib_results: Vec<crate::snmp::SnmpResultRow>,
    pub mib_status: String,
    pub mib_is_err: bool,
    pub trap_filter_kind: String,
    pub trap_selected_id: Option<u32>,
    pub trap_test_agent: Option<DevId>,
    pub trap_msg: String,
    pub agent_trap_host_buf: String,
    // Аппаратные модули (вкладка Physical в стиле Cisco PT)
    pub selected_module: Option<HardwareModule>,
    pub selected_slot: usize,
    pub module_msg: String,
    pub module_is_err: bool,
}

impl DeviceUi {
    pub fn new(app: &App, id: DevId) -> Self {
        let dev = app.topo.device(id);
        let ip = dev
            .and_then(|d| d.ports.first().and_then(|p| p.ip))
            .map(|n| n.addr.to_string())
            .unwrap_or_default();
        let mask = dev
            .and_then(|d| d.ports.first().and_then(|p| p.ip))
            .map(|n| prefix_to_mask(n.prefix))
            .unwrap_or_else(|| "255.255.255.0".to_string());
        let gw = dev
            .and_then(|d| d.gateway)
            .map(|x| x.to_string())
            .unwrap_or_default();
        let dns = dev
            .and_then(|d| d.dns)
            .map(|x| x.to_string())
            .unwrap_or_default();
        let (dhcp_net, dhcp_mask, dhcp_start, dhcp_size, dhcp_gw, dhcp_dns) = dev
            .map(|d| {
                (
                    format!("{}/{}", d.server.dhcp.network.network(), d.server.dhcp.network.prefix),
                    prefix_to_mask(d.server.dhcp.network.prefix),
                    d.server.dhcp.start.to_string(),
                    d.server.dhcp.size.to_string(),
                    d.server.dhcp.gateway.map(|x| x.to_string()).unwrap_or_default(),
                    d.server.dhcp.dns.map(|x| x.to_string()).unwrap_or_default(),
                )
            })
            .unwrap_or_default();
        let page = dev
            .and_then(|d| d.server.http.pages.first().cloned());
        let iot_server = dev.and_then(|d| d.iot.server);
        let thing_name = dev.map(|d| d.iot.thing.clone()).unwrap_or_default();
        let phone_target = String::new();
        Self {
            dev: id,
            tab: 0,
            services_tab: 0,
            desk: DesktopApp::Menu,
            browser_url: String::new(),
            browser_title: String::new(),
            browser_body: String::new(),
            browser_iot: false,
            browser_err: None,
            ip_buf: ip,
            mask_buf: mask,
            gw_buf: gw,
            dns_buf: dns,
            ip_msg: String::new(),
            email_to: String::new(),
            email_subject: String::new(),
            email_body: String::new(),
            email_msg: String::new(),
            dns_name: dev.map(|d| d.name.clone()).unwrap_or_default(),
            dns_ip: dev
                .and_then(|d| engine::server_ip(d))
                .map(|x| x.to_string())
                .unwrap_or_default(),
            dhcp_net,
            dhcp_mask,
            dhcp_start,
            dhcp_size,
            dhcp_gw,
            dhcp_dns,
            http_body: page.as_ref().map(|p| p.body.clone()).unwrap_or_default(),
            http_path: page
                .as_ref()
                .map(|p| p.path.clone())
                .unwrap_or_else(|| "index.html".to_string()),
            tftp_name: String::new(),
            tftp_body: String::new(),
            ftp_name: String::new(),
            ftp_body: String::new(),
            aaa_user: String::new(),
            aaa_pass: String::new(),
            iot_server,
            iot_msg: String::new(),
            thing_kind: 0,
            thing_name,
            thing_remote: dev.map(|d| d.iot.remote_control).unwrap_or(true),
            thing_msg: String::new(),
            phone_target,
            phone_msg: String::new(),
            pbx_num: String::new(),
            pbx_ip: String::new(),
            port_ips: dev
                .map(|d| {
                    d.ports
                        .iter()
                        .map(|p| {
                            (
                                p.ip.map(|n| n.addr.to_string()).unwrap_or_default(),
                                p.ip.map(|n| prefix_to_mask(n.prefix))
                                    .unwrap_or_else(|| "255.255.255.0".to_string()),
                            )
                        })
                        .collect()
                })
                .unwrap_or_default(),
            route_dest: String::new(),
            route_mask: String::new(),
            route_via: String::new(),
            new_vlan: "100".to_string(),
            mgmt_vlan: "1".to_string(),
            mib_addr: app
                .topo
                .devices
                .values()
                .find(|x| x.snmp.enabled && x.id != id)
                .and_then(|x| x.l3_ifaces().first().map(|(_, n)| n.addr.to_string()))
                .unwrap_or_default(),
            mib_port: "161".to_string(),
            mib_read_comm: "public".to_string(),
            mib_write_comm: "private".to_string(),
            mib_version: "2c".to_string(),
            mib_advanced_open: false,
            mib_oid: ".1.3.6.1.2.1.1.1.0".to_string(),
            mib_op: 0,
            mib_set_type: "OctetString".to_string(),
            mib_set_val: String::new(),
            mib_selected_desc: None,
            mib_results: Vec::new(),
            mib_status: String::new(),
            mib_is_err: false,
            trap_filter_kind: "ALL".to_string(),
            trap_selected_id: None,
            trap_test_agent: None,
            trap_msg: String::new(),
            agent_trap_host_buf: dev
                .and_then(|d| d.snmp.host.map(|h| h.to_string()))
                .unwrap_or_default(),
            selected_module: dev.and_then(|d| d.compatible_modules().first().copied()),
            selected_slot: 0,
            module_msg: String::new(),
            module_is_err: false,
        }
    }
}

fn prefix_to_mask(p: u8) -> String {
    let m = if p == 0 { 0u32 } else { u32::MAX << (32 - p.min(32) as u32) };
    Ipv4Addr::from(m).to_string()
}

fn mask_to_prefix(s: &str) -> Option<u8> {
    let ip = crate::model::parse_ip(s)?;
    let m = u32::from(ip);
    let ones = m.count_ones() as u8;
    if m.leading_ones() == ones as u32 {
        Some(ones)
    } else {
        None
    }
}

fn tabs_for(dev: &Device) -> Vec<&'static str> {
    let kind = dev.kind;
    let mut v = if matches!(kind, DevKind::Wep2ac | DevKind::Wep3ax | DevKind::Wep2acSmart | DevKind::WifiRouter) {
        vec!["Physical", "Config", "Wi-Fi", "NAT", "CLI", "Attributes"]
    } else if kind == DevKind::Pc || kind == DevKind::Laptop {
        let mut v = vec!["Physical", "Config", "Desktop"];
        if dev.has_wireless() {
            v.push("Wi-Fi");
        }
        v.push("Attributes");
        v
    } else if kind.is_server() || matches!(kind, DevKind::SiemServer | DevKind::AaaServer) {
        let mut v = vec!["Physical", "Config", "Services", "Desktop"];
        if dev.has_wireless() {
            v.push("Wi-Fi");
        }
        v.push("Attributes");
        v
    } else if kind.is_router()
        || kind.is_switch()
        || kind.category() == Category::Wireless
        || kind == DevKind::IdsIps
    {
        let mut v = vec!["Physical", "Config"];
        if dev.has_wireless() {
            v.push("Wi-Fi");
        }
        v.extend(["NAT", "CLI", "Attributes"]);
        v
    } else if kind.is_phone() || kind.is_pbx() {
        vec!["Physical", "Config", "GUI", "Call Manager"]
    } else if kind.is_iot_gateway() {
        vec!["Physical", "Config", "IoT", "Wi-Fi", "Attributes"]
    } else if kind.is_iot() {
        let mut v = vec!["Physical", "Config"];
        if dev.has_wireless() {
            v.push("Wi-Fi");
        }
        v.push("Attributes");
        v
    } else if kind.is_wireless_client() || dev.has_wireless() {
        vec!["Physical", "Config", "Desktop", "Wi-Fi", "Attributes"]
    } else {
        vec!["Physical", "Config", "Desktop", "Attributes"]
    };
    v.push("INFO (НПА РФ)");
    v
}

pub fn show(app: &mut App, ctx: &egui::Context) {
    let Some(id) = app.dev_window else {
        return;
    };
    let Some(mut st) = app.dev_ui.take() else {
        return;
    };
    if app.topo.device(id).is_none() {
        app.dev_window = None;
        return;
    }
    let dev = app.topo.device(id).cloned().unwrap();
    if st.port_ips.len() != dev.ports.len() {
        st.port_ips = dev
            .ports
            .iter()
            .map(|p| {
                (
                    p.ip.map(|n| n.addr.to_string()).unwrap_or_default(),
                    p.ip.map(|n| prefix_to_mask(n.prefix))
                        .unwrap_or_else(|| "255.255.255.0".to_string()),
                )
            })
            .collect();
    }
    let tabs = tabs_for(&dev);
    let mut close = false;
    let title = format!(
        "{} — {} ({}){}",
        dev.name,
        dev.model(),
        dev.kind.title_ru(),
        if dev.powered_on { "" } else { " [ВЫКЛ]" }
    );
    egui::Window::new(title)
        .id(egui::Id::new(("device_window", id)))
        .default_size(Vec2::new(780.0, 580.0))
        .min_size(Vec2::new(620.0, 420.0))
        .resizable(true)
        .collapsible(false)
        .show(ctx, |ui| {
            ui.horizontal(|ui| {
                for (i, t) in tabs.iter().enumerate() {
                    if ui.selectable_label(st.tab == i, *t).clicked() {
                        st.tab = i;
                        if *t == "CLI" && dev.powered_on {
                            app.cli_window = Some(id);
                        }
                    }
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.button("Закрыть").clicked() {
                        close = true;
                    }
                    if ui
                        .add_enabled(dev.powered_on, egui::Button::new("CLI"))
                        .on_disabled_hover_text("Устройство выключено (PWR OFF) — включите питание во вкладке Physical")
                        .clicked()
                    {
                        app.cli_window = Some(id);
                    }
                });
            });
            ui.separator();
            egui::ScrollArea::vertical()
                .id_salt(("dev_scroll", id))
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    let name = tabs[st.tab.min(tabs.len() - 1)];
                    let allowed_when_off = matches!(name, "Physical" | "Attributes" | "INFO (НПА РФ)");
                    if !dev.powered_on && !allowed_when_off {
                        powered_off_lockout(app, &mut st, ui, id, name);
                    } else {
                        match name {
                            "Physical" => physical(app, &mut st, ui, id),
                            "Config" => config_tab(app, &mut st, ui, id),
                            "Desktop" => desktop(app, &mut st, ui, id),
                            "Services" => services(app, &mut st, ui, id),
                            "CLI" => cli_tab(app, ui, id),
                            "Wi-Fi" => super::wifi::tab(app, &mut st, ui, id),
                            "NAT" => nat_tab(app, &mut st, ui, id),
                            "Attributes" => attributes(app, ui, id),
                            "IoT" => iot_gateway_tab(app, &mut st, ui, id),
                            "GUI" => phone_gui(app, &mut st, ui, id),
                            "Call Manager" => call_manager(app, &mut st, ui, id),
                            "INFO (НПА РФ)" => security_info_tab(app, ui, id),
                            _ => {}
                        }
                    }
                });
        });
    if close {
        app.dev_window = None;
    } else {
        app.dev_ui = Some(st);
    }
}

fn powered_off_lockout(app: &mut App, st: &mut DeviceUi, ui: &mut egui::Ui, id: DevId, tab_name: &str) {
    let dev_name = app
        .topo
        .device(id)
        .map(|d| d.name.clone())
        .unwrap_or_else(|| "Устройство".to_string());
    ui.add_space(36.0);
    ui.vertical_centered(|ui| {
        egui::Frame::new()
            .fill(theme::panel2())
            .corner_radius(egui::CornerRadius::same(12))
            .stroke(egui::Stroke::new(1.0_f32, theme::err()))
            .inner_margin(egui::Margin::symmetric(24, 20))
            .show(ui, |ui| {
                ui.set_max_width(460.0);
                ui.label(
                    RichText::new("Питание устройства выключено (PWR OFF)")
                        .font(theme::font_medium(15.5))
                        .color(theme::err()),
                );
                ui.add_space(8.0);
                ui.label(
                    RichText::new(format!(
                        "Устройство «{dev_name}» физически отключено от питания.\nВкладка «{tab_name}», изменение конфигурации, сервисов и консоль CLI недоступны, пока питание не включено."
                    ))
                    .size(12.5)
                    .color(theme::sec()),
                );
                ui.add_space(14.0);
                ui.horizontal(|ui| {
                    if ui
                        .add_sized(
                            Vec2::new(190.0, 32.0),
                            egui::Button::new(
                                RichText::new("Включить питание (PWR ON)")
                                    .color(theme::accent_fg())
                                    .strong(),
                            )
                            .fill(theme::accent()),
                        )
                        .clicked()
                    {
                        if let Some(d) = app.topo.device_mut(id) {
                            d.powered_on = true;
                        }
                        app.dirty = true;
                        app.log_line(format!("Питание {dev_name} включено (PWR ON)"));
                        st.module_is_err = false;
                        st.module_msg = "Питание устройства включено (PWR ON)".to_string();
                    }
                    if ui
                        .add_sized(
                            Vec2::new(190.0, 32.0),
                            egui::Button::new("Перейти во вкладку Physical"),
                        )
                        .clicked()
                    {
                        st.tab = 0;
                    }
                });
            });
    });
}

fn physical(app: &mut App, st: &mut DeviceUi, ui: &mut egui::Ui, id: DevId) {
    let Some(d) = app.topo.device(id).cloned() else {
        return;
    };
    let compat = d.compatible_modules();
    if st.selected_module.map(|m| !compat.contains(&m)).unwrap_or(true) {
        st.selected_module = compat.first().copied();
    }
    if !d.module_slots.is_empty() && st.selected_slot >= d.module_slots.len() {
        st.selected_slot = 0;
    }

    ui.add_space(4.0);
    // Шапка устройства + тумблер питания (как в Cisco Packet Tracer)
    ui.horizontal(|ui| {
        let (rect, _) = ui.allocate_exact_size(Vec2::new(66.0, 56.0), egui::Sense::hover());
        ui.painter().rect_filled(rect, 8.0, theme::panel3());
        super::icons::draw(ui.painter(), rect, d.kind, false, false, 1.0);
        ui.vertical(|ui| {
            ui.label(RichText::new(format!("{} · {}", d.name, d.model())).strong().size(14.5));
            ui.label(
                RichText::new(format!(
                    "{} · портов: {} · IP: {}",
                    d.kind.title_ru(),
                    d.ports.len(),
                    engine::server_ip(&d)
                        .map(|x| x.to_string())
                        .unwrap_or_else(|| "не назначен".to_string())
                ))
                .small()
                .color(theme::muted()),
            );
        });

        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            let pwr_on = d.powered_on;
            let (btn_txt, btn_col) = if pwr_on {
                ("PWR: ВКЛ", theme::ok())
            } else {
                ("PWR: ВЫКЛ", theme::err())
            };
            let (pr, presp) = ui.allocate_exact_size(Vec2::new(112.0, 32.0), egui::Sense::click());
            let p = ui.painter();
            let cr = egui::CornerRadius::same(8);
            p.rect_filled(pr, cr, if presp.hovered() { theme::panel3() } else { theme::panel2() });
            p.rect_stroke(pr, cr, egui::Stroke::new(1.25_f32, btn_col), egui::StrokeKind::Inside);
            p.circle_filled(egui::Pos2::new(pr.left() + 14.0, pr.center().y), 4.2, btn_col);
            p.text(
                egui::Pos2::new(pr.left() + 26.0, pr.center().y),
                egui::Align2::LEFT_CENTER,
                btn_txt,
                theme::font_medium(12.0),
                btn_col,
            );
            if presp
                .on_hover_text(if pwr_on {
                    "Выключить питание устройства (необходимо для установки/снятия модулей)"
                } else {
                    "Включить питание устройства"
                })
                .clicked()
            {
                let next_pwr = !pwr_on;
                if let Some(dev_mut) = app.topo.device_mut(id) {
                    dev_mut.powered_on = next_pwr;
                }
                if !next_pwr && app.cli_window == Some(id) {
                    app.cli_window = None;
                }
                app.dirty = true;
                st.module_is_err = false;
                st.module_msg = if next_pwr {
                    "Питание устройства включено (PWR ON)".to_string()
                } else {
                    "Питание выключено (PWR OFF) — настройка и CLI заблокированы; можно менять модули".to_string()
                };
            }
        });
    });

    ui.add_space(6.0);
    ui.separator();
    ui.add_space(4.0);

    let mut do_install: Option<(usize, HardwareModule)> = None;
    let mut do_remove: Option<usize> = None;

    // Двухколоночный интерфейс Cisco Physical: слева каталог модулей, справа шасси со слотами
    ui.horizontal_top(|ui| {
        // Левая колонка: Каталог модулей
        ui.vertical(|ui| {
            ui.set_width(220.0);
            ui.label(
                RichText::new(format!("Модули расширения ({})", compat.len()))
                    .strong()
                    .size(12.5),
            );
            ui.add_space(4.0);
            theme::recessed_frame().show(ui, |ui| {
                ui.set_min_width(198.0);
                egui::ScrollArea::vertical()
                    .id_salt(("mod_catalog_scroll", id))
                    .max_height(225.0)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        for &m in &compat {
                            let sel = st.selected_module == Some(m);
                            let lbl = format!("{}\n{}", m.code(), m.title_ru());
                            let resp = ui.add_sized(
                                Vec2::new(188.0, 34.0),
                                egui::Button::new(
                                    RichText::new(lbl)
                                        .size(10.8)
                                        .color(if sel { theme::accent_fg() } else { theme::text() }),
                                )
                                .fill(if sel { theme::accent() } else { theme::panel() }),
                            );
                            if resp.clicked() {
                                st.selected_module = Some(m);
                            }
                        }
                    });
            });

            if let Some(m) = st.selected_module {
                ui.add_space(6.0);
                theme::recessed_frame().show(ui, |ui| {
                    ui.set_width(198.0);
                    ui.label(RichText::new(m.code()).monospace().strong().color(theme::accent_ink()));
                    ui.label(RichText::new(m.description_ru()).small().color(theme::sec()));
                });
            }
        });

        ui.add_space(8.0);

        // Правая колонка: Визуальное шасси + кликабельные слоты расширения + кнопки
        ui.vertical(|ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("Шасси и слоты расширения").strong().size(12.5));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let hint = if d.powered_on {
                        "Для замены модулей выключите PWR"
                    } else {
                        "Питание выключено — кликните по слоту"
                    };
                    ui.label(
                        RichText::new(hint)
                            .small()
                            .color(if d.powered_on { theme::warn() } else { theme::ok() }),
                    );
                });
            });
            ui.add_space(4.0);

            // Визуальная лицевая панель шасси 1U (в стиле Cisco)
            egui::Frame::new()
                .fill(theme::deep())
                .corner_radius(egui::CornerRadius::same(10))
                .stroke(egui::Stroke::new(1.0_f32, theme::hair_strong()))
                .inner_margin(egui::Margin::symmetric(12, 10))
                .show(ui, |ui| {
                    // Верхняя линейка шасси: название + LED питания
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(format!("{} · CHASSIS", d.model()))
                                .monospace()
                                .size(10.5)
                                .color(theme::muted()),
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            let led_col = if d.powered_on { theme::ok() } else { theme::err() };
                            ui.label(
                                RichText::new(if d.powered_on { "POWER ON" } else { "POWER OFF" })
                                    .monospace()
                                    .size(10.0)
                                    .color(led_col),
                            );
                            let (lr, _) = ui.allocate_exact_size(Vec2::splat(8.0), egui::Sense::hover());
                            ui.painter().circle_filled(lr.center(), 3.2, led_col);
                        });
                    });
                    ui.add_space(8.0);

                    // Интерактивные отсеки (слоты) шасси
                    let slots_count = d.module_slots.len().max(1);
                    let bay_w = ((ui.available_width() - 8.0 * (slots_count.saturating_sub(1) as f32))
                        / slots_count as f32)
                        .clamp(120.0, 220.0);

                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing = Vec2::new(8.0, 8.0);
                        for (si, slot) in d.module_slots.iter().enumerate() {
                            let sel = st.selected_slot == si;
                            let (r, resp) = ui.allocate_exact_size(Vec2::new(bay_w, 76.0), egui::Sense::click());
                            let p = ui.painter();
                            let cr = egui::CornerRadius::same(8);

                            let (bg, border_col) = if slot.module.is_some() {
                                (
                                    if sel { theme::panel3() } else { theme::panel2() },
                                    if sel { theme::accent() } else { theme::hair_strong() },
                                )
                            } else {
                                (
                                    theme::canvas(),
                                    if sel || resp.hovered() { theme::accent() } else { theme::border() },
                                )
                            };
                            p.rect_filled(r, cr, bg);
                            p.rect_stroke(
                                r,
                                cr,
                                egui::Stroke::new(if sel { 1.6_f32 } else { 1.0_f32 }, border_col),
                                egui::StrokeKind::Inside,
                            );

                            // Метка слота сверху
                            p.text(
                                egui::Pos2::new(r.left() + 8.0, r.top() + 11.0),
                                egui::Align2::LEFT_CENTER,
                                &slot.label,
                                FontId::monospace(9.5),
                                theme::muted(),
                            );

                            if let Some(m) = slot.module {
                                // Установленный модуль: код + мини-гнезда портов
                                p.text(
                                    egui::Pos2::new(r.left() + 8.0, r.top() + 28.0),
                                    egui::Align2::LEFT_CENTER,
                                    m.code(),
                                    theme::font_medium(12.0),
                                    theme::text(),
                                );
                                // Рисуем мини-индикаторы портов на планке модуля
                                let n_ports = slot.port_names.len().min(4);
                                for k in 0..n_ports {
                                    let jx = r.left() + 16.0 + k as f32 * 20.0;
                                    let jy = r.bottom() - 20.0;
                                    let jr = egui::Rect::from_center_size(
                                        egui::Pos2::new(jx, jy),
                                        Vec2::new(13.0, 11.0),
                                    );
                                    let jcol = match m {
                                        HardwareModule::Sfp2G
                                        | HardwareModule::SfpPlus10G
                                        | HardwareModule::GostSkzi => theme::accent_ink(),
                                        HardwareModule::Wmp300n
                                        | HardwareModule::Wifi6Ap
                                        | HardwareModule::Lte4gWan => theme::ok(),
                                        HardwareModule::Hwic4Poe | HardwareModule::IdsSensor => theme::warn(),
                                        _ => theme::hair_strong(),
                                    };
                                    p.rect_filled(jr, egui::CornerRadius::same(2), theme::deep());
                                    p.rect_stroke(jr, egui::CornerRadius::same(2), egui::Stroke::new(1.0_f32, jcol), egui::StrokeKind::Inside);
                                }
                                let badge: Option<(&str, egui::Color32)> = match m {
                                    HardwareModule::Wmp300n => Some(("Wi-Fi", theme::ok())),
                                    HardwareModule::Wifi6Ap => Some(("Wi-Fi 6", theme::ok())),
                                    HardwareModule::Lte4gWan => Some(("4G/LTE", theme::ok())),
                                    HardwareModule::SfpPlus10G => Some(("10G", theme::accent_ink())),
                                    HardwareModule::GostSkzi => Some(("ГОСТ", theme::accent_ink())),
                                    HardwareModule::Hwic4Poe => Some(("PoE+", theme::warn())),
                                    HardwareModule::IdsSensor => Some(("IPS", theme::warn())),
                                    HardwareModule::MgmtOobGe => Some(("OOB", theme::sec())),
                                    HardwareModule::Vic2Fxs => Some(("FXS", theme::sec())),
                                    HardwareModule::Nm8Esw => Some(("+4", theme::muted())),
                                    _ => None,
                                };
                                if let Some((btxt, bcol)) = badge {
                                    p.text(
                                        egui::Pos2::new(r.right() - 8.0, r.bottom() - 20.0),
                                        egui::Align2::RIGHT_CENTER,
                                        btxt,
                                        FontId::monospace(9.5),
                                        bcol,
                                    );
                                } else if m == HardwareModule::CoverPlate {
                                    p.text(
                                        r.center() + Vec2::new(0.0, 12.0),
                                        egui::Align2::CENTER_CENTER,
                                        "заглушка",
                                        FontId::monospace(10.0),
                                        theme::muted(),
                                    );
                                }
                            } else {
                                p.text(
                                    r.center() + Vec2::new(0.0, 6.0),
                                    egui::Align2::CENTER_CENTER,
                                    "Пустой слот",
                                    FontId::proportional(11.5),
                                    theme::muted(),
                                );
                                p.text(
                                    r.center() + Vec2::new(0.0, 21.0),
                                    egui::Align2::CENTER_CENTER,
                                    "клик — выбрать / поставить",
                                    FontId::proportional(9.5),
                                    theme::border(),
                                );
                            }

                            let tip = match slot.module {
                                Some(m) => format!("{}: {} ({})", slot.label, m.code(), slot.port_names.join(", ")),
                                None => format!("{}: пуст — кликните для установки выбранного модуля", slot.label),
                            };
                            if resp.on_hover_text(tip).clicked() {
                                st.selected_slot = si;
                                if slot.module.is_none() {
                                    if let Some(m) = st.selected_module {
                                        do_install = Some((si, m));
                                    }
                                }
                            }
                        }
                    });
                });

            ui.add_space(6.0);
            // Явные кнопки установки и извлечения для выбранного слота
            ui.horizontal(|ui| {
                let slot_label = d
                    .module_slots
                    .get(st.selected_slot)
                    .map(|s| s.label.as_str())
                    .unwrap_or("Слот");
                let has_mod = d
                    .module_slots
                    .get(st.selected_slot)
                    .and_then(|s| s.module)
                    .is_some();

                if let Some(m) = st.selected_module {
                    if ui
                        .button(format!("Установить {} в {}", m.code(), slot_label))
                        .clicked()
                    {
                        do_install = Some((st.selected_slot, m));
                    }
                }
                if ui
                    .add_enabled(has_mod, egui::Button::new("Извлечь модуль"))
                    .clicked()
                {
                    do_remove = Some(st.selected_slot);
                }
            });

            if !st.module_msg.is_empty() {
                ui.add_space(4.0);
                ui.label(
                    RichText::new(&st.module_msg)
                        .small()
                        .color(if st.module_is_err { theme::err() } else { theme::ok() }),
                );
            }
        });
    });

    if let Some((si, m)) = do_install {
        let res = app
            .topo
            .device_mut(id)
            .map(|dev_mut| dev_mut.install_module(si, m))
            .unwrap_or_else(|| Err("Устройство не найдено".to_string()));
        match res {
            Ok(msg) => {
                app.dirty = true;
                app.log_line(format!("{}: {msg}", d.name));
                st.module_is_err = false;
                st.module_msg = msg;
            }
            Err(err) => {
                st.module_is_err = true;
                st.module_msg = err;
            }
        }
    }
    if let Some(si) = do_remove {
        match app.topo.remove_device_module(id, si) {
            Ok(msg) => {
                app.dirty = true;
                app.log_line(format!("{}: {msg}", d.name));
                st.module_is_err = false;
                st.module_msg = msg;
            }
            Err(err) => {
                st.module_is_err = true;
                st.module_msg = err;
            }
        }
    }

    // Актуальный список всех портов (встроенных + модульных)
    let Some(d) = app.topo.device(id) else { return };
    ui.add_space(10.0);
    ui.label(RichText::new(format!("Порты устройства ({})", d.ports.len())).strong());
    egui::Grid::new(("phys_ports", id))
        .num_columns(5)
        .striped(true)
        .show(ui, |ui| {
            ui.label("Порт");
            ui.label("Среда");
            ui.label("Состояние");
            ui.label("IP / VLAN");
            ui.label("Подключение");
            ui.end_row();
            for (i, p) in d.ports.iter().enumerate() {
                ui.label(RichText::new(&p.name).monospace().size(11.0));
                ui.label(match p.media {
                    PortMedia::Copper => "медь",
                    PortMedia::Fiber => "оптика",
                    PortMedia::Wireless => "Wi-Fi",
                });
                ui.label(if !d.powered_on {
                    RichText::new("pwr off").color(theme::err())
                } else if !p.enabled {
                    RichText::new("down").color(theme::err())
                } else {
                    RichText::new("up").color(theme::ok())
                });
                let vlan = match &p.mode {
                    PortMode::Routed => p
                        .ip
                        .map(|n| format!("{}/{}", n.addr, n.prefix))
                        .unwrap_or_else(|| "routed".to_string()),
                    PortMode::Access(v) => format!("VLAN {v}"),
                    PortMode::Trunk { native, allowed } => {
                        format!("trunk {native}/{}", if allowed.is_empty() { "all".to_string() } else { vlan_list_str(allowed) })
                    }
                };
                ui.label(RichText::new(vlan).monospace().size(11.0));
                let peer = app
                    .topo
                    .links
                    .iter()
                    .find(|l| l.touches(id) && (l.a.dev == id && l.a.port == i || l.b.dev == id && l.b.port == i))
                    .and_then(|l| {
                        let other = if l.a.dev == id { l.b } else { l.a };
                        app.topo.device(other.dev).map(|x| format!("{}:{}", x.name, x.ports[other.port].name))
                    })
                    .unwrap_or_else(|| "—".to_string());
                ui.label(RichText::new(peer).monospace().size(11.0));
                ui.end_row();
            }
        });
}

fn config_tab(app: &mut App, st: &mut DeviceUi, ui: &mut egui::Ui, id: DevId) {
    let Some(d) = app.topo.device(id).cloned() else { return };
    ui.add_space(6.0);
    egui::Grid::new(("cfg", id)).num_columns(2).spacing([10.0, 6.0]).show(ui, |ui| {
        ui.label("Имя устройства");
        let mut name = d.name.clone();
        if ui.add(TextEdit::singleline(&mut name).desired_width(220.0)).changed() {
            if let Some(x) = app.topo.device_mut(id) {
                x.name = name;
            }
            app.dirty = true;
        }
        ui.end_row();
        ui.label("Модель");
        ui.label(d.model());
        ui.end_row();
    });

    if d.kind.is_computer()
        || d.kind.is_phone()
        || d.kind.is_iot()
        || d.kind.is_iot_gateway()
        || d.kind.category() == Category::Wireless
    {
        ui.add_space(8.0);
        ui.label(RichText::new("IP-конфигурация").strong());
        egui::Grid::new(("ipcfg", id)).num_columns(2).spacing([10.0, 6.0]).show(ui, |ui| {
            ui.label("IP-адрес");
            ui.add(TextEdit::singleline(&mut st.ip_buf).desired_width(140.0));
            ui.end_row();
            ui.label("Маска");
            ui.add(TextEdit::singleline(&mut st.mask_buf).desired_width(140.0));
            ui.end_row();
            ui.label("Шлюз");
            ui.add(TextEdit::singleline(&mut st.gw_buf).desired_width(140.0));
            ui.end_row();
            ui.label("DNS");
            ui.add(TextEdit::singleline(&mut st.dns_buf).desired_width(140.0));
            ui.end_row();
        });
        ui.horizontal(|ui| {
            if ui.button("Применить").clicked() {
                match apply_static(app, id, st) {
                    Ok(m) => st.ip_msg = m,
                    Err(e) => st.ip_msg = e,
                }
            }
            if ui.button("Получить по DHCP").clicked() {
                match engine::dhcp_assign(&mut app.topo, id) {
                    Ok(m) => {
                        st.ip_msg = m;
                        app.dirty = true;
                        app.log_line("DHCP: адрес получен".to_string());
                        refresh_ip_fields(app, st, id);
                    }
                    Err(e) => st.ip_msg = format!("DHCP: {e}"),
                }
            }
        });
        if !st.ip_msg.is_empty() {
            ui.label(RichText::new(&st.ip_msg).size(12.0).color(theme::muted()));
        }
    }

    if d.kind.is_router() || d.kind.is_switch() {
        quick_network_config(app, st, ui, id, &d);
    }
}

fn refresh_ip_fields(app: &App, st: &mut DeviceUi, id: DevId) {
    if let Some(d) = app.topo.device(id) {
        if let Some(n) = d.ports.first().and_then(|p| p.ip) {
            st.ip_buf = n.addr.to_string();
            st.mask_buf = prefix_to_mask(n.prefix);
        }
        st.gw_buf = d.gateway.map(|x| x.to_string()).unwrap_or_default();
        st.dns_buf = d.dns.map(|x| x.to_string()).unwrap_or_default();
    }
}

fn apply_static(app: &mut App, id: DevId, st: &DeviceUi) -> Result<String, String> {
    let ip = crate::model::parse_ip(&st.ip_buf).ok_or("Неверный IP-адрес")?;
    let prefix = mask_to_prefix(&st.mask_buf).ok_or("Неверная маска")?;
    let gw = if st.gw_buf.trim().is_empty() {
        None
    } else {
        Some(crate::model::parse_ip(&st.gw_buf).ok_or("Неверный шлюз")?)
    };
    let dns = if st.dns_buf.trim().is_empty() {
        None
    } else {
        Some(crate::model::parse_ip(&st.dns_buf).ok_or("Неверный DNS")?)
    };
    if let Some(d) = app.topo.device_mut(id) {
        if let Some(p) = d.ports.first_mut() {
            p.ip = Some(Ipv4Net::new(ip, prefix));
        }
        d.gateway = gw;
        d.dns = dns;
    }
    app.dirty = true;
    Ok(format!("Применено: {ip}/{prefix}"))
}

fn desktop(app: &mut App, st: &mut DeviceUi, ui: &mut egui::Ui, id: DevId) {
    let Some(d) = app.topo.device(id).cloned() else { return };
    match st.desk {
        DesktopApp::Menu => {
            ui.add_space(6.0);
            ui.label(RichText::new("Рабочий стол").strong().size(16.0));
            ui.add_space(6.0);
            let trap_cnt = d.snmp_manager.traps.len();
            let snmp_mgr_label: &str = if trap_cnt > 0 {
                "SNMP Manager ●"
            } else {
                "SNMP Manager"
            };
            let apps: Vec<(&str, &str, DesktopApp)> = if d.kind.is_server() {
                vec![
                    (">_", "Командная строка", DesktopApp::Cli),
                    ("www", "Браузер", DesktopApp::Browser),
                    ("MIB", "MIB Browser", DesktopApp::MibBrowser),
                    ("TRAP", snmp_mgr_label, DesktopApp::SnmpManager),
                    ("IoT", "IoT Монитор", DesktopApp::IotMonitor),
                ]
            } else {
                vec![
                    (">_", "Командная строка", DesktopApp::Cli),
                    ("www", "Браузер", DesktopApp::Browser),
                    ("Wi-Fi", "Wi-Fi", DesktopApp::Wifi),
                    ("IP", "IP-конфигурация", DesktopApp::IpConfig),
                    ("@", "Почта", DesktopApp::Email),
                    ("FTP", "TFTP", DesktopApp::Tftp),
                    ("MIB", "MIB Browser", DesktopApp::MibBrowser),
                    ("TRAP", snmp_mgr_label, DesktopApp::SnmpManager),
                    ("IoT", "IoT Монитор", DesktopApp::IotMonitor),
                ]
            };
            egui::Grid::new(("desk_apps", id)).num_columns(3).spacing([18.0, 14.0]).show(ui, |ui| {
                for (i, (icon, name, app_kind)) in apps.iter().enumerate() {
                    ui.vertical(|ui| {
                        let b = ui.add_sized(
                            Vec2::new(120.0, 74.0),
                            egui::Button::new(
                                RichText::new(*icon)
                                    .monospace()
                                    .size(20.0)
                                    .color(theme::muted()),
                            ),
                        );
                        if b.clicked() {
                            match *app_kind {
                                DesktopApp::Cli => {
                                    app.cli_window = Some(id);
                                }
                                DesktopApp::Wifi => {
                                    st.tab = tabs_for(&d)
                                        .iter()
                                        .position(|t| *t == "Wi-Fi")
                                        .unwrap_or(0);
                                    st.desk = DesktopApp::Menu;
                                }
                                _ => st.desk = *app_kind,
                            }
                        }
                        ui.label(RichText::new(*name).size(12.0));
                    });
                    if (i + 1) % 3 == 0 {
                        ui.end_row();
                    }
                }
            });
        }
        DesktopApp::Browser => browser(app, st, ui, id),
        DesktopApp::IpConfig => {
            ui.horizontal(|ui| {
                if ui.button("← Назад").clicked() {
                    st.desk = DesktopApp::Menu;
                }
                ui.label(RichText::new("IP Configuration").strong());
            });
            ui.separator();
            egui::Grid::new(("ipcfg2", id)).num_columns(2).spacing([10.0, 6.0]).show(ui, |ui| {
                ui.label("IP-адрес");
                ui.add(TextEdit::singleline(&mut st.ip_buf).desired_width(150.0));
                ui.end_row();
                ui.label("Маска");
                ui.add(TextEdit::singleline(&mut st.mask_buf).desired_width(150.0));
                ui.end_row();
                ui.label("Шлюз");
                ui.add(TextEdit::singleline(&mut st.gw_buf).desired_width(150.0));
                ui.end_row();
                ui.label("DNS");
                ui.add(TextEdit::singleline(&mut st.dns_buf).desired_width(150.0));
                ui.end_row();
            });
            ui.horizontal(|ui| {
                if ui.button("Применить").clicked() {
                    st.ip_msg = apply_static(app, id, st).unwrap_or_else(|e| e);
                }
                if ui.button("DHCP").clicked() {
                    match engine::dhcp_assign(&mut app.topo, id) {
                        Ok(m) => {
                            st.ip_msg = m;
                            app.dirty = true;
                            refresh_ip_fields(app, st, id);
                        }
                        Err(e) => st.ip_msg = format!("DHCP: {e}"),
                    }
                }
            });
            if !st.ip_msg.is_empty() {
                ui.label(st.ip_msg.clone());
            }
        }
        DesktopApp::Email => email_app(app, st, ui, id),
        DesktopApp::Tftp => tftp_app(app, st, ui, id),
        DesktopApp::MibBrowser => mib_browser_app(app, st, ui, id),
        DesktopApp::SnmpManager => snmp_manager_desktop_app(app, st, ui, id),
        DesktopApp::IotMonitor => iot_monitor_app(app, st, ui, id),
        DesktopApp::Cli => {
            app.cli_window = Some(id);
            st.desk = DesktopApp::Menu;
        }
        DesktopApp::Wifi => {
            st.tab = tabs_for(&d)
                .iter()
                .position(|t| *t == "Wi-Fi")
                .unwrap_or(0);
            st.desk = DesktopApp::Menu;
        }
    }
}

fn browser(app: &mut App, st: &mut DeviceUi, ui: &mut egui::Ui, id: DevId) {
    ui.horizontal(|ui| {
        if ui.button("←").clicked() {
            st.desk = DesktopApp::Menu;
            st.browser_err = None;
            return;
        }
        ui.label("URL:");
        ui.add(TextEdit::singleline(&mut st.browser_url).desired_width(300.0).hint_text("http://server/"));
        if ui.button("Перейти").clicked() {
            let url = if st.browser_url.trim().is_empty() {
                "http://server/".to_string()
            } else {
                st.browser_url.trim().to_string()
            };
            let is_https = url.starts_with("https://");
            let http_port = if is_https { 443 } else { 80 };
            let http_res = engine::http_get(&app.topo, id, &url);
            let dst_srv = app
                .topo
                .devices
                .values()
                .find(|d| engine::is_service_server(d) && d.server.http.enabled)
                .map(|d| d.id)
                .unwrap_or(id);
            crate::security::record_flow(
                &mut app.topo,
                id,
                dst_srv,
                if is_https { "HTTPS" } else { "HTTP" },
                Some(http_port),
                if http_res.is_ok() {
                    if is_https { "Encrypt" } else { "Permit" }
                } else {
                    "Deny"
                },
                &[id, dst_srv],
                512,
            );
            match http_res {
                Ok(page) => {
                    st.browser_title = page.title;
                    st.browser_body = page.body;
                    st.browser_iot = page.iot;
                    st.browser_err = None;
                }
                Err(e) => {
                    st.browser_err = Some(e);
                    st.browser_title.clear();
                    st.browser_body.clear();
                    st.browser_iot = false;
                }
            }
        }
        if ui.button("IoT-страница").clicked() {
            if let Some(ip) = app.topo.device(id).and_then(engine::server_ip) {
                let _ = ip;
            }
            st.browser_url = "http://server/iot".to_string();
        }
    });
    ui.separator();
    if let Some(e) = &st.browser_err {
        ui.label(RichText::new(e).color(theme::err()));
        return;
    }
    if st.browser_body.is_empty() {
        ui.label(
            RichText::new("Введите адрес сервера и нажмите «Перейти».\n\
            Имя должно разрешаться через DNS (или используйте IP).")
                .color(theme::muted()),
        );
        return;
    }
    ui.label(RichText::new(&st.browser_title).strong().size(15.0));
    ui.add_space(4.0);
    for line in st.browser_body.lines() {
        ui.label(RichText::new(line).monospace().size(12.0));
    }
    if st.browser_iot {
        ui.add_space(8.0);
        ui.label(RichText::new("Управление устройствами").strong());
        let server = app
            .topo
            .devices
            .values()
            .find(|d| engine::is_service_server(d) && d.server.iot.enabled)
            .map(|d| d.id);
        if let Some(srv) = server {
            let devices = engine::iot_devices_of(&app.topo, srv);
            for dev_id in devices {
                if let Some(d) = app.topo.device(dev_id).cloned() {
                    ui.horizontal(|ui| {
                        ui.label(format!("{} — {}", d.name, d.iot.state));
                        if ui.button("Переключить").clicked() {
                            match engine::iot_toggle_by(&mut app.topo, dev_id, Some(id)) {
                                Ok(m) => app.log_line(m),
                                Err(e) => app.log_line(format!("IoT: {e}")),
                            }
                        }
                    });
                }
            }
        }
    }
}

fn email_app(app: &mut App, st: &mut DeviceUi, ui: &mut egui::Ui, id: DevId) {
    ui.horizontal(|ui| {
        if ui.button("← Назад").clicked() {
            st.desk = DesktopApp::Menu;
        }
        ui.label(RichText::new("Email").strong());
    });
    ui.separator();
    let domain = app
        .topo
        .devices
        .values()
        .find(|d| d.server.email.enabled)
        .map(|d| d.server.email.domain.clone())
        .unwrap_or_else(|| "nts.local".to_string());
    ui.label(format!("Учётная запись: {}@{}", app.topo.device(id).map(|d| d.name.clone()).unwrap_or_default(), domain));
    egui::Grid::new(("mail", id)).num_columns(2).spacing([10.0, 6.0]).show(ui, |ui| {
        ui.label("Кому");
        ui.add(TextEdit::singleline(&mut st.email_to).desired_width(280.0).hint_text("user@nts.local"));
        ui.end_row();
        ui.label("Тема");
        ui.add(TextEdit::singleline(&mut st.email_subject).desired_width(280.0));
        ui.end_row();
        ui.label("Текст");
        ui.add(TextEdit::multiline(&mut st.email_body).desired_width(280.0).desired_rows(3));
        ui.end_row();
    });
    if ui.button("Отправить").clicked() {
        st.email_msg = match engine::send_email(
            &mut app.topo,
            id,
            &st.email_to,
            &st.email_subject,
            &st.email_body,
        ) {
            Ok(m) => m,
            Err(e) => e,
        };
    }
    if !st.email_msg.is_empty() {
        ui.label(st.email_msg.clone());
    }
    ui.add_space(8.0);
    ui.label(RichText::new("Входящие").strong());
    for m in engine::device_mail(&app.topo, id) {
        ui.label(
            RichText::new(format!("• {} — {} (от {})", m.subject, m.to, m.from))
                .size(12.0),
        );
        if !m.body.is_empty() {
            ui.label(RichText::new(&m.body).size(11.0).color(theme::muted()));
        }
    }
}

fn tftp_app(app: &mut App, st: &mut DeviceUi, ui: &mut egui::Ui, id: DevId) {
    ui.horizontal(|ui| {
        if ui.button("← Назад").clicked() {
            st.desk = DesktopApp::Menu;
        }
        ui.label(RichText::new("TFTP-клиент").strong());
    });
    ui.separator();
    let servers: Vec<(DevId, String)> = app
        .topo
        .devices
        .values()
        .filter(|d| d.server.tftp.enabled)
        .map(|d| (d.id, d.name.clone()))
        .collect();
    if servers.is_empty() {
        ui.label("Нет серверов с включённым TFTP.");
        return;
    }
    for (sid, name) in &servers {
        ui.label(RichText::new(name).strong());
        let files = app
            .topo
            .device(*sid)
            .map(|d| d.server.tftp.files.clone())
            .unwrap_or_default();
        for (fname, body) in files {
            ui.horizontal(|ui| {
                ui.label(RichText::new(&fname).monospace());
                if ui.button("Скачать").clicked() {
                    st.tftp_name = fname.clone();
                    st.tftp_body = body.clone();
                }
            });
        }
    }
    ui.separator();
    ui.label("Файл для отправки:");
    ui.horizontal(|ui| {
        ui.add(TextEdit::singleline(&mut st.tftp_name).desired_width(180.0).hint_text("config.txt"));
        if ui.button("Загрузить на сервер").clicked() {
            if let Some((sid, _)) = servers.first() {
                if let Some(s) = app.topo.device_mut(*sid) {
                    s.server
                        .tftp
                        .files
                        .push((st.tftp_name.clone(), st.tftp_body.clone()));
                }
                app.dirty = true;
            }
        }
    });
    ui.add(TextEdit::multiline(&mut st.tftp_body).desired_width(f32::INFINITY).desired_rows(5));
}

fn nat_tab(app: &mut App, _st: &mut DeviceUi, ui: &mut egui::Ui, id: DevId) {
    let Some(dev) = app.topo.device(id).cloned() else {
        return;
    };
    if !(dev.kind.is_router() || dev.kind.is_wireless_router()) {
        ui.label("NAT настраивается на маршрутизаторе.");
        return;
    }
    let mut cfg = dev.nat.clone();
    ui.label(RichText::new("NAT (PAT)").size(17.0).strong());
    ui.label(
        RichText::new("Внутренние адреса заменяются на внешний IP исходящего интерфейса с портом трансляции. Ответ возвращается по таблице сессий, входящие пакеты без сессии отбрасываются.")
            .small()
            .color(theme::muted()),
    );
    ui.separator();
    ui.checkbox(&mut cfg.enabled, "NAT включён (PAT с перегрузкой по портам)");

    let mut ifaces: Vec<String> = dev.ports.iter().map(|p| p.name.clone()).collect();
    for v in dev.vlans.keys() {
        ifaces.push(format!("vlan{v}"));
    }
    ui.label(RichText::new("Внутренний интерфейс (inside):").small().strong());
    egui::ScrollArea::vertical()
        .id_salt(("nat_inside_list", id))
        .max_height(90.0)
        .show(ui, |ui| {
            for name in &ifaces {
                if ui.selectable_label(cfg.inside == *name, name).clicked() {
                    cfg.inside = name.clone();
                }
            }
        });
    ui.label(RichText::new("Внешний интерфейс (outside):").small().strong());
    egui::ScrollArea::vertical()
        .id_salt(("nat_outside_list", id))
        .max_height(90.0)
        .show(ui, |ui| {
            for name in &ifaces {
                if ui.selectable_label(cfg.outside == *name, name).clicked() {
                    cfg.outside = name.clone();
                }
            }
        });

    ui.separator();
    let inside_ip = if cfg.inside.is_empty() {
        "—".to_string()
    } else {
        dev.iface_ip(&cfg.inside).map(|n| n.to_string()).unwrap_or_else(|| "IP не назначен".to_string())
    };
    let outside_ip = if cfg.outside.is_empty() {
        "—".to_string()
    } else {
        dev.iface_ip(&cfg.outside).map(|n| n.addr.to_string()).unwrap_or_else(|| "IP не назначен".to_string())
    };
    ui.label(format!("Inside: {} ({inside_ip})", if cfg.inside.is_empty() { "не выбран" } else { &cfg.inside }));
    ui.label(format!("Outside: {} ({outside_ip})", if cfg.outside.is_empty() { "не выбран" } else { &cfg.outside }));
    ui.label(
        RichText::new("Проверка: ping с клиента LAN на сервер снаружи — в PDU появится строка NAT PAT с портом; ping снаружи на LAN-адрес будет отброшен.")
            .small()
            .color(theme::muted()),
    );

    if let Some(d) = app.topo.device_mut(id) {
        d.nat = cfg;
    }
}

fn services(app: &mut App, st: &mut DeviceUi, ui: &mut egui::Ui, id: DevId) {
    let tabs = ["DHCP", "DNS", "HTTP", "TFTP", "Email", "FTP", "NTP", "AAA", "SNMP", "IoT"];
    ui.horizontal_wrapped(|ui| {
        for (i, t) in tabs.iter().enumerate() {
            if ui.selectable_label(st.services_tab == i, *t).clicked() {
                st.services_tab = i;
            }
        }
    });
    ui.separator();
    match st.services_tab {
        0 => dhcp_service(app, st, ui, id),
        1 => dns_service(app, st, ui, id),
        2 => http_service(app, st, ui, id),
        3 => tftp_service(app, st, ui, id),
        4 => email_service(app, ui, id),
        5 => ftp_service(app, st, ui, id),
        6 => ntp_service(app, ui, id),
        7 => aaa_service(app, st, ui, id),
        8 => snmp_manager_panel(app, st, ui, id),
        _ => iot_service(app, st, ui, id),
    }
}

fn dhcp_service(app: &mut App, st: &mut DeviceUi, ui: &mut egui::Ui, id: DevId) {
    let Some(d) = app.topo.device(id).cloned() else { return };
    let mut en = d.server.dhcp.enabled;
    if ui.checkbox(&mut en, "Включить DHCP-сервис").changed() {
        if let Some(x) = app.topo.device_mut(id) {
            x.server.dhcp.enabled = en;
        }
        app.dirty = true;
    }
    ui.add_space(4.0);
    ui.label(RichText::new("Пул адресов").strong());
    egui::Grid::new(("dhcp", id)).num_columns(2).spacing([10.0, 5.0]).show(ui, |ui| {
        ui.label("Сеть (CIDR)");
        ui.add(TextEdit::singleline(&mut st.dhcp_net).desired_width(180.0).hint_text("192.168.1.0/24"));
        ui.end_row();
        ui.label("Маска");
        ui.add(TextEdit::singleline(&mut st.dhcp_mask).desired_width(180.0));
        ui.end_row();
        ui.label("Первый адрес");
        ui.add(TextEdit::singleline(&mut st.dhcp_start).desired_width(180.0));
        ui.end_row();
        ui.label("Размер пула");
        ui.add(TextEdit::singleline(&mut st.dhcp_size).desired_width(180.0));
        ui.end_row();
        ui.label("Шлюз");
        ui.add(TextEdit::singleline(&mut st.dhcp_gw).desired_width(180.0));
        ui.end_row();
        ui.label("DNS");
        ui.add(TextEdit::singleline(&mut st.dhcp_dns).desired_width(180.0));
        ui.end_row();
    });
    if ui.button("Применить пул").clicked() {
        if let Some(x) = app.topo.device_mut(id) {
            if let Some(net) = parse_cidr(&st.dhcp_net) {
                x.server.dhcp.network = net;
            }
            if let Some(p) = mask_to_prefix(&st.dhcp_mask) {
                x.server.dhcp.network.prefix = p;
            }
            if let Some(ip) = crate::model::parse_ip(&st.dhcp_start) {
                x.server.dhcp.start = ip;
            }
            if let Ok(sz) = st.dhcp_size.trim().parse::<u16>() {
                x.server.dhcp.size = sz.max(1);
            }
            x.server.dhcp.gateway = crate::model::parse_ip(&st.dhcp_gw);
            x.server.dhcp.dns = crate::model::parse_ip(&st.dhcp_dns);
        }
        app.dirty = true;
    }
    ui.add_space(8.0);
    ui.label(RichText::new("Аренды").strong());
    if d.server.dhcp.leases.is_empty() {
        ui.label("Аренд пока нет.");
    }
    for (mac, ip) in &d.server.dhcp.leases {
        ui.label(RichText::new(format!("{mac} → {ip}")).monospace().size(11.0));
    }
}

fn parse_cidr(s: &str) -> Option<Ipv4Net> {
    let (ip, p) = s.split_once('/')?;
    let addr = crate::model::parse_ip(ip)?;
    let prefix: u8 = p.parse().ok()?;
    Some(Ipv4Net::new(addr, prefix))
}

fn dns_service(app: &mut App, st: &mut DeviceUi, ui: &mut egui::Ui, id: DevId) {
    let Some(d) = app.topo.device(id).cloned() else { return };
    let mut en = d.server.dns.enabled;
    if ui.checkbox(&mut en, "Включить DNS-сервис").changed() {
        if let Some(x) = app.topo.device_mut(id) {
            x.server.dns.enabled = en;
        }
        app.dirty = true;
    }
    ui.add_space(4.0);
    ui.label(
        RichText::new("DNS-запись имени IoT-сервера обязательна для регистрации вещей.")
            .size(12.0)
            .color(theme::muted()),
    );
    egui::Grid::new(("dns", id)).num_columns(3).spacing([8.0, 5.0]).show(ui, |ui| {
        ui.label("Имя");
        ui.add(TextEdit::singleline(&mut st.dns_name).desired_width(180.0));
        ui.label("IP");
        ui.end_row();
        ui.add(TextEdit::singleline(&mut st.dns_ip).desired_width(180.0));
        if ui.button("Добавить").clicked() {
            if let Some(ip) = crate::model::parse_ip(&st.dns_ip) {
                if let Some(x) = app.topo.device_mut(id) {
                    x.server.dns.records.push((st.dns_name.clone(), ip));
                    x.server.dns.enabled = true;
                }
                app.dirty = true;
            }
        }
        ui.end_row();
    });
    ui.add_space(6.0);
    for (name, ip) in d.server.dns.records.clone() {
        ui.horizontal(|ui| {
            ui.label(RichText::new(format!("{name} → {ip}")).monospace().size(11.0));
            if ui.small_button("×").clicked() {
                if let Some(x) = app.topo.device_mut(id) {
                    x.server.dns.records.retain(|(n, _)| n != &name);
                }
                app.dirty = true;
            }
        });
    }
    if ui.button("Добавить запись для этого сервера").clicked() {
        let name = d.name.clone();
        if let Some(ip) = engine::server_ip(&d) {
            if let Some(x) = app.topo.device_mut(id) {
                if !x.server.dns.records.iter().any(|(n, _)| n.eq_ignore_ascii_case(&name)) {
                    x.server.dns.records.push((name, ip));
                }
                x.server.dns.enabled = true;
            }
            app.dirty = true;
        }
    }
}

fn http_service(app: &mut App, st: &mut DeviceUi, ui: &mut egui::Ui, id: DevId) {
    let Some(d) = app.topo.device(id).cloned() else { return };
    let mut en = d.server.http.enabled;
    if ui.checkbox(&mut en, "Включить HTTP").changed() {
        if let Some(x) = app.topo.device_mut(id) {
            x.server.http.enabled = en;
        }
        app.dirty = true;
    }
    let mut https = d.server.http.https;
    if ui.checkbox(&mut https, "HTTPS").changed() {
        if let Some(x) = app.topo.device_mut(id) {
            x.server.http.https = https;
        }
        app.dirty = true;
    }
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        ui.label("Путь:");
        ui.add(TextEdit::singleline(&mut st.http_path).desired_width(160.0));
        if ui.button("Сохранить страницу").clicked() {
            if let Some(x) = app.topo.device_mut(id) {
                if let Some(p) = x
                    .server
                    .http
                    .pages
                    .iter_mut()
                    .find(|p| p.path == st.http_path)
                {
                    p.body = st.http_body.clone();
                } else {
                    x.server.http.pages.push(WebPage {
                        path: st.http_path.clone(),
                        title: st.http_path.clone(),
                        body: st.http_body.clone(),
                    });
                }
                x.server.http.enabled = true;
            }
            app.dirty = true;
        }
    });
    ui.add(
        TextEdit::multiline(&mut st.http_body)
            .desired_width(f32::INFINITY)
            .desired_rows(10)
            .code_editor(),
    );
    ui.label(
        RichText::new("Страница доступна в браузере: http://<имя сервера>/<путь>")
            .size(12.0)
            .color(theme::muted()),
    );
}

fn tftp_service(app: &mut App, st: &mut DeviceUi, ui: &mut egui::Ui, id: DevId) {
    let Some(d) = app.topo.device(id).cloned() else { return };
    let mut en = d.server.tftp.enabled;
    if ui.checkbox(&mut en, "Включить TFTP").changed() {
        if let Some(x) = app.topo.device_mut(id) {
            x.server.tftp.enabled = en;
        }
        app.dirty = true;
    }
    ui.horizontal(|ui| {
        ui.add(TextEdit::singleline(&mut st.tftp_name).desired_width(160.0).hint_text("имя файла"));
        if ui.button("Добавить файл").clicked() {
            if let Some(x) = app.topo.device_mut(id) {
                x.server
                    .tftp
                    .files
                    .push((st.tftp_name.clone(), st.tftp_body.clone()));
                x.server.tftp.enabled = true;
            }
            app.dirty = true;
        }
    });
    ui.add(TextEdit::multiline(&mut st.tftp_body).desired_width(f32::INFINITY).desired_rows(4));
    for (name, _) in d.server.tftp.files.clone() {
        ui.horizontal(|ui| {
            ui.label(RichText::new(&name).monospace().size(11.0));
            if ui.small_button("×").clicked() {
                if let Some(x) = app.topo.device_mut(id) {
                    x.server.tftp.files.retain(|(n, _)| n != &name);
                }
                app.dirty = true;
            }
        });
    }
}

fn email_service(app: &mut App, ui: &mut egui::Ui, id: DevId) {
    let Some(d) = app.topo.device(id).cloned() else { return };
    let mut en = d.server.email.enabled;
    if ui.checkbox(&mut en, "Включить Email").changed() {
        if let Some(x) = app.topo.device_mut(id) {
            x.server.email.enabled = en;
        }
        app.dirty = true;
    }
    ui.label(format!("Домен: {}", d.server.email.domain));
    ui.label(RichText::new("Пользователи").strong());
    for u in &d.server.email.users {
        ui.label(RichText::new(u).monospace().size(11.0));
    }
    ui.label(RichText::new("Письма").strong());
    if d.server.email.messages.is_empty() {
        ui.label("Писем нет.");
    }
    for m in &d.server.email.messages {
        ui.label(
            RichText::new(format!("#{} {} → {}: {}", m.id, m.from, m.to, m.subject))
                .size(11.0),
        );
    }
}

fn ftp_service(app: &mut App, st: &mut DeviceUi, ui: &mut egui::Ui, id: DevId) {
    let Some(d) = app.topo.device(id).cloned() else { return };
    let mut en = d.server.ftp.enabled;
    if ui.checkbox(&mut en, "Включить FTP").changed() {
        if let Some(x) = app.topo.device_mut(id) {
            x.server.ftp.enabled = en;
        }
        app.dirty = true;
    }
    ui.label(format!("Логин: {} / {}", d.server.ftp.username, d.server.ftp.password));
    ui.horizontal(|ui| {
        ui.add(TextEdit::singleline(&mut st.ftp_name).desired_width(160.0).hint_text("файл"));
        if ui.button("Добавить файл").clicked() {
            if let Some(x) = app.topo.device_mut(id) {
                x.server
                    .ftp
                    .files
                    .push((st.ftp_name.clone(), st.ftp_body.clone()));
                x.server.ftp.enabled = true;
            }
            app.dirty = true;
        }
    });
    for (name, _) in d.server.ftp.files.clone() {
        ui.label(RichText::new(&name).monospace().size(11.0));
    }
}

fn ntp_service(app: &mut App, ui: &mut egui::Ui, id: DevId) {
    let Some(d) = app.topo.device(id).cloned() else { return };
    let mut en = d.server.ntp.enabled;
    if ui.checkbox(&mut en, "Включить NTP").changed() {
        if let Some(x) = app.topo.device_mut(id) {
            x.server.ntp.enabled = en;
        }
        app.dirty = true;
    }
    if ui.button("Синхронизировать время у клиентов").clicked() {
        app.log_line("NTP: время синхронизировано".to_string());
    }
}

fn aaa_service(app: &mut App, st: &mut DeviceUi, ui: &mut egui::Ui, id: DevId) {
    let Some(d) = app.topo.device(id).cloned() else { return };
    let mut en = d.server.aaa.enabled;
    if ui.checkbox(&mut en, "Включить AAA").changed() {
        if let Some(x) = app.topo.device_mut(id) {
            x.server.aaa.enabled = en;
        }
        app.dirty = true;
    }
    ui.horizontal(|ui| {
        ui.add(TextEdit::singleline(&mut st.aaa_user).desired_width(120.0).hint_text("логин"));
        ui.add(TextEdit::singleline(&mut st.aaa_pass).desired_width(120.0).hint_text("пароль"));
        if ui.button("Добавить").clicked() {
            if let Some(x) = app.topo.device_mut(id) {
                x.server
                    .aaa
                    .users
                    .push((st.aaa_user.clone(), st.aaa_pass.clone()));
                x.server.aaa.enabled = true;
            }
            app.dirty = true;
        }
    });
    for (u, _) in &d.server.aaa.users {
        ui.label(RichText::new(u).monospace().size(11.0));
    }
}

fn iot_service(app: &mut App, st: &mut DeviceUi, ui: &mut egui::Ui, id: DevId) {
    let Some(d) = app.topo.device(id).cloned() else { return };
    let mut en = d.server.iot.enabled;
    if ui.checkbox(&mut en, "Включить IoT-сервис").changed() {
        if let Some(x) = app.topo.device_mut(id) {
            x.server.iot.enabled = en;
        }
        app.dirty = true;
    }
    let mut api = d.server.iot.remote_api;
    if ui
        .checkbox(&mut api, "Remote Control API")
        .on_hover_text("В CPT 9.0.0 Remote Control API ограничен")
        .changed()
    {
        if let Some(x) = app.topo.device_mut(id) {
            x.server.iot.remote_api = api;
        }
        app.dirty = true;
    }
    ui.label(
        RichText::new("В CPT 9.0.0 Remote Control API ограничен: управление доступно только для поддерживаемых Thing-типов.")
            .size(11.0)
            .color(theme::muted()),
    );
    ui.add_space(6.0);
    ui.label(
        RichText::new("Для регистрации добавьте DNS-запись имени сервера и включите DNS.")
            .size(12.0)
            .color(theme::accent()),
    );
    let name = d.name.clone();
    if let Some(ip) = engine::server_ip(&d) {
        let has = app
            .topo
            .devices
            .values()
            .any(|s| s.server.dns.enabled && s.server.dns.records.iter().any(|(n, i)| n.eq_ignore_ascii_case(&name) && *i == ip));
        if has {
            ui.label(RichText::new(format!("DNS: {name} → {ip} — запись есть")).color(theme::ok()));
        } else {
            ui.horizontal(|ui| {
                ui.label(RichText::new(format!("DNS: нет записи {name} → {ip}")).color(theme::err()));
                if ui.button("Добавить на DNS-сервере").clicked() {
                    let dns_srv = app
                        .topo
                        .devices
                        .values()
                        .find(|s| engine::is_service_server(s) && s.server.dns.enabled && s.id != id)
                        .map(|s| s.id);
                    if let Some(dns_id) = dns_srv {
                        if let Some(x) = app.topo.device_mut(dns_id) {
                            x.server.dns.records.push((name.clone(), ip));
                        }
                        app.dirty = true;
                    }
                }
            });
        }
    }
    ui.add_space(8.0);
    ui.label(RichText::new("Thing Editor").strong());
    ui.label(
        RichText::new("Добавление вещей: палитра IoT → подключите к сети → зарегистрируйте здесь.")
            .size(11.0)
            .color(theme::muted()),
    );
    let unregistered: Vec<DevId> = app
        .topo
        .devices
        .values()
        .filter(|x| x.kind.is_iot() && x.iot.server != Some(id))
        .map(|x| x.id)
        .collect();
    for dev_id in unregistered {
        if let Some(x) = app.topo.device(dev_id).cloned() {
            ui.horizontal(|ui| {
                ui.label(format!("{} ({})", x.name, x.kind.model()));
                if ui.button("Зарегистрировать").clicked() {
                    match engine::iot_register(&mut app.topo, dev_id, id) {
                        Ok(()) => {
                            app.log_line(format!("{} зарегистрирован", x.name));
                            app.dirty = true;
                        }
                        Err(e) => st.iot_msg = e,
                    }
                }
            });
        }
    }
    if !st.iot_msg.is_empty() {
        ui.label(RichText::new(&st.iot_msg).color(theme::err()));
    }
    ui.add_space(6.0);
    ui.label(RichText::new("Зарегистрированные устройства").strong());
    for dev_id in engine::iot_devices_of(&app.topo, id) {
        if let Some(x) = app.topo.device(dev_id).cloned() {
            ui.horizontal(|ui| {
                ui.label(format!("{} — {}", x.name, x.iot.state));
                if ui.button("Вкл/выкл").clicked() {
                    match engine::iot_toggle(&mut app.topo, dev_id) {
                        Ok(m) => app.log_line(m),
                        Err(e) => app.log_line(format!("IoT: {e}")),
                    }
                }
                if ui.button("Свойства").clicked() {
                    st.iot_server = Some(dev_id);
                }
            });
        }
    }
    if let Some(sel) = st.iot_server {
        if let Some(x) = app.topo.device(sel).cloned() {
            ui.add_space(6.0);
            ui.label(RichText::new(format!("Свойства: {}", x.name)).strong());
            ui.horizontal(|ui| {
                ui.label("Thing:");
                let mut t = x.iot.thing.clone();
                if ui.add(TextEdit::singleline(&mut t).desired_width(200.0)).changed() {
                    if let Some(y) = app.topo.device_mut(sel) {
                        y.iot.thing = t;
                    }
                    app.dirty = true;
                }
            });
            let mut rc = x.iot.remote_control;
            if ui.checkbox(&mut rc, "Remote Control").changed() {
                if let Some(y) = app.topo.device_mut(sel) {
                    y.iot.remote_control = rc;
                }
                app.dirty = true;
            }
        }
    }
}

fn iot_gateway_tab(app: &mut App, st: &mut DeviceUi, ui: &mut egui::Ui, id: DevId) {
    let Some(d) = app.topo.device(id).cloned() else { return };
    ui.add_space(4.0);
    ui.label(
        RichText::new("Home Gateway: точка регистрации IoT-устройств")
            .strong()
            .size(15.0),
    );
    ui.label(
        RichText::new("Схема: устройство → шлюз/сервер → клиент управления (браузер).")
            .size(12.0)
            .color(theme::muted()),
    );
    let name = d.name.clone();
    let mut en = d.server.iot.enabled;
    if ui.checkbox(&mut en, "Принимать регистрацию").changed() {
        if let Some(x) = app.topo.device_mut(id) {
            x.server.iot.enabled = en;
        }
        app.dirty = true;
    }
    if let Some(ip) = engine::server_ip(&d) {
        ui.label(format!("IP шлюза: {ip}"));
        let dns_ok = engine::dns_lookup(&app.topo, &name) == Some(ip);
        ui.label(if dns_ok {
            RichText::new(format!("DNS: {name} → {ip} OK")).color(theme::ok())
        } else {
            RichText::new(format!("DNS: добавьте запись {name} → {ip}")).color(theme::err())
        });
    }
    ui.add_space(8.0);
    ui.label(RichText::new("Зарегистрированные вещи").strong());
    let list = engine::iot_devices_of(&app.topo, id);
    if list.is_empty() {
        ui.label("Пока ни одна вещь не зарегистрирована.");
    }
    for dev_id in list {
        if let Some(x) = app.topo.device(dev_id).cloned() {
            ui.horizontal(|ui| {
                ui.label(format!("{} — {}", x.name, x.iot.state));
                if ui.button("Переключить").clicked() {
                    match engine::iot_toggle(&mut app.topo, dev_id) {
                        Ok(m) => app.log_line(m),
                        Err(e) => app.log_line(format!("IoT: {e}")),
                    }
                }
            });
        }
    }
    ui.add_space(8.0);
    ui.label(RichText::new("Доступные для регистрации").strong());
    for x in app.topo.devices.values().filter(|x| x.kind.is_iot()).cloned().collect::<Vec<_>>() {
        if x.iot.server == Some(id) {
            continue;
        }
        ui.horizontal(|ui| {
            ui.label(format!("{} ({})", x.name, x.kind.model()));
            if ui.button("Зарегистрировать").clicked() {
                match engine::iot_register(&mut app.topo, x.id, id) {
                    Ok(()) => {
                        app.log_line(format!("{} зарегистрирован", x.name));
                        app.dirty = true;
                    }
                    Err(e) => st.iot_msg = e,
                }
            }
        });
    }
    if !st.iot_msg.is_empty() {
        ui.label(RichText::new(&st.iot_msg).color(theme::err()));
    }
}

fn quick_network_config(
    app: &mut App,
    st: &mut DeviceUi,
    ui: &mut egui::Ui,
    id: DevId,
    d: &Device,
) {
    ui.add_space(8.0);
    ui.label(
        RichText::new("Быстрые настройки")
            .small()
            .strong()
            .color(theme::muted()),
    );
    if d.kind.is_router() {
        ui.label(RichText::new("Интерфейсы").strong());
        egui::Grid::new(("qports", id))
            .num_columns(3)
            .spacing([8.0, 4.0])
            .show(ui, |ui| {
                ui.label("Порт");
                ui.label("IP-адрес");
                ui.label("Маска");
                ui.end_row();
                for (i, p) in d.ports.iter().enumerate() {
                    ui.label(RichText::new(&p.name).monospace().size(11.0));
                    if let Some(buf) = st.port_ips.get_mut(i) {
                        ui.add(TextEdit::singleline(&mut buf.0).desired_width(130.0));
                        ui.add(TextEdit::singleline(&mut buf.1).desired_width(120.0));
                    }
                    ui.end_row();
                }
            });
        if ui.button("Применить интерфейсы").clicked() {
            let mut updates: Vec<(usize, Option<Ipv4Net>)> = Vec::new();
            for (i, (ip, mask)) in st.port_ips.iter().enumerate() {
                if ip.trim().is_empty() {
                    updates.push((i, None));
                } else if let (Some(addr), Some(prefix)) = (
                    crate::model::parse_ip(ip),
                    mask_to_prefix(mask),
                ) {
                    updates.push((i, Some(Ipv4Net::new(addr, prefix))));
                }
            }
            if let Some(x) = app.topo.device_mut(id) {
                for (i, ip) in updates {
                    if let Some(p) = x.ports.get_mut(i) {
                        p.ip = ip;
                    }
                }
            }
            app.dirty = true;
            st.ip_msg = "Интерфейсы применены".to_string();
        }
        ui.add_space(8.0);
        ui.label(RichText::new("Статические маршруты").strong());
        ui.horizontal(|ui| {
            ui.add(TextEdit::singleline(&mut st.route_dest).desired_width(120.0).hint_text("сеть/префикс"));
            ui.add(TextEdit::singleline(&mut st.route_mask).desired_width(110.0).hint_text("маска"));
            ui.add(TextEdit::singleline(&mut st.route_via).desired_width(110.0).hint_text("шлюз"));
            if ui.button("Добавить").clicked() {
                let net = if st.route_dest.contains('/') {
                    parse_cidr(&st.route_dest)
                } else {
                    crate::model::parse_ip(&st.route_dest).and_then(|a| {
                        mask_to_prefix(&st.route_mask).map(|p| Ipv4Net::new(a, p))
                    })
                };
                if let (Some(net), Some(via)) = (net, crate::model::parse_ip(&st.route_via)) {
                    if let Some(x) = app.topo.device_mut(id) {
                        x.routes.push(Route::static_route(net, Some(via), None));
                    }
                    app.dirty = true;
                }
            }
        });
        let statics: Vec<(usize, String)> = d
            .routes
            .iter()
            .enumerate()
            .filter(|(_, r)| r.proto == RouteProto::Static)
            .map(|(i, r)| {
                (
                    i,
                    format!(
                        "{} via {}",
                        r.dest.network_str(),
                        r.via.map(|v| v.to_string()).unwrap_or_default()
                    ),
                )
            })
            .collect();
        for (idx, text) in statics {
            ui.horizontal(|ui| {
                ui.label(RichText::new(text).monospace().size(11.0));
                if ui.small_button("×").clicked() {
                    if let Some(x) = app.topo.device_mut(id) {
                        x.routes.remove(idx);
                    }
                    app.dirty = true;
                }
            });
        }
    } else {
        // коммутатор: управление, VLAN и режимы портов
        ui.label(RichText::new("Управление (SVI)").strong());
        ui.horizontal(|ui| {
            ui.label("VLAN");
            ui.add(TextEdit::singleline(&mut st.mgmt_vlan).desired_width(50.0));
            ui.label("IP");
            ui.add(TextEdit::singleline(&mut st.ip_buf).desired_width(120.0));
            ui.label("Маска");
            ui.add(TextEdit::singleline(&mut st.mask_buf).desired_width(110.0));
        });
        ui.horizontal(|ui| {
            ui.label("Шлюз");
            ui.add(TextEdit::singleline(&mut st.gw_buf).desired_width(120.0));
            if ui.button("Применить управление").clicked() {
                let v: u16 = st.mgmt_vlan.trim().parse().unwrap_or(1);
                if let (Some(ip), Some(prefix)) = (
                    crate::model::parse_ip(&st.ip_buf),
                    mask_to_prefix(&st.mask_buf),
                ) {
                    if let Some(x) = app.topo.device_mut(id) {
                        x.ensure_vlan(v).ip = Some(Ipv4Net::new(ip, prefix));
                        x.gateway = crate::model::parse_ip(&st.gw_buf);
                    }
                    app.dirty = true;
                    st.ip_msg = format!("SVI VLAN {v} настроен");
                }
            }
        });
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            ui.label("Новый VLAN");
            ui.add(TextEdit::singleline(&mut st.new_vlan).desired_width(60.0));
            if ui.button("Создать").clicked() {
                if let Ok(v) = st.new_vlan.trim().parse::<u16>() {
                    if let Some(x) = app.topo.device_mut(id) {
                        x.ensure_vlan(v);
                    }
                    app.dirty = true;
                }
            }
        });
        ui.add_space(6.0);
        ui.label(RichText::new("Режимы портов").strong());
        let vlan_ids: Vec<u16> = d.vlans.keys().copied().collect();
        let mut changes: Vec<(usize, PortMode)> = Vec::new();
        egui::Grid::new(("qswitch", id))
            .num_columns(2)
            .spacing([8.0, 3.0])
            .show(ui, |ui| {
                for (i, p) in d.ports.iter().enumerate() {
                    ui.label(RichText::new(&p.name).monospace().size(11.0));
                    let cur = match &p.mode {
                        PortMode::Routed => "routed".to_string(),
                        PortMode::Access(v) => format!("VLAN {v}"),
                        PortMode::Trunk { native, .. } => format!("trunk (native {native})"),
                    };
                    let mut chosen: Option<PortMode> = None;
                    egui::ComboBox::from_id_salt(("qmode", id, i))
                        .selected_text(cur)
                        .width(170.0)
                        .show_ui(ui, |ui| {
                            for v in &vlan_ids {
                                let sel = matches!(&p.mode, PortMode::Access(x) if x == v);
                                if ui.selectable_label(sel, format!("VLAN {v}")).clicked() {
                                    chosen = Some(PortMode::Access(*v));
                                    ui.close_menu();
                                }
                            }
                            if ui.selectable_label(p.is_l3(), "routed").clicked() {
                                chosen = Some(PortMode::Routed);
                                ui.close_menu();
                            }
                            if ui.selectable_label(p.mode.is_trunk(), "trunk").clicked() {
                                chosen = Some(PortMode::Trunk {
                                    native: 1,
                                    allowed: vlan_ids.clone(),
                                });
                                ui.close_menu();
                            }
                        });
                    if let Some(m) = chosen {
                        changes.push((i, m));
                    }
                    ui.end_row();
                }
            });
        for (i, m) in changes {
            if let Some(x) = app.topo.device_mut(id) {
                if let Some(p) = x.ports.get_mut(i) {
                    p.mode = m;
                }
            }
            app.dirty = true;
        }
    }
    if !st.ip_msg.is_empty() {
        ui.label(RichText::new(&st.ip_msg).size(12.0).color(theme::muted()));
    }
    snmp_agent_quick_config(app, st, ui, id);
}

fn snmp_agent_quick_config(app: &mut App, st: &mut DeviceUi, ui: &mut egui::Ui, id: DevId) {
    let Some(d) = app.topo.device(id).cloned() else { return };
    ui.add_space(10.0);
    ui.separator();
    ui.label(RichText::new("Порты (административный статус + linkUp/linkDown Trap)").strong());
    let mut toggled: Option<(usize, bool)> = None;
    ui.horizontal_wrapped(|ui| {
        for (i, p) in d.ports.iter().enumerate() {
            let mut en = p.enabled;
            if ui.checkbox(&mut en, &p.name).changed() {
                toggled = Some((i, en));
            }
        }
    });
    if let Some((pidx, new_en)) = toggled {
        if let Some(x) = app.topo.device_mut(id) {
            if let Some(p) = x.ports.get_mut(pidx) {
                p.enabled = new_en;
            }
        }
        crate::snmp::notify_port_state_change(&mut app.topo, id, pidx, new_en);
        app.dirty = true;
    }

    ui.add_space(6.0);
    ui.label(RichText::new("SNMP-агент и ловушки (SNMP Traps)").strong());
    let mut snmp_en = d.snmp.enabled;
    let mut traps_en = d.snmp.traps;
    ui.horizontal(|ui| {
        if ui.checkbox(&mut snmp_en, "Включить SNMP-агент").changed() {
            if let Some(x) = app.topo.device_mut(id) {
                x.snmp.enabled = snmp_en;
                if snmp_en && x.snmp.communities.is_empty() {
                    x.snmp.set_community("public", "ro");
                    x.snmp.set_community("private", "rw");
                }
            }
            app.dirty = true;
        }
        if ui.checkbox(&mut traps_en, "Включить SNMP Traps").changed() {
            if let Some(x) = app.topo.device_mut(id) {
                x.snmp.traps = traps_en;
                if traps_en {
                    x.snmp.enabled = true;
                }
            }
            app.dirty = true;
        }
    });
    ui.horizontal(|ui| {
        ui.label("Trap Host (IP):");
        ui.add(
            TextEdit::singleline(&mut st.agent_trap_host_buf)
                .desired_width(140.0)
                .hint_text("192.168.10.10"),
        );
        if ui.button("Задать Host").clicked() {
            if let Some(ip) = crate::model::parse_ip(&st.agent_trap_host_buf) {
                if let Some(x) = app.topo.device_mut(id) {
                    x.snmp.add_trap_host(ip, Some("2c"), Some("public"));
                    x.snmp.traps = true;
                }
                app.dirty = true;
                st.trap_msg = format!("Trap host {ip} сохранён");
            } else {
                st.trap_msg = "Некорректный IP получателя Trap".to_string();
            }
        }
        if ui.button("Тестовый Trap").clicked() {
            match crate::snmp::emit_test_trap(&mut app.topo, id, SnmpTrapKind::TestTrap, "GUI проверка") {
                Ok(n) => st.trap_msg = format!("Отправлен тестовый Trap (доставлено: {n})"),
                Err(e) => st.trap_msg = e,
            }
        }
    });
    if !st.trap_msg.is_empty() {
        ui.label(RichText::new(&st.trap_msg).size(11.0).color(theme::accent()));
    }
}

fn render_mib_tree_node(
    ui: &mut egui::Ui,
    node: &crate::snmp::MibTreeSpec,
    st: &mut DeviceUi,
    default_open: bool,
) {
    if node.children.is_empty() {
        let rw_badge = if node.access == "read-write" { " [RW]" } else { "" };
        let selected = st.mib_oid.trim() == node.oid;
        if ui
            .selectable_label(selected, format!("{}{rw_badge}", node.name))
            .clicked()
        {
            st.mib_oid = node.oid.to_string();
            st.mib_set_type = node.syntax.to_string();
            st.mib_selected_desc = Some((
                node.name.to_string(),
                node.oid.to_string(),
                node.access.to_string(),
                node.syntax.to_string(),
                node.description.to_string(),
            ));
        }
    } else {
        let resp = egui::CollapsingHeader::new(node.name)
            .id_salt(("mib_tree", node.oid))
            .default_open(default_open)
            .show(ui, |ui| {
                for ch in node.children {
                    render_mib_tree_node(ui, ch, st, false);
                }
            });
        if resp.header_response.clicked() {
            st.mib_oid = node.oid.to_string();
            st.mib_selected_desc = Some((
                node.name.to_string(),
                node.oid.to_string(),
                node.access.to_string(),
                node.syntax.to_string(),
                node.description.to_string(),
            ));
        }
    }
}

fn mib_browser_app(app: &mut App, st: &mut DeviceUi, ui: &mut egui::Ui, id: DevId) {
    let trap_count = app
        .topo
        .device(id)
        .map(|d| d.snmp_manager.traps.len())
        .unwrap_or(0);
    ui.horizontal(|ui| {
        if ui.button("← Назад").clicked() {
            st.desk = DesktopApp::Menu;
        }
        ui.label(RichText::new("MIB Browser (SNMP Client)").strong().size(15.0));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if ui
                .button(format!("SNMP Manager (Traps: {trap_count})"))
                .clicked()
            {
                st.desk = DesktopApp::SnmpManager;
            }
        });
    });
    ui.separator();

    // Верхняя панель адреса и кнопки Advanced... (как в Cisco Packet Tracer)
    let agents: Vec<(String, String)> = app
        .topo
        .devices
        .values()
        .filter(|x| x.id != id && !x.l3_ifaces().is_empty())
        .filter_map(|x| {
            let ip = x.l3_ifaces().first()?.1.addr.to_string();
            let tag = if x.snmp.enabled { "SNMP вкл" } else { "SNMP выкл" };
            Some((format!("{} ({ip} · {tag})", x.name), ip))
        })
        .collect();

    ui.horizontal_wrapped(|ui| {
        ui.label("Address:");
        ui.add(
            TextEdit::singleline(&mut st.mib_addr)
                .desired_width(150.0)
                .hint_text("192.168.10.1"),
        );
        egui::ComboBox::from_id_salt(("mib_pick_agent", id))
            .selected_text("Выбрать узел…")
            .width(175.0)
            .show_ui(ui, |ui| {
                for (label, ip) in &agents {
                    if ui.selectable_label(st.mib_addr == *ip, label).clicked() {
                        st.mib_addr = ip.clone();
                    }
                }
            });
        if ui
            .button(if st.mib_advanced_open {
                "Advanced ▲"
            } else {
                "Advanced…"
            })
            .clicked()
        {
            st.mib_advanced_open = !st.mib_advanced_open;
        }
    });

    if st.mib_advanced_open {
        egui::Frame::new()
            .fill(theme::panel3())
            .corner_radius(6.0)
            .inner_margin(8.0)
            .show(ui, |ui| {
                egui::Grid::new(("mib_adv", id))
                    .num_columns(4)
                    .spacing([10.0, 5.0])
                    .show(ui, |ui| {
                        ui.label("Port:");
                        ui.add(TextEdit::singleline(&mut st.mib_port).desired_width(65.0));
                        ui.label("SNMP Version:");
                        egui::ComboBox::from_id_salt(("mib_ver", id))
                            .selected_text(format!("v{}", st.mib_version))
                            .width(85.0)
                            .show_ui(ui, |ui| {
                                for v in ["1", "2c", "3"] {
                                    if ui
                                        .selectable_label(st.mib_version == v, format!("v{v}"))
                                        .clicked()
                                    {
                                        st.mib_version = v.to_string();
                                    }
                                }
                            });
                        ui.end_row();
                        ui.label("Read Community:");
                        ui.add(TextEdit::singleline(&mut st.mib_read_comm).desired_width(120.0));
                        ui.label("Write Community:");
                        ui.add(TextEdit::singleline(&mut st.mib_write_comm).desired_width(120.0));
                        ui.end_row();
                    });
            });
    }

    let op_names = ["Get", "Get Next", "Get Bulk", "Walk", "Set"];
    let mut trigger_go = false;
    ui.horizontal_wrapped(|ui| {
        ui.label("OID:");
        ui.add(
            TextEdit::singleline(&mut st.mib_oid)
                .desired_width(220.0)
                .hint_text(".1.3.6.1.2.1.1.1.0"),
        );
        ui.label("Operations:");
        egui::ComboBox::from_id_salt(("mib_op", id))
            .selected_text(op_names[st.mib_op.min(4)])
            .width(105.0)
            .show_ui(ui, |ui| {
                for (idx, name) in op_names.iter().enumerate() {
                    if ui.selectable_label(st.mib_op == idx, *name).clicked() {
                        st.mib_op = idx;
                    }
                }
            });
        if ui.button(RichText::new("Выполнить").strong()).clicked() {
            trigger_go = true;
        }
        if ui.button("Очистить").clicked() {
            st.mib_results.clear();
            st.mib_status.clear();
            st.mib_is_err = false;
        }
    });

    if st.mib_op == 4 {
        ui.horizontal_wrapped(|ui| {
            ui.label("Data Type:");
            egui::ComboBox::from_id_salt(("mib_stype", id))
                .selected_text(&st.mib_set_type)
                .width(115.0)
                .show_ui(ui, |ui| {
                    for t in ["OctetString", "Integer", "IpAddress", "ObjectID"] {
                        if ui.selectable_label(st.mib_set_type == t, t).clicked() {
                            st.mib_set_type = t.to_string();
                        }
                    }
                });
            ui.label("Value:");
            ui.add(
                TextEdit::singleline(&mut st.mib_set_val)
                    .desired_width(210.0)
                    .hint_text("новое значение (для ifAdminStatus: 1 или 2)"),
            );
        });
    }

    if trigger_go {
        let port = st.mib_port.trim().parse::<u16>().unwrap_or(161);
        let (op, comm) = match st.mib_op {
            0 => (crate::snmp::SnmpOp::Get, st.mib_read_comm.clone()),
            1 => (crate::snmp::SnmpOp::GetNext, st.mib_read_comm.clone()),
            2 => (
                crate::snmp::SnmpOp::GetBulk { max_repetitions: 10 },
                st.mib_read_comm.clone(),
            ),
            3 => (crate::snmp::SnmpOp::Walk, st.mib_read_comm.clone()),
            _ => (
                crate::snmp::SnmpOp::Set {
                    value_type: st.mib_set_type.clone(),
                    value: st.mib_set_val.clone(),
                },
                st.mib_write_comm.clone(),
            ),
        };
        let req = crate::snmp::SnmpRequest {
            target: st.mib_addr.clone(),
            port,
            community: comm,
            version: st.mib_version.clone(),
            oid: st.mib_oid.clone(),
            op,
        };
        match crate::snmp::execute_request(&mut app.topo, id, &req) {
            Ok(res) => {
                if st.mib_op == 1 {
                    if let Some(next) = &res.next_oid {
                        st.mib_oid = next.clone();
                    }
                }
                if st.mib_op == 4 {
                    app.dirty = true;
                }
                st.mib_status = res.summary;
                st.mib_is_err = false;
                st.mib_results = res.rows;
            }
            Err(e) => {
                st.mib_status = e;
                st.mib_is_err = true;
            }
        }
    }

    if !st.mib_status.is_empty() {
        let col = if st.mib_is_err { theme::err() } else { theme::ok() };
        ui.label(RichText::new(&st.mib_status).size(12.0).color(col));
    }
    ui.separator();

    // Двухколоночная раскладка: слева дерево MIB + карточка атрибутов, справа Result Table.
    ui.columns(2, |cols| {
        cols[0].label(RichText::new("SNMP MIBs (Router / Switch Std MIB)").strong());
        egui::ScrollArea::vertical()
            .id_salt(("mib_tree_scroll", id))
            .max_height(220.0)
            .show(&mut cols[0], |ui| {
                for root in crate::snmp::MIB_TREE {
                    render_mib_tree_node(ui, root, st, true);
                }
            });
        if let Some((name, oid, acc, syn, desc)) = &st.mib_selected_desc {
            cols[0].add_space(4.0);
            egui::Frame::new()
                .fill(theme::panel3())
                .corner_radius(6.0)
                .inner_margin(6.0)
                .show(&mut cols[0], |ui| {
                    ui.label(RichText::new(format!("{name} ({oid})")).strong().size(11.5));
                    ui.label(
                        RichText::new(format!("Access: {acc} · Syntax: {syn}"))
                            .monospace()
                            .size(11.0)
                            .color(theme::accent()),
                    );
                    ui.label(RichText::new(desc).size(11.0).color(theme::muted()));
                });
        }

        cols[1].label(RichText::new(format!("Result Table ({})", st.mib_results.len())).strong());
        egui::ScrollArea::vertical()
            .id_salt(("mib_res_scroll", id))
            .max_height(310.0)
            .show(&mut cols[1], |ui| {
                if st.mib_results.is_empty() {
                    ui.label(
                        RichText::new("Выберите узел в дереве MIB слева (например system → Walk или sysName.0 → Get) и нажмите «Go».")
                            .size(11.5)
                            .color(theme::muted()),
                    );
                } else {
                    let mut picked_oid: Option<String> = None;
                    egui::Grid::new(("mib_res_grid", id))
                        .num_columns(3)
                        .striped(true)
                        .spacing([8.0, 4.0])
                        .show(ui, |ui| {
                            ui.label(RichText::new("Name / OID").small().strong());
                            ui.label(RichText::new("Value").small().strong());
                            ui.label(RichText::new("Type").small().strong());
                            ui.end_row();
                            for row in &st.mib_results {
                                if ui
                                    .selectable_label(
                                        st.mib_oid == row.oid,
                                        RichText::new(format!("{}\n{}", row.name, row.oid))
                                            .monospace()
                                            .size(10.5),
                                    )
                                    .on_hover_text("Клик копирует OID в строку запроса")
                                    .clicked()
                                {
                                    picked_oid = Some(row.oid.clone());
                                }
                                ui.label(RichText::new(&row.value).monospace().size(11.0));
                                ui.label(
                                    RichText::new(&row.asn_type)
                                        .monospace()
                                        .size(10.5)
                                        .color(theme::muted()),
                                );
                                ui.end_row();
                            }
                        });
                    if let Some(oid) = picked_oid {
                        st.mib_oid = oid;
                    }
                }
            });
    });
}

fn snmp_manager_desktop_app(app: &mut App, st: &mut DeviceUi, ui: &mut egui::Ui, id: DevId) {
    ui.horizontal(|ui| {
        if ui.button("← Назад").clicked() {
            st.desk = DesktopApp::Menu;
        }
        ui.label(
            RichText::new("SNMP Manager — Мониторинг Trap-сообщений (UDP 162)")
                .strong()
                .size(15.0),
        );
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if ui.button("MIB Browser").clicked() {
                st.desk = DesktopApp::MibBrowser;
            }
        });
    });
    ui.separator();
    snmp_manager_panel(app, st, ui, id);
}

fn snmp_manager_panel(app: &mut App, st: &mut DeviceUi, ui: &mut egui::Ui, id: DevId) {
    let Some(d) = app.topo.device(id).cloned() else { return };
    let my_ip = d
        .l3_ifaces()
        .first()
        .map(|(_, n)| n.addr.to_string())
        .unwrap_or_else(|| "IP не задан".to_string());

    ui.horizontal_wrapped(|ui| {
        let mut en = d.snmp_manager.enabled;
        if ui
            .checkbox(&mut en, format!("Слушать SNMP Traps (UDP {}, IP: {my_ip})", d.snmp_manager.port))
            .changed()
        {
            if let Some(x) = app.topo.device_mut(id) {
                x.snmp_manager.enabled = en;
            }
            app.dirty = true;
        }
        ui.label("Фильтр community:");
        let mut cfilt = d.snmp_manager.community_filter.clone();
        if ui
            .add(
                TextEdit::singleline(&mut cfilt)
                    .desired_width(95.0)
                    .hint_text("все"),
            )
            .changed()
        {
            if let Some(x) = app.topo.device_mut(id) {
                x.snmp_manager.community_filter = cfilt;
            }
            app.dirty = true;
        }
        ui.label("Тип:");
        egui::ComboBox::from_id_salt(("trap_kind_filt", id))
            .selected_text(if st.trap_filter_kind == "ALL" {
                "Все типы"
            } else {
                &st.trap_filter_kind
            })
            .width(135.0)
            .show_ui(ui, |ui| {
                for k in [
                    "ALL",
                    "linkDown",
                    "linkUp",
                    "authenticationFailure",
                    "entConfigChange",
                    "coldStart",
                    "ntsTestNotification",
                ] {
                    let lbl = if k == "ALL" { "Все типы" } else { k };
                    if ui.selectable_label(st.trap_filter_kind == k, lbl).clicked() {
                        st.trap_filter_kind = k.to_string();
                    }
                }
            });
        if ui.button("Очистить журнал").clicked() {
            if let Some(x) = app.topo.device_mut(id) {
                x.snmp_manager.traps.clear();
            }
            st.trap_selected_id = None;
        }
    });

    // Панель быстрой проверки доставки Trap с любого SNMP-агента топологии.
    let snmp_agents: Vec<(DevId, String)> = app
        .topo
        .devices
        .values()
        .filter(|x| x.id != id && (x.snmp.enabled || x.kind.is_router() || x.kind.is_switch()))
        .map(|x| (x.id, format!("{} ({})", x.name, if x.snmp.traps { "traps вкл" } else { "traps выкл" })))
        .collect();
    if !snmp_agents.is_empty() {
        if st.trap_test_agent.is_none() {
            st.trap_test_agent = snmp_agents.first().map(|(aid, _)| *aid);
        }
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("Проверка с агента:").small().color(theme::muted()));
            let cur_lbl = st
                .trap_test_agent
                .and_then(|aid| snmp_agents.iter().find(|(i, _)| *i == aid))
                .map(|(_, n)| n.as_str())
                .unwrap_or("Выберите агент");
            egui::ComboBox::from_id_salt(("trap_test_ag", id))
                .selected_text(cur_lbl)
                .width(180.0)
                .show_ui(ui, |ui| {
                    for (aid, lbl) in &snmp_agents {
                        if ui.selectable_label(st.trap_test_agent == Some(*aid), lbl).clicked() {
                            st.trap_test_agent = Some(*aid);
                        }
                    }
                });
            if ui.button("Отправить Test Trap").clicked() {
                if let Some(aid) = st.trap_test_agent {
                    match crate::snmp::emit_test_trap(
                        &mut app.topo,
                        aid,
                        SnmpTrapKind::TestTrap,
                        "проверка из SNMP Manager",
                    ) {
                        Ok(n) => {
                            st.trap_msg = format!("Trap отправлен (принято менеджерами: {n})");
                        }
                        Err(e) => st.trap_msg = e,
                    }
                }
            }
            if !st.trap_msg.is_empty() {
                ui.label(RichText::new(&st.trap_msg).small().color(theme::accent()));
            }
        });
    }

    ui.separator();
    let traps: Vec<SnmpTrapRecord> = app
        .topo
        .device(id)
        .map(|x| {
            x.snmp_manager
                .traps
                .iter()
                .filter(|t| st.trap_filter_kind == "ALL" || t.kind.name() == st.trap_filter_kind)
                .cloned()
                .collect()
        })
        .unwrap_or_default();

    ui.label(
        RichText::new(format!(
            "Принято SNMP Trap-сообщений: {}",
            traps.len()
        ))
        .strong(),
    );

    if traps.is_empty() {
        ui.label(
            RichText::new(
                "Журнал пуст. Чтобы получить Trap:\n\
                 1) На маршрутизаторе/коммутаторе выполните:\n\
                    snmp-server community public ro\n\
                    snmp-server host <IP этого узла> version 2c public\n\
                    snmp-server enable traps\n\
                 2) Выключите/включите интерфейс (shutdown / no shutdown), введите неверную community в MIB Browser, выполните write memory или команду test snmp trap.",
            )
            .size(11.5)
            .color(theme::muted()),
        );
        return;
    }

    egui::ScrollArea::vertical()
        .id_salt(("trap_table_scroll", id))
        .max_height(195.0)
        .show(ui, |ui| {
            egui::Grid::new(("trap_grid", id))
                .num_columns(6)
                .striped(true)
                .spacing([10.0, 4.0])
                .show(ui, |ui| {
                    ui.label(RichText::new("#").small().strong());
                    ui.label(RichText::new("Уровень").small().strong());
                    ui.label(RichText::new("Агент (SRC IP)").small().strong());
                    ui.label(RichText::new("SNMP").small().strong());
                    ui.label(RichText::new("Trap / OID").small().strong());
                    ui.label(RichText::new("Событие").small().strong());
                    ui.end_row();
                    for t in traps.iter().rev() {
                        let sev_col = match t.kind {
                            SnmpTrapKind::LinkDown | SnmpTrapKind::AuthFailure => theme::err(),
                            SnmpTrapKind::LinkUp => theme::ok(),
                            _ => theme::accent(),
                        };
                        let is_sel = st.trap_selected_id == Some(t.id);
                        if ui
                            .selectable_label(is_sel, format!("#{}", t.id))
                            .clicked()
                        {
                            st.trap_selected_id = Some(t.id);
                        }
                        ui.label(RichText::new(t.kind.severity_ru()).small().color(sev_col));
                        ui.label(
                            RichText::new(format!("{} ({})", t.agent_name, t.src_ip))
                                .monospace()
                                .size(11.0),
                        );
                        ui.label(
                            RichText::new(format!("v{} · {}", t.version, t.community))
                                .monospace()
                                .size(11.0),
                        );
                        if ui
                            .selectable_label(
                                is_sel,
                                RichText::new(format!("{} ({})", t.kind.name(), t.trap_oid))
                                    .monospace()
                                    .size(11.0)
                                    .color(sev_col),
                            )
                            .clicked()
                        {
                            st.trap_selected_id = Some(t.id);
                        }
                        ui.label(RichText::new(&t.summary).size(11.0));
                        ui.end_row();
                    }
                });
        });

    let chosen = st
        .trap_selected_id
        .and_then(|tid| traps.iter().find(|t| t.id == tid))
        .or_else(|| traps.last());
    if let Some(t) = chosen {
        ui.add_space(6.0);
        egui::Frame::new()
            .fill(theme::panel3())
            .corner_radius(6.0)
            .inner_margin(8.0)
            .show(ui, |ui| {
                ui.label(
                    RichText::new(format!(
                        "Детали Trap #{} — {} ({}) · {} -> {}:162 · SNMPv{} (community: {}, generic={})",
                        t.id,
                        t.kind.name(),
                        t.trap_oid,
                        t.src_ip,
                        t.dst_ip,
                        t.version,
                        t.community,
                        t.kind.generic_code()
                    ))
                    .strong()
                    .size(11.5),
                );
                ui.separator();
                egui::ScrollArea::vertical()
                    .id_salt(("trap_vb_scroll", id))
                    .max_height(130.0)
                    .show(ui, |ui| {
                        egui::Grid::new(("trap_vb_grid", id, t.id))
                            .num_columns(3)
                            .striped(true)
                            .spacing([12.0, 3.0])
                            .show(ui, |ui| {
                                ui.label(RichText::new("OID").small().color(theme::muted()));
                                ui.label(RichText::new("MIB Object").small().color(theme::muted()));
                                ui.label(RichText::new("Value (VarBind)").small().color(theme::muted()));
                                ui.end_row();
                                for (oid, name, val) in &t.varbinds {
                                    ui.label(RichText::new(oid).monospace().size(11.0));
                                    ui.label(RichText::new(name).monospace().size(11.0).strong());
                                    ui.label(RichText::new(val).monospace().size(11.0));
                                    ui.end_row();
                                }
                            });
                    });
            });
    }
}

fn cli_tab(app: &mut App, ui: &mut egui::Ui, id: DevId) {
    let Some(d) = app.topo.device(id).cloned() else { return };
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        if ui.button("Открыть отдельное окно CLI").clicked() {
            app.cli_window = Some(id);
        }
        ui.label(
            RichText::new("При выборе вкладки CLI консоль открывается отдельным окном.")
                .size(12.0)
                .color(theme::muted()),
        );
    });
    ui.separator();
    ui.label(RichText::new("Running-config").strong());
    let mut cfg = d.running_config();
    ui.add(
        TextEdit::multiline(&mut cfg)
            .desired_width(f32::INFINITY)
            .desired_rows(16)
            .code_editor(),
    );
}

fn attributes(app: &App, ui: &mut egui::Ui, id: DevId) {
    let Some(d) = app.topo.device(id) else { return };
    ui.add_space(4.0);
    egui::Grid::new(("attrs", id)).num_columns(2).spacing([10.0, 6.0]).show(ui, |ui| {
        ui.label("Устройство");
        ui.label(d.kind.title_ru());
        ui.end_row();
        ui.label("Модель");
        ui.label(d.model());
        ui.end_row();
        ui.label("Имя");
        ui.label(&d.name);
        ui.end_row();
        ui.label("Портов");
        ui.label(d.ports.len().to_string());
        ui.end_row();
        ui.label("Вкладки PT");
        ui.label(tabs_for(&d).join(", "));
        ui.end_row();
        ui.label("Программа");
        ui.label(if d.program.is_empty() { "не задана" } else { "задана" });
        ui.end_row();
    });
    ui.add_space(8.0);
    ui.label(RichText::new("MAC-адреса").strong());
    for p in &d.ports {
        ui.label(RichText::new(format!("{}  {}", p.name, p.mac)).monospace().size(11.0));
    }
}

fn phone_gui(app: &mut App, st: &mut DeviceUi, ui: &mut egui::Ui, id: DevId) {
    let Some(d) = app.topo.device(id).cloned() else { return };
    ui.add_space(4.0);
    egui::Frame::new()
        .fill(theme::panel3())
        .corner_radius(8.0)
        .inner_margin(10.0)
        .show(ui, |ui| {
            ui.vertical_centered(|ui| {
                ui.label(RichText::new("IP Phone").strong().size(14.0));
                ui.label(RichText::new(format!("Номер: {}", d.voip.number)).size(22.0));
                ui.label(format!(
                    "Регистрация: {}",
                    if d.voip.registered { "зарегистрирован" } else { "нет" }
                ));
                ui.label(format!("Протокол: {}  Кодек: {}", d.voip.protocol, d.voip.codec));
                ui.label(format!(
                    "Сервер: {}",
                    d.voip
                        .registrar
                        .map(|x| x.to_string())
                        .unwrap_or_else(|| "—".to_string())
                ));
            });
        });
    ui.add_space(8.0);
    ui.horizontal(|ui| {
        ui.label("Позвонить:");
        ui.add(TextEdit::singleline(&mut st.phone_target).desired_width(120.0));
        if ui.button("Вызов").clicked() {
            if st.phone_target.trim().is_empty() {
                st.phone_msg = "Введите номер".to_string();
            } else {
                let r = engine::simulate_call(&app.topo, id, st.phone_target.trim());
                st.phone_msg = if r.success {
                    format!("{} ({}, {})", r.message, r.protocol, r.codec)
                } else {
                    r.message
                };
            }
        }
    });
    if !st.phone_msg.is_empty() {
        ui.label(st.phone_msg.clone());
    }
}

fn call_manager(app: &mut App, st: &mut DeviceUi, ui: &mut egui::Ui, id: DevId) {
    let Some(d) = app.topo.device(id).cloned() else { return };
    if d.kind.is_pbx() {
        ui.add_space(4.0);
        ui.label(RichText::new("АТС: абоненты").strong());
        for e in &d.pbx.extensions {
            ui.label(RichText::new(format!("{} → {}", e.0, e.1)).monospace().size(11.0));
        }
        ui.horizontal(|ui| {
            ui.label("Номер:");
            ui.add(TextEdit::singleline(&mut st.pbx_num).desired_width(90.0));
            ui.label("IP:");
            ui.add(TextEdit::singleline(&mut st.pbx_ip).desired_width(140.0));
            if ui.button("Добавить").clicked() {
                if let Some(ip) = crate::model::parse_ip(&st.pbx_ip) {
                    if let Some(x) = app.topo.device_mut(id) {
                        x.pbx.extensions.push((st.pbx_num.clone(), ip));
                    }
                    app.dirty = true;
                }
            }
        });
    } else {
        ui.add_space(4.0);
        ui.label(RichText::new("Call Manager").strong());
        let pbx = app
            .topo
            .devices
            .values()
            .find(|x| x.kind.is_pbx())
            .cloned();
        if let Some(p) = pbx {
            ui.label(format!("АТС: {} ({})", p.name, p.pbx.domain));
            for e in &p.pbx.extensions {
                ui.label(RichText::new(format!("абонент {} → {}", e.0, e.1)).monospace().size(11.0));
            }
        } else {
            ui.label("В топологии нет АТС.");
        }
        ui.label(
            RichText::new("Регистрация телефона: вкладка Config → номер, SIP-сервер, protocol, register.")
                .size(11.0)
                .color(theme::muted()),
        );
    }
}

/// Открыть окно устройства.
pub fn open(app: &mut App, id: DevId) {
    app.dev_window = Some(id);
    app.dev_ui = Some(DeviceUi::new(app, id));
    app.select(Some(id));
}

/// Небольшая сводка для инспектора.
pub fn device_tabs_line(kind: DevKind) -> String {
    tabs_for(&Device::new(kind, 0, String::new(), (0.0, 0.0))).join(" · ")
}

pub fn service_badge(dev: &Device) -> String {
    if !engine::is_service_server(dev) {
        return String::new();
    }
    let mut parts: Vec<&str> = Vec::new();
    if dev.server.dhcp.enabled {
        parts.push("DHCP");
    }
    if dev.server.dns.enabled {
        parts.push("DNS");
    }
    if dev.server.http.enabled {
        parts.push("HTTP");
    }
    if dev.server.tftp.enabled {
        parts.push("TFTP");
    }
    if dev.server.email.enabled {
        parts.push("Email");
    }
    if dev.server.ftp.enabled {
        parts.push("FTP");
    }
    if dev.server.ntp.enabled {
        parts.push("NTP");
    }
    if dev.server.aaa.enabled {
        parts.push("AAA");
    }
    if dev.server.iot.enabled {
        parts.push("IoT");
    }
    if parts.is_empty() {
        "сервисы выключены".to_string()
    } else {
        parts.join(" · ")
    }
}

/// Вкладка «INFO (НПА РФ)», настройки СЗИ/L2-защиты и панель «СКЗИ + Журнал доступа IoT».
fn security_info_tab(app: &mut App, ui: &mut egui::Ui, id: DevId) {
    let Some(dev_snap) = app.topo.device(id).cloned() else {
        return;
    };

    ui.strong("Нормативно-правовая база РФ (НПА) для данного устройства / СЗИ");
    ui.add_space(4.0);
    for r in crate::security::legal_info_for_device(&dev_snap) {
        ui.group(|ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(r.doc_id)
                        .strong()
                        .color(egui::Color32::from_rgb(94, 178, 242)),
                );
                ui.label(RichText::new(r.title).strong());
            });
            ui.label(RichText::new(format!("Применимость: {}", r.applicability)).small());
            ui.label(
                RichText::new(format!("Меры ИБ: {}", r.measures))
                    .small()
                    .color(theme::muted()),
            );
        });
    }

    ui.add_space(8.0);
    ui.separator();
    ui.strong("Параметры защиты устройства (СЗИ / L2 / L3 / ГОСТ СКЗИ)");
    if let Some(d) = app.topo.device_mut(id) {
        if d.kind.is_switch() {
            ui.checkbox(&mut d.security.dhcp_snooping, "DHCP Snooping (защита от Rogue DHCP)");
            ui.checkbox(&mut d.security.dai_enabled, "Dynamic ARP Inspection — DAI (защита от ARP Spoofing / MITM)");
            ui.checkbox(&mut d.security.port_security, "Port Security (защита от MAC Flooding)");
        }
        if d.kind.is_router() {
            ui.checkbox(&mut d.security.urpf_enabled, "Unicast RPF — uRPF (защита от IP Spoofing)");
            ui.horizontal(|ui| {
                ui.label("Зона безопасности МЭ:");
                egui::ComboBox::from_id_salt(("sec_zone", id))
                    .selected_text(&d.security.security_zone)
                    .show_ui(ui, |ui| {
                        for z in ["Trust", "DMZ", "Untrust"] {
                            ui.selectable_value(&mut d.security.security_zone, z.to_string(), z);
                        }
                    });
            });
        }
        if matches!(d.kind, DevKind::Ngfw | DevKind::IdsIps) {
            ui.checkbox(&mut d.security.ips_enabled, "СОВ / IPS сигнатурный анализ включён");
            ui.checkbox(&mut d.security.ips_inline_block, "Режим IPS Inline Block (активная блокировка атак)");
        }
        if d.kind == DevKind::CryptoGateway {
            ui.horizontal(|ui| {
                ui.label("Класс СКЗИ (ФСБ № 378):");
                egui::ComboBox::from_id_salt(("gost_cls", id))
                    .selected_text(&d.security.gost_class)
                    .show_ui(ui, |ui| {
                        for cls in ["КС1", "КС2", "КС3"] {
                            ui.selectable_value(&mut d.security.gost_class, cls.to_string(), cls);
                        }
                    });
                ui.label("Шифр ГОСТ:");
                egui::ComboBox::from_id_salt(("gost_ciph", id))
                    .selected_text(&d.security.gost_cipher)
                    .show_ui(ui, |ui| {
                        for c in ["Кузнечик", "Магма", "ГОСТ TLS"] {
                            ui.selectable_value(&mut d.security.gost_cipher, c.to_string(), c);
                        }
                    });
            });
        }
    }

    // Автоматический расчёт криптозащиты IoT исходя из подключённого СКЗИ / IPsec / Wi-Fi
    if dev_snap.kind.is_iot() {
        let (eff_mode, eff_src) = engine::effective_iot_crypto(&app.topo, id);
        let col = if eff_mode.is_encrypted() {
            egui::Color32::from_rgb(76, 196, 120)
        } else {
            egui::Color32::from_rgb(236, 140, 56)
        };
        ui.add_space(6.0);
        ui.group(|ui| {
            ui.horizontal_wrapped(|ui| {
                ui.strong("Защита канала IoT (определяется по топологии):");
                ui.label(RichText::new(eff_mode.title_ru()).strong().color(col));
            });
            ui.label(RichText::new(format!("Источник защиты: {eff_src}")).small());
            ui.label(
                RichText::new(
                    "Защита назначается автоматически при подключении СКЗИ (ГОСТ-шлюза), настройке IPsec на маршрутизаторе или Wi-Fi WPA2/WPA3.",
                )
                .small()
                .color(theme::muted()),
            );
        });
    }
    if dev_snap.server.iot.enabled || dev_snap.kind.is_iot_gateway() {
        let (eff_mode, eff_src) = engine::effective_iot_server_crypto(&app.topo, id);
        let col = if eff_mode.is_encrypted() {
            egui::Color32::from_rgb(76, 196, 120)
        } else {
            egui::Color32::from_rgb(236, 140, 56)
        };
        ui.add_space(6.0);
        ui.group(|ui| {
            ui.horizontal_wrapped(|ui| {
                ui.strong("Защита IoT-сервера (определяется по топологии):");
                ui.label(RichText::new(eff_mode.title_ru()).strong().color(col));
            });
            ui.label(RichText::new(format!("Источник защиты: {eff_src}")).small());
        });
    }

    // Журнал аудита доступа IoT (для IoT-устройств и IoT-серверов/шлюзов)
    let iot_log: Vec<IotAccessEvent> = app
        .topo
        .device(id)
        .map(|d| {
            if d.kind.is_iot() {
                d.iot.access_log.clone()
            } else {
                d.server.iot.access_log.clone()
            }
        })
        .unwrap_or_default();

    if dev_snap.kind.is_iot() || dev_snap.server.iot.enabled || dev_snap.kind.is_iot_gateway() {
        ui.add_space(8.0);
        ui.separator();
        ui.strong(format!("Журнал аудита доступа IoT ({})", iot_log.len()));
        if iot_log.is_empty() {
            ui.label(
                RichText::new("Записей доступа пока нет (появятся при регистрации, чтении и управлении IoT).")
                    .small()
                    .color(theme::muted()),
            );
        } else {
            egui::Grid::new(("iot_access_log_grid", id))
                .striped(true)
                .spacing([8.0, 4.0])
                .show(ui, |ui| {
                    ui.strong("Тик");
                    ui.strong("Актор (Кто)");
                    ui.strong("IP / MAC");
                    ui.strong("Действие");
                    ui.strong("СКЗИ / Протокол");
                    ui.strong("Итог");
                    ui.end_row();
                    for ev in iot_log.iter().rev().take(40) {
                        ui.label(ev.tick.to_string());
                        ui.label(&ev.actor_name);
                        ui.label(format!(
                            "{} / {}",
                            ev.actor_ip
                                .map(|x| x.to_string())
                                .unwrap_or_else(|| "—".into()),
                            ev.actor_mac
                        ));
                        ui.label(&ev.action);
                        ui.label(&ev.crypto_used);
                        let col = if ev.allowed {
                            egui::Color32::from_rgb(76, 196, 120)
                        } else {
                            egui::Color32::from_rgb(228, 78, 78)
                        };
                        ui.label(
                            RichText::new(if ev.allowed { "OK" } else { "ОТКАЗ" }).color(col),
                        );
                        ui.end_row();
                    }
                });
        }
    }

    // Если это SIEM-сервер — показываем кнопку быстрого перехода в Центр ИБ
    if dev_snap.kind == DevKind::SiemServer {
        ui.add_space(8.0);
        if ui.button("Открыть журнал SIEM и Центр безопасности (ИБ)").clicked() {
            app.sec_ui.tab = 2;
            app.sec_ui.open = true;
        }
    }
}

/// Приложение «IoT Монитор» на компьютере (PC/Laptop) и сервере (Server/SIEM/AAA).
/// Показывает состояние всех IoT-устройств в сети, их сетевую доступность, телеметрию,
/// фактическую защиту (СКЗИ / IPsec / Wi-Fi) и журнал аудита доступа.
fn iot_monitor_app(app: &mut App, st: &mut DeviceUi, ui: &mut egui::Ui, id: DevId) {
    ui.horizontal(|ui| {
        if ui.button("← Назад").clicked() {
            st.desk = DesktopApp::Menu;
        }
        ui.label(RichText::new("Мониторинг состояния IoT-устройств").strong());
    });
    ui.separator();

    if !st.iot_msg.is_empty() {
        ui.label(RichText::new(&st.iot_msg).color(theme::accent()));
    }

    let iot_ids: Vec<DevId> = app
        .topo
        .devices
        .values()
        .filter(|d| d.kind.is_iot())
        .map(|d| d.id)
        .collect();

    if iot_ids.is_empty() {
        ui.label(
            RichText::new("В топологии пока нет IoT-устройств. Добавьте камеру, датчик, термостат или лампу из палитры «IoT».")
                .color(theme::muted()),
        );
        return;
    }

    let mut pending_poll: Option<DevId> = None;
    let mut pending_toggle: Option<DevId> = None;

    egui::Grid::new(("iot_mon_grid", id))
        .striped(true)
        .spacing([10.0, 6.0])
        .show(ui, |ui| {
            ui.strong("Устройство");
            ui.strong("IP-адрес");
            ui.strong("Связь");
            ui.strong("Состояние / Телеметрия");
            ui.strong("Защита (СКЗИ / Сеть)");
            ui.strong("Действия");
            ui.end_row();

            for &iot_id in &iot_ids {
                let Some(d) = app.topo.device(iot_id) else {
                    continue;
                };
                let is_off = d.iot.state.eq_ignore_ascii_case("off");
                let ip = d.l3_ifaces().first().map(|(_, n)| n.addr);
                let ping_ok = ip
                    .map(|dst| engine::simulate_ping(&app.topo, id, dst, None).success)
                    .unwrap_or(false);
                let reachable = !is_off && ping_ok;
                let can_power_on = ping_ok;
                let (eff_crypto, eff_src) = engine::effective_iot_crypto(&app.topo, iot_id);
                let tele = if is_off {
                    "— (выключено, нет отклика)".to_string()
                } else {
                    engine::iot_read(&app.topo, iot_id)
                        .unwrap_or_else(|_| format!("{} (не зарег.)", d.iot.state))
                };

                ui.label(format!("{} ({})", d.name, d.kind.model()));
                ui.label(ip.map(|x| x.to_string()).unwrap_or_else(|| "—".into()));
                let (link_text, link_col) = if is_off {
                    ("Нет отклика (off)", theme::muted())
                } else if reachable {
                    ("Доступен", egui::Color32::from_rgb(76, 196, 120))
                } else {
                    ("Нет связи", egui::Color32::from_rgb(228, 78, 78))
                };
                ui.label(RichText::new(link_text).color(link_col));
                ui.label(if is_off {
                    RichText::new(tele).color(theme::muted())
                } else {
                    RichText::new(tele)
                });

                let sec_col = if eff_crypto.is_encrypted() {
                    egui::Color32::from_rgb(76, 196, 120)
                } else {
                    egui::Color32::from_rgb(236, 140, 56)
                };
                ui.label(RichText::new(eff_crypto.title_ru()).color(sec_col))
                    .on_hover_text(eff_src);

                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(!is_off && reachable, egui::Button::new("Опросить"))
                        .clicked()
                    {
                        pending_poll = Some(iot_id);
                    }
                    let toggle_lbl = if is_off { "Вкл." } else { "Выкл." };
                    if ui
                        .add_enabled(can_power_on && d.iot.registered, egui::Button::new(toggle_lbl))
                        .clicked()
                    {
                        pending_toggle = Some(iot_id);
                    }
                });
                ui.end_row();
            }
        });

    if let Some(target_iot) = pending_poll {
        match engine::iot_read_by(&mut app.topo, target_iot, Some(id)) {
            Ok(v) => {
                st.iot_msg = format!("Опрос: {v}");
                app.log_line(format!("[IoT Монитор] {v}"));
            }
            Err(e) => {
                st.iot_msg = format!("Ошибка опроса: {e}");
            }
        }
    }
    if let Some(target_iot) = pending_toggle {
        match engine::iot_toggle_by(&mut app.topo, target_iot, Some(id)) {
            Ok(v) => {
                st.iot_msg = format!("Управление: {v}");
                app.log_line(format!("[IoT Монитор] {v}"));
            }
            Err(e) => {
                st.iot_msg = format!("Отказ управления: {e}");
            }
        }
    }

    // Сводный журнал аудита доступа IoT по всей топологии
    let mut all_logs: Vec<(String, IotAccessEvent)> = Vec::new();
    for d in app.topo.devices.values() {
        if d.kind.is_iot() {
            for ev in &d.iot.access_log {
                all_logs.push((d.name.clone(), ev.clone()));
            }
        }
    }
    all_logs.sort_by_key(|(_, e)| std::cmp::Reverse(e.tick));

    ui.add_space(10.0);
    ui.separator();
    ui.strong(format!("Журнал аудита доступа к IoT ({})", all_logs.len()));
    if all_logs.is_empty() {
        ui.label(
            RichText::new("Нажмите «Опросить» или «Перекл.» на доступном IoT-устройстве — событие зафиксируется здесь.")
                .small()
                .color(theme::muted()),
        );
    } else {
        egui::Grid::new(("iot_mon_audit", id))
            .striped(true)
            .spacing([8.0, 4.0])
            .show(ui, |ui| {
                ui.strong("Тик");
                ui.strong("IoT-узел");
                ui.strong("Актор (ПК / Сервер)");
                ui.strong("Действие");
                ui.strong("Защита (СКЗИ)");
                ui.strong("Итог");
                ui.end_row();
                for (dev_name, ev) in all_logs.iter().take(40) {
                    ui.label(ev.tick.to_string());
                    ui.label(dev_name);
                    ui.label(format!(
                        "{} ({})",
                        ev.actor_name,
                        ev.actor_ip
                            .map(|x| x.to_string())
                            .unwrap_or_else(|| "—".into())
                    ));
                    ui.label(&ev.action);
                    ui.label(&ev.crypto_used);
                    let col = if ev.allowed {
                        egui::Color32::from_rgb(76, 196, 120)
                    } else {
                        egui::Color32::from_rgb(228, 78, 78)
                    };
                    ui.label(RichText::new(if ev.allowed { "OK" } else { "ОТКАЗ" }).color(col));
                    ui.end_row();
                }
            });
    }
}
