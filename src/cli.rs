//! CLI-движок NTS: режимы, сокращения команд, TAB-автодополнение,
//! конфигурация VLAN, маршрутизации, туннелей, IPsec, ACL, SNMP.

use crate::engine;
use crate::model::*;
use std::net::Ipv4Addr;

// ---------------------------------------------------------------------------
// Режимы
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    User,
    Priv,
    Config,
    Iface,
    Vlan,
    Ospf,
    Rip,
    Acl,
    Crypto,
}

const USER_PRIV: &[Mode] = &[Mode::User, Mode::Priv];
const PRIV: &[Mode] = &[Mode::Priv];
const CONFIG: &[Mode] = &[Mode::Config];
const IFACE: &[Mode] = &[Mode::Iface];
const VLAN_MODE: &[Mode] = &[Mode::Vlan];
const OSPF_MODE: &[Mode] = &[Mode::Ospf];
const RIP_MODE: &[Mode] = &[Mode::Rip];
const ACL_MODE: &[Mode] = &[Mode::Acl];
const CRYPTO_MODE: &[Mode] = &[Mode::Crypto];
const PRIV_CONFIG: &[Mode] = &[Mode::Priv, Mode::Config];
const ALL_MODES: &[Mode] = &[
    Mode::User,
    Mode::Priv,
    Mode::Config,
    Mode::Iface,
    Mode::Vlan,
    Mode::Ospf,
    Mode::Rip,
    Mode::Acl,
    Mode::Crypto,
];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LineKind {
    Normal,
    Command,
    Info,
    Error,
    Ok,
}

#[derive(Clone, Debug)]
pub struct TermLine {
    pub kind: LineKind,
    pub text: String,
}

// ---------------------------------------------------------------------------
// Спецификации команд
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
pub struct CmdSpec {
    pub id: &'static str,
    pub path: &'static [&'static str],
    /// Подсказка по аргументам: "", "IP", "IP MASK", "IFACE", "NAME", "VLAN",
    /// "ACL", "IN|OUT", "LIST", "STR"
    pub args: &'static str,
    pub help: &'static str,
    pub modes: &'static [Mode],
}

macro_rules! c {
    ($id:expr, $path:expr, $args:expr, $help:expr, $modes:expr) => {
        CmdSpec {
            id: $id,
            path: $path,
            args: $args,
            help: $help,
            modes: $modes,
        }
    };
}

pub static SPECS: &[CmdSpec] = &[
    c!("enable", &["enable"], "", "Перейти в привилегированный режим", &[Mode::User]),
    c!("disable", &["disable"], "", "Вернуться в пользовательский режим", PRIV),
    c!("exit", &["exit"], "", "Выйти из текущего режима", &[Mode::User, Mode::Priv, Mode::Config, Mode::Iface, Mode::Vlan, Mode::Ospf, Mode::Rip, Mode::Acl, Mode::Crypto]),
    c!("end", &["end"], "", "Вернуться в привилегированный режим", &[Mode::Config, Mode::Iface, Mode::Vlan, Mode::Ospf, Mode::Acl, Mode::Crypto]),
    c!("help", &["help"], "", "Справка по командам и шаблоны для устройства", ALL_MODES),
    c!("show_version", &["show", "version"], "", "Версия ПО и устройства", USER_PRIV),
    c!("show_run", &["show", "running-config"], "", "Текущая конфигурация", PRIV),
    c!("show_start", &["show", "startup-config"], "", "Сохранённая конфигурация", PRIV),
    c!("show_ip_brief", &["show", "ip", "interface", "brief"], "", "Краткий статус IP-интерфейсов", PRIV),
    c!("show_interfaces", &["show", "interfaces"], "IFACE", "Параметры интерфейсов", PRIV),
    c!("show_if_status", &["show", "interfaces", "status"], "", "Таблица статусов портов", PRIV),
    c!("show_trunk", &["show", "interfaces", "trunk"], "", "Состояние trunk-портов", PRIV),
    c!("show_poe", &["show", "poe"], "", "Состояние PoE (для PoE-коммутаторов)", PRIV),
    c!("show_wireless", &["show", "wireless"], "", "Беспроводной интерфейс и безопасность", PRIV),
    c!("show_nat", &["show", "ip", "nat"], "", "Конфигурация NAT и трансляции PAT", PRIV),
    c!("nat_inside", &["ip", "nat", "inside"], "IFACE", "Внутренний интерфейс NAT", &[Mode::Config, Mode::Iface]),
    c!("nat_outside", &["ip", "nat", "outside"], "IFACE", "Внешний интерфейс NAT", &[Mode::Config, Mode::Iface]),
    c!("nat_enable", &["ip", "nat", "enable"], "", "Включить NAT (PAT)", CONFIG),
    c!("wifi_ssid", &["wireless", "ssid"], "STR", "SSID точки доступа или целевой сети", CONFIG),
    c!("wifi_security", &["wireless", "security"], "STR", "Режим защиты: open | wpa2 | wpa3", CONFIG),
    c!("wifi_password", &["wireless", "password"], "STR", "Пароль WPA2/WPA3", CONFIG),
    c!("wifi_channel", &["wireless", "channel"], "NUM", "Канал Wi-Fi (1–13 для 2.4 ГГц)", CONFIG),
    c!("wifi_mode", &["wireless", "mode"], "STR", "Режим: ap | client-bridge (Media Bridge)", CONFIG),
    c!("wifi_enable", &["wireless", "enable"], "", "Включить радио/адаптер", CONFIG),
    c!("wifi_disable", &["wireless", "disable"], "", "Выключить радио/адаптер", CONFIG),
    c!("show_lldp", &["show", "lldp", "neighbors"], "", "Соседи LLDP", PRIV),
    c!("show_system", &["show", "system"], "", "Системная информация", PRIV),
    c!("sw_trunk_encap", &["switchport", "trunk", "encapsulation"], "STR", "Инкапсуляция dot1q", IFACE),
    c!("show_ip_route", &["show", "ip", "route"], "", "Таблица маршрутизации", PRIV),
    c!("show_vlan", &["show", "vlan"], "", "Список VLAN", PRIV),
    c!("show_vlan_brief", &["show", "vlan", "brief"], "", "Краткий список VLAN", PRIV),
    c!("show_ospf", &["show", "ip", "ospf"], "", "Состояние OSPF", PRIV),
    c!("show_ospf_neighbor", &["show", "ip", "ospf", "neighbor"], "", "Соседи OSPF", PRIV),
    c!("show_acl", &["show", "access-lists"], "", "Списки контроля доступа", PRIV),
    c!("show_ip_acl", &["show", "ip", "access-lists"], "", "Списки контроля доступа", PRIV),
    c!("show_crypto_map", &["show", "crypto", "map"], "", "Crypto map / VPN", PRIV),
    c!("show_crypto_sa", &["show", "crypto", "ipsec", "sa"], "", "Состояние IPsec SA", PRIV),
    c!("show_isakmp", &["show", "crypto", "isakmp", "sa"], "", "Состояние IKE SA", PRIV),
    c!("show_snmp", &["show", "snmp"], "", "Параметры SNMP", PRIV),
    c!("show_snmp_traps", &["show", "snmp", "traps"], "", "Журнал принятых SNMP Trap (SNMP Manager)", USER_PRIV),
    c!("test_snmp_trap", &["test", "snmp", "trap"], "STR", "Отправить тестовую SNMP-ловушку", PRIV),
    c!("snmpget", &["snmpget"], "IP STR STR", "SNMP Get запрос (snmpget <ip> <community> <oid>)", USER_PRIV),
    c!("snmpwalk", &["snmpwalk"], "IP STR STR", "SNMP Walk обход MIB (snmpwalk <ip> <community> [oid])", USER_PRIV),
    c!("snmpset", &["snmpset"], "IP STR STR STR", "SNMP Set запись MIB (snmpset <ip> <community> <oid> <val>)", USER_PRIV),
    c!("show_cdp", &["show", "cdp", "neighbors"], "detail", "Соседи CDP/LLDP", PRIV),
    c!("show_stp", &["show", "spanning-tree"], "", "Состояние STP", PRIV),
    c!("show_mac", &["show", "mac", "address-table"], "", "Таблица MAC-адресов", PRIV),
    c!("show_arp", &["show", "arp"], "", "ARP-таблица", PRIV),
    c!("show_clock", &["show", "clock"], "", "Системное время", PRIV),
    c!("show_users", &["show", "users"], "", "Активные сессии", PRIV),
    c!("show_ip_proto", &["show", "ip", "protocols"], "", "Протоколы маршрутизации", PRIV),
    c!("ping", &["ping"], "IP", "Проверка доступности (ICMP)", USER_PRIV),
    c!("traceroute", &["traceroute"], "IP", "Трассировка маршрута", USER_PRIV),
    c!("configure", &["configure", "terminal"], "", "Режим глобальной конфигурации", PRIV),
    c!("write", &["write", "memory"], "", "Сохранить конфигурацию", PRIV),
    c!("write", &["write"], "", "Сохранить конфигурацию в NVRAM (как write memory)", PRIV),
    c!("copy_run_start", &["copy", "running-config", "startup-config"], "", "Сохранить конфигурацию", PRIV),
    c!("hostname", &["hostname"], "NAME", "Имя устройства", CONFIG),
    c!("interface", &["interface"], "IFACE", "Перейти к настройке интерфейса", CONFIG),
    c!("vlan_cmd", &["vlan"], "VLAN", "Создать VLAN и перейти в его контекст", CONFIG),
    c!("ip_route", &["ip", "route"], "IP MASK IP", "Статический маршрут", CONFIG),
    c!("ip_access_list", &["ip", "access-list"], "STR NAME", "Создать ACL (standard|extended)", CONFIG),
    c!("router_ospf", &["router", "ospf"], "NUM", "Включить OSPF", CONFIG),
    c!("router_rip", &["router", "rip"], "", "Включить RIP (RIPv2)", CONFIG),
    c!("rip_version", &["version"], "NUM", "Версия RIP (2)", RIP_MODE),
    c!("rip_network", &["network"], "IP", "Сеть для анонса RIP", RIP_MODE),
    c!("rip_auto", &["auto-summary"], "", "Автосуммаризация (no — выключить)", RIP_MODE),
    c!("rip_passive", &["passive-interface"], "IFACE", "Пассивный интерфейс RIP", RIP_MODE),
    c!("show_ip_rip", &["show", "ip", "rip"], "", "Состояние RIP", PRIV),
    c!("snmp_community", &["snmp-server", "community"], "STR STR", "SNMP community (ro|rw)", CONFIG),
    c!("snmp_location", &["snmp-server", "location"], "STR", "SNMP location", CONFIG),
    c!("snmp_contact", &["snmp-server", "contact"], "STR", "SNMP contact", CONFIG),
    c!("snmp_traps", &["snmp-server", "enable", "traps"], "", "Включить SNMP-ловушки", CONFIG),
    c!("snmp_host", &["snmp-server", "host"], "IP", "Получатель SNMP-ловушек", CONFIG),
    c!("voip_sip_server", &["sip-server"], "IP", "Адрес SIP-регистратора (АТС)", CONFIG),
    c!("voip_number", &["number"], "NUM", "Внутренний номер телефона", CONFIG),
    c!("voip_protocol", &["protocol"], "STR", "Протокол: sip | sccp", CONFIG),
    c!("voip_codec", &["codec"], "STR", "Кодек: g711 | g729", CONFIG),
    c!("voip_register", &["register"], "", "Зарегистрироваться на АТС", CONFIG),
    c!("pbx_domain", &["domain"], "STR", "SIP-домен АТС", CONFIG),
    c!("pbx_extension", &["extension"], "NUM IP", "Абонент АТС: номер и IP", CONFIG),
    c!("call", &["call"], "NUM", "Позвонить на внутренний номер", USER_PRIV),
    c!("show_voip", &["show", "voip"], "", "Параметры IP-телефонии", PRIV),
    c!("show_pbx", &["show", "pbx"], "", "Таблица абонентов АТС", PRIV),
    c!("stp_mode", &["spanning-tree", "mode"], "STR", "Режим STP (stp|rstp|mstp)", CONFIG),
    c!("stp_priority", &["spanning-tree", "priority"], "NUM", "Приоритет моста", CONFIG),
    c!("crypto_isakmp", &["crypto", "isakmp", "policy"], "NUM STR", "Политика IKE", CONFIG),
    c!("crypto_transform", &["crypto", "ipsec", "transform-set"], "NAME STR", "Transform-set IPsec", CONFIG),
    c!("crypto_map", &["crypto", "map"], "NAME NUM STR", "Создать crypto map", CONFIG),
    c!("crypto_key", &["crypto", "isakmp", "key"], "STR IP", "Pre-shared key для пира", CONFIG),
    c!("do", &["do"], "STR", "Выполнить привилегированную команду", CONFIG),
    // --- режим интерфейса ---
    c!("ip_address", &["ip", "address"], "IP MASK", "Назначить IP-адрес", IFACE),
    c!("shutdown", &["shutdown"], "", "Отключить интерфейс", IFACE),
    c!("description", &["description"], "STR", "Описание интерфейса", IFACE),
    c!("switchport_mode", &["switchport", "mode"], "STR", "Режим порта access|trunk", IFACE),
    c!("switchport_access", &["switchport", "access", "vlan"], "VLAN", "VLAN доступа", IFACE),
    c!("switchport_native", &["switchport", "trunk", "native", "vlan"], "VLAN", "Native VLAN транка", IFACE),
    c!("switchport_allowed", &["switchport", "trunk", "allowed", "vlan"], "LIST", "Разрешённые VLAN транка", IFACE),
    c!("switchport", &["switchport"], "", "Включить коммутацию (отключается через no switchport)", IFACE),
    c!("ip_access_group", &["ip", "access-group"], "ACL IN|OUT", "Применить ACL к интерфейсу", IFACE),
    c!("ip_ospf", &["ip", "ospf"], "NUM STR NUM", "Включить OSPF на интерфейсе", IFACE),
    c!("crypto_map_apply", &["crypto", "map"], "NAME", "Применить crypto map к интерфейсу", IFACE),
    c!("tunnel_source", &["tunnel", "source"], "IP", "Источник туннеля", IFACE),
    c!("tunnel_destination", &["tunnel", "destination"], "IP", "Назначение туннеля", IFACE),
    c!("tunnel_mode", &["tunnel", "mode"], "STR", "Режим туннеля gre|ipip", IFACE),
    // --- VLAN ---
    c!("vlan_name", &["name"], "STR", "Имя VLAN", VLAN_MODE),
    // --- OSPF ---
    c!("ospf_network", &["network"], "IP IP IP", "Сеть OSPF: network <net> <wildcard> area <id>", OSPF_MODE),
    c!("ospf_router_id", &["router-id"], "IP", "Router-ID OSPF", OSPF_MODE),
    // --- ACL ---
    c!("acl_permit", &["permit"], "STR IP IP", "Правило permit", ACL_MODE),
    c!("acl_deny", &["deny"], "STR IP IP", "Правило deny", ACL_MODE),
    // --- crypto map ---
    c!("cm_peer", &["set", "peer"], "IP", "IP-адрес пира", CRYPTO_MODE),
    c!("cm_transform", &["set", "transform-set"], "NAME", "Transform-set", CRYPTO_MODE),
    c!("cm_acl", &["match", "address"], "ACL", "ACL интересного трафика", CRYPTO_MODE),
    c!("cm_psk", &["set", "psk"], "STR", "Pre-shared key", CRYPTO_MODE),
];

// ---------------------------------------------------------------------------
// Сессия CLI
// ---------------------------------------------------------------------------

pub struct CliSession {
    pub dev: DevId,
    pub mode: Mode,
    pub ctx_iface: Option<String>,
    pub ctx_vlan: Option<u16>,
    pub ctx_acl: Option<String>,
    pub ctx_crypto: Option<(String, u16)>,
    pub input: String,
    pub output: Vec<TermLine>,
    pub history: Vec<String>,
    pub hist_pos: usize,
    pub scroll_end: bool,
    pub queued_sim_ping: Option<(Ipv4Addr, u32)>,
    pub more_queue: std::collections::VecDeque<TermLine>,
    pub ssh_target: Option<DevId>,
}

impl CliSession {
    pub fn new(topo: &Topology, dev: DevId) -> Self {
        let mut s = Self {
            dev,
            mode: Mode::User,
            ctx_iface: None,
            ctx_vlan: None,
            ctx_acl: None,
            ctx_crypto: None,
            input: String::new(),
            output: Vec::new(),
            history: Vec::new(),
            hist_pos: 0,
            scroll_end: true,
            queued_sim_ping: None,
            more_queue: std::collections::VecDeque::new(),
            ssh_target: None,
        };
        if let Some(d) = topo.device(dev) {
            if d.kind.category() == Category::EndDevices {
                s.push(
                    LineKind::Info,
                    format!("NTS Host {} ({}) · ipconfig / ip a / ping / tracert / ssh <ip>", d.name, d.model()),
                );
            } else {
                s.push(
                    LineKind::Info,
                    format!("{} — {}", d.model(), d.version_line()),
                );
                s.push(
                    LineKind::Info,
                    "Нажмите ? (без Enter) для справки, TAB — автодополнение, Ctrl+Z — end.".to_string(),
                );
            }
        }
        s
    }

    /// Промпт с учётом выбранного скина CLI (0=Cisco, 1=Windows, 2=Linux, 3=macOS).
    pub fn os_prompt(&self, topo: &Topology, skin: u8) -> String {
        let is_end = topo
            .device(self.dev)
            .map(|d| d.kind.category() == Category::EndDevices)
            .unwrap_or(false);
        if is_end && self.mode == Mode::User {
            let host = topo
                .device(self.dev)
                .map(|d| d.name.to_lowercase().replace(' ', "-"))
                .unwrap_or_else(|| "pc".to_string());
            return match skin {
                1 => "C:\\Users\\Admin>".to_string(),
                2 => format!("admin@{host}:~$"),
                3 => format!("{host}:~ admin%"),
                _ => "C:\\>".to_string(),
            };
        }
        self.prompt(topo)
    }

    pub fn prompt(&self, topo: &Topology) -> String {
        let name = topo
            .device(self.dev)
            .map(|d| d.name.clone())
            .unwrap_or_else(|| "device".to_string());
        match self.mode {
            Mode::User => format!("{name}>"),
            Mode::Priv => format!("{name}#"),
            Mode::Config => format!("{name}(config)#"),
            Mode::Iface => format!("{name}(config-if)#"),
            Mode::Vlan => {
                let v = self.ctx_vlan.unwrap_or(1);
                format!("{name}(config-vlan{v})#")
            }
            Mode::Ospf | Mode::Rip => format!("{name}(config-router)#"),
            Mode::Acl => {
                let kind = self
                    .ctx_acl
                    .as_ref()
                    .and_then(|n| topo.device(self.dev).and_then(|d| d.acl(n).map(|a| a.kind)))
                    .map(|k| {
                        if k == AclKind::Standard {
                            "std"
                        } else {
                            "ext"
                        }
                    })
                    .unwrap_or("ext");
                format!("{name}(config-{kind}-nacl)#")
            }
            Mode::Crypto => format!("{name}(config-crypto-map)#"),
        }
    }

    pub fn push(&mut self, kind: LineKind, text: impl Into<String>) {
        let text = text.into();
        for line in text.split('\n') {
            self.output.push(TermLine {
                kind,
                text: line.to_string(),
            });
        }
        if self.output.len() > 3000 {
            let cut = self.output.len() - 3000;
            self.output.drain(0..cut);
        }
        self.scroll_end = true;
    }

    fn err(&mut self, t: impl Into<String>) {
        let t = t.into();
        self.push(LineKind::Error, format!("% {t}"));
    }

    fn ok(&mut self, t: impl Into<String>) {
        self.push(LineKind::Ok, t);
    }

    fn info(&mut self, t: impl Into<String>) {
        self.push(LineKind::Info, t);
    }

    pub fn history_prev(&mut self) {
        if self.history.is_empty() {
            return;
        }
        if self.hist_pos > 0 {
            self.hist_pos -= 1;
        }
        self.input = self.history[self.hist_pos].clone();
    }

    pub fn history_next(&mut self) {
        if self.history.is_empty() {
            return;
        }
        if self.hist_pos + 1 < self.history.len() {
            self.hist_pos += 1;
            self.input = self.history[self.hist_pos].clone();
        } else {
            self.hist_pos = self.history.len();
            self.input.clear();
        }
    }

    // -----------------------------------------------------------------------
    // Выполнение
    // -----------------------------------------------------------------------

    pub fn execute(&mut self, topo: &mut Topology, raw: &str) {
        self.execute_with_skin(topo, raw, 0, false);
    }

    /// Выполнение команды с учётом скина ОС (промпт, ipconfig/ip a/ssh/clear) и постраничного --More--.
    pub fn execute_with_skin(&mut self, topo: &mut Topology, raw: &str, skin: u8, paging: bool) {
        if !topo.device(self.dev).map(|d| d.powered_on).unwrap_or(false) {
            self.input.clear();
            self.push(
                LineKind::Error,
                "% Устройство выключено (PWR OFF) — консоль CLI недоступна".to_string(),
            );
            return;
        }
        let line = raw.trim().to_string();
        if line.is_empty() {
            return;
        }
        let prompt = self.os_prompt(topo, skin);
        self.push(LineKind::Command, format!("{prompt} {line}"));
        self.input.clear();
        self.history.push(line.clone());
        self.hist_pos = self.history.len();
        self.more_queue.clear();

        let before_len = self.output.len();

        // Универсальные команды терминалов ОС (Windows / Linux / macOS) и Cisco
        let low = line.to_ascii_lowercase();
        if low == "clear" || low == "cls" {
            self.output.clear();
            self.more_queue.clear();
            return;
        }
        if low == "ipconfig" || low == "ipconfig /all" || low == "ifconfig" || low == "ip a" || low == "ip addr" {
            self.cmd_os_ip_info(topo, low.starts_with("ipconfig") || skin == 1);
            self.apply_paging(before_len, paging);
            return;
        }
        if low == "arp -a" || low == "arp" {
            let txt = show_arp(topo, self.dev);
            self.push(LineKind::Normal, txt);
            self.apply_paging(before_len, paging);
            return;
        }
        if let Some(rest) = low.strip_prefix("tracert ") {
            let alias = format!("traceroute {}", rest.trim());
            self.execute_tokens(topo, &alias);
            self.apply_paging(before_len, paging);
            return;
        }
        if low == "ssh" || low.starts_with("ssh ") {
            self.cmd_ssh(topo, &line);
            return;
        }

        // do <команда> из режима конфигурации
        if self.mode != Mode::User && self.mode != Mode::Priv {
            if let Some(rest) = line.strip_prefix("do ") {
                let saved = self.mode;
                self.mode = Mode::Priv;
                self.execute_tokens(topo, rest.trim());
                self.mode = saved;
                self.apply_paging(before_len, paging);
                return;
            }
        }
        self.execute_tokens(topo, &line);
        self.apply_paging(before_len, paging);
    }

    fn apply_paging(&mut self, before_len: usize, paging: bool) {
        const PAGE_LIMIT: usize = 20;
        if !paging || self.output.len() <= before_len + PAGE_LIMIT {
            return;
        }
        let split_at = before_len + PAGE_LIMIT;
        let rest: Vec<TermLine> = self.output.drain(split_at..).collect();
        self.more_queue.extend(rest);
    }

    pub fn advance_more(&mut self, lines: usize) {
        for _ in 0..lines {
            if let Some(l) = self.more_queue.pop_front() {
                self.output.push(l);
            } else {
                break;
            }
        }
        self.scroll_end = true;
    }

    fn cmd_os_ip_info(&mut self, topo: &Topology, windows_fmt: bool) {
        let Some(d) = topo.device(self.dev) else {
            return;
        };
        if windows_fmt {
            self.push(LineKind::Info, format!("Windows IP Configuration — {}", d.name));
            for p in &d.ports {
                let state = if p.enabled { "up" } else { "down" };
                let ip = p.ip.map(|n| n.addr.to_string()).unwrap_or_else(|| "не назначен".into());
                let mask = p.ip.map(|n| n.mask().to_string()).unwrap_or_else(|| "—".into());
                self.push(LineKind::Normal, format!("Ethernet adapter {} ({state}):", p.name));
                self.push(LineKind::Normal, format!("   Physical Address. . . . . : {}", p.mac));
                self.push(LineKind::Normal, format!("   IPv4 Address. . . . . . . : {ip}"));
                self.push(LineKind::Normal, format!("   Subnet Mask . . . . . . . : {mask}"));
            }
            if let Some(gw) = d.gateway {
                self.push(LineKind::Normal, format!("   Default Gateway . . . . . : {gw}"));
            }
            if let Some(dns) = d.dns {
                self.push(LineKind::Normal, format!("   DNS Servers . . . . . . . : {dns}"));
            }
        } else {
            for (idx, p) in d.ports.iter().enumerate() {
                let st = if p.enabled { "UP" } else { "DOWN" };
                self.push(LineKind::Normal, format!("{}: {}: <BROADCAST,MULTICAST,{st}> state {st}", idx + 1, p.name));
                self.push(LineKind::Normal, format!("    link/ether {}", p.mac));
                if let Some(n) = p.ip {
                    self.push(LineKind::Normal, format!("    inet {}/{} scope global {}", n.addr, n.prefix, p.name));
                }
            }
            if let Some(gw) = d.gateway {
                self.push(LineKind::Normal, format!("    default via {gw}"));
            }
            if let Some(dns) = d.dns {
                self.push(LineKind::Normal, format!("    nameserver {dns}"));
            }
        }
    }

    fn cmd_ssh(&mut self, topo: &Topology, line: &str) {
        let target_tok = line.split_whitespace().nth(1).unwrap_or("");
        let host_part = target_tok.rsplit('@').next().unwrap_or(target_tok);
        let Ok(ip) = host_part.parse::<Ipv4Addr>() else {
            self.err("Синтаксис: ssh [user@]<ip-адрес>");
            return;
        };
        let res = engine::simulate_ping(topo, self.dev, ip, None);
        if !res.success {
            self.err(format!("ssh: connect to host {ip} port 22: {}", res.message));
            return;
        }
        let Some(target_id) = engine::device_by_ip(topo, ip) else {
            self.err(format!("ssh: узел {ip} не найден в топологии"));
            return;
        };
        let tname = topo
            .device(target_id)
            .map(|d| d.name.clone())
            .unwrap_or_else(|| ip.to_string());
        self.ok(format!("Connecting to {ip}:22 ({tname}) ... OK"));
        self.info(format!("Открыта SSH-сессия на {tname}."));
        self.ssh_target = Some(target_id);
    }

    fn execute_tokens(&mut self, topo: &mut Topology, line: &str) {
        let mut toks: Vec<String> = line.split_whitespace().map(|s| s.to_string()).collect();
        let mut neg = false;
        if toks.first().map(|s| s.eq_ignore_ascii_case("no")).unwrap_or(false) {
            neg = true;
            toks.remove(0);
            if toks.is_empty() {
                self.err("Не указана команда для отмены");
                return;
            }
        }
        let spec = match resolve(&toks, self.mode) {
            Ok((spec, consumed)) => (spec, consumed),
            Err(e) => {
                self.err(e);
                return;
            }
        };
        let (spec, n) = spec;
        let args: Vec<String> = toks[n..].to_vec();
        self.dispatch(topo, spec, &args, neg);
    }

    fn dispatch(&mut self, topo: &mut Topology, spec: &CmdSpec, args: &[String], neg: bool) {
        let dev_id = self.dev;
        match spec.id {
            "enable" => self.mode = Mode::Priv,
            "disable" => self.mode = Mode::User,
            "exit" => self.exit_mode(topo),
            "end" => {
                self.mode = Mode::Priv;
                self.clear_ctx();
            }
            "help" => self.show_help(topo),
            "show_version" => {
                if let Some(d) = topo.device(dev_id) {
                    let text = format!(
                        "{}\n{} uptime is 0 weeks, 1 day, 2 hours\nSystem serial number: ELTX{:06}\nConfiguration register is 0x2102",
                        d.version_line(),
                        d.name,
                        d.id
                    );
                    self.info(text);
                }
            }
            "show_run" => {
                if let Some(d) = topo.device(dev_id) {
                    self.push(LineKind::Normal, d.running_config());
                }
            }
            "show_start" => {
                let saved = topo.device(dev_id).and_then(|d| d.saved_config.clone());
                match saved {
                    Some(c) => self.push(LineKind::Normal, c),
                    None => self.info("Сохранённая конфигурация отсутствует (выполните write memory)"),
                }
            }
            "show_ip_brief" => {
                let text = show_ip_brief(topo, dev_id);
                self.push(LineKind::Normal, text);
            }
            "show_interfaces" => {
                let text = show_interfaces(topo, dev_id, args.first().map(|s| s.as_str()));
                self.push(LineKind::Normal, text);
            }
            "show_if_status" => {
                let text = show_if_status(topo, dev_id);
                self.push(LineKind::Normal, text);
            }
            "show_trunk" => {
                let text = show_trunk(topo, dev_id);
                self.push(LineKind::Normal, text);
            }
            "show_poe" => {
                let Some(d) = topo.device(dev_id) else { return };
                if !d.kind.supports_poe() {
                    self.err(format!(
                        "{} не поддерживает PoE (только PoE-коммутаторы)",
                        d.model()
                    ));
                } else {
                    let text = show_poe(topo, dev_id);
                    self.push(LineKind::Normal, text);
                }
            }
            "show_wireless" => {
                let text = show_wireless(topo, dev_id);
                self.push(LineKind::Normal, text);
            }
            "wifi_ssid" => self.wifi_set_ssid(topo, dev_id, args),
            "wifi_security" => self.wifi_set_security(topo, dev_id, args),
            "wifi_password" => self.wifi_set_password(topo, dev_id, args),
            "wifi_channel" => self.wifi_set_channel(topo, dev_id, args),
            "show_nat" => {
                let text = show_nat(topo, dev_id);
                self.push(LineKind::Normal, text);
            }
            "nat_inside" => self.nat_set_inside(topo, dev_id, args),
            "nat_outside" => self.nat_set_outside(topo, dev_id, args),
            "nat_enable" => {
                if let Some(d) = topo.device_mut(dev_id) {
                    d.nat.enabled = true;
                }
                self.ok("NAT включён");
            }
            "wifi_mode" => self.wifi_set_mode(topo, dev_id, args),
            "wifi_enable" => self.wifi_set_enabled(topo, dev_id, true),
            "wifi_disable" => self.wifi_set_enabled(topo, dev_id, false),
            "show_lldp" => {
                let text = show_lldp(topo, dev_id);
                self.push(LineKind::Normal, text);
            }
            "show_system" => {
                let text = show_system(topo, dev_id);
                self.push(LineKind::Normal, text);
            }
            "sw_trunk_encap" => {
                self.ok("Инкапсуляция trunk: 802.1Q (dot1q)");
            }
            "show_ip_route" => {
                let text = show_ip_route(topo, dev_id);
                self.push(LineKind::Normal, text);
            }
            "show_vlan" | "show_vlan_brief" => {
                let text = show_vlan(topo, dev_id);
                self.push(LineKind::Normal, text);
            }
            "show_ospf" => {
                let text = show_ospf(topo, dev_id);
                self.push(LineKind::Normal, text);
            }
            "show_ospf_neighbor" => {
                let text = show_ospf_neighbors(topo, dev_id);
                self.push(LineKind::Normal, text);
            }
            "show_acl" | "show_ip_acl" => {
                let text = show_acls(topo, dev_id);
                self.push(LineKind::Normal, text);
            }
            "show_crypto_map" => {
                let text = show_crypto_map(topo, dev_id);
                self.push(LineKind::Normal, text);
            }
            "show_crypto_sa" => {
                let text = show_crypto_sa(topo, dev_id);
                self.push(LineKind::Normal, text);
            }
            "show_isakmp" => {
                let text = show_isakmp(topo, dev_id);
                self.push(LineKind::Normal, text);
            }
            "show_snmp" => {
                let text = show_snmp(topo, dev_id);
                self.push(LineKind::Normal, text);
            }
            "show_snmp_traps" => {
                let text = show_snmp_traps(topo, dev_id);
                self.push(LineKind::Normal, text);
            }
            "test_snmp_trap" => {
                let kind = match args.first().map(|s| s.to_ascii_lowercase()).as_deref() {
                    Some("coldstart") => SnmpTrapKind::ColdStart,
                    Some("warmstart") => SnmpTrapKind::WarmStart,
                    Some("linkdown") => SnmpTrapKind::LinkDown,
                    Some("linkup") => SnmpTrapKind::LinkUp,
                    Some("auth") | Some("authfail") => SnmpTrapKind::AuthFailure,
                    Some("config") => SnmpTrapKind::ConfigChange,
                    _ => SnmpTrapKind::TestTrap,
                };
                let note = if args.len() > 1 {
                    args[1..].join(" ")
                } else {
                    String::new()
                };
                match crate::snmp::emit_test_trap(topo, dev_id, kind, &note) {
                    Ok(n) if n > 0 => self.ok(format!(
                        "SNMP Trap {} ({}) отправлен и доставлен {} получателям",
                        kind.name(),
                        kind.oid(),
                        n
                    )),
                    Ok(_) => self.err(
                        "SNMP Trap отправлен, но ни один SNMP Manager (UDP 162) его не принял (проверьте маршрут/ACL/приёмник)"
                            .to_string(),
                    ),
                    Err(e) => self.err(e),
                }
            }
            "snmpget" => self.do_snmp_cli(topo, args, "get"),
            "snmpwalk" => self.do_snmp_cli(topo, args, "walk"),
            "snmpset" => self.do_snmp_cli(topo, args, "set"),
            "voip_sip_server" => {
                let Some(ip) = args.first().and_then(|s| parse_ip(s)) else {
                    self.err("Укажите IP-адрес SIP-сервера");
                    return;
                };
                if let Some(d) = topo.device_mut(dev_id) {
                    if !d.kind.is_phone() {
                        self.err("Команда доступна только IP-телефону");
                        return;
                    }
                    d.voip.registrar = if neg { None } else { Some(ip) };
                    d.voip.registered = false;
                }
                self.ok(format!("SIP-сервер (АТС): {ip}"));
            }
            "voip_number" => {
                let Some(num) = args.first().cloned() else {
                    self.err("Укажите внутренний номер");
                    return;
                };
                if let Some(d) = topo.device_mut(dev_id) {
                    if !d.kind.is_phone() {
                        self.err("Команда доступна только IP-телефону");
                        return;
                    }
                    d.voip.number = if neg { String::new() } else { num.clone() };
                }
                self.ok(format!("Внутренний номер: {num}"));
            }
            "voip_protocol" => {
                let Some(p) = args.first() else {
                    self.err("Укажите протокол: sip | sccp");
                    return;
                };
                let p = p.to_ascii_lowercase();
                if p != "sip" && p != "sccp" {
                    self.err("Допустимые протоколы: sip | sccp");
                    return;
                }
                if let Some(d) = topo.device_mut(dev_id) {
                    d.voip.protocol = p.clone();
                }
                self.ok(format!("Протокол телефонии: {}", p.to_uppercase()));
            }
            "voip_codec" => {
                let Some(c) = args.first() else {
                    self.err("Укажите кодек: g711 | g729");
                    return;
                };
                let c = c.to_ascii_lowercase();
                if c != "g711" && c != "g729" {
                    self.err("Допустимые кодеки: g711 | g729");
                    return;
                }
                if let Some(d) = topo.device_mut(dev_id) {
                    d.voip.codec = c.clone();
                }
                self.ok(format!("Кодек: {}", c.to_uppercase()));
            }
            "voip_register" => {
                let (reg, num, name) = match topo.device(dev_id) {
                    Some(d) => (
                        d.voip.registrar,
                        d.voip.number.clone(),
                        d.name.clone(),
                    ),
                    None => (None, String::new(), String::new()),
                };
                if reg.is_none() {
                    self.err("Сначала задайте sip-server <ip>");
                    return;
                }
                if num.is_empty() {
                    self.err("Сначала задайте number <внутренний номер>");
                    return;
                }
                let reg_ip = reg.unwrap();
                let pbx_ok = topo
                    .devices
                    .values()
                    .any(|d| d.kind.is_pbx() && d.l3_ifaces().iter().any(|(_, n)| n.addr == reg_ip));
                if !pbx_ok {
                    self.err(format!("АТС {reg_ip} не найдена в топологии"));
                    return;
                }
                if let Some(d) = topo.device_mut(dev_id) {
                    d.voip.registered = true;
                }
                self.ok(format!(
                    "{name}: регистрация на {reg_ip} выполнена ({}), номер {num}",
                    topo.device(dev_id)
                        .map(|d| d.voip.protocol.to_uppercase())
                        .unwrap_or_default()
                ));
            }
            "pbx_domain" => {
                let Some(dom) = args.first().cloned() else {
                    self.err("Укажите SIP-домен");
                    return;
                };
                if let Some(d) = topo.device_mut(dev_id) {
                    if !d.kind.is_pbx() {
                        self.err("Команда доступна только АТС");
                        return;
                    }
                    d.pbx.domain = dom.clone();
                }
                self.ok(format!("SIP-домен: {dom}"));
            }
            "pbx_extension" => {
                let (Some(num), Some(ip)) = (args.first(), args.get(1).and_then(|s| parse_ip(s)))
                else {
                    self.err("Синтаксис: extension <номер> <ip>");
                    return;
                };
                let num = num.clone();
                if let Some(d) = topo.device_mut(dev_id) {
                    if !d.kind.is_pbx() {
                        self.err("Команда доступна только АТС");
                        return;
                    }
                    d.pbx.extensions.retain(|(n, _)| n != &num);
                    if neg {
                        d.pbx.extensions.retain(|(n, _)| n != &num);
                        self.ok(format!("Абонент {num} удалён"));
                        return;
                    }
                    d.pbx.extensions.push((num.clone(), ip));
                }
                self.ok(format!("Абонент {num} → {ip}"));
            }
            "call" => {
                let Some(num) = args.first().cloned() else {
                    self.err("Синтаксис: call <номер>");
                    return;
                };
                let r = engine::simulate_call(topo, dev_id, &num);
                if r.success {
                    self.ok(r.message.clone());
                } else {
                    self.err(r.message.clone());
                }
            }
            "show_voip" => {
                let text = show_voip(topo, dev_id);
                self.push(LineKind::Normal, text);
            }
            "show_pbx" => {
                let text = show_pbx(topo, dev_id);
                self.push(LineKind::Normal, text);
            }
            "show_cdp" => {
                let text = show_cdp(topo, dev_id);
                self.push(LineKind::Normal, text);
            }
            "show_stp" => {
                let text = show_stp(topo, dev_id);
                self.push(LineKind::Normal, text);
            }
            "show_mac" => {
                let text = show_mac(topo, dev_id);
                self.push(LineKind::Normal, text);
            }
            "show_arp" => {
                let text = show_arp(topo, dev_id);
                self.push(LineKind::Normal, text);
            }
            "show_clock" => {
                let text = now_clock();
                self.info(text);
            }
            "show_users" => {
                self.info("    Line       User       Host(s)              Idle       Location\n   0 con 0    admin      console              00:00:00   local");
            }
            "show_ip_proto" => {
                let text = show_ip_protocols(topo, dev_id);
                self.push(LineKind::Normal, text);
            }
            "show_ip_rip" => {
                let text = show_rip(topo, dev_id);
                self.push(LineKind::Normal, text);
            }
            "router_rip" => self.cfg_router_rip(topo, neg),
            "rip_version" => self.cfg_rip_version(topo, args),
            "rip_network" => self.cfg_rip_network(topo, args, neg),
            "rip_auto" => {
                if let Some(d) = topo.device_mut(self.dev) {
                    d.rip.auto_summary = !neg;
                }
                self.ok(if neg {
                    "Автосуммаризация RIP отключена (no auto-summary)"
                } else {
                    "Автосуммаризация RIP включена"
                });
            }
            "rip_passive" => {
                let iface = args.first().map(|s| normalize_ifname(s));
                if let Some(iface) = iface {
                    if let Some(d) = topo.device_mut(self.dev) {
                        if neg {
                            d.rip.passive.retain(|p| *p != iface);
                        } else if !d.rip.passive.contains(&iface) {
                            d.rip.passive.push(iface.clone());
                        }
                    }
                    self.ok(format!("passive-interface {iface}"));
                } else {
                    self.err("Укажите интерфейс");
                }
            }
            "ping" => self.do_ping(topo, args),
            "traceroute" => self.do_traceroute(topo, args),
            "configure" => {
                if self.mode == Mode::Priv {
                    self.mode = Mode::Config;
                } else {
                    self.err("Команда доступна в привилегированном режиме");
                }
            }
            "write" | "copy_run_start" => {
                if let Some(d) = topo.device_mut(dev_id) {
                    let cfg = d.running_config();
                    d.saved_config = Some(cfg);
                }
                crate::snmp::notify_config_change(topo, dev_id, "write memory (running-config -> startup-config)");
                self.ok("Building configuration...\n[OK] Конфигурация сохранена в NVRAM");
            }
            "hostname" => {
                if self.mode != Mode::Config {
                    self.err("Команда доступна в режиме глобальной конфигурации");
                    return;
                }
                if args.is_empty() {
                    self.err("Укажите имя устройства");
                    return;
                }
                let name = args[0].clone();
                if let Some(d) = topo.device_mut(dev_id) {
                    d.name = name.clone();
                }
                crate::snmp::notify_config_change(topo, dev_id, &format!("hostname {name}"));
            }
            "interface" => self.enter_interface(topo, args),
            "vlan_cmd" => self.enter_vlan(topo, args),
            "ip_route" => self.cfg_ip_route(topo, args, neg),
            "ip_access_list" => self.cfg_acl(topo, args),
            "router_ospf" => self.cfg_ospf(topo, args, neg),
            "snmp_community" => self.cfg_snmp_community(topo, args, neg),
            "snmp_location" => {
                if let Some(d) = topo.device_mut(dev_id) {
                    d.snmp.enabled = true;
                    d.snmp.location = args.join(" ");
                    self.ok("SNMP location установлен");
                }
            }
            "snmp_contact" => {
                if let Some(d) = topo.device_mut(dev_id) {
                    d.snmp.enabled = true;
                    d.snmp.contact = args.join(" ");
                    self.ok("SNMP contact установлен");
                }
            }
            "snmp_traps" => {
                if let Some(d) = topo.device_mut(dev_id) {
                    d.snmp.enabled = true;
                    d.snmp.traps = !neg;
                    self.ok(if neg {
                        "SNMP traps выключены"
                    } else {
                        "SNMP traps включены"
                    });
                }
            }
            "snmp_host" => {
                if neg {
                    let ip = args.first().and_then(|s| parse_ip(s));
                    if let Some(d) = topo.device_mut(dev_id) {
                        d.snmp.remove_trap_host(ip);
                        self.ok("SNMP host удалён");
                    }
                    return;
                }
                let Some(ip) = args.first().and_then(|s| parse_ip(s)) else {
                    self.err("Укажите IP-адрес получателя ловушек: snmp-server host <IP> [version 1|2c|3] [community]");
                    return;
                };
                let mut ver: Option<String> = None;
                let mut comm: Option<String> = None;
                let mut idx = 1usize;
                while idx < args.len() {
                    if args[idx].eq_ignore_ascii_case("version") {
                        if let Some(v) = args.get(idx + 1) {
                            ver = Some(v.trim_start_matches('v').to_string());
                            idx += 2;
                            continue;
                        }
                    }
                    comm = Some(args[idx].clone());
                    idx += 1;
                }
                if let Some(d) = topo.device_mut(dev_id) {
                    d.snmp.add_trap_host(ip, ver.as_deref(), comm.as_deref());
                    self.ok(format!("SNMP host {ip} добавлен"));
                }
            }
            "stp_mode" => {
                if let Some(d) = topo.device_mut(dev_id) {
                    d.stp.mode = args.first().cloned().unwrap_or_else(|| "rstp".to_string());
                    d.stp.enabled = !neg;
                    self.ok(format!("STP mode {}", d.stp.mode));
                }
            }
            "stp_priority" => {
                let p: u16 = args.first().and_then(|s| s.parse().ok()).unwrap_or(32768);
                if let Some(d) = topo.device_mut(dev_id) {
                    d.stp.priority = p;
                    self.ok(format!("Приоритет STP: {p}"));
                }
            }
            "crypto_isakmp" => {
                if let Some(d) = topo.device_mut(dev_id) {
                    d.ipsec.isakmp_policy = Some(
                        args.first()
                            .cloned()
                            .unwrap_or_else(|| "10".to_string()),
                    );
                    self.ok("Политика IKE настроена");
                }
            }
            "crypto_transform" => {
                let Some(name) = args.first() else {
                    self.err("Укажите имя transform-set");
                    return;
                };
                let ts = name.clone();
                if let Some(d) = topo.device_mut(dev_id) {
                    if !d.ipsec.transform_sets.contains(&ts) {
                        d.ipsec.transform_sets.push(ts.clone());
                    }
                    self.ok(format!("Transform-set {ts} создан"));
                }
            }
            "crypto_map" => self.cfg_crypto_map(topo, args),
            "crypto_key" => {
                if args.len() < 3 {
                    self.err("Синтаксис: crypto isakmp key <key> address <peer>");
                    return;
                }
                let key = args[0].clone();
                let peer = args.iter().skip(1).find_map(|s| parse_ip(s));
                if let (Some(peer), Some(d)) = (peer, topo.device_mut(dev_id)) {
                    if let Some(m) = d.ipsec.maps.iter_mut().find(|m| m.peer == peer) {
                        m.psk = key.clone();
                    }
                    d.snmp.enabled = d.snmp.enabled;
                    self.ok(format!("Pre-shared key для {peer} установлен"));
                } else {
                    self.err("Неверный адрес пира");
                }
            }
            "do" => self.err("Используйте do <команда>"),
            // ----- интерфейс -----
            "ip_address" => self.if_ip_address(topo, args, neg),
            "shutdown" => {
                let prev_port = self.ctx_iface.as_ref().and_then(|ifn| {
                    let norm = normalize_ifname(ifn);
                    let d = topo.device(dev_id)?;
                    let idx = d.port_index(&norm)?;
                    Some((idx, d.ports[idx].enabled))
                });
                self.if_simple(topo, |p| p.enabled = neg, |v| v.enabled = neg, |t| t.enabled = neg);
                if let Some((idx, was_en)) = prev_port {
                    if was_en != neg {
                        crate::snmp::notify_port_state_change(topo, dev_id, idx, neg);
                    }
                }
            }
            "description" => {
                let text = args.join(" ");
                self.if_desc(topo, text);
            }
            "switchport_mode" => self.if_switchport_mode(topo, args),
            "switchport_access" => self.if_switchport_access(topo, args),
            "switchport_native" => self.if_switchport_native(topo, args),
            "switchport_allowed" => self.if_switchport_allowed(topo, args),
            "switchport" => {
                if neg {
                    self.set_port_mode(topo, PortMode::Routed);
                } else {
                    self.err("Используйте: switchport mode access|trunk");
                }
            }
            "ip_access_group" => self.if_acl_group(topo, args, neg),
            "ip_ospf" => self.if_ospf(topo, args),
            "crypto_map_apply" => {
                let Some(name) = args.first() else {
                    self.err("Укажите имя crypto map");
                    return;
                };
                let name = name.clone();
                self.if_port(topo, |p| {
                    p.crypto_map = if neg { None } else { Some(name.clone()) };
                }, "crypto map применена");
            }
            "tunnel_source" => self.if_tunnel_endpoint(topo, args, true),
            "tunnel_destination" => self.if_tunnel_endpoint(topo, args, false),
            "tunnel_mode" => {
                let Some(m) = args.first() else {
                    self.err("Укажите режим: gre ip | ipip");
                    return;
                };
                let mode = if m.eq_ignore_ascii_case("ipip") {
                    TunnelMode::Ipip
                } else {
                    TunnelMode::Gre
                };
                self.if_tunnel(topo, |t| t.mode = mode, "Режим туннеля изменён");
            }
            // ----- VLAN -----
            "vlan_name" => {
                let Some(id) = self.ctx_vlan else {
                    self.err("Нет контекста VLAN");
                    return;
                };
                let name = args.join(" ");
                if let Some(d) = topo.device_mut(dev_id) {
                    d.ensure_vlan(id).name = name;
                }
            }
            // ----- OSPF -----
            "ospf_network" => self.cfg_ospf_network(topo, args, neg),
            "ospf_router_id" => {
                let Some(ip) = args.first().and_then(|s| parse_ip(s)) else {
                    self.err("Неверный router-id");
                    return;
                };
                if let Some(d) = topo.device_mut(dev_id) {
                    d.ospf.router_id = Some(ip);
                    self.ok(format!("OSPF router-id {ip}"));
                }
            }
            // ----- ACL -----
            "acl_permit" => self.acl_rule(topo, args, AclAction::Permit, neg),
            "acl_deny" => self.acl_rule(topo, args, AclAction::Deny, neg),
            // ----- crypto map -----
            "cm_peer" => self.cm_set_peer(topo, args),
            "cm_transform" => self.cm_set_transform(topo, args),
            "cm_acl" => self.cm_set_acl(topo, args),
            "cm_psk" => self.cm_set_psk(topo, args),
            other => self.err(format!("Команда «{other}» пока не реализована")),
        }
    }

    fn clear_ctx(&mut self) {
        self.ctx_iface = None;
        self.ctx_vlan = None;
        self.ctx_acl = None;
        self.ctx_crypto = None;
    }

    fn exit_mode(&mut self, topo: &Topology) {
        match self.mode {
            Mode::User => {
                self.info("Сессия завершена. Откройте CLI снова из инспектора устройства.");
            }
            Mode::Priv => self.mode = Mode::User,
            Mode::Config => {
                self.mode = Mode::Priv;
                self.clear_ctx();
            }
            Mode::Iface | Mode::Vlan | Mode::Ospf | Mode::Rip | Mode::Acl | Mode::Crypto => {
                if self.mode == Mode::Acl {
                    if let Some(name) = &self.ctx_acl {
                        if let Some(d) = topo.device(self.dev) {
                            if d.acl(name).map(|a| a.rules.is_empty()).unwrap_or(false) {
                                self.info(format!("ACL {name} пуст — трафик не фильтруется"));
                            }
                        }
                    }
                }
                self.mode = Mode::Config;
                self.ctx_iface = None;
                self.ctx_vlan = None;
                self.ctx_acl = None;
                self.ctx_crypto = None;
            }
        }
    }

    pub fn show_help(&mut self, topo: &Topology) {
        let Some(dev) = topo.device(self.dev) else {
            return;
        };
        let kind = dev.kind;
        let mut out = String::new();
        out.push_str(&format!(
            "Шаблоны команд: {} ({})\n",
            dev.name,
            dev.model()
        ));
        out.push_str(&format!(
            "Текущий режим: {}   (enable → configure terminal → interface …)\n\n",
            mode_name(self.mode)
        ));

        let mut sections: Vec<(&str, Vec<&'static str>)> = Vec::new();
        let mut general = vec![
            "enable", "disable", "exit", "end", "help", "configure", "hostname",
            "interface", "ip_address", "description", "shutdown", "ping",
            "traceroute", "snmpget", "snmpwalk", "snmpset", "show_snmp_traps",
            "show_version", "show_run", "show_start", "write",
            "copy_run_start", "show_ip_brief", "show_interfaces", "show_if_status",
            "show_arp", "show_clock", "show_users", "show_cdp", "do",
        ];
        if kind.supports_routing() || kind.is_switch() {
            general.push("show_ip_proto");
            general.push("show_system");
            general.push("show_lldp");
        }
        sections.push(("ОБЩИЕ", general));

        // Только коммутаторы: VLAN, trunk, STP, MAC-таблица.
        if kind.is_switch() {
            let mut switch_ids = vec![
                "vlan_cmd", "vlan_name", "switchport", "switchport_mode",
                "switchport_access", "switchport_native", "switchport_allowed",
                "sw_trunk_encap", "show_vlan", "show_vlan_brief", "show_trunk",
                "show_mac", "show_stp",
            ];
            if kind.supports_poe() {
                switch_ids.push("show_poe");
            }
            sections.push(("КОММУТАТОР: VLAN И TRUNK", switch_ids));
            sections.push((
                "КОММУТАТОР: SNMP",
                vec![
                    "snmp_community", "snmp_location", "snmp_contact", "snmp_traps",
                    "show_wireless", "wifi_ssid", "wifi_security", "wifi_password", "wifi_channel", "wifi_enable", "wifi_disable",
                    "snmp_host", "show_snmp",
                ],
            ));
        }

        // Только маршрутизаторы: статика, OSPF, RIP, ACL, VPN, туннели.
        if kind.supports_routing() {
            sections.push((
                "МАРШРУТИЗАТОР: МАРШРУТИЗАЦИЯ",
                vec![
                    "ip_route", "ip_ospf", "router_ospf", "ospf_network",
                    "ospf_router_id", "router_rip", "rip_version", "rip_network",
                    "rip_auto", "rip_passive", "show_ip_route", "show_ospf",
                    "show_ospf_neighbor", "show_ip_rip",
                ],
            ));
            sections.push((
                "МАРШРУТИЗАТОР: ACL, VPN И ТУННЕЛИ",
                vec![
                    "ip_access_list", "acl_permit", "acl_deny", "ip_access_group",
                    "show_acl", "show_ip_acl", "crypto_isakmp", "crypto_transform",
                    "crypto_map", "crypto_key", "cm_peer", "cm_transform", "cm_acl",
                    "cm_psk", "show_crypto_map", "show_crypto_sa", "show_isakmp",
                    "tunnel_source", "tunnel_destination", "tunnel_mode",
                ],
            ));
            sections.push((
                "МАРШРУТИЗАТОР: SNMP",
                vec![
                    "snmp_community", "snmp_location", "snmp_contact", "snmp_traps",
                    "snmp_host", "show_snmp", "test_snmp_trap",
                ],
            ));
        }

        // IP-телефония: телефон и АТС.
        if kind.is_phone() {
            sections.push((
                "IP-ТЕЛЕФОН: ТЕЛЕФОНИЯ",
                vec![
                    "voip_sip_server", "voip_number", "voip_protocol", "voip_codec",
                    "voip_register", "call", "show_voip",
                ],
            ));
        }
        if kind.is_pbx() {
            sections.push((
                "АТС: SIP-РЕГИСТРАТОР",
                vec!["pbx_domain", "pbx_extension", "show_pbx", "show_voip"],
            ));
        }
        if kind.is_end_device() && !kind.is_phone() && !kind.is_pbx() {
            sections.push((
                "КОНЕЧНОЕ УСТРОЙСТВО",
                vec!["ip_address", "ping", "show_ip_brief", "show_arp"],
            ));
        }

        for (title, ids) in sections {
            let mut lines: Vec<String> = Vec::new();
            for id in ids {
                if let Some(s) = SPECS.iter().find(|s| s.id == id) {
                    let tpl = cmd_template(s);
                    lines.push(format!("  {:<44} {}", tpl, s.help));
                }
            }
            if lines.is_empty() {
                continue;
            }
            lines.sort();
            lines.dedup();
            out.push_str(&format!("=== {title} ===\n"));
            out.push_str(&lines.join("\n"));
            out.push_str("\n\n");
        }
        out.push_str(
            "Режимы: Router> · Router# · Router(config)# · Router(config-if)# ·\n\
             (config-vlan)# · (config-router)# · (config-std-nacl)# · (config-crypto-map)#\n\
             TAB — дополнить команду/аргумент, ? — подсказка, ↑/↓ — история\n",
        );
        self.push(LineKind::Normal, out);
    }

    // -----------------------------------------------------------------------
    // Конфигурация: интерфейсы
    // -----------------------------------------------------------------------

    fn enter_interface(&mut self, topo: &mut Topology, args: &[String]) {
        if args.is_empty() {
            self.err("Укажите интерфейс, например: interface gi1/0/1");
            return;
        }
        let raw = args.join(" ");
        let n = normalize_ifname(&raw);
        let dev_id = self.dev;
        // interface vlan N / tunnel N
        if let Some(rest) = n.strip_prefix("vlan") {
            if let Ok(v) = rest.parse::<u16>() {
                if let Some(d) = topo.device_mut(dev_id) {
                    d.ensure_vlan(v);
                }
                self.mode = Mode::Iface;
                self.ctx_iface = Some(format!("vlan{v}"));
                return;
            }
        }
        if let Some(rest) = n.strip_prefix("tunnel") {
            if let Ok(t) = rest.parse::<u16>() {
                if let Some(d) = topo.device_mut(dev_id) {
                    if d.tunnel(t).is_none() {
                        d.tunnels.push(Tunnel::new(t));
                    }
                }
                self.mode = Mode::Iface;
                self.ctx_iface = Some(format!("tunnel{t}"));
                return;
            }
        }
        let ok = topo
            .device(dev_id)
            .map(|d| d.port_index(&n).is_some())
            .unwrap_or(false);
        if !ok {
            self.err(format!("Интерфейс {raw} не найден на устройстве"));
            return;
        }
        self.mode = Mode::Iface;
        self.ctx_iface = Some(n);
    }

    fn enter_vlan(&mut self, topo: &mut Topology, args: &[String]) {
        let Some(id) = args.first().and_then(|s| s.parse::<u16>().ok()) else {
            self.err("Укажите номер VLAN (1-4094)");
            return;
        };
        if !(1..=4094).contains(&id) {
            self.err("Номер VLAN должен быть 1-4094");
            return;
        }
        if let Some(d) = topo.device_mut(self.dev) {
            d.ensure_vlan(id);
        }
        self.mode = Mode::Vlan;
        self.ctx_vlan = Some(id);
    }

    /// Применить операцию к порту, SVI или туннелю.
    fn if_simple<FP, FV, FT>(
        &mut self,
        topo: &mut Topology,
        fp: FP,
        fv: FV,
        ft: FT,
    ) where
        FP: FnOnce(&mut Port),
        FV: FnOnce(&mut Vlan),
        FT: FnOnce(&mut Tunnel),
    {
        let Some(iface) = self.ctx_iface.clone() else {
            self.err("Нет контекста интерфейса");
            return;
        };
        let n = normalize_ifname(&iface);
        let Some(d) = topo.device_mut(self.dev) else {
            return;
        };
        if let Some(rest) = n.strip_prefix("vlan") {
            if let Ok(v) = rest.parse::<u16>() {
                let vlan = d.ensure_vlan(v);
                fv(vlan);
                self.ok(format!("interface vlan{v} изменён"));
                return;
            }
        }
        if let Some(rest) = n.strip_prefix("tunnel") {
            if let Ok(t) = rest.parse::<u16>() {
                if let Some(tun) = d.tunnel_mut(t) {
                    ft(tun);
                    self.ok(format!("interface tunnel{t} изменён"));
                    return;
                }
            }
        }
        if let Some(i) = d.port_index(&n) {
            fp(&mut d.ports[i]);
        }
    }

    fn if_desc(&mut self, topo: &mut Topology, text: String) {
        let Some(iface) = self.ctx_iface.clone() else {
            self.err("Нет контекста интерфейса");
            return;
        };
        let n = normalize_ifname(&iface);
        if let Some(d) = topo.device_mut(self.dev) {
            if let Some(i) = d.port_index(&n) {
                d.ports[i].desc = text.clone();
                self.ok("Описание установлено");
            } else {
                self.err("Описание доступно только для физических портов");
            }
        }
    }

    fn if_ip_address(&mut self, topo: &mut Topology, args: &[String], neg: bool) {
        let Some(iface) = self.ctx_iface.clone() else {
            self.err("Нет контекста интерфейса");
            return;
        };
        if neg {
            self.if_set_ip(topo, &iface, None);
            return;
        }
        if args.len() < 2 {
            self.err("Синтаксис: ip address <ip> <маска>");
            return;
        }
        let Some(ip) = parse_ip(&args[0]) else {
            self.err("Неверный IP-адрес");
            return;
        };
        let prefix = match parse_prefix(&args[1]) {
            Some(p) => p,
            None => {
                self.err("Неверная маска подсети");
                return;
            }
        };
        self.if_set_ip(topo, &iface, Some(Ipv4Net::new(ip, prefix)));
    }

    fn if_set_ip(&mut self, topo: &mut Topology, iface: &str, net: Option<Ipv4Net>) {
        let n = normalize_ifname(iface);
        let Some(d) = topo.device_mut(self.dev) else {
            return;
        };
        if let Some(rest) = n.strip_prefix("vlan") {
            if let Ok(v) = rest.parse::<u16>() {
                d.ensure_vlan(v).ip = net;
                match net {
                    Some(net) => self.ok(format!("vlan{v}: IP {net}")),
                    None => self.ok(format!("vlan{v}: IP-адрес удалён")),
                }
                return;
            }
        }
        if let Some(rest) = n.strip_prefix("tunnel") {
            if let Ok(t) = rest.parse::<u16>() {
                if let Some(tun) = d.tunnel_mut(t) {
                    tun.ip = net;
                    self.ok(format!("tunnel{t}: IP {net:?}"));
                }
                return;
            }
        }
        if let Some(i) = d.port_index(&n) {
            let port = &mut d.ports[i];
            if !port.is_l3() && net.is_some() {
                self.err("Порт в режиме switchport. Выполните no switchport");
                return;
            }
            port.ip = net;
            match net {
                Some(net) => self.ok(format!("{}: IP {net}", port.name)),
                None => self.ok(format!("{}: IP-адрес удалён", port.name)),
            }
        }
    }

    fn set_port_mode(&mut self, topo: &mut Topology, mode: PortMode) {
        let Some(iface) = self.ctx_iface.clone() else {
            self.err("Нет контекста интерфейса");
            return;
        };
        let n = normalize_ifname(&iface);
        if let Some(d) = topo.device_mut(self.dev) {
            if let Some(i) = d.port_index(&n) {
                if !d.kind.supports_switchport() {
                    self.err("Устройство не поддерживает switchport");
                    return;
                }
                if mode != PortMode::Routed {
                    d.ports[i].ip = None;
                }
                d.ports[i].mode = mode;
            } else {
                self.err("switchport доступен только для физического порта");
            }
        }
    }

    fn if_switchport_mode(&mut self, topo: &mut Topology, args: &[String]) {
        let Some(m) = args.first() else {
            self.err("Укажите режим: access | trunk");
            return;
        };
        if m.eq_ignore_ascii_case("access") {
            let vlan = self
                .ctx_iface
                .as_ref()
                .and_then(|i| {
                    let n = normalize_ifname(i);
                    topo.device(self.dev)
                        .and_then(|d| d.port_index(&n))
                        .and_then(|idx| match topo.device(self.dev)?.ports[idx].mode {
                            PortMode::Access(v) => Some(v),
                            _ => None,
                        })
                })
                .unwrap_or(1);
            self.set_port_mode(topo, PortMode::Access(vlan));
            self.ok(format!("Режим порта: access, VLAN {vlan}"));
        } else if m.eq_ignore_ascii_case("trunk") {
            self.set_port_mode(
                topo,
                PortMode::Trunk {
                    native: 1,
                    allowed: Vec::new(),
                },
            );
            self.ok("Режим порта: trunk");
        } else {
            self.err("Допустимые режимы: access | trunk");
        }
    }

    fn if_switchport_access(&mut self, topo: &mut Topology, args: &[String]) {
        let Some(v) = args.first().and_then(|s| s.parse::<u16>().ok()) else {
            self.err("Укажите номер VLAN");
            return;
        };
        if let Some(d) = topo.device_mut(self.dev) {
            d.ensure_vlan(v);
            if let Some(iface) = self.ctx_iface.clone() {
                if let Some(i) = d.port_index(&normalize_ifname(&iface)) {
                    d.ports[i].mode = PortMode::Access(v);
                    if d.ports[i].ip.is_some() {
                        d.ports[i].ip = None;
                    }
                }
            }
        }
        self.ok(format!("VLAN доступа: {v}"));
    }

    fn if_switchport_native(&mut self, topo: &mut Topology, args: &[String]) {
        let Some(v) = args.first().and_then(|s| s.parse::<u16>().ok()) else {
            self.err("Укажите номер VLAN");
            return;
        };
        let Some(iface) = self.ctx_iface.clone() else {
            self.err("Нет контекста интерфейса");
            return;
        };
        if let Some(d) = topo.device_mut(self.dev) {
            if let Some(i) = d.port_index(&normalize_ifname(&iface)) {
                match &mut d.ports[i].mode {
                    PortMode::Trunk { native, .. } => *native = v,
                    _ => {
                        d.ports[i].mode = PortMode::Trunk {
                            native: v,
                            allowed: Vec::new(),
                        }
                    }
                }
            }
        }
        self.ok(format!("Native VLAN: {v}"));
    }

    fn if_switchport_allowed(&mut self, topo: &mut Topology, args: &[String]) {
        let Some(list) = args.first() else {
            self.err("Укажите список VLAN, например: 10,20,30-32");
            return;
        };
        let vlans = parse_vlan_list(list);
        let Some(iface) = self.ctx_iface.clone() else {
            self.err("Нет контекста интерфейса");
            return;
        };
        if let Some(d) = topo.device_mut(self.dev) {
            for v in &vlans {
                d.ensure_vlan(*v);
            }
            if let Some(i) = d.port_index(&normalize_ifname(&iface)) {
                let native = match d.ports[i].mode {
                    PortMode::Trunk { native, .. } => native,
                    _ => 1,
                };
                d.ports[i].mode = PortMode::Trunk {
                    native,
                    allowed: vlans.clone(),
                };
            }
        }
        self.ok(format!("Разрешённые VLAN: {}", vlan_list_str(&vlans)));
    }

    fn if_port<F: FnOnce(&mut Port)>(&mut self, topo: &mut Topology, f: F, msg: &str) {
        let Some(iface) = self.ctx_iface.clone() else {
            self.err("Нет контекста интерфейса");
            return;
        };
        let n = normalize_ifname(&iface);
        if let Some(d) = topo.device_mut(self.dev) {
            if let Some(i) = d.port_index(&n) {
                f(&mut d.ports[i]);
                self.ok(msg.to_string());
            } else {
                self.err("Команда применима только к физическому порту");
            }
        }
    }

    fn if_acl_group(&mut self, topo: &mut Topology, args: &[String], neg: bool) {
        let (Some(name), Some(dir)) = (args.first(), args.get(1)) else {
            self.err("Синтаксис: ip access-group <name> in|out");
            return;
        };
        let dir_in = dir.eq_ignore_ascii_case("in");
        if !dir_in && !dir.eq_ignore_ascii_case("out") {
            self.err("Направление должно быть in или out");
            return;
        }
        let name = name.clone();
        let exists = topo
            .device(self.dev)
            .map(|d| d.acl(&name).is_some())
            .unwrap_or(false);
        if !exists {
            self.err(format!("ACL {name} не существует"));
            return;
        }
        let n = name.clone();
        self.if_port(
            topo,
            move |p| {
                if dir_in {
                    p.acl_in = if neg { None } else { Some(n.clone()) };
                } else {
                    p.acl_out = if neg { None } else { Some(n.clone()) };
                }
            },
            if neg {
                "ACL отвязан от интерфейса"
            } else {
                "ACL применён к интерфейсу"
            },
        );
    }

    fn if_ospf(&mut self, topo: &mut Topology, args: &[String]) {
        let area = args
            .iter()
            .position(|s| s.eq_ignore_ascii_case("area"))
            .and_then(|i| args.get(i + 1))
            .and_then(|s| s.parse::<u32>().ok());
        let Some(area) = area else {
            self.err("Синтаксис: ip ospf <process> area <area-id>");
            return;
        };
        let proc_id = args.first().and_then(|s| s.parse::<u16>().ok()).unwrap_or(1);
        if let Some(d) = topo.device_mut(self.dev) {
            if !d.ospf.enabled {
                d.ospf.enabled = true;
                d.ospf.process = proc_id;
            }
        }
        self.if_port(
            topo,
            move |p| p.ospf_area = Some(area),
            "OSPF включён на интерфейсе",
        );
    }

    fn if_tunnel_endpoint(&mut self, topo: &mut Topology, args: &[String], is_source: bool) {
        let Some(tok) = args.first() else {
            self.err("Укажите IP-адрес или интерфейс");
            return;
        };
        let ip = if let Some(ip) = parse_ip(tok) {
            Some(ip)
        } else {
            let n = normalize_ifname(tok);
            topo.device(self.dev)
                .and_then(|d| d.iface_ip(&n))
                .map(|net| net.addr)
        };
        let Some(ip) = ip else {
            self.err("Не удалось определить адрес источника/назначения");
            return;
        };
        let Some(iface) = self.ctx_iface.clone() else {
            self.err("Нет контекста интерфейса");
            return;
        };
        let n = normalize_ifname(&iface);
        let Some(tid) = n.strip_prefix("tunnel").and_then(|s| s.parse::<u16>().ok()) else {
            self.err("Команда доступна только в контексте tunnel");
            return;
        };
        if let Some(d) = topo.device_mut(self.dev) {
            if let Some(t) = d.tunnel_mut(tid) {
                if is_source {
                    t.source = Some(ip);
                } else {
                    t.dest = Some(ip);
                }
            }
        }
        self.ok(format!(
            "tunnel{tid}: {} {ip}",
            if is_source { "source" } else { "destination" }
        ));
    }

    fn if_tunnel<F: FnOnce(&mut Tunnel)>(&mut self, topo: &mut Topology, f: F, msg: &str) {
        let Some(iface) = self.ctx_iface.clone() else {
            self.err("Нет контекста интерфейса");
            return;
        };
        let n = normalize_ifname(&iface);
        let Some(tid) = n.strip_prefix("tunnel").and_then(|s| s.parse::<u16>().ok()) else {
            self.err("Команда доступна только в контексте tunnel");
            return;
        };
        if let Some(d) = topo.device_mut(self.dev) {
            if let Some(t) = d.tunnel_mut(tid) {
                f(t);
                self.ok(msg.to_string());
            }
        }
    }

    // -----------------------------------------------------------------------
    // Конфигурация: маршруты, ACL, OSPF, SNMP, IPsec
    // -----------------------------------------------------------------------

    fn cfg_ip_route(&mut self, topo: &mut Topology, args: &[String], neg: bool) {
        if args.len() < 2 {
            self.err("Синтаксис: ip route <сеть> <маска> <шлюз>");
            return;
        }
        let (Some(dest_ip), Some(prefix)) = (parse_ip(&args[0]), parse_prefix(&args[1])) else {
            self.err("Неверная сеть или маска");
            return;
        };
        let dest = Ipv4Net::new(dest_ip, prefix);
        let dest = Ipv4Net {
            addr: dest.network(),
            prefix: dest.prefix,
        };
        let via = args.get(2).and_then(|s| parse_ip(s));
        let iface = args.get(2).filter(|s| parse_ip(s).is_none()).cloned();
        if via.is_none() && iface.is_none() {
            self.err("Укажите шлюз или интерфейс");
            return;
        }
        let Some(d) = topo.device_mut(self.dev) else {
            return;
        };
        if neg {
            let before = d.routes.len();
            d.routes.retain(|r| r.dest != dest);
            if d.routes.len() != before {
                self.ok(format!("Маршрут {dest} удалён"));
            } else {
                self.err("Маршрут не найден");
            }
            return;
        }
        d.routes.retain(|r| r.dest != dest);
        d.routes.push(Route::static_route(dest, via, iface));
        self.ok(format!(
            "Маршрут {dest} через {}",
            via.map(|v| v.to_string())
                .unwrap_or_else(|| "интерфейс".to_string())
        ));
    }

    fn cfg_acl(&mut self, topo: &mut Topology, args: &[String]) {
        let (Some(kind), Some(name)) = (args.first(), args.get(1)) else {
            self.err("Синтаксис: ip access-list standard|extended <name>");
            return;
        };
        let kind = if kind.eq_ignore_ascii_case("standard") {
            AclKind::Standard
        } else if kind.eq_ignore_ascii_case("extended") {
            AclKind::Extended
        } else {
            self.err("Тип ACL: standard | extended");
            return;
        };
        let name = name.clone();
        if let Some(d) = topo.device_mut(self.dev) {
            if d.acl(&name).is_none() {
                d.acls.push(Acl::new(name.clone(), kind));
            }
        }
        self.mode = Mode::Acl;
        self.ctx_acl = Some(name);
    }

    fn acl_rule(&mut self, topo: &mut Topology, args: &[String], action: AclAction, _neg: bool) {
        let Some(name) = self.ctx_acl.clone() else {
            self.err("Нет контекста ACL");
            return;
        };
        let Some(d) = topo.device_mut(self.dev) else {
            return;
        };
        let Some(acl) = d.acl_mut(&name) else {
            self.err("ACL не найдена");
            return;
        };
        if acl.kind == AclKind::Standard {
            if args.is_empty() {
                self.err("Синтаксис: permit|deny <источник>");
                return;
            }
            let src = parse_acl_addr(&args[0]);
            acl.rules.push(AclRule {
                action,
                proto: "ip".to_string(),
                src,
                dst: None,
                dst_port: None,
            });
            self.ok(format!("Правило добавлено: {} any", action.as_str()));
            return;
        }
        // extended: permit|deny <proto> <src> <dst> [eq <port>]
        if args.len() < 3 {
            self.err("Синтаксис: permit|deny <ip|icmp|tcp|udp> <источник> <назначение> [eq <порт>]");
            return;
        }
        let proto = args[0].to_ascii_lowercase();
        let src = parse_acl_addr(&args[1]);
        let dst = parse_acl_addr(&args[2]);
        let mut dport = None;
        if args.len() >= 5 && args[3].eq_ignore_ascii_case("eq") {
            dport = args[4].parse::<u16>().ok();
        }
        acl.rules.push(AclRule {
            action,
            proto,
            src,
            dst,
            dst_port: dport,
        });
        self.ok("Правило добавлено");
    }

    fn cfg_router_rip(&mut self, topo: &mut Topology, neg: bool) {
        if let Some(d) = topo.device_mut(self.dev) {
            d.rip.enabled = !neg;
            if !neg {
                d.rip.version = 2;
            }
        }
        if neg {
            self.ok("RIP выключен");
            self.mode = Mode::Config;
        } else {
            self.mode = Mode::Rip;
            self.ok("RIP включён (version 2, no auto-summary)");
        }
    }

    fn cfg_rip_version(&mut self, topo: &mut Topology, args: &[String]) {
        let v = args.first().and_then(|s| s.parse::<u8>().ok()).unwrap_or(2);
        if v != 2 {
            self.err("Поддерживается RIPv2 (version 2)");
            return;
        }
        if let Some(d) = topo.device_mut(self.dev) {
            d.rip.version = v;
            d.rip.enabled = true;
        }
        self.ok("RIP version 2 (classless)");
    }

    fn cfg_rip_network(&mut self, topo: &mut Topology, args: &[String], neg: bool) {
        let Some(addr) = args.first().and_then(|s| parse_ip(s)) else {
            self.err("Синтаксис: network <A.B.C.D>");
            return;
        };
        let prefix = args
            .get(1)
            .and_then(|s| s.parse::<u8>().ok())
            .unwrap_or_else(|| classful_prefix(addr));
        let net = Ipv4Net::new(addr, prefix);
        if let Some(d) = topo.device_mut(self.dev) {
            d.rip.enabled = true;
            if neg {
                d.rip.networks.retain(|n| n.network() != net.network());
            } else if !d.rip.networks.iter().any(|n| n.network() == net.network()) {
                d.rip.networks.push(net);
            }
        }
        self.ok(format!(
            "{} network {}",
            if neg { "no" } else { "RIP" },
            net
        ));
    }

    fn cfg_ospf(&mut self, topo: &mut Topology, args: &[String], neg: bool) {
        let proc_id = args.first().and_then(|s| s.parse::<u16>().ok()).unwrap_or(1);
        if let Some(d) = topo.device_mut(self.dev) {
            d.ospf.enabled = !neg;
            d.ospf.process = proc_id;
        }
        if neg {
            self.ok("OSPF выключен");
            self.mode = Mode::Config;
        } else {
            self.mode = Mode::Ospf;
            self.ok(format!("OSPF процесс {proc_id}"));
        }
    }

    fn cfg_ospf_network(&mut self, topo: &mut Topology, args: &[String], neg: bool) {
        // network <net> <wildcard> area <id>
        if args.len() < 4 {
            self.err("Синтаксис: network <сеть> <wildcard> area <id>");
            return;
        }
        let Some(base) = parse_ip(&args[0]) else {
            self.err("Неверный адрес сети");
            return;
        };
        let Some(wc) = parse_ip(&args[1]) else {
            self.err("Неверная wildcard-маска");
            return;
        };
        let area = args[3].parse::<u32>().unwrap_or(0);
        let w = u32::from(wc);
        let prefix = 32 - w.count_ones() as u8;
        let net = Ipv4Net::new(Ipv4Addr::from(u32::from(base) & !w), prefix);
        if let Some(d) = topo.device_mut(self.dev) {
            d.ospf.enabled = !neg;
            if neg {
                d.ospf.networks.retain(|(n, _)| *n != net);
            } else if !d.ospf.networks.contains(&(net, area)) {
                d.ospf.networks.push((net, area));
            }
        }
        self.ok(format!("OSPF сеть {net} area {area}"));
    }

    fn cfg_snmp_community(&mut self, topo: &mut Topology, args: &[String], neg: bool) {
        if neg {
            if let Some(d) = topo.device_mut(self.dev) {
                d.snmp.remove_community(args.first().map(|s| s.as_str()));
                self.ok("SNMP community удалена");
            }
            return;
        }
        let (Some(comm), Some(access)) = (args.first(), args.get(1)) else {
            self.err("Синтаксис: snmp-server community <строка> ro|rw");
            return;
        };
        let access = access.to_lowercase();
        if access != "ro" && access != "rw" {
            self.err("Уровень доступа: ro | rw");
            return;
        }
        if let Some(d) = topo.device_mut(self.dev) {
            d.snmp.set_community(comm, &access);
        }
        self.ok(format!("SNMP community «{}» ({access})", args[0]));
    }

    fn do_snmp_cli(&mut self, topo: &mut Topology, args: &[String], kind: &str) {
        match kind {
            "get" => {
                if args.len() < 3 {
                    self.err("Синтаксис: snmpget <ip|host> <community> <oid>");
                    return;
                }
                let req = crate::snmp::SnmpRequest {
                    target: args[0].clone(),
                    port: 161,
                    community: args[1].clone(),
                    version: "2c".to_string(),
                    oid: args[2].clone(),
                    op: crate::snmp::SnmpOp::Get,
                };
                match crate::snmp::execute_request(topo, self.dev, &req) {
                    Ok(res) => {
                        for r in res.rows {
                            self.ok(format!("{} ({}) = {}: {}", r.name, r.oid, r.asn_type, r.value));
                        }
                    }
                    Err(e) => self.err(e),
                }
            }
            "walk" => {
                if args.len() < 2 {
                    self.err("Синтаксис: snmpwalk <ip|host> <community> [oid]");
                    return;
                }
                let oid = args.get(2).cloned().unwrap_or_else(|| ".1.3.6.1.2.1.1".to_string());
                let req = crate::snmp::SnmpRequest {
                    target: args[0].clone(),
                    port: 161,
                    community: args[1].clone(),
                    version: "2c".to_string(),
                    oid,
                    op: crate::snmp::SnmpOp::Walk,
                };
                match crate::snmp::execute_request(topo, self.dev, &req) {
                    Ok(res) => {
                        let mut out = String::new();
                        for r in &res.rows {
                            out.push_str(&format!("{} ({}) = {}: {}\n", r.name, r.oid, r.asn_type, r.value));
                        }
                        out.push_str(&format!("Всего объектов: {}", res.rows.len()));
                        self.push(LineKind::Normal, out);
                    }
                    Err(e) => self.err(e),
                }
            }
            "set" => {
                if args.len() < 4 {
                    self.err("Синтаксис: snmpset <ip|host> <rw-community> <oid> <значение>");
                    return;
                }
                let val = args[3..].join(" ");
                let req = crate::snmp::SnmpRequest {
                    target: args[0].clone(),
                    port: 161,
                    community: args[1].clone(),
                    version: "2c".to_string(),
                    oid: args[2].clone(),
                    op: crate::snmp::SnmpOp::Set {
                        value_type: "Auto".to_string(),
                        value: val,
                    },
                };
                match crate::snmp::execute_request(topo, self.dev, &req) {
                    Ok(res) => {
                        for r in res.rows {
                            self.ok(format!("SET OK: {} ({}) = {}: {}", r.name, r.oid, r.asn_type, r.value));
                        }
                    }
                    Err(e) => self.err(e),
                }
            }
            _ => {}
        }
    }

    fn cfg_crypto_map(&mut self, topo: &mut Topology, args: &[String]) {
        let (Some(name), Some(seq)) = (args.first(), args.get(1)) else {
            self.err("Синтаксис: crypto map <name> <seq> ipsec-isakmp");
            return;
        };
        let seq: u16 = seq.parse().unwrap_or(10);
        let name = name.clone();
        if let Some(d) = topo.device_mut(self.dev) {
            if !d.ipsec.maps.iter().any(|m| m.name == name && m.seq == seq) {
                d.ipsec.maps.push(CryptoMap {
                    name: name.clone(),
                    seq,
                    peer: Ipv4Addr::UNSPECIFIED,
                    transform: d
                        .ipsec
                        .transform_sets
                        .first()
                        .cloned()
                        .unwrap_or_else(|| "TS".to_string()),
                    acl: None,
                    psk: "nts".to_string(),
                    enabled: true,
                });
            }
        }
        self.mode = Mode::Crypto;
        self.ctx_crypto = Some((name, seq));
    }

    fn cm_edit<F: FnOnce(&mut CryptoMap)>(&mut self, topo: &mut Topology, f: F, msg: &str) {
        let Some((name, seq)) = self.ctx_crypto.clone() else {
            self.err("Нет контекста crypto map");
            return;
        };
        if let Some(d) = topo.device_mut(self.dev) {
            if let Some(m) = d
                .ipsec
                .maps
                .iter_mut()
                .find(|m| m.name == name && m.seq == seq)
            {
                f(m);
                self.ok(msg.to_string());
            }
        }
    }

    fn cm_set_peer(&mut self, topo: &mut Topology, args: &[String]) {
        let Some(ip) = args.first().and_then(|s| parse_ip(s)) else {
            self.err("Укажите IP-адрес пира");
            return;
        };
        self.cm_edit(topo, |m| m.peer = ip, &format!("Пир: {ip}"));
    }

    fn cm_set_transform(&mut self, topo: &mut Topology, args: &[String]) {
        let Some(name) = args.first() else {
            self.err("Укажите имя transform-set");
            return;
        };
        let n = name.clone();
        self.cm_edit(topo, |m| m.transform = n.clone(), "Transform-set назначен");
    }

    fn cm_set_acl(&mut self, topo: &mut Topology, args: &[String]) {
        let Some(name) = args.first() else {
            self.err("Укажите имя ACL");
            return;
        };
        let n = name.clone();
        self.cm_edit(topo, |m| m.acl = Some(n.clone()), "ACL интересного трафика назначена");
    }

    fn wifi_device(&mut self, topo: &mut Topology, dev_id: DevId) -> bool {
        match topo.device(dev_id) {
            Some(d) if d.has_wireless() => true,
            Some(d) => {
                self.err(format!("{} не поддерживает Wi-Fi", d.model()));
                false
            }
            None => false,
        }
    }

    fn wifi_set_ssid(&mut self, topo: &mut Topology, dev_id: DevId, args: &[String]) {
        if !self.wifi_device(topo, dev_id) { return; }
        let v = args.first().cloned().unwrap_or_default();
        if v.is_empty() { self.err("Задайте SSID"); return; }
        if let Some(d) = topo.device_mut(dev_id) { d.wireless.ssid = v.clone(); }
        self.ok(&format!("SSID установлен: {v}"));
    }

    fn wifi_set_security(&mut self, topo: &mut Topology, dev_id: DevId, args: &[String]) {
        if !self.wifi_device(topo, dev_id) { return; }
        let v = args.first().cloned().unwrap_or_default().to_lowercase();
        if !["open", "wpa2", "wpa3"].contains(&v.as_str()) {
            self.err("Режим: open | wpa2 | wpa3");
            return;
        }
        if let Some(d) = topo.device_mut(dev_id) { d.wireless.security = v.clone(); }
        self.ok(&format!("Безопасность Wi-Fi: {v}"));
    }

    fn wifi_set_password(&mut self, topo: &mut Topology, dev_id: DevId, args: &[String]) {
        if !self.wifi_device(topo, dev_id) { return; }
        let v = args.first().cloned().unwrap_or_default();
        if v.len() < 8 {
            self.err("Пароль WPA2/WPA3 должен быть не короче 8 символов");
            return;
        }
        if let Some(d) = topo.device_mut(dev_id) { d.wireless.password = v; }
        self.ok("Пароль Wi-Fi установлен");
    }

    fn wifi_set_channel(&mut self, topo: &mut Topology, dev_id: DevId, args: &[String]) {
        if !self.wifi_device(topo, dev_id) { return; }
        let v: u8 = args.first().and_then(|s| s.parse().ok()).unwrap_or(0);
        if !(1..=165).contains(&v) {
            self.err("Канал: число от 1 до 165");
            return;
        }
        if let Some(d) = topo.device_mut(dev_id) { d.wireless.channel = v; }
        self.ok(&format!("Канал Wi-Fi: {v}"));
    }

    fn wifi_set_enabled(&mut self, topo: &mut Topology, dev_id: DevId, on: bool) {
        if !self.wifi_device(topo, dev_id) { return; }
        if let Some(d) = topo.device_mut(dev_id) { d.wireless.enabled = on; }
        self.ok(if on { "Радио включено" } else { "Радио выключено" });
    }

    fn wifi_set_mode(&mut self, topo: &mut Topology, dev_id: DevId, args: &[String]) {
        if !self.wifi_device(topo, dev_id) { return; }
        let v = args.first().cloned().unwrap_or_default().to_lowercase();
        let mode = match v.as_str() {
            "ap" | "access-point" => "ap",
            "client-bridge" | "bridge" | "media-bridge" | "client" => "client-bridge",
            _ => { self.err("Режим: ap | client-bridge"); return; }
        };
        if let Some(d) = topo.device_mut(dev_id) {
            d.wireless.mode = mode.to_string();
            d.wireless.enabled = true;
        }
        self.ok(if mode == "client-bridge" { "Media Bridge включён: устройство — клиент-мост к вышестоящей сети" } else { "Режим точки доступа" });
    }

    fn nat_set_inside(&mut self, topo: &mut Topology, dev_id: DevId, args: &[String]) {
        let iface = if self.mode == Mode::Iface {
            self.ctx_iface.clone().unwrap_or_default()
        } else {
            args.first().cloned().unwrap_or_default()
        };
        if iface.is_empty() {
            self.err("Укажите внутренний интерфейс");
            return;
        }
        if let Some(d) = topo.device_mut(dev_id) {
            d.nat.inside = iface.clone();
        }
        self.ok(&format!("NAT inside: {iface}"));
    }

    fn nat_set_outside(&mut self, topo: &mut Topology, dev_id: DevId, args: &[String]) {
        let iface = if self.mode == Mode::Iface {
            self.ctx_iface.clone().unwrap_or_default()
        } else {
            args.first().cloned().unwrap_or_default()
        };
        if iface.is_empty() {
            self.err("Укажите внешний интерфейс");
            return;
        }
        if let Some(d) = topo.device_mut(dev_id) {
            d.nat.outside = iface.clone();
        }
        self.ok(&format!("NAT outside: {iface}"));
    }

    fn cm_set_psk(&mut self, topo: &mut Topology, args: &[String]) {
        let Some(key) = args.first() else {
            self.err("Укажите pre-shared key");
            return;
        };
        let k = key.clone();
        self.cm_edit(topo, |m| m.psk = k.clone(), "Pre-shared key установлен");
    }

    // -----------------------------------------------------------------------
    // ping / traceroute
    // -----------------------------------------------------------------------

    fn do_ping(&mut self, topo: &Topology, args: &[String]) {
        let Some(ip) = args.iter().find_map(|s| parse_ip(s)) else {
            self.err("Синтаксис: ping <ip-адрес>");
            return;
        };
        let source_iface = args
            .iter()
            .position(|s| s.eq_ignore_ascii_case("source"))
            .and_then(|i| args.get(i + 1))
            .map(|s| normalize_ifname(s));
        // Как в Packet Tracer: на оконечных устройствах серия из 4 ping,
        // на сетевых устройствах (IOS) — из 5; repeat N перекрывает.
        let default_repeat = if topo
            .device(self.dev)
            .map(|d| d.kind.category() == Category::EndDevices)
            .unwrap_or(false)
        {
            4
        } else {
            5
        };
        let repeat = args
            .iter()
            .position(|s| s.eq_ignore_ascii_case("repeat"))
            .and_then(|i| args.get(i + 1))
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(default_repeat)
            .clamp(1, 20);

        self.info(format!("Отправка {repeat} ICMP-пакетов по 32 байта на {ip}:"));
        let mut ok = 0;
        let mut last_msg = String::new();
        for seq in 1..=repeat {
            let r = engine::simulate_ping(topo, self.dev, ip, source_iface.as_deref());
            if r.success {
                ok += 1;
                let ttl = 128u32.saturating_sub(r.path.len() as u32 * 2);
                self.info(format!(
                    "Ответ от {ip}: число байт=32 время={} мс TTL={ttl}",
                    r.rtt_ms.max(1)
                ));
            } else {
                last_msg = r.message.clone();
                self.info("Превышен интервал ожидания для запроса.");
            }
            let _ = seq;
        }
        if ok == repeat {
            self.ok(format!(
                "Успешно: {ok}/{repeat} ({}%), время {} мс",
                100,
                repeat
            ));
        } else if ok > 0 {
            self.push(
                LineKind::Normal,
                format!(
                    "Статистика: отправлено {repeat}, получено {ok}, потерь {}%",
                    (repeat - ok) * 100 / repeat
                ),
            );
        } else {
            self.err(format!("Нет ответа от {ip}. {last_msg}"));
        }
    }

    fn do_traceroute(&mut self, topo: &Topology, args: &[String]) {
        let Some(ip) = args.iter().find_map(|s| parse_ip(s)) else {
            self.err("Синтаксис: traceroute <ip-адрес>");
            return;
        };
        self.info(format!("Трассировка маршрута к {ip}:"));
        let (success, hops, msg) = engine::simulate_traceroute(topo, self.dev, ip);
        if hops.is_empty() {
            self.err(msg);
            return;
        }
        for h in hops {
            self.info(format!(
                "{:>2}  {:<20} {}",
                h.ttl,
                h.ip.map(|i| i.to_string()).unwrap_or_else(|| "*".to_string()),
                h.name
            ));
        }
        if success {
            self.ok("Трассировка завершена успешно");
        } else {
            self.err(msg);
        }
    }
}

// ---------------------------------------------------------------------------
// Разбор / подсказки
// ---------------------------------------------------------------------------

fn mode_name(m: Mode) -> &'static str {
    match m {
        Mode::User => "пользовательский (>)",
        Mode::Priv => "привилегированный (#)",
        Mode::Config => "глобальная конфигурация (config)#",
        Mode::Iface => "интерфейс (config-if)#",
        Mode::Vlan => "VLAN (config-vlan)#",
        Mode::Ospf => "OSPF (config-router)#",
        Mode::Rip => "RIP (config-router)#",
        Mode::Acl => "ACL (config-nacl)#",
        Mode::Crypto => "crypto map (config-crypto-map)#",
    }
}

fn arg_placeholder(a: &str) -> String {
    match a {
        "IP" => "<A.B.C.D>".to_string(),
        "MASK" => "<маска>".to_string(),
        "NUM" => "<номер>".to_string(),
        "NAME" => "<имя>".to_string(),
        "STR" => "<значение>".to_string(),
        "IFACE" => "<интерфейс>".to_string(),
        "VLAN" => "<vlan-id>".to_string(),
        "ACL" => "<acl>".to_string(),
        "LIST" => "<список>".to_string(),
        "IN|OUT" => "<in|out>".to_string(),
        other => format!("<{}>", other.to_lowercase()),
    }
}

fn cmd_template(s: &CmdSpec) -> String {
    // Для известных перечислений показываем конкретные варианты.
    let special = match s.id {
        "switchport_mode" => Some("switchport mode access|trunk"),
        "sw_trunk_encap" => Some("switchport trunk encapsulation dot1q"),
        "ip_access_list" => Some("ip access-list standard|extended <acl>"),
        "ip_access_group" => Some("ip access-group <acl> in|out"),
        "voip_protocol" => Some("protocol sip|sccp"),
        "voip_codec" => Some("codec g711|g729"),
        "tunnel_mode" => Some("tunnel mode gre ip|ipip"),
        "snmp_community" => Some("snmp-server community <значение> ro|rw"),
        "crypto_map" => Some("crypto map <имя> <номер> ipsec-isakmp"),
        "crypto_key" => Some("crypto isakmp key <значение> address <A.B.C.D>"),
        "ospf_network" => Some("network <сеть> <wildcard> area <id>"),
        "acl_permit" => Some("permit <ip|icmp|tcp|udp> <источник> <назначение>"),
        "acl_deny" => Some("deny <ip|icmp|tcp|udp> <источник> <назначение>"),
        "ip_route" => Some("ip route <сеть> <маска> <шлюз>"),
        "ip_address" => Some("ip address <A.B.C.D> <маска>"),
        "interface" => Some("interface <интерфейс>"),
        "ping" => Some("ping <A.B.C.D>"),
        "traceroute" => Some("traceroute <A.B.C.D>"),
        "call" => Some("call <номер>"),
        "voip_number" => Some("number <номер>"),
        "pbx_extension" => Some("extension <номер> <A.B.C.D>"),
        "switchport_access" => Some("switchport access vlan <vlan-id>"),
        "switchport_native" => Some("switchport trunk native vlan <vlan-id>"),
        "rip_version" => Some("version 2"),
        "rip_network" => Some("network <сеть>"),
        _ => None,
    };
    if let Some(t) = special {
        return t.to_string();
    }
    let mut t = s.path.join(" ");
    for a in s.args.split_whitespace() {
        t.push(' ');
        t.push_str(&arg_placeholder(a));
    }
    t
}


fn kw_match(token: &str, keyword: &str) -> bool {
    let t = token.to_ascii_lowercase();
    let k = keyword.to_ascii_lowercase();
    !t.is_empty() && k.starts_with(&t)
}

/// Возвращает спецификацию и число токенов, занятых ключевыми словами.
pub fn resolve(tokens: &[String], mode: Mode) -> Result<(&'static CmdSpec, usize), String> {
    let mut best: Option<&'static CmdSpec> = None;
    for spec in SPECS.iter() {
        if !spec.modes.contains(&mode) {
            continue;
        }
        let k = spec.path.len();
        if tokens.len() < k {
            continue;
        }
        if !spec
            .path
            .iter()
            .zip(tokens.iter())
            .all(|(kw, tok)| kw_match(tok, kw))
        {
            continue;
        }
        match best {
            None => best = Some(spec),
            Some(b) => {
                if k > b.path.len() {
                    best = Some(spec);
                } else if k == b.path.len() {
                    return Err(format!(
                        "Неоднозначная команда: {} / {}",
                        b.path.join(" "),
                        spec.path.join(" ")
                    ));
                }
            }
        }
    }
    match best {
        Some(spec) => Ok((spec, spec.path.len())),
        None => {
            let partial: Vec<String> = tokens.to_vec();
            Err(format!(
                "Неизвестная команда: «{}». Введите ? для списка команд",
                partial.join(" ")
            ))
        }
    }
}

pub fn parse_prefix(tok: &str) -> Option<u8> {
    let t = tok.trim();
    if let Some(rest) = t.strip_prefix('/') {
        return rest.parse::<u8>().ok().filter(|p| *p <= 32);
    }
    if let Ok(p) = t.parse::<u8>() {
        if p <= 32 {
            return Some(p);
        }
    }
    let mask: Ipv4Addr = t.parse().ok()?;
    mask_to_prefix(mask)
}

fn parse_acl_addr(tok: &str) -> Option<Ipv4Net> {
    if tok.eq_ignore_ascii_case("any") || tok.eq_ignore_ascii_case("host") {
        return None;
    }
    if let Some(net) = Ipv4Net::parse(tok) {
        return Some(net);
    }
    parse_ip(tok).map(|ip| Ipv4Net::new(ip, 32))
}

// ---------------------------------------------------------------------------
// Автодополнение
// ---------------------------------------------------------------------------

pub enum TabResult {
    Insert(String),
    List(Vec<String>),
    None,
}

pub fn tab_complete(session: &CliSession, topo: &Topology, input: &str) -> TabResult {
    let ends_space = input.ends_with(' ') || input.is_empty();
    let toks: Vec<String> = input.split_whitespace().map(|s| s.to_string()).collect();
    let (ctx, prefix) = if ends_space {
        (toks.clone(), String::new())
    } else if toks.is_empty() {
        (Vec::new(), String::new())
    } else {
        (toks[..toks.len() - 1].to_vec(), toks.last().unwrap().clone())
    };
    let neg = ctx.first().map(|s| s.eq_ignore_ascii_case("no")).unwrap_or(false);
    let mut ctx_clean = ctx.clone();
    if neg {
        ctx_clean.remove(0);
    }
    let candidates = gather_candidates(session, topo, &ctx_clean, &prefix);
    let keep_neg = if neg { "no " } else { "" };
    if candidates.is_empty() {
        return TabResult::None;
    }
    if candidates.len() == 1 {
        let c = &candidates[0];
        return TabResult::Insert(format!(
            "{}{}{}{} ",
            keep_neg,
            ctx.join(" "),
            if ctx.is_empty() { "" } else { " " },
            c
        ));
    }
    // Общий префикс
    let lower: Vec<String> = candidates.iter().map(|c| c.to_lowercase()).collect();
    let mut common = lower[0].clone();
    for c in &lower[1..] {
        let mut n = 0;
        while n < common.len() && n < c.len() && common.as_bytes()[n] == c.as_bytes()[n] {
            n += 1;
        }
        common.truncate(n);
    }
    if common.len() > prefix.len() {
        let display = &candidates[0][..common.len().min(candidates[0].len())];
        return TabResult::Insert(format!(
            "{}{}{}{}",
            keep_neg,
            ctx.join(" "),
            if ctx.is_empty() { "" } else { " " },
            display
        ));
    }
    TabResult::List(candidates)
}

fn gather_candidates(
    session: &CliSession,
    topo: &Topology,
    ctx: &[String],
    prefix: &str,
) -> Vec<String> {
    let pl = prefix.to_lowercase();
    let mut out: Vec<String> = Vec::new();

    // 1) Следующее ключевое слово команды.
    for spec in SPECS.iter() {
        if !spec.modes.contains(&session.mode) {
            continue;
        }
        if ctx.len() > spec.path.len() {
            continue;
        }
        if !spec
            .path
            .iter()
            .zip(ctx.iter())
            .all(|(kw, tok)| kw_match(tok, kw))
        {
            continue;
        }
        if ctx.len() < spec.path.len() {
            let kw = spec.path[ctx.len()];
            if kw.to_lowercase().starts_with(&pl) && !out.contains(&kw.to_string()) {
                out.push(kw.to_string());
            }
        }
    }
    if !out.is_empty() {
        out.sort();
        out.dedup();
        return out;
    }

    // 2) Аргументы уже введённой команды.
    for spec in SPECS.iter() {
        if !spec.modes.contains(&session.mode) || spec.args.is_empty() {
            continue;
        }
        if ctx.len() < spec.path.len() {
            continue;
        }
        if !spec
            .path
            .iter()
            .zip(ctx.iter())
            .all(|(kw, tok)| kw_match(tok, kw))
        {
            continue;
        }
        let argi = ctx.len() - spec.path.len();
        for c in arg_values(spec, argi, ctx, session, topo) {
            if c.to_lowercase().starts_with(&pl) && !out.contains(&c) {
                out.push(c);
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

fn all_interface_ips(topo: &Topology) -> Vec<String> {
    let mut ips: Vec<String> = Vec::new();
    for dev in topo.devices.values() {
        for (_, net) in dev.l3_ifaces() {
            let s = net.addr.to_string();
            if !ips.contains(&s) {
                ips.push(s);
            }
        }
    }
    ips
}

/// Допустимые значения аргумента для конкретной команды.
fn arg_values(
    spec: &CmdSpec,
    argi: usize,
    ctx: &[String],
    session: &CliSession,
    topo: &Topology,
) -> Vec<String> {
    let Some(d) = topo.device(session.dev) else {
        return Vec::new();
    };
    let mut v: Vec<String> = Vec::new();
    let vlans: Vec<String> = d.vlans.keys().map(|x| x.to_string()).collect();
    let acls: Vec<String> = d.acls.iter().map(|a| a.name.clone()).collect();
    let maps: Vec<String> = d.ipsec.maps.iter().map(|m| m.name.clone()).collect();
    let tss: Vec<String> = d.ipsec.transform_sets.clone();
    match spec.id {
        "interface" => {
            if argi == 0 {
                for p in &d.ports {
                    v.push(p.name.clone());
                }
                v.push("vlan".to_string());
                v.push("tunnel".to_string());
            } else if argi == 1 {
                match ctx.get(1).map(|s| s.to_ascii_lowercase()).as_deref() {
                    Some("vlan") => v.extend(vlans.clone()),
                    Some("tunnel") => {
                        for t in 1..=8 {
                            v.push(t.to_string());
                        }
                    }
                    _ => {}
                }
            }
        }
        "show_interfaces" => {
            for p in &d.ports {
                v.push(p.name.clone());
            }
        }
        "switchport_access" | "switchport_native" | "vlan_cmd" => {
            v.extend(vlans.clone());
        }
        "switchport_mode" => v.extend(["access", "trunk"].map(String::from)),
        "sw_trunk_encap" => v.push("dot1q".to_string()),
        "ip_access_list" => v.extend(["standard", "extended"].map(String::from)),
        "ip_access_group" => {
            if argi == 0 {
                v.extend(acls.clone());
            } else if argi == 1 {
                v.extend(["in", "out"].map(String::from));
            }
        }
        "crypto_map_apply" => v.extend(maps.clone()),
        "cm_transform" => v.extend(tss.clone()),
        "cm_acl" => v.extend(acls.clone()),
        "snmp_community" => {
            if argi == 1 {
                v.extend(["ro", "rw"].map(String::from));
            }
        }
        "voip_protocol" => v.extend(["sip", "sccp"].map(String::from)),
        "voip_codec" => v.extend(["g711", "g729"].map(String::from)),
        "voip_sip_server" => {
            for dev in topo.devices.values().filter(|x| x.kind.is_pbx()) {
                for (_, n) in dev.l3_ifaces() {
                    v.push(n.addr.to_string());
                }
            }
        }
        "tunnel_mode" => v.extend(["gre", "ipip"].map(String::from)),
        "ping" | "traceroute" => v.extend(all_interface_ips(topo)),
        "ip_address" => {
            if argi == 1 {
                v.extend(
                    [
                        "255.255.255.0",
                        "255.255.255.128",
                        "255.255.255.192",
                        "255.255.255.252",
                        "255.255.0.0",
                    ]
                    .map(String::from),
                );
            }
        }
        "ip_route" => {
            if argi == 1 {
                v.extend(["255.255.255.0", "255.255.0.0", "0.0.0.0"].map(String::from));
            } else if argi == 2 {
                v.extend(all_interface_ips(topo));
            }
        }
        "crypto_key" => {
            if argi == 1 {
                v.push("address".to_string());
            } else if argi == 2 {
                v.extend(all_interface_ips(topo));
            }
        }
        "acl_permit" | "acl_deny" => {
            if argi == 0 {
                v.extend(["ip", "icmp", "tcp", "udp"].map(String::from));
            } else if argi == 1 || argi == 2 {
                v.push("any".to_string());
            }
        }
        "router_ospf" => v.push("1".to_string()),
        "rip_version" => v.push("2".to_string()),
        "rip_network" => {
            for (net, _) in d.connected_nets() {
                let s = net.network().to_string();
                if !v.contains(&s) {
                    v.push(s);
                }
            }
            for n in &d.rip.networks {
                let s = n.network().to_string();
                if !v.contains(&s) {
                    v.push(s);
                }
            }
        }
        "rip_passive" => {
            for p in &d.ports {
                v.push(p.name.clone());
            }
        }
        _ => {}
    }
    v
}

/// Список подсказок для «?».
pub fn question_help(session: &CliSession, topo: &Topology, input: &str) -> Vec<String> {
    let toks: Vec<String> = input
        .trim_end_matches('?')
        .split_whitespace()
        .map(|s| s.to_string())
        .collect();
    let mut out = Vec::new();
    let neg = toks.first().map(|s| s.eq_ignore_ascii_case("no")).unwrap_or(false);
    let mut ctx = toks.clone();
    if neg {
        ctx.remove(0);
    }
    let trailing = input.ends_with("? ") || input.ends_with(' ');
    let (ctx, prefix) = if trailing || ctx.is_empty() {
        (ctx, String::new())
    } else {
        let p = ctx.pop().unwrap_or_default();
        (ctx, p)
    };
    let pl = prefix.to_lowercase();
    for spec in SPECS.iter() {
        if !spec.modes.contains(&session.mode) {
            continue;
        }
        if ctx.len() > spec.path.len() {
            continue;
        }
        if !spec
            .path
            .iter()
            .zip(ctx.iter())
            .all(|(kw, tok)| kw_match(tok, kw))
        {
            continue;
        }
        if ctx.len() < spec.path.len() {
            let kw = spec.path[ctx.len()];
            if kw.to_lowercase().starts_with(&pl) {
                out.push(format!("{:<12} {}", kw, spec.help));
            }
        } else {
            out.push(format!("{:<12} {}", spec.args, spec.help));
        }
    }
    out.sort();
    out.dedup();
    out
}

fn now_clock() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let h = (secs / 3600) % 24;
    let m = (secs / 60) % 60;
    let s = secs % 60;
    format!("{h:02}:{m:02}:{s:02} MSK (UTC+3)")
}

// ---------------------------------------------------------------------------
// show-функции
// ---------------------------------------------------------------------------

pub fn show_ip_brief(topo: &Topology, dev: DevId) -> String {
    let Some(d) = topo.device(dev) else {
        return String::new();
    };
    let mut s = String::from("Interface              IP-Address      OK? Method Status                Protocol\n");
    for p in &d.ports {
        let ip = p
            .ip
            .map(|n| n.addr.to_string())
            .unwrap_or_else(|| "unassigned".to_string());
        let method = if p.ip.is_some() { "manual" } else { "unset" };
        let status = if p.enabled { "up" } else { "administratively down" };
        let proto = if p.enabled && topo.link_at_port(dev, d.port_index(&p.name).unwrap_or(0)).is_some() {
            "up"
        } else {
            "down"
        };
        s.push_str(&format!(
            "{:<22} {:<15} YES {:<6} {:<21} {}\n",
            p.name, ip, method, status, proto
        ));
    }
    for (id, vlan) in &d.vlans {
        if vlan.ip.is_some() || id != &1 {
            let ip = vlan
                .ip
                .map(|n| n.addr.to_string())
                .unwrap_or_else(|| "unassigned".to_string());
            s.push_str(&format!(
                "{:<22} {:<15} YES {:<6} {:<21} {}\n",
                format!("vlan{id}"),
                ip,
                if vlan.ip.is_some() { "manual" } else { "unset" },
                if vlan.enabled { "up" } else { "administratively down" },
                if vlan.enabled { "up" } else { "down" }
            ));
        }
    }
    for t in &d.tunnels {
        let ip = t
            .ip
            .map(|n| n.addr.to_string())
            .unwrap_or_else(|| "unassigned".to_string());
        s.push_str(&format!(
            "{:<22} {:<15} YES {:<6} {:<21} {}\n",
            format!("tunnel{}", t.id),
            ip,
            if t.ip.is_some() { "manual" } else { "unset" },
            if t.enabled { "up" } else { "administratively down" },
            if t.enabled && t.dest.is_some() { "up" } else { "down" }
        ));
    }
    s
}

pub fn show_if_status(topo: &Topology, dev: DevId) -> String {
    let Some(d) = topo.device(dev) else {
        return String::new();
    };
    let mut s = String::from("Port      Name               Status       Vlan       Duplex  Speed Type\n");
    for (i, p) in d.ports.iter().enumerate() {
        let status = if !p.enabled {
            "disabled"
        } else if topo.link_at_port(dev, i).is_some() {
            "connected"
        } else {
            "notconnect"
        };
        let vlan = match &p.mode {
            PortMode::Routed => "routed".to_string(),
            PortMode::Access(v) => v.to_string(),
            PortMode::Trunk { .. } => "trunk".to_string(),
        };
        s.push_str(&format!(
            "{:<9} {:<18} {:<12} {:<10} {:<7} {:<5} {}\n",
            p.name,
            p.desc,
            status,
            vlan,
            "full",
            if p.media == PortMedia::Fiber { "1000" } else { "1000" },
            if p.media == PortMedia::Fiber { "fiber" } else { "10/100/1000" }
        ));
    }
    s
}

pub fn show_interfaces(topo: &Topology, dev: DevId, which: Option<&str>) -> String {
    let Some(d) = topo.device(dev) else {
        return String::new();
    };
    let mut s = String::new();
    let filter = which.map(normalize_ifname);
    for (i, p) in d.ports.iter().enumerate() {
        if let Some(f) = &filter {
            if &normalize_ifname(&p.name) != f {
                continue;
            }
        }
        let linked = topo.link_at_port(dev, i).is_some();
        s.push_str(&format!("{} is {}, line protocol is {}\n", p.name,
            if p.enabled { "up" } else { "administratively down" },
            if p.enabled && linked { "up" } else { "down" }));
        s.push_str(&format!("  Hardware is NTS Ethernet, address is {} (bia {})\n", p.mac, p.mac));
        if !p.desc.is_empty() {
            s.push_str(&format!("  Description: {}\n", p.desc));
        }
        s.push_str("  MTU 1500 bytes, BW 1000000 Kbit/sec, DLY 10 usec\n");
        s.push_str("  Full-duplex, 1000Mb/s, media type is ");
        s.push_str(if p.media == PortMedia::Fiber { "fiber\n" } else { "RJ45\n" });
        if p.is_l3() {
            match p.ip {
                Some(n) => s.push_str(&format!("  Internet address is {}/{}\n", n.addr, n.prefix)),
                None => s.push_str("  Internet address is not set\n"),
            }
        } else {
            s.push_str(&format!("  Switchport: {}\n", p.mode.label()));
        }
        s.push_str("  5 minute input rate 0 bits/sec, 0 packets/sec\n");
        s.push_str("  5 minute output rate 0 bits/sec, 0 packets/sec\n");
        s.push_str("     1234 packets input, 98765 bytes, 0 no buffer\n");
        s.push_str("     1100 packets output, 87654 bytes, 0 underruns\n\n");
    }
    if s.is_empty() {
        s.push_str("Интерфейс не найден\n");
    }
    s
}

pub fn show_ip_route(topo: &Topology, dev: DevId) -> String {
    let Some(d) = topo.device(dev) else {
        return String::new();
    };
    let mut s = String::from(
        "Codes: C - connected, S - static, O - OSPF, R - RIP, * - candidate default\n\n",
    );
    if !d.kind.supports_routing() {
        s.push_str("Маршрутизация не поддерживается этим устройством\n");
        return s;
    }
    let connected = d.connected_nets();
    let mut default_via = None;
    for r in &d.routes {
        if r.is_default() {
            if let Some(v) = r.via {
                default_via = Some(v);
            }
        }
    }
    if let Some(v) = default_via {
        s.push_str(&format!(
            "Gateway of last resort is {v} to network 0.0.0.0\n\n"
        ));
    }
    for (net, iface) in connected {
        s.push_str(&format!(
            "C    {:<18} is directly connected, {}\n",
            net.network_str(),
            iface
        ));
    }
    for r in &d.routes {
        if r.proto == RouteProto::Connected {
            continue;
        }
        let prefix = if r.is_default() { "S*  " } else { "S   " };
        let via = r
            .via
            .map(|v| format!("via {v}"))
            .or_else(|| r.iface.clone().map(|i| format!("via {i}")))
            .unwrap_or_default();
        s.push_str(&format!(
            "{prefix} {:<18} [1/{}] {}\n",
            r.dest.to_string(),
            r.metric,
            via
        ));
    }
    if d.ospf.enabled {
        for r in engine::ospf_routes(topo, dev) {
            s.push_str(&format!(
                "O    {:<18} [110/{}] via {}\n",
                r.dest.network_str(),
                r.metric,
                r.via
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "OSPF".to_string())
            ));
        }
    }
    if d.rip.enabled {
        for r in engine::rip_routes(topo, dev) {
            s.push_str(&format!(
                "R    {:<18} [120/{}] via {}\n",
                r.dest.network_str(),
                r.metric,
                r.via
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "RIP".to_string())
            ));
        }
    }
    s
}

pub fn show_vlan(topo: &Topology, dev: DevId) -> String {
    let Some(d) = topo.device(dev) else {
        return String::new();
    };
    let mut s = String::from(
        "VLAN Name                             Status    Ports\n---- -------------------------------- --------- -------------------------------\n",
    );
    for (id, vlan) in &d.vlans {
        let mut ports: Vec<String> = Vec::new();
        for p in &d.ports {
            if p.carries(Some(*id)) && !p.is_l3() {
                ports.push(p.name.clone());
            }
        }
        s.push_str(&format!(
            "{:<4} {:<32} {:<9} {}\n",
            id,
            vlan.name,
            if vlan.enabled { "active" } else { "suspend" },
            ports.join(", ")
        ));
    }
    s.push_str("\nVLAN Type         SAID       MTU   Parent RingNo BridgeNo Stp  Trans1 Trans2\n");
    for (id, _) in &d.vlans {
        s.push_str(&format!(
            "{:<4} enet         1000{:03}     1500  -      -      -        -    -      -\n",
            id, id
        ));
    }
    s
}

pub fn show_ospf(topo: &Topology, dev: DevId) -> String {
    let Some(d) = topo.device(dev) else {
        return String::new();
    };
    if !d.ospf.enabled {
        return "OSPF не включён\n".to_string();
    }
    let mut s = format!(
        "Routing Process \"ospf {}\" with ID {}\nSupports only single TOS(TOS0) routes\n",
        d.ospf.process,
        d.ospf
            .router_id
            .map(|r| r.to_string())
            .unwrap_or_else(|| "0.0.0.0".to_string())
    );
    s.push_str("Number of areas in this router is 1. 1 normal 0 stub 0 nssa\n");
    s.push_str("Area 0\n  Number of interfaces in this area is ");
    let n = d.ports.iter().filter(|p| p.ospf_area.is_some()).count();
    s.push_str(&format!("{n}\n"));
    for (net, area) in &d.ospf.networks {
        s.push_str(&format!("  {net} area {area}\n"));
    }
    s
}

pub fn show_ospf_neighbors(topo: &Topology, dev: DevId) -> String {
    let Some(d) = topo.device(dev) else {
        return String::new();
    };
    if !d.ospf.enabled {
        return "OSPF не включён\n".to_string();
    }
    let mut s = String::from("Neighbor ID     Pri   State           Dead Time   Address         Interface\n");
    let mut n = 0;
    for l in topo.links.iter().filter(|l| l.touches(dev)) {
        let (lp, rid, rp) = if l.a.dev == dev {
            (l.a.port, l.b.dev, l.b.port)
        } else {
            (l.b.port, l.a.dev, l.a.port)
        };
        if d.ports[lp].ospf_area.is_none() {
            continue;
        }
        if let Some(r) = topo.device(rid) {
            if !r.ospf.enabled || r.ports[rp].ospf_area.is_none() {
                continue;
            }
            n += 1;
            let ip = r.ports[rp]
                .ip
                .map(|i| i.addr.to_string())
                .unwrap_or_else(|| "0.0.0.0".to_string());
            s.push_str(&format!(
                "{:<15} {:<5} {:<15} {:<11} {:<15} {}\n",
                r.ospf
                    .router_id
                    .map(|i| i.to_string())
                    .unwrap_or_else(|| ip.clone()),
                1,
                "FULL/BDR",
                "00:00:36",
                ip,
                d.ports[lp].name
            ));
        }
    }
    if n == 0 {
        s.push_str("Соседей нет\n");
    }
    s
}

pub fn show_acls(topo: &Topology, dev: DevId) -> String {
    let Some(d) = topo.device(dev) else {
        return String::new();
    };
    if d.acls.is_empty() {
        return "ACL не настроены\n".to_string();
    }
    let mut s = String::new();
    for a in &d.acls {
        s.push_str(&format!(
            "{} IP access list {} ({}):\n",
            match a.kind {
                AclKind::Standard => "Standard",
                AclKind::Extended => "Extended",
            },
            a.name,
            a.kind_ru()
        ));
        if a.rules.is_empty() {
            s.push_str("  (правил нет — весь трафик разрешён)\n");
        }
        for (i, r) in a.rules.iter().enumerate() {
            s.push_str(&format!("  {:<3} {}\n", i + 1, r.describe()));
        }
        s.push('\n');
    }
    s
}

pub fn show_voip(topo: &Topology, dev: DevId) -> String {
    let Some(d) = topo.device(dev) else {
        return String::new();
    };
    if d.kind.is_phone() {
        format!(
            "IP-телефон {}\n  Номер: {}\n  Протокол: {}\n  Кодек: {}\n  SIP-сервер: {}\n  Статус: {}\n",
            d.name,
            if d.voip.number.is_empty() { "—" } else { &d.voip.number },
            d.voip.protocol.to_uppercase(),
            d.voip.codec.to_uppercase(),
            d.voip
                .registrar
                .map(|r| r.to_string())
                .unwrap_or_else(|| "не задан".to_string()),
            if d.voip.registered {
                "зарегистрирован"
            } else {
                "не зарегистрирован"
            }
        )
    } else if d.kind.is_pbx() {
        let ip = d.connected_nets().first().map(|(n, _)| n.addr);
        let dir = ip.map(|ip| engine::phone_directory(topo, ip)).unwrap_or_default();
        let mut s = format!("АТС {} · домен {}\n", d.name, d.pbx.domain);
        s.push_str("Номер  IP-адрес         Устройство\n");
        for (num, ip, name) in dir {
            s.push_str(&format!("{num:<6} {ip:<15} {name}\n"));
        }
        s
    } else {
        "Устройство не поддерживает IP-телефонию\n".to_string()
    }
}

pub fn show_pbx(topo: &Topology, dev: DevId) -> String {
    let Some(d) = topo.device(dev) else {
        return String::new();
    };
    let ip = if d.kind.is_pbx() {
        d.connected_nets().first().map(|(n, _)| n.addr)
    } else {
        None
    };
    let Some(ip) = ip else {
        return "show pbx доступен на АТС\n".to_string();
    };
    let dir = engine::phone_directory(topo, ip);
    if dir.is_empty() {
        return "Абоненты не зарегистрированы\n".to_string();
    }
    let mut s = String::from("Номер  IP-адрес         Устройство          Статус\n");
    for (num, ip, name) in dir {
        s.push_str(&format!("{num:<6} {ip:<15} {name:<19} зарегистрирован\n"));
    }
    s
}


pub fn show_crypto_map(topo: &Topology, dev: DevId) -> String {
    let Some(d) = topo.device(dev) else {
        return String::new();
    };
    if d.ipsec.maps.is_empty() {
        return "Crypto map не настроена\n".to_string();
    }
    let mut s = String::new();
    for m in &d.ipsec.maps {
        s.push_str(&format!(
            "Crypto map \"{}\" {} ipsec-isakmp\n  Peer: {}\n  Transform-set: {}\n  ACL: {}\n  PSK: {}\n  Status: {}\n\n",
            m.name,
            m.seq,
            m.peer,
            m.transform,
            m.acl.clone().unwrap_or_else(|| "нет".to_string()),
            if m.psk.is_empty() { "—" } else { "*****" },
            ipsec_status(topo, d, m)
        ));
    }
    s
}

fn ipsec_status(topo: &Topology, d: &Device, m: &CryptoMap) -> &'static str {
    if !m.enabled {
        return "disabled";
    }
    if m.peer.is_unspecified() {
        return "peer не задан";
    }
    let peer = topo.devices.values().find(|x| {
        x.l3_ifaces()
            .iter()
            .any(|(_, n)| n.addr == m.peer || n.contains(m.peer))
    });
    match peer {
        Some(p) => {
            let ok = p.ipsec.maps.iter().any(|pm| pm.psk == m.psk && pm.enabled);
            if ok {
                "ACTIVE (SA установлена)"
            } else {
                "DOWN (нет ответной crypto map)"
            }
        }
        None => "DOWN (пир недостижим)",
    }
}

pub fn show_crypto_sa(topo: &Topology, dev: DevId) -> String {
    let Some(d) = topo.device(dev) else {
        return String::new();
    };
    if d.ipsec.maps.is_empty() {
        return "IPsec SA отсутствуют\n".to_string();
    }
    let mut s = String::new();
    for m in &d.ipsec.maps {
        s.push_str(&format!(
            "interface: {}\n    Crypto map tag: {}, local ident (addr/mask/prot/port): (0.0.0.0/0.0.0.0/0/0)\n    remote ident (addr/mask/prot/port): ({} / 32)\n    #pkts encaps: 0, #pkts encrypt: 0, #pkts digest: 0\n    local crypto endpt.: {}, remote crypto endpt.: {}\n    status: {}\n\n",
            d.ports
                .iter()
                .find(|p| p.crypto_map.as_deref() == Some(m.name.as_str()))
                .map(|p| p.name.clone())
                .unwrap_or_else(|| "—".to_string()),
            m.name,
            m.peer,
            d.l3_ifaces()
                .first()
                .map(|(_, n)| n.addr.to_string())
                .unwrap_or_else(|| "0.0.0.0".to_string()),
            m.peer,
            ipsec_status(topo, d, m)
        ));
    }
    s
}

pub fn show_isakmp(topo: &Topology, dev: DevId) -> String {
    let Some(d) = topo.device(dev) else {
        return String::new();
    };
    if d.ipsec.isakmp_policy.is_none() {
        return "Политики ISAKMP не настроены\n".to_string();
    }
    let mut s = String::from("dst             src             state          conn-id slot status\n");
    for m in &d.ipsec.maps {
        let state = if ipsec_status(topo, d, m).starts_with("ACTIVE") {
            "QM_IDLE"
        } else {
            "MM_NO_STATE"
        };
        s.push_str(&format!(
            "{:<15} {:<15} {:<14} {:<8} {:<4} {}\n",
            m.peer,
            d.l3_ifaces()
                .first()
                .map(|(_, n)| n.addr.to_string())
                .unwrap_or_else(|| "0.0.0.0".to_string()),
            state,
            1,
            0,
            if state == "QM_IDLE" { "ACTIVE" } else { "DOWN" }
        ));
    }
    s
}

pub fn show_snmp(topo: &Topology, dev: DevId) -> String {
    let Some(d) = topo.device(dev) else {
        return String::new();
    };
    if !d.snmp.enabled {
        return "SNMP агент выключен\n".to_string();
    }
    let comms = d
        .snmp
        .effective_communities()
        .into_iter()
        .map(|(c, a)| format!("{c} ({a})"))
        .collect::<Vec<_>>()
        .join(", ");
    let hosts = {
        let hs = d.snmp.effective_trap_hosts();
        if hs.is_empty() {
            "—".to_string()
        } else {
            hs.into_iter()
                .map(|(ip, v, c)| format!("{ip} [v{v}, {c}]"))
                .collect::<Vec<_>>()
                .join(", ")
        }
    };
    format!(
        "SNMP агент: включён (v{})\nCommunities: {}\nLocation: {}\nContact: {}\nЛовушки: {}\nПолучатели (Trap hosts): {}\nПакеты: In={} Out={} BadCommunity={} Traps={}\nsysDescr: {}\n",
        d.snmp.version,
        comms,
        if d.snmp.location.is_empty() { "—" } else { &d.snmp.location },
        if d.snmp.contact.is_empty() { "—" } else { &d.snmp.contact },
        if d.snmp.traps { "включены" } else { "выключены" },
        hosts,
        d.snmp.in_pkts,
        d.snmp.out_pkts,
        d.snmp.bad_communities,
        d.snmp.out_traps,
        d.version_line()
    )
}

pub fn show_snmp_traps(topo: &Topology, dev: DevId) -> String {
    let Some(d) = topo.device(dev) else {
        return String::new();
    };
    let mut s = format!(
        "SNMP Manager (Trap Receiver UDP {}): {}\n",
        d.snmp_manager.port,
        if d.snmp_manager.enabled { "ВКЛЮЧЁН" } else { "ВЫКЛЮЧЕН" }
    );
    if d.snmp_manager.traps.is_empty() {
        s.push_str("Журнал принятых SNMP Trap пуст.\n");
        return s;
    }
    for t in &d.snmp_manager.traps {
        s.push_str(&format!(
            "#{} [v{} | {}] от {} ({}) -> {} | {} ({})\n    {}\n",
            t.id,
            t.version,
            t.community,
            t.agent_name,
            t.src_ip,
            t.dst_ip,
            t.kind.name(),
            t.trap_oid,
            t.summary
        ));
    }
    s
}

pub fn show_cdp(topo: &Topology, dev: DevId) -> String {
    let mut s = String::from("Device ID        Local Intf     Hold-time  Capability      Port ID\n");
    let neigh = engine::cdp_neighbors(topo, dev);
    if neigh.is_empty() {
        s.push_str("Соседи не обнаружены\n");
        return s;
    }
    for (name, local, remote, model) in neigh {
        s.push_str(&format!(
            "{:<16} {:<14} {:<10} {:<15} {}\n",
            name,
            local,
            120,
            if model.starts_with("Router") { "Router" } else { "Switch" },
            remote
        ));
    }
    s
}

pub fn show_stp(topo: &Topology, dev: DevId) -> String {
    let Some(d) = topo.device(dev) else {
        return String::new();
    };
    if !d.stp.enabled {
        return "Spanning-tree выключен\n".to_string();
    }
    let switches: Vec<&Device> = topo
        .devices
        .values()
        .filter(|x| x.kind.is_switch() && x.stp.enabled)
        .collect();
    let root = switches
        .iter()
        .min_by_key(|x| (x.stp.priority, x.id))
        .copied();
    let is_root = root.map(|r| r.id == dev).unwrap_or(false);
    let blocked = engine::stp_blocked_links(topo);
    let root_prio = root.map(|r| r.stp.priority).unwrap_or(d.stp.priority);
    let root_mac = root
        .and_then(|r| r.ports.first().map(|p| p.mac.clone()))
        .unwrap_or_else(|| d.ports.first().map(|p| p.mac.clone()).unwrap_or_default());
    let mut s = format!(
        "Spanning tree enabled protocol {}\nRoot ID    Priority    {}\n           Address     {}\n",
        d.stp.mode.to_uppercase(),
        root_prio,
        root_mac
    );
    if is_root {
        s.push_str("           This bridge is the root\n");
    }
    s.push_str(&format!(
        "Bridge ID  Priority    {}\n           Address     {}\n",
        d.stp.priority,
        d.ports.first().map(|p| p.mac.clone()).unwrap_or_default()
    ));
    s.push_str("Interface        Role Sts Cost      Prio.Nbr Type\n");
    for (i, p) in d.ports.iter().enumerate() {
        let Some(link) = topo.link_at_port(dev, i) else {
            continue;
        };
        let is_blk = blocked.contains(&link.id);
        let role = if is_blk {
            "Altn"
        } else if is_root {
            "Desg"
        } else {
            "Root"
        };
        let sts = if is_blk { "BLK" } else { "FWD" };
        let cost = engine::stp_port_cost(p.media);
        let link_type = match p.media {
            PortMedia::Fiber => "P2p",
            PortMedia::Wireless => "Shr",
            PortMedia::Copper => "P2p",
        };
        s.push_str(&format!(
            "{:<16} {:<4} {:<3} {:<9} {:<7} {}\n",
            p.name,
            role,
            sts,
            cost,
            128 + i,
            link_type
        ));
    }
    s
}

pub fn show_mac(topo: &Topology, dev: DevId) -> String {
    let mut s = String::from("Vlan    Mac Address       Type        Ports\n----    -----------       --------    -----\n");
    let rows = engine::mac_table(topo, dev);
    if rows.is_empty() {
        s.push_str("Таблица MAC пуста\n");
        return s;
    }
    for (mac, vlan, port, kind) in rows {
        s.push_str(&format!("{:<7} {:<17} {:<11} {}\n", vlan, mac, kind, port));
    }
    s
}

pub fn show_arp(topo: &Topology, dev: DevId) -> String {
    let Some(d) = topo.device(dev) else {
        return String::new();
    };
    let mut s = String::from("Protocol  Address          Age (min)  Hardware Addr   Type   Interface\n");
    for (iface, net) in d.l3_ifaces() {
        s.push_str(&format!(
            "Internet  {:<16} -          {:<15} ARPA   {}\n",
            net.addr, "—", iface
        ));
    }
    s
}

pub fn show_trunk(topo: &Topology, dev: DevId) -> String {
    let Some(d) = topo.device(dev) else {
        return String::new();
    };
    let mut s = String::from(
        "Port        Mode   Encapsulation  Status      Native vlan  Vlans allowed\n",
    );
    let mut n = 0;
    for (i, p) in d.ports.iter().enumerate() {
        if let PortMode::Trunk { native, allowed } = &p.mode {
            n += 1;
            let status = if !p.enabled {
                "disabled"
            } else if topo.link_at_port(dev, i).is_some() {
                "trunking"
            } else {
                "notconnect"
            };
            s.push_str(&format!(
                "{:<11} {:<6} {:<14} {:<11} {:<12} {}\n",
                p.name,
                "on",
                "802.1q",
                status,
                native,
                if allowed.is_empty() {
                    "1-4094".to_string()
                } else {
                    vlan_list_str(allowed)
                }
            ));
        }
    }
    if n == 0 {
        s.push_str("Trunk-портов нет\n");
    }
    s
}

fn classful_prefix(addr: Ipv4Addr) -> u8 {
    match addr.octets()[0] {
        0..=127 => 8,
        128..=191 => 16,
        _ => 24,
    }
}

pub fn show_rip(topo: &Topology, dev: DevId) -> String {    let Some(d) = topo.device(dev) else {
        return String::new();
    };
    if !d.rip.enabled {
        return "RIP не включён. Включение: router rip → version 2 → network <сеть>\n".to_string();
    }
    let mut s = format!(
        "RIP: version {}, auto-summary {}\n",
        d.rip.version,
        if d.rip.auto_summary { "вкл" } else { "выкл" }
    );
    s.push_str("Анонсируемые сети:\n");
    if d.rip.networks.is_empty() {
        s.push_str("  (все подключённые)\n");
    } else {
        for n in &d.rip.networks {
            s.push_str(&format!("  {}\n", n.network()));
        }
    }
    if !d.rip.passive.is_empty() {
        s.push_str(&format!("Пассивные: {}\n", d.rip.passive.join(", ")));
    }
    let routes = crate::engine::rip_routes(topo, dev);
    s.push_str("Выученные маршруты:\n");
    if routes.is_empty() {
        s.push_str("  нет\n");
    } else {
        for r in routes {
            s.push_str(&format!(
                "  {} [120/{}] via {}\n",
                r.dest,
                r.metric,
                r.via.map(|v| v.to_string()).unwrap_or_else(|| "-".to_string())
            ));
        }
    }
    s
}

pub fn show_system(topo: &Topology, dev: DevId) -> String {
    let Some(d) = topo.device(dev) else {
        return String::new();
    };
    let sfp = d
        .ports
        .iter()
        .filter(|p| p.media == PortMedia::Fiber)
        .count();
    format!(
        "Модель: {}\nСерийный номер: NTS-{:06}\nПО: NTS Firmware 1.12.0 build 27\nПортов: {} (медь {}, SFP {})\nPoE: {}\nUptime: 0d 00:12:34\n",
        d.model(),
        d.id + 1000,
        d.ports.len(),
        d.ports.len() - sfp,
        sfp,
        if d.kind.supports_poe() {
            "поддерживается"
        } else {
            "нет"
        }
    )
}

pub fn show_nat(topo: &Topology, dev_id: DevId) -> String {
    let Some(d) = topo.device(dev_id) else {
        return String::new();
    };
    if !d.nat.enabled && d.nat.inside.is_empty() && d.nat.outside.is_empty() {
        return format!("NAT на {} не настроен\n", d.name);
    }
    let mut s = format!(
        "NAT (PAT): {}\n  Inside: {}\n  Outside: {}\n",
        if d.nat.enabled { "enabled" } else { "disabled" },
        if d.nat.inside.is_empty() { "—" } else { &d.nat.inside },
        if d.nat.outside.is_empty() { "—" } else { &d.nat.outside }
    );
    s.push_str("Активные трансляции появятся в PDU после ping из локальной сети.\n");
    s
}

pub fn show_wireless(topo: &Topology, dev_id: DevId) -> String {
    let Some(d) = topo.device(dev_id) else {
        return String::new();
    };
    if !d.has_wireless() {
        return format!("{} не поддерживает Wi-Fi\n", d.model());
    }
    let w = &d.wireless;
    let sec = match w.security.to_lowercase().as_str() {
        "open" => "OPEN".to_string(),
        "wpa3" => "WPA3-SAE".to_string(),
        _ => "WPA2-PSK".to_string(),
    };
    let mut s = format!(
        "Wireless: {} ({})\n  Radio: {}\n  SSID: {}\n  Security: {}\n  Channel: {}\n",
        d.name,
        d.model(),
        if w.enabled { "on" } else { "off" },
        if w.ssid.is_empty() { "—" } else { &w.ssid },
        sec,
        w.channel
    );
    s.push_str(&format!(
        "  Mode: {}\n",
        if w.mode == "client-bridge" { "client-bridge (Media Bridge)" } else { "ap (точка доступа)" }
    ));
    s.push_str(&format!(
        "  Password: {}\n",
        if w.security.to_lowercase() == "open" {
            "(открытая сеть)".to_string()
        } else if w.password.is_empty() {
            "(не задан)".to_string()
        } else {
            "*****".to_string()
        }
    ));
    if d.kind.is_ap() && !d.kind.is_wireless_client() {
        let clients = crate::engine::wireless_clients_of(topo, dev_id);
        s.push_str(&format!("Associated clients: {}\n", clients.len()));
        for cid in clients {
            if let Some(c) = topo.device(cid) {
                let sig = crate::engine::wireless_peer(topo, cid)
                    .map(|p| p.signal)
                    .unwrap_or(0);
                s.push_str(&format!("  {} · сигнал {}%\n", c.name, sig));
            }
        }
    }
    if d.kind.is_wireless_client() || (d.kind.is_ap() && w.mode == "client-bridge") {
        match crate::engine::wireless_peer(topo, dev_id) {
            Some(peer) => {
                let ap_name = topo
                    .device(peer.ap)
                    .map(|a| a.name.clone())
                    .unwrap_or_default();
                s.push_str(&format!("Associated to: {} · сигнал {}%\n", ap_name, peer.signal));
            }
            None => {
                let reason = crate::engine::wireless_block_reason(topo, dev_id)
                    .unwrap_or_else(|| "нет подключения".to_string());
                s.push_str(&format!("Not associated: {reason}\n"));
            }
        }
    }
    s
}

pub fn show_lldp(topo: &Topology, dev: DevId) -> String {
    let Some(d) = topo.device(dev) else {
        return String::new();
    };
    let mut s = String::from("LLDP neighbors:\nPort        Neighbor          Neighbor port\n");
    let mut n = 0;
    for l in topo.links.iter().filter(|l| l.touches(dev)) {
        let (lp, rid, rp) = if l.a.dev == dev {
            (l.a.port, l.b.dev, l.b.port)
        } else {
            (l.b.port, l.a.dev, l.a.port)
        };
        if let Some(nd) = topo.device(rid) {
            s.push_str(&format!(
                "{:<11} {:<17} {}\n",
                d.ports[lp].name,
                format!("{} ({})", nd.name, nd.model()),
                nd.ports[rp].name
            ));
            n += 1;
        }
    }
    if n == 0 {
        s.push_str("Соседей нет\n");
    }
    s
}

pub fn show_poe(topo: &Topology, dev: DevId) -> String {
    let Some(d) = topo.device(dev) else {
        return String::new();
    };
    let budget = if d.ports.len() > 16 { 370 } else { 150 };
    let mut s = format!("PoE: {} , бюджет {} W\n", d.model(), budget);
    s.push_str("Port        Admin  Status   Class  Power\n");
    for (i, p) in d.ports.iter().enumerate() {
        if p.media != PortMedia::Copper {
            continue;
        }
        let link = topo.link_at_port(dev, i).is_some();
        let status = if !p.enabled {
            "off"
        } else if link {
            "delivering"
        } else {
            "searching"
        };
        s.push_str(&format!(
            "{:<11} {:<6} {:<8} {:<6} {}\n",
            p.name,
            if p.enabled { "on" } else { "off" },
            status,
            "4",
            if link && p.enabled { "15.4 W" } else { "0.0 W" }
        ));
    }
    s
}

pub fn show_ip_protocols(topo: &Topology, dev: DevId) -> String {
    let Some(d) = topo.device(dev) else {
        return String::new();
    };
    let mut s = String::new();
    if d.ospf.enabled {
        s.push_str(&format!(
            "Routing Protocol is \"ospf {}\"\n  Router ID {}\n  Number of areas: 1\n",
            d.ospf.process,
            d.ospf
                .router_id
                .map(|x| x.to_string())
                .unwrap_or_else(|| "0.0.0.0".to_string())
        ));
    }
    if d.rip.enabled {
        s.push_str(&format!(
            "Routing Protocol is \"rip\"\n  Version {}\n  Networks: {}\n",
            d.rip.version,
            if d.rip.networks.is_empty() {
                "все подключённые".to_string()
            } else {
                d.rip
                    .networks
                    .iter()
                    .map(|n| n.network_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            }
        ));
        let learned = crate::engine::rip_routes(topo, dev);
        if !learned.is_empty() {
            s.push_str("  Выученные сети RIP:\n");
            for r in learned {
                s.push_str(&format!("    {} [120/{}]\n", r.dest, r.metric));
            }
        }
    }
    if d.routes.iter().any(|r| r.proto == RouteProto::Static) {
        s.push_str("Статические маршруты:\n");
        for r in d.routes.iter().filter(|r| r.proto == RouteProto::Static) {
            s.push_str(&format!("  {}\n", r.dest));
        }
    }
    if s.is_empty() {
        s.push_str("Протоколы маршрутизации не настроены\n");
    }
    s
}

// ---------------------------------------------------------------------------
// Тесты
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn toks(s: &str) -> Vec<String> {
        s.split_whitespace().map(|x| x.to_string()).collect()
    }

    #[test]
    fn abbreviations_resolve() {
        let (spec, n) = resolve(&toks("sh ip int br"), Mode::Priv).unwrap();
        assert_eq!(spec.id, "show_ip_brief");
        assert_eq!(n, 4);
        let (spec, _) = resolve(&toks("conf t"), Mode::Priv).unwrap();
        assert_eq!(spec.id, "configure");
        let (spec, _) = resolve(&toks("int gi1/0/1"), Mode::Config).unwrap();
        assert_eq!(spec.id, "interface");
        assert_eq!(resolve(&toks("show version"), Mode::User).unwrap().0.id, "show_version");
        assert!(resolve(&toks("show run"), Mode::User).is_err());
    }

    #[test]
    fn tab_completes_keywords() {
        let t = Topology::empty();
        let s = CliSession::new(&t, 99);
        match tab_complete(&s, &t, "sh") {
            TabResult::Insert(x) => assert_eq!(x, "show "),
            _ => panic!("expected insert"),
        }
    }

    #[test]
    fn prefix_parsing() {
        assert_eq!(parse_prefix("255.255.255.0"), Some(24));
        assert_eq!(parse_prefix("/16"), Some(16));
        assert_eq!(parse_prefix("30"), Some(30));
        assert_eq!(parse_prefix("255.0.255.0"), None);
    }

    #[test]
    fn tab_completes_arguments_and_deep_commands() {
        use crate::model::{Acl, AclKind};
        let mut t = Topology::empty();
        let sw = t.add_device(DevKind::Mes2408, (0.0, 0.0));
        if let Some(d) = t.device_mut(sw) {
            d.ensure_vlan(100);
            d.acls.push(Acl::new("BLOCK", AclKind::Extended));
        }
        let mut s = CliSession::new(&t, sw);
        s.mode = Mode::Iface;
        s.ctx_iface = Some("gi1/0/1".to_string());

        // switchport mode → access|trunk
        match tab_complete(&s, &t, "switchport mode ") {
            TabResult::List(v) => {
                assert!(v.contains(&"access".to_string()), "{v:?}");
                assert!(v.contains(&"trunk".to_string()), "{v:?}");
            }
            TabResult::Insert(x) => panic!("ожидался список, получено {x:?}"),
            TabResult::None => panic!("нет вариантов"),
        }
        // interface vlan 100 (глобальная конфигурация)
        s.mode = Mode::Config;
        match tab_complete(&s, &t, "interface vlan 10") {
            TabResult::Insert(x) => assert_eq!(x, "interface vlan 100 "),
            _ => panic!("vlan id должен дополняться"),
        }
        // имя ACL как аргумент
        s.mode = Mode::Iface;
        match tab_complete(&s, &t, "ip access-group ") {
            TabResult::Insert(x) => assert_eq!(x, "ip access-group BLOCK "),
            _ => panic!("ACL должна дополняться"),
        }
        // направление in|out
        match tab_complete(&s, &t, "ip access-group BLOCK ") {
            TabResult::List(v) => assert!(v.contains(&"in".to_string())),
            _ => panic!("in/out должны дополняться"),
        }
    }

    #[test]
    fn help_has_device_templates() {
        let mut t = Topology::empty();
        let id = t.add_device(DevKind::Mes2408, (0.0, 0.0));
        let mut s = CliSession::new(&t, id);
        s.execute(&mut t, "enable");
        s.execute(&mut t, "help");
        let text: String = s
            .output
            .iter()
            .map(|l| l.text.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(text.contains("Шаблоны команд"), "{text}");
        assert!(text.contains("switchport mode access|trunk"), "{text}");
        assert!(text.contains("switchport access vlan <vlan-id>"), "{text}");
        assert!(text.contains("show interfaces trunk"), "{text}");
    }

    #[test]
    fn nat_cli_commands() {
        let mut t = crate::ui::demo_nat_topology();
        let wr = t.devices.values().find(|d| d.kind == DevKind::WifiRouter).unwrap().id;
        let mut s = CliSession::new(&t, wr);
        s.execute(&mut t, "enable");
        s.execute(&mut t, "configure terminal");
        s.execute(&mut t, "ip nat inside vlan1");
        s.execute(&mut t, "ip nat outside gi1/0/1");
        s.execute(&mut t, "ip nat enable");
        s.execute(&mut t, "end");
        s.execute(&mut t, "show ip nat");
        let text = output_text(&s);
        assert!(text.contains("PAT"), "{text}");
        assert!(text.contains("vlan1"), "{text}");
        assert!(t.device(wr).unwrap().nat.enabled);
    }

    #[test]
    fn wireless_cli_sets_and_shows() {
        let mut t = crate::ui::demo_wifi_topology();
        let wr = t.devices.values().find(|d| d.kind == DevKind::WifiRouter).unwrap().id;
        let mut s = CliSession::new(&t, wr);
        s.execute(&mut t, "enable");
        s.execute(&mut t, "configure terminal");
        s.execute(&mut t, "wireless ssid TestNet");
        s.execute(&mut t, "wireless security wpa3");
        s.execute(&mut t, "wireless password longpassword");
        s.execute(&mut t, "wireless channel 36");
        s.execute(&mut t, "end");
        s.execute(&mut t, "show wireless");
        let text = output_text(&s);
        assert!(text.contains("TestNet"), "{text}");
        assert!(text.contains("WPA3"), "{text}");
        let d = t.device(wr).unwrap();
        assert_eq!(d.wireless.ssid, "TestNet");
        assert_eq!(d.wireless.security, "wpa3");
        assert_eq!(d.wireless.channel, 36);
    }

    fn output_text(s: &CliSession) -> String {
        s.output
            .iter()
            .map(|l| l.text.as_str())
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn help_separated_by_device_type() {
        let mut t = Topology::empty();
        let sw = t.add_device(DevKind::Mes2408, (0.0, 0.0));
        let r1 = t.add_device(DevKind::Esr100, (200.0, 0.0));
        let phone = t.add_device(DevKind::IpPhone, (0.0, 200.0));
        let pbx = t.add_device(DevKind::Pbx, (200.0, 200.0));

        let mut s = CliSession::new(&t, sw);
        s.execute(&mut t, "enable");
        s.execute(&mut t, "help");
        let sw_help = output_text(&s);
        assert!(sw_help.contains("КОММУТАТОР: VLAN И TRUNK"), "{sw_help}");
        assert!(sw_help.contains("switchport access vlan <vlan-id>"), "{sw_help}");
        assert!(!sw_help.contains("router rip"), "{sw_help}");
        assert!(!sw_help.contains("router ospf"), "{sw_help}");

        let mut s = CliSession::new(&t, r1);
        s.execute(&mut t, "enable");
        s.execute(&mut t, "help");
        let r_help = output_text(&s);
        assert!(r_help.contains("router rip"), "{r_help}");
        assert!(r_help.contains("version 2"), "{r_help}");
        assert!(r_help.contains("network <сеть>"), "{r_help}");
        assert!(!r_help.contains("switchport access vlan"), "{r_help}");

        let mut s = CliSession::new(&t, phone);
        s.execute(&mut t, "enable");
        s.execute(&mut t, "help");
        let ph_help = output_text(&s);
        assert!(ph_help.contains("IP-ТЕЛЕФОН: ТЕЛЕФОНИЯ"), "{ph_help}");
        assert!(ph_help.contains("sip-server"), "{ph_help}");
        assert!(ph_help.contains("call <номер>"), "{ph_help}");
        assert!(!ph_help.contains("switchport"), "{ph_help}");

        let mut s = CliSession::new(&t, pbx);
        s.execute(&mut t, "enable");
        s.execute(&mut t, "help");
        let pbx_help = output_text(&s);
        assert!(pbx_help.contains("АТС: SIP-РЕГИСТРАТОР"), "{pbx_help}");
        assert!(pbx_help.contains("extension <номер> <A.B.C.D>"), "{pbx_help}");
    }

    #[test]
    fn rip_cli_config() {
        let mut t = Topology::empty();
        let r1 = t.add_device(DevKind::Esr10, (0.0, 0.0));
        if let Some(d) = t.device_mut(r1) {
            d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 1, 1), 24));
        }
        let mut s = CliSession::new(&t, r1);
        s.execute(&mut t, "enable");
        s.execute(&mut t, "configure terminal");
        s.execute(&mut t, "router rip");
        assert_eq!(s.mode, Mode::Rip);
        s.execute(&mut t, "version 2");
        s.execute(&mut t, "network 192.168.1.0");
        s.execute(&mut t, "no auto-summary");
        s.execute(&mut t, "end");
        let d = t.device(r1).unwrap();
        assert!(d.rip.enabled);
        assert_eq!(d.rip.version, 2);
        assert!(!d.rip.auto_summary);
        assert!(d
            .rip
            .networks
            .iter()
            .any(|n| n.contains(Ipv4Addr::new(192, 168, 1, 10))));
        let cfg = d.running_config();
        assert!(cfg.contains("router rip"), "{cfg}");
        assert!(cfg.contains("version 2"), "{cfg}");
        assert!(cfg.contains("network 192.168.1.0/24") || cfg.contains("network 192.168.1.0"), "{cfg}");
        s.execute(&mut t, "show ip rip");
        assert!(output_text(&s).contains("version 2"), "{}", output_text(&s));
    }

    #[test]
    fn model_specific_show_commands() {
        let mut t = Topology::empty();
        let sw = t.add_device(DevKind::Mes2408p, (0.0, 0.0));
        let pc = t.add_device(DevKind::Pc, (100.0, 100.0));
        t.connect(
            Endpoint { dev: sw, port: 0 },
            Endpoint { dev: pc, port: 0 },
            CableType::Straight,
        )
        .unwrap();
        let mut s = CliSession::new(&t, sw);
        s.execute(&mut t, "enable");
        s.execute(&mut t, "show poe");
        let poe = output_text(&s);
        assert!(poe.contains("Switch 10p PoE+2SFP"), "{poe}");
        assert!(poe.contains("delivering") || poe.contains("searching"), "{poe}");
        s.execute(&mut t, "show lldp neighbors");
        assert!(output_text(&s).contains("PC"), "{}", output_text(&s));
        s.execute(&mut t, "show system");
        let sys = output_text(&s);
        assert!(sys.contains("Switch 10p PoE+2SFP"), "{sys}");
        assert!(sys.contains("PoE: поддерживается"), "{sys}");

        let plain = t.add_device(DevKind::Mes2408, (200.0, 0.0));
        let mut s2 = CliSession::new(&t, plain);
        s2.execute(&mut t, "enable");
        s2.execute(&mut t, "show poe");
        assert!(output_text(&s2).contains("не поддерживает PoE"), "{}", output_text(&s2));
    }

    #[test]
    fn new_nts_models_have_ports() {
        let t = Topology::empty();
        for k in [
            DevKind::Esr1200,
            DevKind::Esr1500,
            DevKind::Esr1700,
            DevKind::Mes2308p,
            DevKind::Mes2408p,
            DevKind::Mes2412p,
            DevKind::Mes2424p,
            DevKind::Mes2324p,
            DevKind::Wep2acSmart,
        ] {
            assert!(!k.port_specs().is_empty(), "{} без портов", k.model());
        }
        assert!(DevKind::Esr1700.port_specs().len() >= 16);
        assert!(DevKind::Mes2424p.port_specs().len() >= 26);
        assert!(DevKind::Mes2408p.supports_poe());
        assert!(!DevKind::Mes2408.supports_poe());
        // ключи уникальны
        let mut keys: Vec<&str> = DevKind::ALL.iter().map(|k| k.key()).collect();
        keys.sort();
        keys.dedup();
        assert_eq!(keys.len(), DevKind::ALL.len());
        let _ = t;
    }

    #[test]
    fn show_trunk_lists_ports() {
        let mut t = Topology::empty();
        let sw = t.add_device(DevKind::Mes2408, (0.0, 0.0));
        if let Some(d) = t.device_mut(sw) {
            d.ports[0].mode = PortMode::Access(10);
            d.ports[1].mode = PortMode::Trunk {
                native: 1,
                allowed: vec![10, 20],
            };
        }
        let text = show_trunk(&t, sw);
        assert!(text.contains("gi1/0/2"), "{text}");
        assert!(text.contains("802.1q"), "{text}");
    }

    #[test]
    fn write_saves_startup_config() {
        let mut t = Topology::empty();
        let id = t.add_device(DevKind::Esr10, (0.0, 0.0));
        let mut s = CliSession::new(&t, id);
        s.execute(&mut t, "enable");
        s.execute(&mut t, "configure terminal");
        s.execute(&mut t, "hostname R9");
        s.execute(&mut t, "end");
        s.execute(&mut t, "write");
        let saved = t.device(id).unwrap().saved_config.clone().unwrap_or_default();
        assert!(saved.contains("hostname R9"), "write должен сохранить конфиг: {saved}");

        s.execute(&mut t, "configure terminal");
        s.execute(&mut t, "hostname R10");
        s.execute(&mut t, "end");
        s.execute(&mut t, "copy run start");
        let saved = t.device(id).unwrap().saved_config.clone().unwrap_or_default();
        assert!(saved.contains("hostname R10"));

        s.execute(&mut t, "configure terminal");
        s.execute(&mut t, "hostname R11");
        s.execute(&mut t, "end");
        s.execute(&mut t, "wr");
        let saved = t.device(id).unwrap().saved_config.clone().unwrap_or_default();
        assert!(saved.contains("hostname R11"));
    }

    #[test]
    fn configure_sequence() {
        let mut t = Topology::empty();
        let id = t.add_device(DevKind::Esr10, (0.0, 0.0));
        let mut s = CliSession::new(&t, id);

        s.execute(&mut t, "en");
        assert_eq!(s.mode, Mode::Priv);
        s.execute(&mut t, "conf t");
        assert_eq!(s.mode, Mode::Config);
        s.execute(&mut t, "int gi1/0/1");
        assert_eq!(s.mode, Mode::Iface);
        s.execute(&mut t, "ip addr 10.1.1.1 255.255.255.0");
        assert_eq!(
            t.device(id).unwrap().ports[0].ip,
            Some(Ipv4Net::new(Ipv4Addr::new(10, 1, 1, 1), 24))
        );
        s.execute(&mut t, "no ip address");
        assert_eq!(t.device(id).unwrap().ports[0].ip, None);
        s.execute(&mut t, "exit");
        assert_eq!(s.mode, Mode::Config);

        s.execute(&mut t, "ip access-list extended TEST");
        assert_eq!(s.mode, Mode::Acl);
        s.execute(&mut t, "deny icmp any any");
        s.execute(&mut t, "permit ip any any");
        s.execute(&mut t, "exit");
        let dev = t.device(id).unwrap();
        let acl = dev.acl("TEST").expect("ACL создана");
        assert_eq!(acl.rules.len(), 2);
        assert!(!acl.permits("icmp", Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(2, 2, 2, 2), None));
        assert!(acl.permits("udp", Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(2, 2, 2, 2), None));
    }

    #[test]
    fn snmp_and_routing() {
        let mut t = Topology::empty();
        let id = t.add_device(DevKind::Esr100, (0.0, 0.0));
        let mut s = CliSession::new(&t, id);
        s.execute(&mut t, "enable");
        s.execute(&mut t, "configure terminal");
        s.execute(&mut t, "ip route 0.0.0.0 0.0.0.0 10.0.0.1");
        s.execute(&mut t, "snmp-server community public ro");
        s.execute(&mut t, "snmp-server location Lab");
        let dev = t.device(id).unwrap();
        assert_eq!(dev.routes.len(), 1);
        assert!(dev.snmp.enabled);
        assert_eq!(dev.snmp.community, "public");
        assert_eq!(dev.snmp.location, "Lab");
        let cfg = dev.running_config();
        assert!(cfg.contains("ip route 0.0.0.0 0.0.0.0 10.0.0.1"));
        assert!(cfg.contains("snmp-server community public ro"));
    }
}
