//! Модель данных: оборудование NTS, порты, VLAN, маршруты, ACL,
//! туннели, IPsec, SNMP, OSPF, STP и топология связей.
//!
//! Модуль не зависит от GUI — его можно тестировать отдельно.

use std::collections::BTreeMap;
use std::fmt;
use std::net::Ipv4Addr;

pub type DevId = u64;
pub type LinkId = u64;

// ---------------------------------------------------------------------------
// IP-адресация
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct Ipv4Net {
    pub addr: Ipv4Addr,
    pub prefix: u8,
}

impl Ipv4Net {
    pub fn new(addr: Ipv4Addr, prefix: u8) -> Self {
        Self {
            addr,
            prefix: prefix.min(32),
        }
    }

    /// Адрес сети (без хостовой части).
    pub fn network(&self) -> Ipv4Addr {
        let m = u32::from(self.mask());
        Ipv4Addr::from(u32::from(self.addr) & m)
    }

    /// Сеть в виде host/prefix (для таблиц маршрутов и сообщений).
    pub fn network_str(&self) -> String {
        format!("{}/{}", self.network(), self.prefix)
    }

    pub fn host(ip: Ipv4Addr, prefix: u8) -> Self {
        Self::new(ip, prefix)
    }

    pub fn mask(&self) -> Ipv4Addr {
        prefix_to_mask(self.prefix)
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        let m = u32::from(self.mask());
        (u32::from(ip) & m) == (u32::from(self.addr) & m)
    }

    pub fn broadcast(&self) -> Ipv4Addr {
        let m = u32::from(self.mask());
        Ipv4Addr::from((u32::from(self.addr) & m) | !m)
    }

    pub fn parse(s: &str) -> Option<Self> {
        let (ip, p) = s.split_once('/')?;
        let ip: Ipv4Addr = ip.trim().parse().ok()?;
        let prefix: u8 = p.trim().parse().ok()?;
        Some(Self::new(ip, prefix))
    }
}

impl fmt::Display for Ipv4Net {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

pub fn prefix_to_mask(prefix: u8) -> Ipv4Addr {
    let p = prefix.min(32);
    let m: u32 = if p == 0 { 0 } else { u32::MAX << (32 - p) };
    Ipv4Addr::from(m)
}

pub fn mask_to_prefix(mask: Ipv4Addr) -> Option<u8> {
    let m = u32::from(mask);
    let ones = m.count_ones() as u8;
    if prefix_to_mask(ones) == mask {
        Some(ones)
    } else {
        None
    }
}

pub fn parse_ip(s: &str) -> Option<Ipv4Addr> {
    s.trim().parse().ok()
}

pub fn parse_net_token(s: &str) -> Option<Ipv4Net> {
    let s = s.trim();
    if let Some(net) = Ipv4Net::parse(s) {
        return Some(net);
    }
    let ip: Ipv4Addr = s.parse().ok()?;
    Some(Ipv4Net::new(ip, 32))
}

// ---------------------------------------------------------------------------
// Оборудование NTS
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum DevKind {
    Esr10,
    Esr12v,
    Esr20,
    Esr100,
    Esr200,
    Esr1000,
    Esr1200,
    Esr1500,
    Esr1700,
    Mes2308,
    Mes2408,
    Mes2412,
    Mes2424,
    Mes2324,
    Mes2308p,
    Mes2408p,
    Mes2412p,
    Mes2424p,
    Mes2324p,
    Wep2ac,
    Wep3ax,
    Wep2acSmart,
    Pc,
    Laptop,
    Server,
    Printer,
    Smartphone,
    IpPhone,
    Pbx,
    IotCamera,
    IotSensor,
    IotThermostat,
    IotLight,
    HomeGateway,
    WifiRouter,
    /// Межсетевой экран нового поколения (NGFW / stateful + IPS).
    Ngfw,
    /// СКЗИ / ГОСТ VPN-шлюз (Континент / ViPNet / Eltex СКЗИ).
    CryptoGateway,
    /// Сенсор обнаружения и предотвращения вторжений (IDS/IPS).
    IdsIps,
    /// Сервер сбора и корреляции событий ИБ (SIEM).
    SiemServer,
    /// Сервер аутентификации (AAA / RADIUS / TACACS+).
    AaaServer,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Category {
    Routers,
    Switches,
    Wireless,
    EndDevices,
    Telephony,
    Iot,
    Security,
}

impl Category {
    pub fn title_ru(self) -> &'static str {
        match self {
            Category::Routers => "Маршрутизаторы",
            Category::Switches => "Коммутаторы",
            Category::Wireless => "Беспроводное",
            Category::EndDevices => "Конечные устройства",
            Category::Telephony => "Телефония",
            Category::Iot => "IoT",
            Category::Security => "СЗИ (ИБ)",
        }
    }

    pub fn all() -> [Category; 7] {
        [
            Category::Routers,
            Category::Switches,
            Category::Wireless,
            Category::EndDevices,
            Category::Telephony,
            Category::Iot,
            Category::Security,
        ]
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PortMedia {
    Copper,
    Fiber,
    Wireless,
}

impl DevKind {
    pub const ALL: [DevKind; 40] = [
        DevKind::Esr10,
        DevKind::Esr12v,
        DevKind::Esr20,
        DevKind::Esr100,
        DevKind::Esr200,
        DevKind::Esr1000,
        DevKind::Esr1200,
        DevKind::Esr1500,
        DevKind::Esr1700,
        DevKind::Mes2308,
        DevKind::Mes2408,
        DevKind::Mes2412,
        DevKind::Mes2424,
        DevKind::Mes2324,
        DevKind::Mes2308p,
        DevKind::Mes2408p,
        DevKind::Mes2412p,
        DevKind::Mes2424p,
        DevKind::Mes2324p,
        DevKind::Wep2ac,
        DevKind::Wep3ax,
        DevKind::Wep2acSmart,
        DevKind::Pc,
        DevKind::Laptop,
        DevKind::Server,
        DevKind::Printer,
        DevKind::Smartphone,
        DevKind::IpPhone,
        DevKind::Pbx,
        DevKind::IotCamera,
        DevKind::IotSensor,
        DevKind::IotThermostat,
        DevKind::IotLight,
        DevKind::HomeGateway,
        DevKind::WifiRouter,
        DevKind::Ngfw,
        DevKind::CryptoGateway,
        DevKind::IdsIps,
        DevKind::SiemServer,
        DevKind::AaaServer,
    ];

    pub fn key(self) -> &'static str {
        match self {
            DevKind::Esr10 => "esr10",
            DevKind::Esr12v => "esr12v",
            DevKind::Esr20 => "esr20",
            DevKind::Esr100 => "esr100",
            DevKind::Esr200 => "esr200",
            DevKind::Esr1000 => "esr1000",
            DevKind::Esr1200 => "esr1200",
            DevKind::Esr1500 => "esr1500",
            DevKind::Esr1700 => "esr1700",
            DevKind::Mes2308 => "mes2308",
            DevKind::Mes2408 => "mes2408",
            DevKind::Mes2412 => "mes2412",
            DevKind::Mes2424 => "mes2424",
            DevKind::Mes2324 => "mes2324",
            DevKind::Mes2308p => "mes2308p",
            DevKind::Mes2408p => "mes2408p",
            DevKind::Mes2412p => "mes2412p",
            DevKind::Mes2424p => "mes2424p",
            DevKind::Mes2324p => "mes2324p",
            DevKind::Wep2ac => "wep2ac",
            DevKind::Wep3ax => "wep3ax",
            DevKind::Wep2acSmart => "wep2acsmart",
            DevKind::Pc => "pc",
            DevKind::Laptop => "laptop",
            DevKind::Server => "server",
            DevKind::Printer => "printer",
            DevKind::Smartphone => "smartphone",
            DevKind::IpPhone => "ipphone",
            DevKind::Pbx => "pbx",
            DevKind::IotCamera => "iotcam",
            DevKind::IotSensor => "iotsensor",
            DevKind::IotThermostat => "iotthermo",
            DevKind::IotLight => "iotlight",
            DevKind::HomeGateway => "homegateway",
            DevKind::WifiRouter => "wifirouter",
            DevKind::Ngfw => "ngfw",
            DevKind::CryptoGateway => "cryptogw",
            DevKind::IdsIps => "idsips",
            DevKind::SiemServer => "siem",
            DevKind::AaaServer => "aaa",
        }
    }

    pub fn from_key(k: &str) -> Option<DevKind> {
        DevKind::ALL.iter().copied().find(|d| d.key() == k)
    }

    pub fn model(self) -> &'static str {
        match self {
            DevKind::Esr10 => "Router 5p",
            DevKind::Esr12v => "Router 8p",
            DevKind::Esr20 => "Router 8p+2SFP",
            DevKind::Esr100 => "Router 10p+2SFP",
            DevKind::Esr200 => "Router 12p+2SFP",
            DevKind::Esr1000 => "Router 12p+4SFP",
            DevKind::Esr1200 => "Router 10p+4SFP",
            DevKind::Esr1500 => "Router 14p+4SFP",
            DevKind::Esr1700 => "Router 16p+4SFP",
            DevKind::Mes2308 => "Switch 8p+2SFP",
            DevKind::Mes2408 => "Switch 10p+2SFP",
            DevKind::Mes2412 => "Switch 12p+2SFP",
            DevKind::Mes2424 => "Switch 24p+4SFP",
            DevKind::Mes2324 => "Switch 24p+2SFP",
            DevKind::Mes2308p => "Switch 8p PoE+2SFP",
            DevKind::Mes2408p => "Switch 10p PoE+2SFP",
            DevKind::Mes2412p => "Switch 12p PoE+2SFP",
            DevKind::Mes2424p => "Switch 24p PoE+4SFP",
            DevKind::Mes2324p => "Switch 24p PoE+2SFP",
            DevKind::Wep2ac => "AP Wi-Fi 5",
            DevKind::Wep3ax => "AP Wi-Fi 6",
            DevKind::Wep2acSmart => "AP Wi-Fi 5 Smart",
            DevKind::Pc => "PC",
            DevKind::Laptop => "Laptop",
            DevKind::Server => "Server",
            DevKind::Printer => "Printer",
            DevKind::Smartphone => "Smartphone",
            DevKind::IpPhone => "IP Phone",
            DevKind::Pbx => "PBX 4-port",
            DevKind::IotCamera => "IP-камера",
            DevKind::IotSensor => "IoT-датчик",
            DevKind::IotThermostat => "Термостат",
            DevKind::IotLight => "IoT-лампа",
            DevKind::HomeGateway => "Home Gateway",
            DevKind::WifiRouter => "Router Wi-Fi 4p",
            DevKind::Ngfw => "NGFW Firewall",
            DevKind::CryptoGateway => "СКЗИ ГОСТ-шлюз",
            DevKind::IdsIps => "IDS/IPS Сенсор",
            DevKind::SiemServer => "SIEM Сервер",
            DevKind::AaaServer => "AAA/RADIUS Сервер",
        }
    }

    pub fn title_ru(self) -> &'static str {
        match self {
            DevKind::Esr10 => "Маршрутизатор 5 портов",
            DevKind::Esr12v => "Маршрутизатор 8 портов",
            DevKind::Esr20 => "Маршрутизатор 8 портов + 2 SFP",
            DevKind::Esr100 => "Маршрутизатор 10 портов + 2 SFP",
            DevKind::Esr200 => "Маршрутизатор 12 портов + 2 SFP",
            DevKind::Esr1000 => "Маршрутизатор 12 портов + 4 SFP",
            DevKind::Esr1200 => "Маршрутизатор 10 портов + 4 SFP",
            DevKind::Esr1500 => "Маршрутизатор 14 портов + 4 SFP",
            DevKind::Esr1700 => "Маршрутизатор 16 портов + 4 SFP",
            DevKind::Mes2308 => "Коммутатор 8 портов + 2 SFP",
            DevKind::Mes2408 => "Коммутатор 10 портов + 2 SFP",
            DevKind::Mes2412 => "Коммутатор 12 портов + 2 SFP",
            DevKind::Mes2424 => "Коммутатор 24 порта + 4 SFP",
            DevKind::Mes2324 => "Коммутатор 24 порта + 2 SFP",
            DevKind::Mes2308p => "Коммутатор 8 портов PoE + 2 SFP",
            DevKind::Mes2408p => "Коммутатор 10 портов PoE + 2 SFP",
            DevKind::Mes2412p => "Коммутатор 12 портов PoE + 2 SFP",
            DevKind::Mes2424p => "Коммутатор 24 порта PoE + 4 SFP",
            DevKind::Mes2324p => "Коммутатор 24 порта PoE + 2 SFP",
            DevKind::Wep2ac => "Точка доступа Wi-Fi 5",
            DevKind::Wep3ax => "Точка доступа Wi-Fi 6",
            DevKind::Wep2acSmart => "Точка доступа Wi-Fi 5 Smart",
            DevKind::Pc => "Персональный компьютер",
            DevKind::Laptop => "Ноутбук",
            DevKind::Server => "Сервер",
            DevKind::Printer => "Сетевой принтер",
            DevKind::Smartphone => "Смартфон",
            DevKind::IpPhone => "IP-телефон",
            DevKind::Pbx => "АТС 4 порта",
            DevKind::IotCamera => "IP-камера",
            DevKind::IotSensor => "IoT-датчик",
            DevKind::IotThermostat => "IoT-термостат",
            DevKind::IotLight => "IoT-лампа",
            DevKind::HomeGateway => "IoT-шлюз Home Gateway",
            DevKind::WifiRouter => "Беспроводной маршрутизатор Wi-Fi 6",
            DevKind::Ngfw => "Межсетевой экран NGFW (IPS/Zone)",
            DevKind::CryptoGateway => "СКЗИ / ГОСТ VPN-шлюз (КС1–КС3)",
            DevKind::IdsIps => "Система обнаружения/предотвращения вторжений (СОВ)",
            DevKind::SiemServer => "Сервер корреляции событий ИБ (SIEM)",
            DevKind::AaaServer => "Сервер аутентификации AAA (RADIUS/TACACS+)",
        }
    }

    pub fn category(self) -> Category {
        match self {
            DevKind::Esr10
            | DevKind::Esr12v
            | DevKind::Esr20
            | DevKind::Esr100
            | DevKind::Esr200
            | DevKind::Esr1000
            | DevKind::Esr1200
            | DevKind::Esr1500
            | DevKind::Esr1700
            | DevKind::WifiRouter => Category::Routers,
            DevKind::Mes2308
            | DevKind::Mes2408
            | DevKind::Mes2412
            | DevKind::Mes2424
            | DevKind::Mes2324
            | DevKind::Mes2308p
            | DevKind::Mes2408p
            | DevKind::Mes2412p
            | DevKind::Mes2424p
            | DevKind::Mes2324p => Category::Switches,
            DevKind::Wep2ac | DevKind::Wep3ax | DevKind::Wep2acSmart => Category::Wireless,
            DevKind::Pc
            | DevKind::Laptop
            | DevKind::Server
            | DevKind::Printer
            | DevKind::Smartphone => Category::EndDevices,
            DevKind::IpPhone | DevKind::Pbx => Category::Telephony,
            DevKind::IotCamera
            | DevKind::IotSensor
            | DevKind::IotThermostat
            | DevKind::IotLight
            | DevKind::HomeGateway => Category::Iot,
            DevKind::Ngfw
            | DevKind::CryptoGateway
            | DevKind::IdsIps
            | DevKind::SiemServer
            | DevKind::AaaServer => Category::Security,
        }
    }

    pub fn is_security(self) -> bool {
        self.category() == Category::Security
    }

    pub fn is_router(self) -> bool {
        self.category() == Category::Routers
            || matches!(self, DevKind::Ngfw | DevKind::CryptoGateway)
    }

    pub fn is_switch(self) -> bool {
        self.category() == Category::Switches
    }

    /// Конечные устройства (включая телефонию, IoT и серверы SIEM/AAA).
    pub fn is_end_device(self) -> bool {
        matches!(
            self.category(),
            Category::EndDevices | Category::Telephony | Category::Iot
        ) || matches!(self, DevKind::SiemServer | DevKind::AaaServer)
    }

    pub fn is_phone(self) -> bool {
        self == DevKind::IpPhone
    }

    pub fn is_pbx(self) -> bool {
        self == DevKind::Pbx
    }

    pub fn is_iot(self) -> bool {
        matches!(
            self,
            DevKind::IotCamera
                | DevKind::IotSensor
                | DevKind::IotThermostat
                | DevKind::IotLight
        )
    }

    pub fn is_iot_gateway(self) -> bool {
        self == DevKind::HomeGateway
    }

    pub fn is_server(self) -> bool {
        self == DevKind::Server
    }

    pub fn is_wireless_router(self) -> bool {
        self == DevKind::WifiRouter
    }

    /// Точка доступа в широком смысле: AP, беспроводной маршрутизатор, IoT-шлюз.
    pub fn is_ap(self) -> bool {
        matches!(
            self,
            DevKind::Wep2ac
                | DevKind::Wep3ax
                | DevKind::Wep2acSmart
                | DevKind::WifiRouter
                | DevKind::HomeGateway
        )
    }

    pub fn has_wireless(self) -> bool {
        self.is_ap() || matches!(self, DevKind::Laptop | DevKind::Smartphone)
    }

    pub fn is_wireless_client(self) -> bool {
        matches!(self, DevKind::Laptop | DevKind::Smartphone)
    }

    pub fn is_computer(self) -> bool {
        matches!(self, DevKind::Pc | DevKind::Laptop | DevKind::Server)
    }

    pub fn is_programmable(self) -> bool {
        self.is_end_device() && self != DevKind::Pbx
    }

    pub fn supports_switchport(self) -> bool {
        self.is_router() || self.is_switch()
    }

    pub fn supports_routing(self) -> bool {
        self.is_router()
    }

    /// PoE-коммутаторы (модели с суффиксом PoE).
    pub fn supports_poe(self) -> bool {
        matches!(
            self,
            DevKind::Mes2308p
                | DevKind::Mes2408p
                | DevKind::Mes2412p
                | DevKind::Mes2424p
                | DevKind::Mes2324p
        )
    }

    pub fn supports_sfp(self) -> bool {
        self.port_specs()
            .iter()
            .any(|(_, m)| *m == PortMedia::Fiber)
    }

    pub fn default_prefix_name(self) -> &'static str {
        match self.category() {
            Category::Routers => match self {
                DevKind::WifiRouter => "Wi-Fi Router ",
                _ => "Router ",
            },
            Category::Switches => "Switch ",
            Category::Wireless => "Access Point ",
            Category::EndDevices => match self {
                DevKind::Server => "Server ",
                DevKind::Laptop => "Laptop ",
                DevKind::Printer => "Printer ",
                DevKind::Smartphone => "Smartphone ",
                _ => "PC ",
            },
            Category::Telephony => {
                if self.is_pbx() {
                    "PBX "
                } else {
                    "IP Phone "
                }
            }
            Category::Iot => match self {
                DevKind::HomeGateway => "Gateway ",
                DevKind::IotCamera => "Camera ",
                DevKind::IotSensor => "Sensor ",
                DevKind::IotThermostat => "Thermostat ",
                DevKind::IotLight => "Light ",
                _ => "IoT ",
            },
            Category::Security => match self {
                DevKind::Ngfw => "NGFW ",
                DevKind::CryptoGateway => "CryptoGW ",
                DevKind::IdsIps => "IDS/IPS ",
                DevKind::SiemServer => "SIEM ",
                DevKind::AaaServer => "AAA ",
                _ => "SEC ",
            },
        }
    }

    pub fn accent(self) -> (u8, u8, u8) {
        match self {
            DevKind::Esr10
            | DevKind::Esr12v
            | DevKind::Esr20
            | DevKind::Esr100
            | DevKind::Esr200
            | DevKind::Esr1000
            | DevKind::Esr1200
            | DevKind::Esr1500
            | DevKind::Esr1700 => (232, 122, 24),
            DevKind::Mes2308
            | DevKind::Mes2408
            | DevKind::Mes2412
            | DevKind::Mes2424
            | DevKind::Mes2324 => (46, 134, 222),
            DevKind::Mes2308p
            | DevKind::Mes2408p
            | DevKind::Mes2412p
            | DevKind::Mes2424p
            | DevKind::Mes2324p => (64, 164, 120),
            DevKind::Wep2ac | DevKind::Wep3ax | DevKind::Wep2acSmart => (52, 172, 158),
            DevKind::Pc => (170, 176, 188),
            DevKind::Laptop => (150, 162, 182),
            DevKind::Server => (150, 120, 220),
            DevKind::Printer => (168, 158, 142),
            DevKind::Smartphone => (120, 172, 214),
            DevKind::IpPhone | DevKind::Pbx => (224, 166, 52),
            DevKind::IotCamera
            | DevKind::IotSensor
            | DevKind::IotThermostat
            | DevKind::IotLight => (94, 204, 160),
            DevKind::HomeGateway => (86, 190, 232),
            DevKind::WifiRouter => (52, 172, 158),
            DevKind::Ngfw => (214, 68, 68),
            DevKind::CryptoGateway => (166, 92, 224),
            DevKind::IdsIps => (232, 154, 42),
            DevKind::SiemServer => (54, 158, 214),
            DevKind::AaaServer => (78, 186, 134),
        }
    }

    /// Спецификация портов: (имя, тип среды)
    pub fn port_specs(self) -> Vec<(String, PortMedia)> {
        let gi = |n: usize| -> Vec<(String, PortMedia)> {
            (1..=n)
                .map(|i| (format!("gi1/0/{i}"), PortMedia::Copper))
                .collect()
        };
        let sfp = |n: usize| -> Vec<(String, PortMedia)> {
            (1..=n)
                .map(|i| (format!("sfp1/0/{i}"), PortMedia::Fiber))
                .collect()
        };
        let mut v: Vec<(String, PortMedia)> = Vec::new();
        match self {
            DevKind::Esr10 => v.extend(gi(5)),
            DevKind::Esr12v => v.extend(gi(8)),
            DevKind::Esr20 => {
                v.extend(gi(8));
                v.extend(sfp(2));
            }
            DevKind::Esr100 => {
                v.extend(gi(10));
                v.extend(sfp(2));
            }
            DevKind::Esr200 => {
                v.extend(gi(12));
                v.extend(sfp(2));
            }
            DevKind::Esr1000 => {
                v.extend(gi(12));
                v.extend(sfp(4));
            }
            DevKind::Esr1200 => {
                v.extend(gi(10));
                v.extend(sfp(4));
            }
            DevKind::Esr1500 => {
                v.extend(gi(14));
                v.extend(sfp(4));
            }
            DevKind::Esr1700 => {
                v.extend(gi(16));
                v.extend(sfp(4));
            }
            DevKind::Mes2308 => {
                v.extend(gi(8));
                v.extend(sfp(2));
            }
            DevKind::Mes2408 => {
                v.extend(gi(10));
                v.extend(sfp(2));
            }
            DevKind::Mes2412 => {
                v.extend(gi(12));
                v.extend(sfp(2));
            }
            DevKind::Mes2424 => {
                v.extend(gi(24));
                v.extend(sfp(4));
            }
            DevKind::Mes2324 => {
                v.extend(gi(24));
                v.extend(sfp(2));
            }
            DevKind::Mes2308p => {
                v.extend(gi(8));
                v.extend(sfp(2));
            }
            DevKind::Mes2408p => {
                v.extend(gi(10));
                v.extend(sfp(2));
            }
            DevKind::Mes2412p => {
                v.extend(gi(12));
                v.extend(sfp(2));
            }
            DevKind::Mes2424p => {
                v.extend(gi(24));
                v.extend(sfp(4));
            }
            DevKind::Mes2324p => {
                v.extend(gi(24));
                v.extend(sfp(2));
            }
            DevKind::Wep2ac | DevKind::Wep3ax | DevKind::Wep2acSmart => {
                v.push(("gi1/0/1".to_string(), PortMedia::Copper));
                v.push(("wlan0".to_string(), PortMedia::Wireless));
            }
            DevKind::Pbx => v.extend(gi(4)),
            DevKind::HomeGateway => {
                v.extend(gi(4));
                v.push(("wlan0".to_string(), PortMedia::Wireless));
            }
            DevKind::WifiRouter => {
                v.push(("gi1/0/1".to_string(), PortMedia::Copper));
                for i in 2..=5 { v.push((format!("gi1/0/{i}"), PortMedia::Copper)); }
                v.push(("wlan0".to_string(), PortMedia::Wireless));
            }
            DevKind::Laptop | DevKind::Smartphone => {
                v.push(("eth0".to_string(), PortMedia::Copper));
                v.push(("wlan0".to_string(), PortMedia::Wireless));
            }
            DevKind::Ngfw => {
                v.extend(gi(6));
                v.extend(sfp(2));
            }
            DevKind::CryptoGateway => {
                v.extend(gi(4));
                v.extend(sfp(2));
            }
            DevKind::IdsIps => {
                v.extend(gi(4));
            }
            DevKind::SiemServer | DevKind::AaaServer => {
                v.push(("eth0".to_string(), PortMedia::Copper));
            }
            _ => v.push(("eth0".to_string(), PortMedia::Copper)),
        }
        v
    }
}

// ---------------------------------------------------------------------------
// Порты
// ---------------------------------------------------------------------------

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum PortMode {
    /// Маршрутизируемый порт (no switchport)
    Routed,
    Access(u16),
    Trunk { native: u16, allowed: Vec<u16> },
}

impl PortMode {
    pub fn label(&self) -> String {
        match self {
            PortMode::Routed => "routed".to_string(),
            PortMode::Access(v) => format!("access {v}"),
            PortMode::Trunk { native, allowed } => {
                if allowed.is_empty() {
                    format!("trunk native {native}, all")
                } else {
                    format!("trunk native {native}, {}", vlan_list_str(allowed))
                }
            }
        }
    }

    pub fn is_trunk(&self) -> bool {
        matches!(self, PortMode::Trunk { .. })
    }
}

pub fn vlan_list_str(list: &[u16]) -> String {
    if list.is_empty() {
        return "all".to_string();
    }
    let mut sorted: Vec<u16> = list.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    sorted
        .iter()
        .map(|v| v.to_string())
        .collect::<Vec<_>>()
        .join(",")
}

pub fn parse_vlan_list(s: &str) -> Vec<u16> {
    let mut out = Vec::new();
    for part in s.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some((a, b)) = part.split_once('-') {
            if let (Ok(a), Ok(b)) = (a.trim().parse::<u16>(), b.trim().parse::<u16>()) {
                for v in a..=b.max(a) {
                    out.push(v);
                }
            }
        } else if let Ok(v) = part.parse::<u16>() {
            out.push(v);
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

#[derive(Clone, Debug)]
pub struct Port {
    pub name: String,
    pub mac: String,
    pub media: PortMedia,
    pub enabled: bool,
    pub desc: String,
    pub mode: PortMode,
    pub ip: Option<Ipv4Net>,
    pub acl_in: Option<String>,
    pub acl_out: Option<String>,
    pub ospf_area: Option<u32>,
    pub crypto_map: Option<String>,
}

impl Port {
    pub fn is_l3(&self) -> bool {
        matches!(self.mode, PortMode::Routed)
    }

    pub fn vlan_of(&self) -> Option<u16> {
        match &self.mode {
            PortMode::Access(v) => Some(*v),
            PortMode::Trunk { native, .. } => Some(*native),
            PortMode::Routed => None,
        }
    }

    pub fn carries(&self, vlan: Option<u16>) -> bool {
        match &self.mode {
            PortMode::Routed => vlan.is_none(),
            PortMode::Access(v) => vlan.is_none() || vlan == Some(*v),
            PortMode::Trunk { native, allowed } => {
                let v = vlan.unwrap_or(*native);
                allowed.is_empty() || allowed.contains(&v) || v == *native
            }
        }
    }

    pub fn status_str(&self) -> &'static str {
        if self.enabled {
            "up"
        } else {
            "administratively down"
        }
    }
}

// ---------------------------------------------------------------------------
// VLAN
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct Vlan {
    pub id: u16,
    pub name: String,
    pub ip: Option<Ipv4Net>,
    pub enabled: bool,
}

impl Vlan {
    pub fn new(id: u16) -> Self {
        let name = if id == 1 {
            "default".to_string()
        } else {
            format!("VLAN{id:04}")
        };
        Self {
            id,
            name,
            ip: None,
            enabled: true,
        }
    }
}

// ---------------------------------------------------------------------------
// Маршруты
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RouteProto {
    Connected,
    Static,
    Ospf,
    Rip,
}

impl RouteProto {
    pub fn code(self) -> &'static str {
        match self {
            RouteProto::Connected => "C",
            RouteProto::Static => "S",
            RouteProto::Ospf => "O",
            RouteProto::Rip => "R",
        }
    }

    pub fn label_ru(self) -> &'static str {
        match self {
            RouteProto::Connected => "подключена",
            RouteProto::Static => "статическая",
            RouteProto::Ospf => "OSPF",
            RouteProto::Rip => "RIP",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Route {
    pub dest: Ipv4Net,
    pub via: Option<Ipv4Addr>,
    pub iface: Option<String>,
    pub metric: u32,
    pub proto: RouteProto,
    pub admin: u8,
}

impl Route {
    pub fn static_route(dest: Ipv4Net, via: Option<Ipv4Addr>, iface: Option<String>) -> Self {
        Self {
            dest,
            via,
            iface,
            metric: 1,
            proto: RouteProto::Static,
            admin: 1,
        }
    }

    pub fn is_default(&self) -> bool {
        self.dest.prefix == 0
    }
}

// ---------------------------------------------------------------------------
// ACL
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AclKind {
    Standard,
    Extended,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AclAction {
    Permit,
    Deny,
}

impl AclAction {
    pub fn as_str(self) -> &'static str {
        match self {
            AclAction::Permit => "permit",
            AclAction::Deny => "deny",
        }
    }
}

#[derive(Clone, Debug)]
pub struct AclRule {
    pub action: AclAction,
    /// ip | icmp | tcp | udp
    pub proto: String,
    pub src: Option<Ipv4Net>,
    pub dst: Option<Ipv4Net>,
    pub dst_port: Option<u16>,
}

impl AclRule {
    pub fn describe(&self) -> String {
        let src = self
            .src
            .map(|n| n.to_string())
            .unwrap_or_else(|| "any".to_string());
        let dst = self
            .dst
            .map(|n| n.to_string())
            .unwrap_or_else(|| "any".to_string());
        match &self.dst_port {
            Some(p) => format!("{} {} {} {} eq {}", self.action.as_str(), self.proto, src, dst, p),
            None => format!("{} {} {} {}", self.action.as_str(), self.proto, src, dst),
        }
    }

    pub fn matches(&self, proto: &str, src: Ipv4Addr, dst: Ipv4Addr, dport: Option<u16>) -> bool {
        let proto_ok = match self.proto.as_str() {
            "ip" => true,
            "icmp" => proto == "icmp" || proto == "icmp-reply",
            other => other == proto,
        };
        if !proto_ok {
            return false;
        }
        if let Some(s) = self.src {
            if !s.contains(src) {
                return false;
            }
        }
        if let Some(d) = self.dst {
            if !d.contains(dst) {
                return false;
            }
        }
        if let Some(want) = self.dst_port {
            if dport != Some(want) {
                return false;
            }
        }
        true
    }
}

#[derive(Clone, Debug)]
pub struct Acl {
    pub name: String,
    pub kind: AclKind,
    pub rules: Vec<AclRule>,
}

impl Acl {
    pub fn new(name: impl Into<String>, kind: AclKind) -> Self {
        Self {
            name: name.into(),
            kind,
            rules: Vec::new(),
        }
    }

    /// Возвращает true, если трафик разрешён (пустой ACL — разрешено; непустой — implicit deny any).
    pub fn permits(&self, proto: &str, src: Ipv4Addr, dst: Ipv4Addr, dport: Option<u16>) -> bool {
        if self.rules.is_empty() {
            return true;
        }
        for r in &self.rules {
            if r.matches(proto, src, dst, dport) {
                return r.action == AclAction::Permit;
            }
        }
        false
    }

    pub fn kind_ru(&self) -> &'static str {
        match self.kind {
            AclKind::Standard => "standard",
            AclKind::Extended => "extended",
        }
    }
}

// ---------------------------------------------------------------------------
// Туннели
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TunnelMode {
    Gre,
    Ipip,
}

impl TunnelMode {
    pub fn as_str(self) -> &'static str {
        match self {
            TunnelMode::Gre => "gre ip",
            TunnelMode::Ipip => "ipip",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Tunnel {
    pub id: u16,
    pub mode: TunnelMode,
    pub source: Option<Ipv4Addr>,
    pub dest: Option<Ipv4Addr>,
    pub ip: Option<Ipv4Net>,
    pub enabled: bool,
    pub keepalive: bool,
}

impl Tunnel {
    pub fn new(id: u16) -> Self {
        Self {
            id,
            mode: TunnelMode::Gre,
            source: None,
            dest: None,
            ip: None,
            enabled: true,
            keepalive: false,
        }
    }

    pub fn name(&self) -> String {
        format!("tunnel{}", self.id)
    }
}

// ---------------------------------------------------------------------------
// IPsec / VPN
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct CryptoMap {
    pub name: String,
    pub seq: u16,
    pub peer: Ipv4Addr,
    pub transform: String,
    pub acl: Option<String>,
    pub psk: String,
    pub enabled: bool,
}

#[derive(Clone, Debug, Default)]
pub struct IpsecCfg {
    pub isakmp_policy: Option<String>,
    pub transform_sets: Vec<String>,
    pub maps: Vec<CryptoMap>,
}

impl IpsecCfg {
    pub fn active_maps(&self) -> impl Iterator<Item = &CryptoMap> {
        self.maps.iter().filter(|m| m.enabled)
    }
}

// ---------------------------------------------------------------------------
// SNMP
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct SnmpCfg {
    pub enabled: bool,
    pub community: String,
    pub access: String,
    /// Все настроенные community (имя, "ro" | "rw"), включая одновременные public/private.
    pub communities: Vec<(String, String)>,
    pub location: String,
    pub contact: String,
    pub traps: bool,
    pub host: Option<Ipv4Addr>,
    /// Получатели ловушек: (ip, version, community).
    pub trap_hosts: Vec<(Ipv4Addr, String, String)>,
    pub version: String,
    /// Счётчики MIB-2 snmp (.1.3.6.1.2.1.11).
    pub in_pkts: u32,
    pub out_pkts: u32,
    pub bad_communities: u32,
    pub out_traps: u32,
}

impl Default for SnmpCfg {
    fn default() -> Self {
        Self {
            enabled: false,
            community: "public".to_string(),
            access: "ro".to_string(),
            communities: Vec::new(),
            location: String::new(),
            contact: String::new(),
            traps: false,
            host: None,
            trap_hosts: Vec::new(),
            version: "2c".to_string(),
            in_pkts: 0,
            out_pkts: 0,
            bad_communities: 0,
            out_traps: 0,
        }
    }
}

impl SnmpCfg {
    pub fn set_community(&mut self, comm: &str, access: &str) {
        let acc = if access.eq_ignore_ascii_case("rw") {
            "rw".to_string()
        } else {
            "ro".to_string()
        };
        if self.communities.is_empty() && self.enabled && !self.community.is_empty() && self.community != comm {
            self.communities
                .push((self.community.clone(), self.access.clone()));
        }
        if let Some(entry) = self.communities.iter_mut().find(|(c, _)| c == comm) {
            entry.1 = acc.clone();
        } else {
            self.communities.push((comm.to_string(), acc.clone()));
        }
        self.community = comm.to_string();
        self.access = acc;
        self.enabled = true;
    }

    pub fn remove_community(&mut self, comm: Option<&str>) {
        match comm {
            Some(c) => {
                self.communities.retain(|(name, _)| name != c);
                if let Some((first_c, first_a)) = self.communities.first().cloned() {
                    self.community = first_c;
                    self.access = first_a;
                } else if self.community == c {
                    self.enabled = false;
                }
            }
            None => {
                self.communities.clear();
                self.enabled = false;
            }
        }
    }

    pub fn effective_communities(&self) -> Vec<(String, String)> {
        let mut out = self.communities.clone();
        if !self.community.is_empty() && !out.iter().any(|(c, _)| c == &self.community) {
            out.insert(0, (self.community.clone(), self.access.clone()));
        }
        out
    }

    pub fn allows_read(&self, comm: &str) -> bool {
        self.enabled
            && ((!self.community.is_empty() && self.community == comm)
                || self.communities.iter().any(|(c, _)| c == comm))
    }

    pub fn allows_write(&self, comm: &str) -> bool {
        self.enabled
            && ((!self.community.is_empty()
                && self.community == comm
                && self.access.eq_ignore_ascii_case("rw"))
                || self
                    .communities
                    .iter()
                    .any(|(c, a)| c == comm && a.eq_ignore_ascii_case("rw")))
    }

    pub fn add_trap_host(&mut self, ip: Ipv4Addr, version: Option<&str>, comm: Option<&str>) {
        let ver = version.unwrap_or(&self.version).to_string();
        let cm = comm
            .map(|s| s.to_string())
            .unwrap_or_else(|| {
                if self.community.is_empty() {
                    "public".to_string()
                } else {
                    self.community.clone()
                }
            });
        if let Some(h) = self.host {
            if h != ip && !self.trap_hosts.iter().any(|(x, _, _)| *x == h) {
                self.trap_hosts
                    .push((h, self.version.clone(), self.community.clone()));
            }
        }
        if let Some(entry) = self.trap_hosts.iter_mut().find(|(x, _, _)| *x == ip) {
            entry.1 = ver.clone();
            entry.2 = cm;
        } else {
            self.trap_hosts.push((ip, ver.clone(), cm));
        }
        self.host = Some(ip);
        self.version = ver;
        self.enabled = true;
    }

    pub fn remove_trap_host(&mut self, ip: Option<Ipv4Addr>) {
        match ip {
            Some(addr) => {
                self.trap_hosts.retain(|(x, _, _)| *x != addr);
                if self.host == Some(addr) {
                    self.host = self.trap_hosts.first().map(|(x, _, _)| *x);
                }
            }
            None => {
                self.trap_hosts.clear();
                self.host = None;
            }
        }
    }

    pub fn effective_trap_hosts(&self) -> Vec<(Ipv4Addr, String, String)> {
        let mut out = self.trap_hosts.clone();
        if let Some(h) = self.host {
            if !out.iter().any(|(x, _, _)| *x == h) {
                let cm = if self.community.is_empty() {
                    "public".to_string()
                } else {
                    self.community.clone()
                };
                out.insert(0, (h, self.version.clone(), cm));
            }
        }
        out
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SnmpTrapKind {
    ColdStart,
    WarmStart,
    LinkDown,
    LinkUp,
    AuthFailure,
    ConfigChange,
    OspfNeighborChange,
    TestTrap,
}

impl SnmpTrapKind {
    pub fn oid(self) -> &'static str {
        match self {
            SnmpTrapKind::ColdStart => ".1.3.6.1.6.3.1.1.5.1",
            SnmpTrapKind::WarmStart => ".1.3.6.1.6.3.1.1.5.2",
            SnmpTrapKind::LinkDown => ".1.3.6.1.6.3.1.1.5.3",
            SnmpTrapKind::LinkUp => ".1.3.6.1.6.3.1.1.5.4",
            SnmpTrapKind::AuthFailure => ".1.3.6.1.6.3.1.1.5.5",
            SnmpTrapKind::ConfigChange => ".1.3.6.1.4.1.9.9.43.2.0.1",
            SnmpTrapKind::OspfNeighborChange => ".1.3.6.1.2.1.14.16.2.2",
            SnmpTrapKind::TestTrap => ".1.3.6.1.4.1.35265.1.999.0.1",
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            SnmpTrapKind::ColdStart => "coldStart",
            SnmpTrapKind::WarmStart => "warmStart",
            SnmpTrapKind::LinkDown => "linkDown",
            SnmpTrapKind::LinkUp => "linkUp",
            SnmpTrapKind::AuthFailure => "authenticationFailure",
            SnmpTrapKind::ConfigChange => "entConfigChange",
            SnmpTrapKind::OspfNeighborChange => "ospfNbrStateChange",
            SnmpTrapKind::TestTrap => "ntsTestNotification",
        }
    }

    pub fn generic_code(self) -> u8 {
        match self {
            SnmpTrapKind::ColdStart => 0,
            SnmpTrapKind::WarmStart => 1,
            SnmpTrapKind::LinkDown => 2,
            SnmpTrapKind::LinkUp => 3,
            SnmpTrapKind::AuthFailure => 4,
            SnmpTrapKind::ConfigChange | SnmpTrapKind::OspfNeighborChange | SnmpTrapKind::TestTrap => 6,
        }
    }

    pub fn severity_ru(self) -> &'static str {
        match self {
            SnmpTrapKind::LinkDown | SnmpTrapKind::AuthFailure => "Высокий",
            SnmpTrapKind::ConfigChange | SnmpTrapKind::OspfNeighborChange | SnmpTrapKind::ColdStart => "Средний",
            SnmpTrapKind::LinkUp | SnmpTrapKind::WarmStart | SnmpTrapKind::TestTrap => "Инфо",
        }
    }
}

#[derive(Clone, Debug)]
pub struct SnmpTrapRecord {
    pub id: u32,
    pub uptime_ticks: u32,
    pub agent_id: DevId,
    pub agent_name: String,
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub version: String,
    pub community: String,
    pub kind: SnmpTrapKind,
    pub trap_oid: String,
    pub summary: String,
    pub varbinds: Vec<(String, String, String)>,
}

#[derive(Clone, Debug)]
pub struct SnmpManagerCfg {
    pub enabled: bool,
    pub port: u16,
    pub community_filter: String,
    pub traps: Vec<SnmpTrapRecord>,
}

impl Default for SnmpManagerCfg {
    fn default() -> Self {
        Self {
            enabled: false,
            port: 162,
            community_filter: String::new(),
            traps: Vec::new(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct SnmpNetEvent {
    pub src_dev: DevId,
    pub src_ip: Option<Ipv4Addr>,
    pub dst_ip: Ipv4Addr,
    /// "GetRequest" | "GetNextRequest" | "GetBulkRequest" | "SetRequest" | "SNMPv2-Trap"
    pub pdu_type: String,
    pub version: String,
    pub community: String,
    pub src_port: u16,
    pub dst_port: u16,
    pub oid_summary: String,
    pub value_summary: String,
    pub success: bool,
    pub fail_reason: String,
    pub rtt_ms: u32,
    pub encrypted: bool,
    pub tunnel: bool,
    pub nat: Vec<String>,
    pub l3_path: Vec<DevId>,
    pub round_trip: bool,
}

// ---------------------------------------------------------------------------
// IP-телефония
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct VoipCfg {
    /// sip | sccp
    pub protocol: String,
    /// внутренний номер
    pub number: String,
    /// адрес регистратора (АТС)
    pub registrar: Option<Ipv4Addr>,
    /// g711 | g729
    pub codec: String,
    pub registered: bool,
    pub auto_answer: bool,
}

impl Default for VoipCfg {
    fn default() -> Self {
        Self {
            protocol: "sip".to_string(),
            number: String::new(),
            registrar: None,
            codec: "g711".to_string(),
            registered: false,
            auto_answer: false,
        }
    }
}

#[derive(Clone, Debug)]
pub struct PbxCfg {
    pub domain: String,
    /// Статические расширения: номер -> IP телефона.
    pub extensions: Vec<(String, Ipv4Addr)>,
}

impl Default for PbxCfg {
    fn default() -> Self {
        Self {
            domain: "nts.local".to_string(),
            extensions: Vec::new(),
        }
    }
}

// ---------------------------------------------------------------------------
// OSPF / STP
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct OspfCfg {
    pub enabled: bool,
    pub process: u16,
    pub router_id: Option<Ipv4Addr>,
    pub networks: Vec<(Ipv4Net, u32)>,
}

/// RIP (RIPv2): список сетей, версия, автосуммаризация.
#[derive(Clone, Debug)]
pub struct RipCfg {
    pub enabled: bool,
    pub version: u8,
    pub networks: Vec<Ipv4Net>,
    pub auto_summary: bool,
    pub passive: Vec<String>,
}

impl Default for RipCfg {
    fn default() -> Self {
        Self {
            enabled: false,
            version: 2,
            networks: Vec::new(),
            auto_summary: false,
            passive: Vec::new(),
        }
    }
}

impl Default for OspfCfg {
    fn default() -> Self {
        Self {
            enabled: false,
            process: 1,
            router_id: None,
            networks: Vec::new(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct StpCfg {
    pub enabled: bool,
    pub priority: u16,
    pub mode: String,
}

impl Default for StpCfg {
    fn default() -> Self {
        Self {
            enabled: true,
            priority: 32768,
            mode: "rstp".to_string(),
        }
    }
}

// ---------------------------------------------------------------------------
// Устройство
// ---------------------------------------------------------------------------

/// DHCP-пул сервера.
#[derive(Clone, Debug)]
pub struct DhcpCfg {
    pub enabled: bool,
    pub network: Ipv4Net,
    pub start: Ipv4Addr,
    pub size: u16,
    pub gateway: Option<Ipv4Addr>,
    pub dns: Option<Ipv4Addr>,
    pub leases: Vec<(String, Ipv4Addr)>,
}

impl Default for DhcpCfg {
    fn default() -> Self {
        Self {
            enabled: false,
            network: Ipv4Net::new(Ipv4Addr::new(192, 168, 1, 0), 24),
            start: Ipv4Addr::new(192, 168, 1, 100),
            size: 50,
            gateway: None,
            dns: None,
            leases: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct DnsCfg {
    pub enabled: bool,
    pub records: Vec<(String, Ipv4Addr)>,
}

#[derive(Clone, Debug)]
pub struct WebPage {
    pub path: String,
    pub title: String,
    pub body: String,
}

#[derive(Clone, Debug)]
pub struct HttpCfg {
    pub enabled: bool,
    pub https: bool,
    pub pages: Vec<WebPage>,
}

impl Default for HttpCfg {
    fn default() -> Self {
        Self {
            enabled: true,
            https: false,
            pages: vec![WebPage {
                path: "index.html".to_string(),
                title: "NTS Server".to_string(),
                body: "Добро пожаловать на сервер NTS.\n\
                       Здесь можно разместить HTTP-страницу, включить IoT-сервис\n\
                       и управлять устройствами через браузер."
                    .to_string(),
            }],
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct TftpCfg {
    pub enabled: bool,
    pub files: Vec<(String, String)>,
}

#[derive(Clone, Debug, Default)]
pub struct Mail {
    pub id: u32,
    pub from: String,
    pub to: String,
    pub subject: String,
    pub body: String,
}

#[derive(Clone, Debug)]
pub struct EmailCfg {
    pub enabled: bool,
    pub domain: String,
    pub users: Vec<String>,
    pub messages: Vec<Mail>,
}

impl Default for EmailCfg {
    fn default() -> Self {
        Self {
            enabled: false,
            domain: "nts.local".to_string(),
            users: Vec::new(),
            messages: Vec::new(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct FtpCfg {
    pub enabled: bool,
    pub username: String,
    pub password: String,
    pub files: Vec<(String, String)>,
}

impl Default for FtpCfg {
    fn default() -> Self {
        Self {
            enabled: false,
            username: "admin".to_string(),
            password: "admin".to_string(),
            files: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct NtpCfg {
    pub enabled: bool,
}

#[derive(Clone, Debug, Default)]
pub struct AaaCfg {
    pub enabled: bool,
    pub users: Vec<(String, String)>,
}

/// Метод криптозащиты (СКЗИ / TLS) канала IoT.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum IotCryptoMode {
    /// Открытый канал (уязвим для перехвата и подмены команд).
    #[default]
    None,
    /// Стандартный TLS 1.3 / DTLS.
    Tls13,
    /// Отечественное СКЗИ: ГОСТ Р 34.12-2015 «Кузнечик» + ГОСТ Р 34.13-2015 (КС1/КС2).
    GostKuznechik,
    /// Облегчённый блочный шифр ГОСТ Р 34.12-2015 «Магма» (64-бит блок для датчиков IoT).
    GostMagma,
    /// ГОСТ TLS (ГОСТ Р 34.10-2012 / 34.11-2012 «Стрибог», аутентификация по сертификатам).
    GostTls,
}

impl IotCryptoMode {
    pub const ALL: [IotCryptoMode; 5] = [
        IotCryptoMode::None,
        IotCryptoMode::Tls13,
        IotCryptoMode::GostKuznechik,
        IotCryptoMode::GostMagma,
        IotCryptoMode::GostTls,
    ];

    pub fn key(self) -> &'static str {
        match self {
            IotCryptoMode::None => "none",
            IotCryptoMode::Tls13 => "tls13",
            IotCryptoMode::GostKuznechik => "gost-kuznechik",
            IotCryptoMode::GostMagma => "gost-magma",
            IotCryptoMode::GostTls => "gost-tls",
        }
    }

    pub fn from_key(k: &str) -> Self {
        match k.trim().to_ascii_lowercase().as_str() {
            "tls13" | "tls" => IotCryptoMode::Tls13,
            "gost-kuznechik" | "kuznechik" => IotCryptoMode::GostKuznechik,
            "gost-magma" | "magma" => IotCryptoMode::GostMagma,
            "gost-tls" | "gosttls" => IotCryptoMode::GostTls,
            _ => IotCryptoMode::None,
        }
    }

    pub fn title_ru(self) -> &'static str {
        match self {
            IotCryptoMode::None => "Нет (открытый канал)",
            IotCryptoMode::Tls13 => "TLS 1.3 / DTLS",
            IotCryptoMode::GostKuznechik => "СКЗИ ГОСТ «Кузнечик» (Р 34.12-2015)",
            IotCryptoMode::GostMagma => "СКЗИ ГОСТ «Магма» (облегчённый IoT)",
            IotCryptoMode::GostTls => "ГОСТ TLS (Р 34.10-2012 / «Стрибог»)",
        }
    }

    pub fn is_encrypted(self) -> bool {
        self != IotCryptoMode::None
    }

    pub fn is_gost(self) -> bool {
        matches!(
            self,
            IotCryptoMode::GostKuznechik | IotCryptoMode::GostMagma | IotCryptoMode::GostTls
        )
    }

    pub fn protocol_label(self) -> &'static str {
        match self {
            IotCryptoMode::None => "HTTP/MQTT (plain)",
            IotCryptoMode::Tls13 => "HTTPS/MQTT-TLS 1.3",
            IotCryptoMode::GostKuznechik => "IoT-СКЗИ (Кузнечик)",
            IotCryptoMode::GostMagma => "IoT-СКЗИ (Магма)",
            IotCryptoMode::GostTls => "HTTPS/ГОСТ-TLS",
        }
    }
}

/// Запись журнала аудита доступа к IoT-устройству.
#[derive(Clone, Debug)]
pub struct IotAccessEvent {
    pub tick: u64,
    pub actor_dev: Option<DevId>,
    pub actor_name: String,
    pub actor_ip: Option<Ipv4Addr>,
    pub actor_mac: String,
    /// "Read" | "Toggle" | "Register" | "Unauthorized"
    pub action: String,
    pub protocol: String,
    pub crypto_used: String,
    pub allowed: bool,
    pub reason: String,
}

#[derive(Clone, Debug, Default)]
pub struct IotServiceCfg {
    pub enabled: bool,
    /// Remote Control API (в CPT 9.0.0 ограничен).
    pub remote_api: bool,
    /// Требуемый метод криптозащиты (СКЗИ/TLS) на IoT-сервере/шлюзе.
    pub crypto_mode: IotCryptoMode,
    /// Сводный журнал доступа к IoT-сервису.
    pub access_log: Vec<IotAccessEvent>,
}

/// Настройки защиты (СЗИ, L2/L3-механизмы, ГОСТ СКЗИ) и счётчики аналитики устройства.
#[derive(Clone, Debug)]
pub struct SecurityCfg {
    /// Защита от Rogue DHCP на коммутаторе.
    pub dhcp_snooping: bool,
    /// Dynamic ARP Inspection (защита от ARP Spoofing / MITM).
    pub dai_enabled: bool,
    /// Port Security (защита от MAC Flooding).
    pub port_security: bool,
    /// Unicast RPF (защита от IP Spoofing на маршрутизаторе/МЭ).
    pub urpf_enabled: bool,
    /// Сигнатурное обнаружение вторжений (IDS/IPS).
    pub ips_enabled: bool,
    /// Активная блокировка вторжений (inline IPS vs пассивный IDS).
    pub ips_inline_block: bool,
    /// Класс СКЗИ по Приказу ФСБ № 378 ("КС1" | "КС2" | "КС3").
    pub gost_class: String,
    /// Алгоритм СКЗИ ("Кузнечик" | "Магма" | "ГОСТ TLS").
    pub gost_cipher: String,
    /// Зона безопасности МЭ ("Trust" | "DMZ" | "Untrust").
    pub security_zone: String,
    /// Счётчики трафика и событий безопасности (runtime).
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub acl_drops: u64,
    pub nat_translations: u64,
    pub ipsec_encrypted_bytes: u64,
}

impl Default for SecurityCfg {
    fn default() -> Self {
        Self {
            dhcp_snooping: false,
            dai_enabled: false,
            port_security: false,
            urpf_enabled: false,
            ips_enabled: false,
            ips_inline_block: false,
            gost_class: "КС1".to_string(),
            gost_cipher: "Кузнечик".to_string(),
            security_zone: "Trust".to_string(),
            rx_packets: 0,
            tx_packets: 0,
            acl_drops: 0,
            nat_translations: 0,
            ipsec_encrypted_bytes: 0,
        }
    }
}

/// Событие ИБ для корреляции в SIEM.
#[derive(Clone, Debug)]
pub struct SiemEvent {
    pub id: u32,
    pub tick: u64,
    /// "Critical" | "High" | "Medium" | "Low" | "Info"
    pub severity: String,
    pub source_dev: String,
    pub target_dev: String,
    pub category: String,
    pub blocked: bool,
    pub blocker: String,
    pub details: String,
}

/// Запись NetFlow / таблицы сессий для аналитики трафика.
#[derive(Clone, Debug)]
pub struct FlowRecord {
    pub id: u32,
    pub src_name: String,
    pub src_ip: String,
    pub dst_name: String,
    pub dst_ip: String,
    pub proto: String,
    pub port: Option<u16>,
    /// "Permit" | "Deny" | "NAT" | "Encrypt" | "AttackBlocked" | "AttackSuccess"
    pub action: String,
    pub hops: usize,
    pub bytes: u64,
}

#[derive(Clone, Debug, Default)]
pub struct NatCfg {
    pub enabled: bool,
    /// Внутренний интерфейс (например vlan1 или gi1/0/2).
    pub inside: String,
    /// Внешний интерфейс (например gi1/0/1).
    pub outside: String,
}

#[derive(Clone, Debug)]
pub struct WirelessCfg {
    /// Радио/адаптер включён.
    pub enabled: bool,
    pub ssid: String,
    /// "open" | "wpa2" | "wpa3"
    pub security: String,
    pub password: String,
    pub channel: u8,
    /// Скрытая сеть (SSID не транслируется).
    pub hidden: bool,
    /// "ap" — точка доступа, "client-bridge" — Media Bridge к вышестоящей сети.
    pub mode: String,
}

impl Default for WirelessCfg {
    fn default() -> Self {
        Self {
            enabled: false,
            ssid: String::new(),
            security: "wpa2".to_string(),
            password: String::new(),
            channel: 6,
            hidden: false,
            mode: "ap".to_string(),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct ServerCfg {
    pub dhcp: DhcpCfg,
    pub dns: DnsCfg,
    pub http: HttpCfg,
    pub tftp: TftpCfg,
    pub email: EmailCfg,
    pub ftp: FtpCfg,
    pub ntp: NtpCfg,
    pub aaa: AaaCfg,
    pub iot: IotServiceCfg,
}

/// Состояние IoT-устройства и его регистрация на сервере/шлюзе.
#[derive(Clone, Debug)]
pub struct IotCfg {
    pub server: Option<DevId>,
    pub registered: bool,
    pub remote_control: bool,
    pub state: String,
    pub thing: String,
    /// Метод СКЗИ/TLS для канала связи с IoT-сервером.
    pub crypto_mode: IotCryptoMode,
    /// Журнал аудита доступа к данному IoT-устройству.
    pub access_log: Vec<IotAccessEvent>,
}

impl Default for IotCfg {
    fn default() -> Self {
        Self {
            server: None,
            registered: false,
            remote_control: true,
            state: "off".to_string(),
            thing: String::new(),
            crypto_mode: IotCryptoMode::None,
            access_log: Vec::new(),
        }
    }
}

/// Аппаратный модуль расширения (в стиле Cisco HWIC / NIM / NM / WMP / СКЗИ).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum HardwareModule {
    /// NIM-2GE-CU: 2× GigabitEthernet (RJ-45 медь).
    Nim2Ge,
    /// HWIC-4ESW: 4× FastEthernet коммутационных порта (RJ-45 медь).
    Hwic4Esw,
    /// NM-ES2-8: 8× FastEthernet коммутационных портов (RJ-45 медь).
    Nm8Esw,
    /// HWIC-4POE: 4× FastEthernet PoE+ порта питания (для IP-телефонов, AP, IoT).
    Hwic4Poe,
    /// NM-2SFP-FIBER: 2× оптических SFP 1G порта.
    Sfp2G,
    /// NM-2SFPP-10G: 2× оптических SFP+ 10G аплинка.
    SfpPlus10G,
    /// WMP300N: беспроводной Wi-Fi 802.11ac/ax адаптер (wlan).
    Wmp300n,
    /// NIM-WIFI6-AP: двухдиапазонный модуль точки доступа Wi-Fi 6 (WPA3).
    Wifi6Ap,
    /// EHWIC-4G-LTE: сотовый WAN-модем 4G/LTE (резервный канал).
    Lte4gWan,
    /// WIC-2T: 2× последовательных WAN-порта (Serial).
    Wic2T,
    /// NIM-MGMT-GE: выделенный порт управления Out-of-Band (Mgmt).
    MgmtOobGe,
    /// VIC2-2FXS: 2× аналоговых голосовых порта VoIP/FXS.
    Vic2Fxs,
    /// IPS-NM-100: аппаратный модуль СОВ/IPS (inline-блокировка вторжений).
    IdsSensor,
    /// SKZI-GOST-M: аппаратный модуль СКЗИ ГОСТ «Кузнечик» (КС2) + защищённый SFP.
    GostSkzi,
    /// WIC-COVER: заглушка пустого слота (без портов).
    CoverPlate,
}

impl HardwareModule {
    pub const ALL: [HardwareModule; 15] = [
        HardwareModule::Nim2Ge,
        HardwareModule::Hwic4Esw,
        HardwareModule::Nm8Esw,
        HardwareModule::Hwic4Poe,
        HardwareModule::Sfp2G,
        HardwareModule::SfpPlus10G,
        HardwareModule::Wmp300n,
        HardwareModule::Wifi6Ap,
        HardwareModule::Lte4gWan,
        HardwareModule::Wic2T,
        HardwareModule::MgmtOobGe,
        HardwareModule::Vic2Fxs,
        HardwareModule::IdsSensor,
        HardwareModule::GostSkzi,
        HardwareModule::CoverPlate,
    ];

    pub fn key(self) -> &'static str {
        match self {
            HardwareModule::Nim2Ge => "nim-2ge",
            HardwareModule::Hwic4Esw => "hwic-4esw",
            HardwareModule::Nm8Esw => "nm-es2-8",
            HardwareModule::Hwic4Poe => "hwic-4poe",
            HardwareModule::Sfp2G => "nm-2sfp",
            HardwareModule::SfpPlus10G => "nm-2sfpp-10g",
            HardwareModule::Wmp300n => "wmp300n",
            HardwareModule::Wifi6Ap => "nim-wifi6-ap",
            HardwareModule::Lte4gWan => "ehwic-4g-lte",
            HardwareModule::Wic2T => "wic-2t",
            HardwareModule::MgmtOobGe => "nim-mgmt-ge",
            HardwareModule::Vic2Fxs => "vic2-2fxs",
            HardwareModule::IdsSensor => "ips-nm-100",
            HardwareModule::GostSkzi => "skzi-gost",
            HardwareModule::CoverPlate => "wic-cover",
        }
    }

    pub fn from_key(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "nim-2ge" => Some(HardwareModule::Nim2Ge),
            "hwic-4esw" => Some(HardwareModule::Hwic4Esw),
            "nm-es2-8" => Some(HardwareModule::Nm8Esw),
            "hwic-4poe" => Some(HardwareModule::Hwic4Poe),
            "nm-2sfp" => Some(HardwareModule::Sfp2G),
            "nm-2sfpp-10g" => Some(HardwareModule::SfpPlus10G),
            "wmp300n" => Some(HardwareModule::Wmp300n),
            "nim-wifi6-ap" => Some(HardwareModule::Wifi6Ap),
            "ehwic-4g-lte" => Some(HardwareModule::Lte4gWan),
            "wic-2t" => Some(HardwareModule::Wic2T),
            "nim-mgmt-ge" => Some(HardwareModule::MgmtOobGe),
            "vic2-2fxs" => Some(HardwareModule::Vic2Fxs),
            "ips-nm-100" => Some(HardwareModule::IdsSensor),
            "skzi-gost" => Some(HardwareModule::GostSkzi),
            "wic-cover" => Some(HardwareModule::CoverPlate),
            _ => None,
        }
    }

    pub fn code(self) -> &'static str {
        match self {
            HardwareModule::Nim2Ge => "NIM-2GE-CU",
            HardwareModule::Hwic4Esw => "HWIC-4ESW",
            HardwareModule::Nm8Esw => "NM-ES2-8",
            HardwareModule::Hwic4Poe => "HWIC-4POE",
            HardwareModule::Sfp2G => "NM-2SFP-FIBER",
            HardwareModule::SfpPlus10G => "NM-2SFPP-10G",
            HardwareModule::Wmp300n => "WMP300N",
            HardwareModule::Wifi6Ap => "NIM-WIFI6-AP",
            HardwareModule::Lte4gWan => "EHWIC-4G-LTE",
            HardwareModule::Wic2T => "WIC-2T",
            HardwareModule::MgmtOobGe => "NIM-MGMT-GE",
            HardwareModule::Vic2Fxs => "VIC2-2FXS",
            HardwareModule::IdsSensor => "IPS-NM-100",
            HardwareModule::GostSkzi => "SKZI-GOST-M",
            HardwareModule::CoverPlate => "WIC-COVER",
        }
    }

    pub fn title_ru(self) -> &'static str {
        match self {
            HardwareModule::Nim2Ge => "2× GigabitEthernet (медь)",
            HardwareModule::Hwic4Esw => "4× FastEthernet Switchport",
            HardwareModule::Nm8Esw => "8× FastEthernet Switch (NM)",
            HardwareModule::Hwic4Poe => "4× PoE+ порта питания",
            HardwareModule::Sfp2G => "2× SFP 1G Optical (оптика)",
            HardwareModule::SfpPlus10G => "2× 10G SFP+ аплинк",
            HardwareModule::Wmp300n => "Wi-Fi 802.11ac/ax адаптер",
            HardwareModule::Wifi6Ap => "Wi-Fi 6 точка доступа (WPA3)",
            HardwareModule::Lte4gWan => "Сотовый WAN-модем 4G/LTE",
            HardwareModule::Wic2T => "2× Serial WAN интерфейс",
            HardwareModule::MgmtOobGe => "Порт управления OOB Mgmt",
            HardwareModule::Vic2Fxs => "2× голосовых порта VoIP/FXS",
            HardwareModule::IdsSensor => "Аппаратный сенсор СОВ/IPS",
            HardwareModule::GostSkzi => "Модуль СКЗИ ГОСТ (КС2) + SFP",
            HardwareModule::CoverPlate => "Заглушка слота (WIC-COVER)",
        }
    }

    pub fn description_ru(self) -> &'static str {
        match self {
            HardwareModule::Nim2Ge => {
                "Добавляет два гигабитных медных RJ-45 интерфейса для подключения к LAN/WAN или магистрали."
            }
            HardwareModule::Hwic4Esw => {
                "Четырёхпортовый коммутационный модуль (Access/Trunk VLAN) для расширения портов маршрутизатора или коммутатора."
            }
            HardwareModule::Nm8Esw => {
                "Восьмипортовый модуль коммутации (NM-ES2-8) с поддержкой 802.1Q VLAN для плотного подключения рабочих станций."
            }
            HardwareModule::Hwic4Poe => {
                "Четыре медных порта с поддержкой питания PoE+ (802.3at) для IP-телефонов, точек доступа Wi-Fi и IoT-камер."
            }
            HardwareModule::Sfp2G => {
                "Два оптических слота SFP 1000BASE-X для высокоскоростных оптоволоконных каналов."
            }
            HardwareModule::SfpPlus10G => {
                "Два 10-гигабитных оптических аплинка SFP+ (teX/0/0..1) для магистральных соединений между ядром и серверами."
            }
            HardwareModule::Wmp300n => {
                "Беспроводной модуль Wi-Fi (интерфейс wlan0). Открывает вкладку Wi-Fi и позволяет подключаться к точкам доступа."
            }
            HardwareModule::Wifi6Ap => {
                "Двухдиапазонный модуль точки доступа Wi-Fi 6 (802.11ax, WPA3). Превращает маршрутизатор в беспроводную точку доступа."
            }
            HardwareModule::Lte4gWan => {
                "Резервный сотовый WAN-модуль 4G/LTE (cellX/0) для отказоустойчивого подключения удалённых филиалов."
            }
            HardwareModule::Wic2T => {
                "Два последовательных WAN-порта Serial (seX/0, seX/1) для выделенных межофисных каналов."
            }
            HardwareModule::MgmtOobGe => {
                "Выделенный гигабитный интерфейс Out-of-Band Management (mgmtX/0) для изолированного администрирования и SNMP/SSH."
            }
            HardwareModule::Vic2Fxs => {
                "Два голосовых порта FXS (fxsX/0..1) для подключения IP/аналоговой телефонии и корпоративной АТС."
            }
            HardwareModule::IdsSensor => {
                "Аппаратная плата обнаружения и предотвращения вторжений (СОВ/IPS). Включает inline-блокировку атак на устройстве."
            }
            HardwareModule::GostSkzi => {
                "Аппаратный криптоускоритель ГОСТ Р 34.12-2015 «Кузнечик» (класс КС2) и выделенный оптический крипто-порт."
            }
            HardwareModule::CoverPlate => {
                "Защитная металлическая заглушка для закрытия неиспользуемого отсека шасси."
            }
        }
    }

    pub fn port_specs(self, slot_idx: usize, dev_kind: DevKind) -> Vec<(String, PortMedia, PortMode)> {
        let s = slot_idx + 2; // слот 0 -> модуль 2, чтобы не пересекаться со встроенными портами 0/1
        let default_l2 = dev_kind.is_switch() || dev_kind == DevKind::IdsIps;
        match self {
            HardwareModule::Nim2Ge => {
                let mode = if default_l2 { PortMode::Access(1) } else { PortMode::Routed };
                vec![
                    (format!("gi{s}/0/0"), PortMedia::Copper, mode.clone()),
                    (format!("gi{s}/0/1"), PortMedia::Copper, mode),
                ]
            }
            HardwareModule::Hwic4Esw => (0..4)
                .map(|k| (format!("fa{s}/0/{k}"), PortMedia::Copper, PortMode::Access(1)))
                .collect(),
            HardwareModule::Nm8Esw => (0..8)
                .map(|k| (format!("fa{s}/0/{k}"), PortMedia::Copper, PortMode::Access(1)))
                .collect(),
            HardwareModule::Hwic4Poe => (0..4)
                .map(|k| (format!("poe{s}/0/{k}"), PortMedia::Copper, PortMode::Access(1)))
                .collect(),
            HardwareModule::Sfp2G => {
                let mode = if default_l2 { PortMode::Access(1) } else { PortMode::Routed };
                vec![
                    (format!("sfp{s}/0/0"), PortMedia::Fiber, mode.clone()),
                    (format!("sfp{s}/0/1"), PortMedia::Fiber, mode),
                ]
            }
            HardwareModule::SfpPlus10G => {
                let mode = if default_l2 { PortMode::Access(1) } else { PortMode::Routed };
                vec![
                    (format!("te{s}/0/0"), PortMedia::Fiber, mode.clone()),
                    (format!("te{s}/0/1"), PortMedia::Fiber, mode),
                ]
            }
            HardwareModule::Wmp300n | HardwareModule::Wifi6Ap => {
                let mode = if dev_kind.is_switch() {
                    PortMode::Access(1)
                } else {
                    PortMode::Routed
                };
                vec![("wlan0".to_string(), PortMedia::Wireless, mode)]
            }
            HardwareModule::Lte4gWan => vec![(
                format!("cell{slot_idx}/0"),
                PortMedia::Wireless,
                PortMode::Routed,
            )],
            HardwareModule::Wic2T => vec![
                (format!("se{slot_idx}/0/0"), PortMedia::Copper, PortMode::Routed),
                (format!("se{slot_idx}/0/1"), PortMedia::Copper, PortMode::Routed),
            ],
            HardwareModule::MgmtOobGe => vec![(
                format!("mgmt{slot_idx}/0"),
                PortMedia::Copper,
                PortMode::Routed,
            )],
            HardwareModule::Vic2Fxs => vec![
                (format!("fxs{slot_idx}/0"), PortMedia::Copper, PortMode::Access(1)),
                (format!("fxs{slot_idx}/1"), PortMedia::Copper, PortMode::Access(1)),
            ],
            HardwareModule::IdsSensor => vec![(
                format!("ips{slot_idx}/0"),
                PortMedia::Copper,
                PortMode::Access(1),
            )],
            HardwareModule::GostSkzi => vec![(
                format!("gost{slot_idx}/0"),
                PortMedia::Fiber,
                PortMode::Routed,
            )],
            HardwareModule::CoverPlate => Vec::new(),
        }
    }
}

/// Отсек расширения в шасси устройства.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModuleSlot {
    pub label: String,
    pub module: Option<HardwareModule>,
    pub port_names: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct Device {
    pub id: DevId,
    pub kind: DevKind,
    pub name: String,
    pub pos: (f32, f32),
    pub ports: Vec<Port>,
    pub vlans: BTreeMap<u16, Vlan>,
    pub routes: Vec<Route>,
    pub acls: Vec<Acl>,
    pub tunnels: Vec<Tunnel>,
    pub ipsec: IpsecCfg,
    pub snmp: SnmpCfg,
    pub ospf: OspfCfg,
    pub rip: RipCfg,
    pub stp: StpCfg,
    pub gateway: Option<Ipv4Addr>,
    pub dns: Option<Ipv4Addr>,
    pub saved_config: Option<String>,
    pub voip: VoipCfg,
    pub pbx: PbxCfg,
    /// Серверные сервисы (DHCP, DNS, HTTP, TFTP, Email, FTP, NTP, AAA, IoT).
    pub server: ServerCfg,
    /// Беспроводная конфигурация (точка доступа или клиент).
    pub wireless: WirelessCfg,
    /// NAT/PAT трансляция адресов.
    pub nat: NatCfg,
    /// ARP-таблица (runtime, не сохраняется в .ept): IP -> MAC.
    pub arp: Vec<(Ipv4Addr, String)>,
    /// IoT-регистрация устройства (для IoT-устройств и шлюзов).
    pub iot: IotCfg,
    /// Пользовательская программа устройства (мини-язык, как в PT).
    pub program: String,
    /// SNMP Manager / Trap Receiver (UDP 162) для отслеживания входящих Trap-сообщений.
    pub snmp_manager: SnmpManagerCfg,
    /// Настройки защиты (СЗИ, L2/L3-защита, ГОСТ СКЗИ) и счётчики трафика.
    pub security: SecurityCfg,
    /// Питание устройства (как в Cisco PT: для установки/снятия модулей питание нужно выключить).
    pub powered_on: bool,
    /// Слоты расширения модулей шасси (HWIC / NM / SFP / Wi-Fi / СКЗИ).
    pub module_slots: Vec<ModuleSlot>,
}

impl Device {
    pub fn new(kind: DevKind, id: DevId, name: String, pos: (f32, f32)) -> Self {
        let specs = kind.port_specs();
        let mut ports = Vec::with_capacity(specs.len());
        for (idx, (pname, media)) in specs.into_iter().enumerate() {
            let mode = if kind == DevKind::WifiRouter {
                if idx == 0 {
                    PortMode::Routed
                } else {
                    PortMode::Access(1)
                }
            } else if kind.is_router() {
                PortMode::Routed
            } else if kind.is_switch() || kind.is_iot_gateway() || kind == DevKind::IdsIps {
                PortMode::Access(1)
            } else if kind == DevKind::Wep2ac
                || kind == DevKind::Wep3ax
                || kind == DevKind::Wep2acSmart
            {
                PortMode::Access(1)
            } else {
                PortMode::Routed
            };
            ports.push(Port {
                name: pname,
                mac: make_mac(id, idx),
                media,
                enabled: true,
                desc: String::new(),
                mode,
                ip: None,
                acl_in: None,
                acl_out: None,
                ospf_area: None,
                crypto_map: None,
            });
        }
        let mut vlans = BTreeMap::new();
        if kind.is_switch() || kind.is_router() {
            vlans.insert(1, Vlan::new(1));
        }
        let mut snmp = SnmpCfg::default();
        snmp.location = "NTS lab".to_string();
        let mut dev = Self {
            id,
            kind,
            name,
            pos,
            ports,
            vlans,
            routes: Vec::new(),
            acls: Vec::new(),
            tunnels: Vec::new(),
            ipsec: IpsecCfg::default(),
            snmp,
            ospf: OspfCfg::default(),
            rip: RipCfg::default(),
            stp: StpCfg::default(),
            gateway: None,
            dns: None,
            saved_config: None,
            voip: VoipCfg::default(),
            pbx: PbxCfg::default(),
            server: ServerCfg::default(),
            wireless: WirelessCfg::default(),
            nat: NatCfg::default(),
            arp: Vec::new(),
            iot: IotCfg::default(),
            program: String::new(),
            snmp_manager: SnmpManagerCfg {
                enabled: kind.category() == Category::EndDevices || kind == DevKind::SiemServer,
                port: 162,
                community_filter: String::new(),
                traps: Vec::new(),
            },
            security: SecurityCfg::default(),
            powered_on: true,
            module_slots: default_slots_for(kind),
        };
        match kind {
            DevKind::Ngfw => {
                dev.security.ips_enabled = true;
                dev.security.ips_inline_block = true;
                dev.security.urpf_enabled = true;
                dev.security.security_zone = "DMZ".to_string();
            }
            DevKind::CryptoGateway => {
                dev.security.gost_class = "КС2".to_string();
                dev.security.gost_cipher = "Кузнечик".to_string();
                dev.security.urpf_enabled = true;
            }
            DevKind::IdsIps => {
                dev.security.ips_enabled = true;
                dev.security.ips_inline_block = true;
            }
            DevKind::AaaServer => {
                dev.server.aaa.enabled = true;
            }
            _ => {}
        }
        if kind.is_ap() {
            dev.wireless.enabled = true;
            dev.wireless.ssid = "NTS-WiFi".to_string();
            dev.wireless.security = "wpa2".to_string();
            dev.wireless.password = "nts12345".to_string();
            dev.wireless.channel = 6;
        }
        if kind.is_wireless_client() {
            dev.wireless.enabled = true;
        }
        if kind.is_iot_gateway() {
            dev.server.iot.enabled = true;
            dev.server.http.enabled = true;
            dev.server.dhcp.enabled = false;
        }
        dev
    }

    pub fn model(&self) -> &'static str {
        self.kind.model()
    }

    pub fn port_index(&self, name: &str) -> Option<usize> {
        let n = normalize_ifname(name);
        self.ports.iter().position(|p| normalize_ifname(&p.name) == n)
    }

    pub fn port_mut(&mut self, idx: usize) -> &mut Port {
        &mut self.ports[idx]
    }

    pub fn l3_ifaces(&self) -> Vec<(String, Ipv4Net)> {
        if !self.powered_on {
            return Vec::new();
        }
        let mut v = Vec::new();
        for p in &self.ports {
            if p.enabled && p.is_l3() {
                if let Some(ip) = p.ip {
                    v.push((p.name.clone(), ip));
                }
            }
        }
        for (id, vlan) in &self.vlans {
            if vlan.enabled {
                if let Some(ip) = vlan.ip {
                    v.push((format!("vlan{id}"), ip));
                }
            }
        }
        for t in &self.tunnels {
            if t.enabled {
                if let Some(ip) = t.ip {
                    v.push((t.name(), ip));
                }
            }
        }
        v
    }

    /// Эффективный режим порта: в Media Bridge (client-bridge) WAN-порт
    /// Wi-Fi Router ведёт себя как обычный LAN-порт бриджа (access VLAN 1),
    /// иначе кабель в первый порт маршрутизатора-моста не попадал в L2-домен.
    pub fn eff_mode(&self, idx: usize) -> PortMode {
        let Some(p) = self.ports.get(idx) else {
            return PortMode::Routed;
        };
        if self.kind == DevKind::WifiRouter && idx == 0 && self.wireless.mode == "client-bridge" {
            PortMode::Access(1)
        } else {
            p.mode.clone()
        }
    }

    pub fn iface_ip(&self, iface: &str) -> Option<Ipv4Net> {
        let n = normalize_ifname(iface);
        if let Some(rest) = n.strip_prefix("vlan") {
            if let Ok(id) = rest.parse::<u16>() {
                return self.vlans.get(&id).and_then(|v| v.ip);
            }
        }
        if let Some(rest) = n.strip_prefix("tunnel") {
            if let Ok(id) = rest.parse::<u16>() {
                return self.tunnels.iter().find(|t| t.id == id).and_then(|t| t.ip);
            }
        }
        self.ports
            .iter()
            .find(|p| normalize_ifname(&p.name) == n)
            .and_then(|p| p.ip)
    }

    pub fn interface_exists(&self, iface: &str) -> bool {
        let n = normalize_ifname(iface);
        if let Some(rest) = n.strip_prefix("vlan") {
            return rest.parse::<u16>().is_ok();
        }
        if let Some(rest) = n.strip_prefix("tunnel") {
            return rest.parse::<u16>().is_ok();
        }
        self.ports.iter().any(|p| normalize_ifname(&p.name) == n)
    }

    /// Подключённые сети (ip/prefix + интерфейс)
    pub fn connected_nets(&self) -> Vec<(Ipv4Net, String)> {
        if !self.powered_on {
            return Vec::new();
        }
        let mut v = Vec::new();
        for p in &self.ports {
            if p.enabled && p.is_l3() {
                if let Some(ip) = p.ip {
                    v.push((ip, p.name.clone()));
                }
            }
        }
        for (id, vlan) in &self.vlans {
            if vlan.enabled {
                if let Some(ip) = vlan.ip {
                    v.push((ip, format!("vlan{id}")));
                }
            }
        }
        for t in &self.tunnels {
            if t.enabled {
                if let Some(ip) = t.ip {
                    v.push((ip, t.name()));
                }
            }
        }
        v
    }

    pub fn local_route(&self, dst: Ipv4Addr) -> Option<(Ipv4Net, String)> {
        let mut best: Option<(Ipv4Net, String)> = None;
        for (net, iface) in self.connected_nets() {
            if net.contains(dst) {
                if best.as_ref().map(|(b, _)| net.prefix > b.prefix).unwrap_or(true) {
                    best = Some((net, iface));
                }
            }
        }
        best
    }

    /// Поиск маршрута: возвращает (префикс, шлюз, интерфейс, протокол)
    pub fn route_lookup(&self, dst: Ipv4Addr) -> Option<Route> {
        if let Some((net, iface)) = self.local_route(dst) {
            return Some(Route {
                dest: Ipv4Net {
                    addr: net.network(),
                    prefix: net.prefix,
                },
                via: None,
                iface: Some(iface),
                metric: 0,
                proto: RouteProto::Connected,
                admin: 0,
            });
        }
        let mut best: Option<&Route> = None;
        for r in &self.routes {
            if !r.dest.contains(dst) {
                continue;
            }
            match best {
                None => best = Some(r),
                Some(b) => {
                    if r.dest.prefix > b.dest.prefix
                        || (r.dest.prefix == b.dest.prefix
                            && (r.admin, r.metric) < (b.admin, b.metric))
                    {
                        best = Some(r);
                    }
                }
            }
        }
        best.cloned()
    }

    pub fn has_vlan(&self, id: u16) -> bool {
        self.vlans.contains_key(&id)
    }

    pub fn ensure_vlan(&mut self, id: u16) -> &mut Vlan {
        self.vlans.entry(id).or_insert_with(|| Vlan::new(id))
    }

    pub fn acl(&self, name: &str) -> Option<&Acl> {
        self.acls
            .iter()
            .find(|a| a.name.eq_ignore_ascii_case(name) || a.name == name)
    }

    pub fn acl_mut(&mut self, name: &str) -> Option<&mut Acl> {
        self.acls
            .iter_mut()
            .find(|a| a.name.eq_ignore_ascii_case(name) || a.name == name)
    }

    pub fn tunnel(&self, id: u16) -> Option<&Tunnel> {
        self.tunnels.iter().find(|t| t.id == id)
    }

    pub fn tunnel_mut(&mut self, id: u16) -> Option<&mut Tunnel> {
        self.tunnels.iter_mut().find(|t| t.id == id)
    }

    pub fn version_line(&self) -> String {
        match self.kind.category() {
            Category::Routers => format!(
                "NTS Router Software, Version 1.12.0 build 27, {}",
                self.model()
            ),
            Category::Switches => format!(
                "NTS Switch Software, Version 1.1.4 build 12, {}",
                self.model()
            ),
            Category::Wireless => format!("NTS Access Point Software, Version 1.9.2, {}", self.model()),
            Category::EndDevices => format!("{} host software", self.model()),
            Category::Telephony => format!("NTS PBX Software, Version 1.4.1, {}", self.model()),
            Category::Iot => format!("NTS IoT Software, Version 1.0.3, {}", self.model()),
            Category::Security => format!("NTS Security OS, Version 2.0 (ФСТЭК/ГОСТ), {}", self.model()),
        }
    }

    pub fn running_config(&self) -> String {
        let mut s = String::new();
        s.push_str("! NTS configuration\n!\n");
        s.push_str(&format!("hostname {}\n", self.name));
        s.push_str("!\n");
        if self.kind.is_phone() {
            s.push_str(&format!("protocol {}\n", self.voip.protocol));
            if !self.voip.number.is_empty() {
                s.push_str(&format!("number {}\n", self.voip.number));
            }
            if let Some(r) = self.voip.registrar {
                s.push_str(&format!("sip-server {r}\n"));
            }
            s.push_str(&format!("codec {}\n!\n", self.voip.codec));
        }
        if self.kind.is_pbx() {
            s.push_str(&format!("domain {}\n", self.pbx.domain));
            for (num, ip) in &self.pbx.extensions {
                s.push_str(&format!("extension {num} {ip}\n"));
            }
            s.push_str("!\n");
        }
        if !self.program.is_empty() {
            s.push_str("!\nprogram\n");
            for line in self.program.lines() {
                s.push_str(&format!(" {line}\n"));
            }
            s.push_str("!\n");
        }
        for (id, vlan) in &self.vlans {
            if *id == 1 {
                continue;
            }
            s.push_str(&format!("vlan {}\n name {}\n!\n", vlan.id, vlan.name));
        }
        for p in &self.ports {
            if p.desc.is_empty()
                && p.is_l3()
                && p.ip.is_none()
                && p.acl_in.is_none()
                && p.acl_out.is_none()
                && p.enabled
                && p.mode == PortMode::Routed
                && p.ospf_area.is_none()
            {
                continue;
            }
            s.push_str(&format!("interface {}\n", p.name));
            if !p.desc.is_empty() {
                s.push_str(&format!(" description {}\n", p.desc));
            }
            if !p.enabled {
                s.push_str(" shutdown\n");
            }
            match &p.mode {
                PortMode::Routed => {
                    if self.kind.supports_switchport() {
                        s.push_str(" no switchport\n");
                    }
                    if let Some(ip) = p.ip {
                        s.push_str(&format!(
                            " ip address {} {}\n",
                            ip.addr,
                            ip.mask()
                        ));
                    }
                }
                PortMode::Access(v) => {
                    s.push_str(" switchport mode access\n");
                    s.push_str(&format!(" switchport access vlan {v}\n"));
                }
                PortMode::Trunk { native, allowed } => {
                    s.push_str(" switchport mode trunk\n");
                    if *native != 1 {
                        s.push_str(&format!(" switchport trunk native vlan {native}\n"));
                    }
                    if !allowed.is_empty() {
                        s.push_str(&format!(
                            " switchport trunk allowed vlan {}\n",
                            vlan_list_str(allowed)
                        ));
                    }
                }
            }
            if let Some(a) = &p.acl_in {
                s.push_str(&format!(" ip access-group {a} in\n"));
            }
            if let Some(a) = &p.acl_out {
                s.push_str(&format!(" ip access-group {a} out\n"));
            }
            if let Some(area) = p.ospf_area {
                s.push_str(&format!(" ip ospf {} area {}\n", self.ospf.process, area));
            }
            s.push_str("!\n");
        }
        for (id, vlan) in &self.vlans {
            if let Some(ip) = vlan.ip {
                s.push_str(&format!("interface vlan{}\n", id));
                if !vlan.enabled {
                    s.push_str(" shutdown\n");
                }
                s.push_str(&format!(" ip address {} {}\n!\n", ip.addr, ip.mask()));
            }
        }
        for t in &self.tunnels {
            s.push_str(&format!("interface tunnel{}\n", t.id));
            if !t.enabled {
                s.push_str(" shutdown\n");
            }
            s.push_str(&format!(" tunnel mode {}\n", t.mode.as_str()));
            if let Some(src) = t.source {
                s.push_str(&format!(" tunnel source {src}\n"));
            }
            if let Some(dst) = t.dest {
                s.push_str(&format!(" tunnel destination {dst}\n"));
            }
            if let Some(ip) = t.ip {
                s.push_str(&format!(" ip address {} {}\n", ip.addr, ip.mask()));
            }
            s.push_str("!\n");
        }
        if self.kind.supports_routing() {
            for r in &self.routes {
                if r.proto != RouteProto::Static {
                    continue;
                }
                let via = r
                    .via
                    .map(|v| v.to_string())
                    .or_else(|| r.iface.clone())
                    .unwrap_or_else(|| "0.0.0.0".to_string());
                s.push_str(&format!(
                    "ip route {} {} {}\n",
                    r.dest.addr,
                    r.dest.mask(),
                    via
                ));
            }
            if !self.routes.is_empty() {
                s.push_str("!\n");
            }
        }
        for a in &self.acls {
            s.push_str(&format!(
                "ip access-list {} {}\n",
                a.kind_ru(),
                a.name
            ));
            for r in &a.rules {
                s.push_str(&format!(" {}\n", r.describe()));
            }
            s.push_str("!\n");
        }
        if self.ospf.enabled {
            s.push_str(&format!("router ospf {}\n", self.ospf.process));
            if let Some(rid) = self.ospf.router_id {
                s.push_str(&format!(" router-id {rid}\n"));
            }
            for (net, area) in &self.ospf.networks {
                s.push_str(&format!(
                    " network {} {} area {}\n",
                    net.addr,
                    wildcard(net.prefix),
                    area
                ));
            }
            s.push_str("!\n");
        }
        if self.rip.enabled {
            s.push_str("router rip\n");
            s.push_str(&format!(" version {}\n", self.rip.version));
            for net in &self.rip.networks {
                s.push_str(&format!(" network {}\n", net.network()));
            }
            if self.rip.auto_summary {
                s.push_str(" auto-summary\n");
            } else {
                s.push_str(" no auto-summary\n");
            }
            for p in &self.rip.passive {
                s.push_str(&format!(" passive-interface {p}\n"));
            }
            s.push_str("!\n");
        }
        if !self.ipsec.maps.is_empty() || self.ipsec.isakmp_policy.is_some() {
            if let Some(p) = &self.ipsec.isakmp_policy {
                s.push_str(&format!("crypto isakmp policy {}\n", p));
            }
            for ts in &self.ipsec.transform_sets {
                s.push_str(&format!("crypto ipsec transform-set {}\n", ts));
            }
            for m in &self.ipsec.maps {
                s.push_str(&format!(
                    "crypto map {} {} ipsec-isakmp\n",
                    m.name, m.seq
                ));
                s.push_str(&format!(" set peer {}\n", m.peer));
                s.push_str(&format!(" set transform-set {}\n", m.transform));
                if let Some(acl) = &m.acl {
                    s.push_str(&format!(" match address {acl}\n"));
                }
                s.push_str(&format!(" set psk {}\n", m.psk));
            }
            s.push_str("!\n");
        }
        if self.has_wireless() && (self.wireless.enabled || !self.wireless.ssid.is_empty()) {
            if self.wireless.enabled {
                s.push_str("wireless enable\n");
            } else {
                s.push_str("wireless disable\n");
            }
            if !self.wireless.ssid.is_empty() {
                let sec = self.wireless.security.to_lowercase();
                s.push_str(&format!("wireless ssid {}\n", self.wireless.ssid));
                s.push_str(&format!("wireless security {sec}\n"));
                if sec != "open" && !self.wireless.password.is_empty() {
                    s.push_str(&format!("wireless password {}\n", self.wireless.password));
                }
                s.push_str(&format!("wireless channel {}\n", self.wireless.channel));
                if self.wireless.mode == "client-bridge" {
                    s.push_str("wireless mode client-bridge\n");
                }
                if self.wireless.hidden {
                    s.push_str("wireless hidden\n");
                }
            }
            s.push_str("!\n");
        }
        if self.nat.enabled {
            s.push_str("ip nat enable\n");
            if !self.nat.inside.is_empty() {
                s.push_str(&format!("ip nat inside {}\n", self.nat.inside));
            }
            if !self.nat.outside.is_empty() {
                s.push_str(&format!("ip nat outside {}\n", self.nat.outside));
            }
            s.push_str("!\n");
        }
        if self.snmp.enabled {
            for (comm, acc) in self.snmp.effective_communities() {
                s.push_str(&format!("snmp-server community {comm} {acc}\n"));
            }
            if !self.snmp.location.is_empty() {
                s.push_str(&format!("snmp-server location {}\n", self.snmp.location));
            }
            if !self.snmp.contact.is_empty() {
                s.push_str(&format!("snmp-server contact {}\n", self.snmp.contact));
            }
            if self.snmp.traps {
                s.push_str("snmp-server enable traps\n");
            }
            for (h, ver, comm) in self.snmp.effective_trap_hosts() {
                s.push_str(&format!("snmp-server host {h} version {ver} {comm}\n"));
            }
        }
        if self.stp.enabled && self.kind.is_switch() {
            s.push_str(&format!(
                "spanning-tree mode {}\nspanning-tree priority {}\n",
                self.stp.mode, self.stp.priority
            ));
        }
        s.push_str("end\n");
        s
    }

    /// Короткое описание для инспектора/палитры
    pub fn short_desc(&self) -> String {
        let up = self.ports.iter().filter(|p| p.enabled).count();
        format!("{} · {} портов · up {}", self.model(), self.ports.len(), up)
    }
}

fn wildcard(prefix: u8) -> Ipv4Addr {
    let m = u32::from(prefix_to_mask(prefix));
    Ipv4Addr::from(!m)
}

pub fn make_mac(dev: DevId, port: usize) -> String {
    let d = dev as u64;
    format!(
        "02:00:{:02X}:{:02X}:{:02X}:{:02X}",
        (d >> 16) & 0xFF,
        (d >> 8) & 0xFF,
        d & 0xFF,
        port & 0xFF
    )
}

/// Нормализация имён интерфейсов: GigabitEthernet1/0/1 -> gi1/0/1,
/// Vlan 10 -> vlan10, Tunnel 2 -> tunnel2.
pub fn normalize_ifname(name: &str) -> String {
    let s = name.trim().to_lowercase().replace(' ', "");
    let s = s
        .replace("gigabitethernet", "gi")
        .replace("fastethernet", "fa")
        .replace("tengigabitethernet", "te")
        .replace("ethernet", "eth");
    if let Some(rest) = s.strip_prefix("vlan") {
        return format!("vlan{}", rest.trim_start_matches('0').to_string().if_empty("0"));
    }
    if let Some(rest) = s.strip_prefix("tunnel") {
        return format!("tunnel{}", rest.trim_start_matches('0').to_string().if_empty("0"));
    }
    s
}

trait IfEmpty {
    fn if_empty(self, alt: &str) -> String;
}

impl IfEmpty for String {
    fn if_empty(self, alt: &str) -> String {
        if self.is_empty() {
            alt.to_string()
        } else {
            self
        }
    }
}

// ---------------------------------------------------------------------------
// Связи и топология
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CableType {
    Straight,
    Crossover,
    Fiber,
}

impl CableType {
    pub fn key(self) -> &'static str {
        match self {
            CableType::Straight => "straight",
            CableType::Crossover => "crossover",
            CableType::Fiber => "fiber",
        }
    }

    pub fn from_key(k: &str) -> CableType {
        match k {
            "crossover" => CableType::Crossover,
            "fiber" => CableType::Fiber,
            _ => CableType::Straight,
        }
    }

    pub fn title_ru(self) -> &'static str {
        match self {
            CableType::Straight => "Прямой кабель",
            CableType::Crossover => "Кросс-кабель",
            CableType::Fiber => "Оптический патч-корд",
        }
    }

    pub fn compatible(self, a: PortMedia, b: PortMedia) -> bool {
        match self {
            CableType::Fiber => a == PortMedia::Fiber && b == PortMedia::Fiber,
            CableType::Straight | CableType::Crossover => {
                matches!(a, PortMedia::Copper | PortMedia::Wireless)
                    && matches!(b, PortMedia::Copper | PortMedia::Wireless)
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Endpoint {
    pub dev: DevId,
    pub port: usize,
}

#[derive(Clone, Debug)]
pub struct Link {
    pub id: LinkId,
    pub a: Endpoint,
    pub b: Endpoint,
    pub cable: CableType,
}

impl Link {
    pub fn other(&self, dev: DevId, port: usize) -> Option<Endpoint> {
        if self.a.dev == dev && self.a.port == port {
            Some(self.b)
        } else if self.b.dev == dev && self.b.port == port {
            Some(self.a)
        } else {
            None
        }
    }

    pub fn touches(&self, dev: DevId) -> bool {
        self.a.dev == dev || self.b.dev == dev
    }
}

impl Device {
    /// Имеет ли устройство беспроводной интерфейс (встроенный или через установленный модуль WMP300N).
    pub fn has_wireless(&self) -> bool {
        self.kind.has_wireless() || self.ports.iter().any(|p| p.media == PortMedia::Wireless)
    }

    /// Список аппаратных модулей, совместимых с данным типом оборудования.
    pub fn compatible_modules(&self) -> Vec<HardwareModule> {
        if self.kind.is_router() || matches!(self.kind, DevKind::Ngfw | DevKind::CryptoGateway) {
            vec![
                HardwareModule::Nim2Ge,
                HardwareModule::Sfp2G,
                HardwareModule::SfpPlus10G,
                HardwareModule::Hwic4Esw,
                HardwareModule::Nm8Esw,
                HardwareModule::Hwic4Poe,
                HardwareModule::Wic2T,
                HardwareModule::Lte4gWan,
                HardwareModule::Wifi6Ap,
                HardwareModule::Wmp300n,
                HardwareModule::MgmtOobGe,
                HardwareModule::Vic2Fxs,
                HardwareModule::IdsSensor,
                HardwareModule::GostSkzi,
                HardwareModule::CoverPlate,
            ]
        } else if self.kind.is_switch() || self.kind == DevKind::IdsIps {
            vec![
                HardwareModule::Sfp2G,
                HardwareModule::SfpPlus10G,
                HardwareModule::Nim2Ge,
                HardwareModule::Hwic4Esw,
                HardwareModule::Nm8Esw,
                HardwareModule::Hwic4Poe,
                HardwareModule::MgmtOobGe,
                HardwareModule::IdsSensor,
                HardwareModule::GostSkzi,
                HardwareModule::CoverPlate,
            ]
        } else if self.kind.is_computer()
            || self.kind.is_server()
            || matches!(self.kind, DevKind::SiemServer | DevKind::AaaServer)
        {
            vec![
                HardwareModule::Wmp300n,
                HardwareModule::Nim2Ge,
                HardwareModule::Sfp2G,
                HardwareModule::SfpPlus10G,
                HardwareModule::MgmtOobGe,
                HardwareModule::Lte4gWan,
                HardwareModule::GostSkzi,
                HardwareModule::CoverPlate,
            ]
        } else if self.kind.is_phone() || self.kind.is_pbx() {
            vec![
                HardwareModule::Vic2Fxs,
                HardwareModule::Nim2Ge,
                HardwareModule::Hwic4Poe,
                HardwareModule::Wmp300n,
                HardwareModule::CoverPlate,
            ]
        } else if self.kind.category() == Category::Wireless || self.kind.is_iot_gateway() {
            vec![
                HardwareModule::Sfp2G,
                HardwareModule::Nim2Ge,
                HardwareModule::Hwic4Poe,
                HardwareModule::Lte4gWan,
                HardwareModule::MgmtOobGe,
                HardwareModule::GostSkzi,
                HardwareModule::CoverPlate,
            ]
        } else {
            vec![
                HardwareModule::Wmp300n,
                HardwareModule::Lte4gWan,
                HardwareModule::GostSkzi,
                HardwareModule::CoverPlate,
            ]
        }
    }

    /// Установить аппаратный модуль в указанный слот (требует выключенного питания PWR, как в Cisco PT).
    pub fn install_module(&mut self, slot_idx: usize, module: HardwareModule) -> Result<String, String> {
        if self.powered_on {
            return Err("Нельзя устанавливать модуль при включённом питании! Сначала выключите тумблер питания (PWR).".to_string());
        }
        if slot_idx >= self.module_slots.len() {
            return Err("Слот расширения не найден".to_string());
        }
        if !self.compatible_modules().contains(&module) {
            return Err(format!("Модуль {} несовместим с {}", module.code(), self.model()));
        }
        if let Some(existing) = self.module_slots[slot_idx].module {
            if existing != HardwareModule::CoverPlate {
                return Err(format!(
                    "Слот уже занят модулем {} — сначала извлеките его",
                    existing.code()
                ));
            }
        }
        if matches!(module, HardwareModule::Wmp300n | HardwareModule::Wifi6Ap)
            && self.ports.iter().any(|p| p.name.eq_ignore_ascii_case("wlan0"))
        {
            return Err("Беспроводной адаптер Wi-Fi (wlan0) уже установлен на этом устройстве".to_string());
        }

        let specs = module.port_specs(slot_idx, self.kind);
        let mut added_names = Vec::with_capacity(specs.len());
        for (base_name, media, mode) in specs {
            let mut pname = base_name.clone();
            let mut suffix = 1usize;
            while self.ports.iter().any(|p| p.name.eq_ignore_ascii_case(&pname)) {
                pname = format!("{base_name}_{suffix}");
                suffix += 1;
            }
            let idx = self.ports.len();
            self.ports.push(Port {
                name: pname.clone(),
                mac: make_mac(self.id, idx),
                media,
                enabled: true,
                desc: format!("Модуль {}", module.code()),
                mode,
                ip: None,
                acl_in: None,
                acl_out: None,
                ospf_area: None,
                crypto_map: None,
            });
            added_names.push(pname);
        }

        match module {
            HardwareModule::Wmp300n => {
                self.wireless.enabled = true;
                if self.kind.is_router() {
                    self.wireless.mode = "ap".to_string();
                    if self.wireless.ssid.is_empty() {
                        self.wireless.ssid = format!("{}-WiFi", self.name);
                    }
                } else {
                    self.wireless.mode = "client".to_string();
                }
            }
            HardwareModule::Wifi6Ap => {
                self.wireless.enabled = true;
                self.wireless.mode = "ap".to_string();
                self.wireless.security = "wpa3".to_string();
                if self.wireless.ssid.is_empty() {
                    self.wireless.ssid = format!("{}-WiFi6", self.name);
                }
                if self.wireless.password.is_empty() {
                    self.wireless.password = "nts12345".to_string();
                }
            }
            HardwareModule::IdsSensor => {
                self.security.ips_enabled = true;
                self.security.ips_inline_block = true;
            }
            HardwareModule::GostSkzi => {
                self.security.gost_class = "КС2".to_string();
                self.security.gost_cipher = "Кузнечик".to_string();
            }
            _ => {}
        }

        let slot_label = self.module_slots[slot_idx].label.clone();
        self.module_slots[slot_idx].module = Some(module);
        self.module_slots[slot_idx].port_names = added_names.clone();

        if added_names.is_empty() {
            Ok(format!("Установлен {} в {slot_label}", module.code()))
        } else {
            Ok(format!(
                "Установлен {} в {slot_label} (+{})",
                module.code(),
                added_names.join(", ")
            ))
        }
    }
}

fn default_slots_for(kind: DevKind) -> Vec<ModuleSlot> {
    if kind.is_router() || matches!(kind, DevKind::Ngfw | DevKind::CryptoGateway) {
        vec![
            ModuleSlot { label: "HWIC 0".into(), module: None, port_names: Vec::new() },
            ModuleSlot { label: "HWIC 1".into(), module: None, port_names: Vec::new() },
            ModuleSlot { label: "NM / SFP 2".into(), module: None, port_names: Vec::new() },
        ]
    } else if kind.is_switch() || kind == DevKind::IdsIps {
        vec![
            ModuleSlot { label: "Uplink 0".into(), module: None, port_names: Vec::new() },
            ModuleSlot { label: "Uplink 1".into(), module: None, port_names: Vec::new() },
        ]
    } else if kind.is_computer()
        || kind.is_server()
        || matches!(kind, DevKind::SiemServer | DevKind::AaaServer)
    {
        vec![
            ModuleSlot { label: "Slot 0 (NIC / Wi-Fi)".into(), module: None, port_names: Vec::new() },
            ModuleSlot { label: "Slot 1 (Expansion)".into(), module: None, port_names: Vec::new() },
        ]
    } else {
        vec![ModuleSlot {
            label: "Slot 0 (Expansion)".into(),
            module: None,
            port_names: Vec::new(),
        }]
    }
}

#[derive(Clone, Debug)]
pub struct Topology {
    pub title: String,
    pub devices: BTreeMap<DevId, Device>,
    pub links: Vec<Link>,
    pub next_id: DevId,
    pub next_link_id: LinkId,
    /// В режиме симуляции беспроводная связь не ограничена сигналом/расстоянием.
    pub sim_wireless_unlimited: bool,
    /// Счётчик порядковых номеров SNMP Trap-сообщений.
    pub next_trap_id: u32,
    /// Очередь сетевых событий SNMP (для визуализации в режиме симуляции и журнала PDU).
    pub snmp_events: Vec<SnmpNetEvent>,
    /// Журнал событий ИБ (SIEM).
    pub siem_events: Vec<SiemEvent>,
    /// Журнал сетевых потоков / сессий (NetFlow).
    pub flow_log: Vec<FlowRecord>,
    /// Логический счётчик событий безопасности/IoT.
    pub security_tick: u64,
}

impl Default for Topology {
    fn default() -> Self {
        Self::empty()
    }
}

impl Topology {
    pub fn empty() -> Self {
        Self {
            title: "Новая топология".to_string(),
            devices: BTreeMap::new(),
            links: Vec::new(),
            next_id: 1,
            next_link_id: 1,
            sim_wireless_unlimited: false,
            next_trap_id: 1,
            snmp_events: Vec::new(),
            siem_events: Vec::new(),
            flow_log: Vec::new(),
            security_tick: 0,
        }
    }

    pub fn add_device(&mut self, kind: DevKind, pos: (f32, f32)) -> DevId {
        let id = self.next_id;
        self.next_id += 1;
        let prefix = kind.default_prefix_name();
        let mut n = 1;
        loop {
            let candidate = format!("{prefix}{n}");
            if !self.devices.values().any(|d| d.name == candidate) {
                break;
            }
            n += 1;
        }
        let name = format!("{prefix}{n}");
        let dev = Device::new(kind, id, name, pos);
        self.devices.insert(id, dev);
        id
    }

    pub fn remove_device(&mut self, id: DevId) {
        self.devices.remove(&id);
        self.links.retain(|l| l.a.dev != id && l.b.dev != id);
    }

    pub fn device(&self, id: DevId) -> Option<&Device> {
        self.devices.get(&id)
    }

    pub fn device_mut(&mut self, id: DevId) -> Option<&mut Device> {
        self.devices.get_mut(&id)
    }

    pub fn unique_name(&self, prefix: &str) -> String {
        let mut n = 1;
        loop {
            let c = format!("{prefix}{n}");
            if !self.devices.values().any(|d| d.name == c) {
                return c;
            }
            n += 1;
        }
    }

    pub fn port_is_free(&self, dev: DevId, port: usize) -> bool {
        !self
            .links
            .iter()
            .any(|l| (l.a.dev == dev && l.a.port == port) || (l.b.dev == dev && l.b.port == port))
    }

    pub fn link_at_port(&self, dev: DevId, port: usize) -> Option<&Link> {
        self.links.iter().find(|l| {
            (l.a.dev == dev && l.a.port == port) || (l.b.dev == dev && l.b.port == port)
        })
    }

    pub fn connect(
        &mut self,
        a: Endpoint,
        b: Endpoint,
        cable: CableType,
    ) -> Result<LinkId, String> {
        if a.dev == b.dev && a.port == b.port {
            return Err("Нельзя соединить порт сам с собой".to_string());
        }
        if !self.port_is_free(a.dev, a.port) {
            return Err("Порт уже занят".to_string());
        }
        if !self.port_is_free(b.dev, b.port) {
            return Err("Порт уже занят".to_string());
        }
        let (pa, pb) = {
            let da = self
                .devices
                .get(&a.dev)
                .ok_or_else(|| "Устройство не найдено".to_string())?;
            let db = self
                .devices
                .get(&b.dev)
                .ok_or_else(|| "Устройство не найдено".to_string())?;
            (
                da.ports
                    .get(a.port)
                    .ok_or_else(|| "Порт не найден".to_string())?
                    .clone(),
                db.ports
                    .get(b.port)
                    .ok_or_else(|| "Порт не найден".to_string())?
                    .clone(),
            )
        };
        if !cable.compatible(pa.media, pb.media) {
            return Err(format!(
                "Кабель «{}» не подходит для портов {} и {}",
                cable.title_ru(),
                pa.name,
                pb.name
            ));
        }
        let id = self.next_link_id;
        self.next_link_id += 1;
        self.links.push(Link { id, a, b, cable });
        Ok(id)
    }

    pub fn disconnect(&mut self, link_id: LinkId) {
        self.links.retain(|l| l.id != link_id);
    }

    pub fn links_of(&self, dev: DevId) -> Vec<&Link> {
        self.links.iter().filter(|l| l.touches(dev)).collect()
    }

    pub fn neighbors(&self, dev: DevId) -> Vec<(usize, DevId, usize)> {
        let mut out = Vec::new();
        for l in self.links.iter().filter(|l| l.touches(dev)) {
            if l.a.dev == dev {
                out.push((l.a.port, l.b.dev, l.b.port));
            } else {
                out.push((l.b.port, l.a.dev, l.a.port));
            }
        }
        out
    }

    pub fn find_ip_owner(&self, ip: Ipv4Addr) -> Option<(DevId, String)> {
        for d in self.devices.values() {
            if d.gateway == Some(ip) {
                // шлюз ПК не является локальным адресом
            }
            for (iface, net) in d.l3_ifaces() {
                if net.addr == ip {
                    return Some((d.id, iface));
                }
            }
        }
        None
    }

    pub fn stats(&self) -> (usize, usize) {
        (self.devices.len(), self.links.len())
    }

    pub fn find_device_by_name(&self, name: &str) -> Option<&Device> {
        self.devices.values().find(|d| d.name.eq_ignore_ascii_case(name))
    }

    pub fn find_device_by_name_id(&self, name: &str) -> Option<DevId> {
        self.devices
            .values()
            .find(|d| d.name.eq_ignore_ascii_case(name))
            .map(|d| d.id)
    }
    /// Извлечь аппаратный модуль из слота (требует выключенного питания PWR).
    /// Корректно удаляет кабели, подключённые к портам модуля, и переиндексирует оставшиеся линки.
    pub fn remove_device_module(&mut self, dev_id: DevId, slot_idx: usize) -> Result<String, String> {
        let Some(dev) = self.devices.get(&dev_id) else {
            return Err("Устройство не найдено".to_string());
        };
        if dev.powered_on {
            return Err("Нельзя извлекать модуль при включённом питании! Сначала выключите тумблер питания (PWR).".to_string());
        }
        let Some(slot) = dev.module_slots.get(slot_idx) else {
            return Err("Слот расширения не найден".to_string());
        };
        let Some(module) = slot.module else {
            return Err("Слот уже пуст".to_string());
        };
        let slot_label = slot.label.clone();
        let remove_names: std::collections::HashSet<String> = slot
            .port_names
            .iter()
            .map(|s| s.to_ascii_lowercase())
            .collect();

        // Определяем индексы удаляемых портов и карту новых индексов оставшихся портов
        let mut old_to_new: Vec<Option<usize>> = Vec::with_capacity(dev.ports.len());
        let mut next_idx = 0usize;
        for p in &dev.ports {
            if remove_names.contains(&p.name.to_ascii_lowercase()) {
                old_to_new.push(None);
            } else {
                old_to_new.push(Some(next_idx));
                next_idx += 1;
            }
        }

        // Удаляем связи с удаляемыми портами и обновляем индексы портов в оставшихся связях
        self.links.retain_mut(|l| {
            if l.a.dev == dev_id {
                match old_to_new.get(l.a.port).copied().flatten() {
                    Some(ni) => l.a.port = ni,
                    None => return false,
                }
            }
            if l.b.dev == dev_id {
                match old_to_new.get(l.b.port).copied().flatten() {
                    Some(ni) => l.b.port = ni,
                    None => return false,
                }
            }
            true
        });

        if let Some(dev) = self.devices.get_mut(&dev_id) {
            dev.ports.retain(|p| !remove_names.contains(&p.name.to_ascii_lowercase()));
            if let Some(s) = dev.module_slots.get_mut(slot_idx) {
                s.module = None;
                s.port_names.clear();
            }
            if module == HardwareModule::Wmp300n && !dev.has_wireless() {
                dev.wireless.enabled = false;
            }
        }

        Ok(format!("Модуль {} извлечён из {slot_label}", module.code()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn net_parse_and_contains() {
        let n = Ipv4Net::parse("192.168.10.5/24").unwrap();
        assert_eq!(n.addr, Ipv4Addr::new(192, 168, 10, 5));
        assert_eq!(n.network(), Ipv4Addr::new(192, 168, 10, 0));
        assert!(n.contains(Ipv4Addr::new(192, 168, 10, 200)));
        assert!(!n.contains(Ipv4Addr::new(192, 168, 11, 1)));
        assert_eq!(mask_to_prefix(Ipv4Addr::new(255, 255, 255, 0)), Some(24));
        assert_eq!(mask_to_prefix(Ipv4Addr::new(255, 255, 0, 255)), None);
    }

    #[test]
    fn vlan_list() {
        assert_eq!(parse_vlan_list("10,20,30-32"), vec![10, 20, 30, 31, 32]);
        assert_eq!(vlan_list_str(&[10, 20, 30]), "10,20,30");
    }

    #[test]
    fn topology_connect() {
        let mut t = Topology::empty();
        let r = t.add_device(DevKind::Esr10, (0.0, 0.0));
        let s = t.add_device(DevKind::Mes2408, (100.0, 0.0));
        let id = t
            .connect(
                Endpoint { dev: r, port: 0 },
                Endpoint { dev: s, port: 0 },
                CableType::Straight,
            )
            .unwrap();
        assert_eq!(t.stats(), (2, 1));
        assert_eq!(t.links.len(), 1);
        t.disconnect(id);
        assert_eq!(t.stats(), (2, 0));
    }

    #[test]
    fn iface_normalization() {
        assert_eq!(normalize_ifname("GigabitEthernet 1/0/1"), "gi1/0/1");
        assert_eq!(normalize_ifname("Vlan 10"), "vlan10");
        assert_eq!(normalize_ifname("Tunnel 3"), "tunnel3");
    }

    #[test]
    fn hardware_modules_require_power_off_and_preserve_links_on_remove() {
        let mut t = Topology::empty();
        let pc = t.add_device(DevKind::Pc, (0.0, 0.0));
        let sw = t.add_device(DevKind::Mes2408, (150.0, 0.0));
        assert!(!t.device(pc).unwrap().has_wireless());
        assert_eq!(t.device(pc).unwrap().ports.len(), 1);

        // При включённом питании установка запрещена (как в Cisco PT)
        assert!(t.device_mut(pc).unwrap().install_module(0, HardwareModule::Wmp300n).is_err());

        // Выключаем питание -> ставим Wi-Fi WMP300N в Слот 0 и 2×GE в Слот 1
        t.device_mut(pc).unwrap().powered_on = false;
        let msg = t.device_mut(pc).unwrap().install_module(0, HardwareModule::Wmp300n).unwrap();
        assert!(msg.contains("WMP300N"));
        assert!(t.device(pc).unwrap().has_wireless());
        assert_eq!(t.device(pc).unwrap().ports.len(), 2);

        t.device_mut(pc).unwrap().install_module(1, HardwareModule::Nim2Ge).unwrap();
        assert_eq!(t.device(pc).unwrap().ports.len(), 4); // eth0, wlan0, gi3/0/0, gi3/0/1

        // Подключаем кабель к последнему порту gi3/0/1 (индекс 3)
        t.connect(Endpoint { dev: pc, port: 3 }, Endpoint { dev: sw, port: 0 }, CableType::Straight).unwrap();

        // Извлекаем WMP300N (индекс 1) — порт gi3/0/1 сдвигается на индекс 2, линк обязан сохраниться и переиндексироваться!
        t.remove_device_module(pc, 0).unwrap();
        assert!(!t.device(pc).unwrap().has_wireless());
        assert_eq!(t.device(pc).unwrap().ports.len(), 3);
        assert_eq!(t.links.len(), 1);
        assert_eq!(t.links[0].a.port, 2);

        // Проверяем сохранение/загрузку модулей и питания в .ept
        let saved = crate::format::save(&t);
        let loaded = crate::format::load(&saved).unwrap();
        let d = loaded.device(pc).unwrap();
        assert!(!d.powered_on);
        assert_eq!(d.module_slots[1].module, Some(HardwareModule::Nim2Ge));
        assert_eq!(d.ports.len(), 3);
    }
}
