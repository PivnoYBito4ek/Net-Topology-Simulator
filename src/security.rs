//! Модуль безопасности сетей (Security Design) для Net Topology Simulator (NTS):
//! - Мониторинг безопасности (Security Posture Dashboard + Hardening Advisor)
//! - Справочник НПА РФ (152-ФЗ, 187-ФЗ, 149-ФЗ, ФСТЭК №17/21/239, ФСБ №378, ГОСТ Р 34.10/11/12/13)
//! - Имитация атак (L2 / L3-L4 / L7 / Wi-Fi) и верификация СЗИ
//! - Аналитика трафика и NetFlow-сводка

use std::collections::{BTreeMap, VecDeque};

use crate::engine;
use crate::model::{
    Acl, AclAction, AclKind, AclRule, DevId, DevKind, Device, FlowRecord, IotCryptoMode, PortMode,
    SiemEvent, Topology,
};

// ===========================================================================
// 1. НОРМАТИВНО-ПРАВОВАЯ БАЗА РФ (INFO)
// ===========================================================================

#[derive(Clone, Debug)]
pub struct LegalReference {
    pub doc_id: &'static str,
    pub title: &'static str,
    pub applicability: &'static str,
    pub measures: &'static str,
}

/// Возвращает перечень НПА РФ и применимых мер защиты для конкретного устройства/СЗИ.
pub fn legal_info_for_device(dev: &Device) -> Vec<LegalReference> {
    let mut list = vec![LegalReference {
        doc_id: "149-ФЗ",
        title: "Федеральный закон «Об информации, информационных технологиях и о защите информации»",
        applicability: "Базовые требования к защите информации в любых ИС и сетях передачи данных (ст. 16).",
        measures: "Предотвращение несанкционированного доступа, контроль целостности и доступности узла.",
    }];

    match dev.kind {
        DevKind::Ngfw => {
            list.push(LegalReference {
                doc_id: "152-ФЗ / ФСТЭК № 21",
                title: "Защита ПДн (УЗ-1..УЗ-4), меры ЗИС.3, ИАФ, УПД",
                applicability: "Межсетевое экранирование (тип «А»/«Б») границ сегментов ИСПДн и фильтрация трафика.",
                measures: "Stateful-инспекция, зонирование (Trust/DMZ/Untrust), ACL (implicit deny), IPS.",
            });
            list.push(LegalReference {
                doc_id: "187-ФЗ / ФСТЭК № 239",
                title: "Безопасность КИИ (ЗОКИИ 1–3 категории), меры ЗИС, РСБ",
                applicability: "Сегментация сети ЗОКИИ и блокирование вторжений на периметре.",
                measures: "Блокировка сетевых атак (IPS inline), uRPF, передача событий в SIEM/ГосСОПКА.",
            });
            list.push(LegalReference {
                doc_id: "ФСТЭК № 17",
                title: "Защита информации в государственных ИС (ГИС К1–К3)",
                applicability: "Применение сертифицированных межсетевых экранов на границе ГИС.",
                measures: "Фильтрация по протоколам/портам, запрет неиспользуемых сервисов.",
            });
        }
        DevKind::CryptoGateway => {
            list.push(LegalReference {
                doc_id: "ФСБ № 378 / ГОСТ Р 34.12-2015",
                title: "Требования к СКЗИ (классы КС1, КС2, КС3) и шифрам «Кузнечик» / «Магма»",
                applicability: "Криптографическая защита каналов связи между филиалами и сегментами ИСПДн/ГИС/КИИ.",
                measures: "ГОСТ Р 34.12-2015 (Кузнечик/Магма), имитовставка ГОСТ Р 34.13-2015, ЭП ГОСТ Р 34.10-2012, хеш «Стрибог» ГОСТ Р 34.11-2012.",
            });
            list.push(LegalReference {
                doc_id: "152-ФЗ / ФСТЭК № 21",
                title: "Защита каналов передачи ПДн за пределами контролируемой зоны",
                applicability: "Обязательное шифрование ПДн при передаче через открытые/недоверенные сети.",
                measures: "Туннелирование VPN/IPsec с СКЗИ не ниже класса КС1 (УЗ-3/4) и КС2/КС3 (УЗ-1/2).",
            });
        }
        DevKind::IdsIps => {
            list.push(LegalReference {
                doc_id: "152-ФЗ / ФСТЭК № 21",
                title: "Мера СОВ (Система обнаружения вторжений)",
                applicability: "Выявление и предотвращение сетевых атак (ARP Spoofing, Port Scan, SYN Flood, эксплойты).",
                measures: "Работа в режиме inline (IPS-блокировка) или SPAN/TAP (IDS-мониторинг) с отправкой алертов в SIEM.",
            });
            list.push(LegalReference {
                doc_id: "187-ФЗ / ФСТЭК № 239",
                title: "Обнаружение компьютерных атак на ЗОКИИ (мера ОЦЛ / СОВ)",
                applicability: "Обязательный мониторинг вторжений для объектов КИИ и взаимодействие с НКЦКИ.",
                measures: "Сигнатурный и поведенческий анализ трафика в реальном времени.",
            });
        }
        DevKind::SiemServer => {
            list.push(LegalReference {
                doc_id: "ФСТЭК № 21 / № 17 / № 239",
                title: "Мера РСБ (Регистрация событий безопасности) и ИНЦ (Реагирование на инциденты)",
                applicability: "Централизованный сбор, хранение и корреляция журналов Syslog, SNMP Trap и событий СЗИ.",
                measures: "Фиксация атак, отказов доступа, изменений конфигурации, контроль целостности журналов.",
            });
        }
        DevKind::AaaServer => {
            list.push(LegalReference {
                doc_id: "ФСТЭК № 21 / № 17",
                title: "Меры ИАФ (Идентификация и аутентификация) и УПД (Управление доступом)",
                applicability: "Централизованная аутентификация администраторов (RADIUS/TACACS+) и портов 802.1X.",
                measures: "Запрет общих учётных записей, разграничение прав RO/RW, учёт входов.",
            });
        }
        k if k.is_iot() || k.is_iot_gateway() => {
            list.push(LegalReference {
                doc_id: "ФСБ № 378 / ГОСТ Р 34.12-2015",
                title: "СКЗИ для IoT-сегмента («Магма» 64-бит, «Кузнечик» 128-бит, ГОСТ TLS)",
                applicability: "Защита телеметрии и команд управления IoT-устройств от перехвата и подмены.",
                measures: "Использование СКЗИ «Магма» для маломощных датчиков, «Кузнечик»/ГОСТ TLS для шлюзов, аудит доступа (Access Log).",
            });
            list.push(LegalReference {
                doc_id: "187-ФЗ / ФСТЭК № 239",
                title: "Защита АСУ ТП / промышленного IoT (Приказ ФСТЭК № 31 / № 239)",
                applicability: "Изоляция IoT в выделенный VLAN, запрет неавторизованного удалённого управления.",
                measures: "Регистрация всех обращений (кто/когда/откуда), отключение открытых протоколов.",
            });
        }
        k if k.is_router() => {
            list.push(LegalReference {
                doc_id: "ФСТЭК № 21 / № 17",
                title: "Защита сетевой инфраструктуры (ЗИС.3, ЗИС.17)",
                applicability: "Маршрутизация и фильтрация трафика между сегментами сети.",
                measures: "Настройка ACL (implicit deny), uRPF, защита протоколов OSPF/RIP, VPN/IPsec, SNMPv3.",
            });
        }
        k if k.is_switch() => {
            list.push(LegalReference {
                doc_id: "ФСТЭК № 21 / № 17",
                title: "Сегментация L2 и защита от несанкционированного подключения (ЗИС, УПД)",
                applicability: "Коммутация трафика в локальной сети, изоляция VLAN.",
                measures: "Отключение неиспользуемых портов (shutdown), DHCP Snooping, DAI, Port Security, STP.",
            });
        }
        _ => {
            list.push(LegalReference {
                doc_id: "152-ФЗ / ФСТЭК № 21",
                title: "Защита конечных узлов и серверов ИСПДн (УЗ-1..УЗ-4)",
                applicability: "Обеспечение безопасности АРМ и прикладных серверов (HTTP/DNS/Mail/DHCP).",
                measures: "Переход на HTTPS/SNMPv3, минимизация открытых сервисов, аудит подключений.",
            });
        }
    }

    list
}

// ===========================================================================
// 2. МОНИТОРИНГ БЕЗОПАСНОСТИ (SECURITY POSTURE DASHBOARD + HARDENING ADVISOR)
// ===========================================================================

#[derive(Clone, Copy, PartialEq, Eq, Debug, PartialOrd, Ord)]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
}

impl Severity {
    pub fn label_ru(self) -> &'static str {
        match self {
            Severity::Critical => "Критический",
            Severity::High => "Высокий",
            Severity::Medium => "Средний",
            Severity::Low => "Низкий",
        }
    }

    pub fn penalty(self) -> u8 {
        match self {
            Severity::Critical => 18,
            Severity::High => 11,
            Severity::Medium => 6,
            Severity::Low => 3,
        }
    }
}

#[derive(Clone, Debug)]
pub enum HardeningFix {
    SwitchSnmpToV3(DevId),
    DisableCleartextServices(DevId),
    HardenWifiWpa3(DevId),
    EnableSwitchL2Defense(DevId),
    ShutdownUnusedSwitchPorts(DevId),
    EnableRouterUrpfAndAcl(DevId),
    EnableIotGostCrypto(DevId),
    EnableIpsInline(DevId),
}

#[derive(Clone, Debug)]
pub struct SecurityFinding {
    pub id: String,
    pub severity: Severity,
    pub dev_id: Option<DevId>,
    pub dev_name: String,
    pub protocol: String,
    pub title: String,
    pub recommendation: String,
    pub cli_hint: String,
    pub npa_ref: &'static str,
    pub fix: Option<HardeningFix>,
}

#[derive(Clone, Debug)]
pub struct ProtocolInventory {
    pub layer: &'static str,
    pub name: String,
    pub devices_count: usize,
    pub encrypted: bool,
    pub status_note: String,
}

#[derive(Clone, Debug)]
pub struct SecurityPostureReport {
    /// Интегральная оценка защищённости топологии (0..100).
    pub score: u8,
    pub protocols: Vec<ProtocolInventory>,
    pub findings: Vec<SecurityFinding>,
    pub szi_count: usize,
    pub critical_count: usize,
    pub high_count: usize,
    pub medium_count: usize,
    pub low_count: usize,
}

/// Сканирует топологию, инвентаризирует активные протоколы и формирует рекомендации Hardening Advisor.
pub fn security_audit(topo: &Topology) -> SecurityPostureReport {
    let mut findings: Vec<SecurityFinding> = Vec::new();
    let mut proto_map: BTreeMap<(&'static str, String), (usize, bool, String)> = BTreeMap::new();

    let mut add_proto = |layer: &'static str, name: &str, encrypted: bool, note: &str| {
        let entry = proto_map
            .entry((layer, name.to_string()))
            .or_insert_with(|| (0, encrypted, note.to_string()));
        entry.0 += 1;
        entry.1 = entry.1 && encrypted;
    };

    let mut szi_count = 0usize;
    let mut has_siem = false;
    let mut has_ngfw_or_ips = false;

    for d in topo.devices.values() {
        if d.kind.is_security() {
            szi_count += 1;
        }
        if d.kind == DevKind::SiemServer {
            has_siem = true;
        }
        if matches!(d.kind, DevKind::Ngfw | DevKind::IdsIps) {
            has_ngfw_or_ips = true;
        }

        // L2: STP / VLAN
        if d.kind.is_switch() {
            if d.stp.enabled {
                add_proto("L2", "STP/RSTP", true, "Защита от петель L2");
            }
            if d.vlans.len() > 1 {
                add_proto("L2", "802.1Q VLAN", true, "Сегментация L2");
            }
            // Проверка L2-защиты
            if !d.security.dhcp_snooping || !d.security.dai_enabled || !d.security.port_security {
                findings.push(SecurityFinding {
                    id: format!("l2-def-{}", d.id),
                    severity: Severity::High,
                    dev_id: Some(d.id),
                    dev_name: d.name.clone(),
                    protocol: "L2 (ARP/DHCP/CAM)".into(),
                    title: "Не включены механизмы L2-защиты (DHCP Snooping / DAI / Port Security)".into(),
                    recommendation: "Включите DHCP Snooping, Dynamic ARP Inspection (DAI) и Port Security для защиты от ARP Spoofing, Rogue DHCP и MAC Flooding.".into(),
                    cli_hint: "ip dhcp snooping; ip arp inspection vlan 1; switchport port-security".into(),
                    npa_ref: "ФСТЭК № 21 (ЗИС, УПД)",
                    fix: Some(HardeningFix::EnableSwitchL2Defense(d.id)),
                });
            }
            // Неиспользуемые включённые порты в Access(1)
            let unused_up = d
                .ports
                .iter()
                .enumerate()
                .filter(|(pi, p)| {
                    p.enabled
                        && topo.link_at_port(d.id, *pi).is_none()
                        && matches!(p.mode, PortMode::Access(1))
                })
                .count();
            if unused_up > 0 {
                findings.push(SecurityFinding {
                    id: format!("unused-ports-{}", d.id),
                    severity: Severity::Low,
                    dev_id: Some(d.id),
                    dev_name: d.name.clone(),
                    protocol: "Ethernet / VLAN 1".into(),
                    title: format!("Неиспользуемые порты ({unused_up} шт.) активны в VLAN 1"),
                    recommendation: "Переведите неиспользуемые порты коммутатора в состояние shutdown для предотвращения несанкционированного физического подключения.".into(),
                    cli_hint: "interface range gi1/0/X-Y; shutdown".into(),
                    npa_ref: "ФСТЭК № 21 (УПД.1)",
                    fix: Some(HardeningFix::ShutdownUnusedSwitchPorts(d.id)),
                });
            }
        }

        // L3: OSPF, RIP, GRE, IPsec, NAT
        if d.ospf.enabled {
            add_proto("L3", "OSPF", false, "Динамическая маршрутизация");
        }
        if d.rip.enabled {
            add_proto("L3", "RIPv2", false, "Дистанционно-векторная маршрутизация");
        }
        if !d.tunnels.is_empty() {
            add_proto("L3", "GRE Tunnel", !d.ipsec.maps.is_empty(), "Туннелирование L3");
        }
        if !d.ipsec.maps.is_empty() {
            add_proto("L3", "IPsec / ESP", true, "Шифрование транзитного трафика");
        }
        if d.nat.enabled {
            add_proto("L3", "NAT/PAT", true, "Трансляция адресов");
        }
        if d.kind == DevKind::CryptoGateway {
            add_proto(
                "L3",
                &format!("СКЗИ ГОСТ ({})", d.security.gost_cipher),
                true,
                "Отечественное шифрование каналов",
            );
        }

        // Маршрутизаторы / МЭ: проверка ACL и uRPF
        if d.kind.is_router() {
            let has_acl = d
                .ports
                .iter()
                .any(|p| p.acl_in.is_some() || p.acl_out.is_some());
            if !has_acl || !d.security.urpf_enabled {
                findings.push(SecurityFinding {
                    id: format!("rtr-acl-urpf-{}", d.id),
                    severity: Severity::Medium,
                    dev_id: Some(d.id),
                    dev_name: d.name.clone(),
                    protocol: "IPv4 / Routing".into(),
                    title: "Отсутствует фильтрация ACL и/или uRPF на граничном узле".into(),
                    recommendation: "Включите Unicast RPF и примените базовый ACL с политикой implicit deny на внешних интерфейсах.".into(),
                    cli_hint: "ip verify unicast source reachable-via rx; ip access-group EDGE_IN in".into(),
                    npa_ref: "ФСТЭК № 21 (ЗИС.3) / № 239",
                    fix: Some(HardeningFix::EnableRouterUrpfAndAcl(d.id)),
                });
            }
        }

        // IDS/IPS в пассивном режиме
        if matches!(d.kind, DevKind::IdsIps | DevKind::Ngfw)
            && (!d.security.ips_enabled || !d.security.ips_inline_block)
        {
            findings.push(SecurityFinding {
                id: format!("ips-passive-{}", d.id),
                severity: Severity::Medium,
                dev_id: Some(d.id),
                dev_name: d.name.clone(),
                protocol: "IDS/IPS".into(),
                title: "Сенсор СОВ работает без активной блокировки (IPS inline выключен)".into(),
                recommendation: "Включите IPS и режим активной блокировки (inline block) для предотвращения атак в реальном времени.".into(),
                cli_hint: "ips enable; ips mode inline-block".into(),
                npa_ref: "ФСТЭК № 21 (СОВ) / 187-ФЗ",
                fix: Some(HardeningFix::EnableIpsInline(d.id)),
            });
        }

        // SNMP
        if d.snmp.enabled {
            let is_v3 = d.snmp.version == "3";
            add_proto(
                "L7",
                if is_v3 { "SNMPv3" } else { "SNMPv1/v2c" },
                is_v3,
                if is_v3 {
                    "Защищённый мониторинг (authPriv)"
                } else {
                    "Открытая передача community"
                },
            );
            let default_comm = d.snmp.community.eq_ignore_ascii_case("public")
                || d.snmp.community.eq_ignore_ascii_case("private")
                || d.snmp.communities.iter().any(|(c, _)| {
                    c.eq_ignore_ascii_case("public") || c.eq_ignore_ascii_case("private")
                });
            if !is_v3 || default_comm {
                findings.push(SecurityFinding {
                    id: format!("snmp-weak-{}", d.id),
                    severity: if default_comm {
                        Severity::Critical
                    } else {
                        Severity::High
                    },
                    dev_id: Some(d.id),
                    dev_name: d.name.clone(),
                    protocol: format!("SNMPv{}", d.snmp.version),
                    title: if default_comm {
                        "SNMP использует стандартную community (public/private) без шифрования".into()
                    } else {
                        "Используется устаревшая версия SNMPv1/v2c без шифрования".into()
                    },
                    recommendation: "Переведите SNMP на версию v3 (authPriv), смените стандартные community и ограничьте список хостов управления.".into(),
                    cli_hint: "snmp-server version 3; snmp-server community NTS_SEC_RO ro".into(),
                    npa_ref: "ФСТЭК № 21 (ИАФ, ЗИС)",
                    fix: Some(HardeningFix::SwitchSnmpToV3(d.id)),
                });
            }
        }

        // Wi-Fi
        if d.wireless.enabled && d.kind.is_ap() {
            let sec = d.wireless.security.to_ascii_lowercase();
            let encrypted = sec == "wpa2" || sec == "wpa3";
            add_proto(
                "L2",
                &format!("Wi-Fi ({})", sec.to_uppercase()),
                encrypted,
                "Беспроводной доступ",
            );
            if !encrypted || d.wireless.password.len() < 8 {
                findings.push(SecurityFinding {
                    id: format!("wifi-weak-{}", d.id),
                    severity: if !encrypted {
                        Severity::Critical
                    } else {
                        Severity::High
                    },
                    dev_id: Some(d.id),
                    dev_name: d.name.clone(),
                    protocol: "Wi-Fi 802.11".into(),
                    title: if !encrypted {
                        "Открытая беспроводная сеть (Open Wi-Fi) без шифрования".into()
                    } else {
                        "Слабый пароль Wi-Fi (< 8 символов)".into()
                    },
                    recommendation: "Включите WPA3 (или WPA2-AES) и задайте стойкий ключ не короче 12 символов.".into(),
                    cli_hint: "dot11 security wpa3; dot11 password <strong-key>".into(),
                    npa_ref: "ФСТЭК № 21 (ЗИС.14)",
                    fix: Some(HardeningFix::HardenWifiWpa3(d.id)),
                });
            }
        }

        // Серверные протоколы
        if d.server.http.enabled {
            add_proto("L7", "HTTP", false, "Незашифрованный веб-сервис");
        }
        if d.server.dns.enabled {
            add_proto("L7", "DNS (UDP 53)", false, "Разрешение имён");
        }
        if d.server.dhcp.enabled {
            add_proto("L7", "DHCP", false, "Динамическая выдача IP");
        }
        if d.server.email.enabled {
            add_proto("L7", "SMTP/Email", false, "Почтовый сервис");
        }
        if d.server.ftp.enabled {
            add_proto("L7", "FTP (plain)", false, "Открытая передача файлов");
        }
        if d.server.tftp.enabled {
            add_proto("L7", "TFTP (plain)", false, "Неаутентифицированная передача файлов");
        }
        if d.server.aaa.enabled {
            add_proto("L7", "AAA (RADIUS/TACACS+)", true, "Централизованная аутентификация");
        }
        if d.server.ftp.enabled || d.server.tftp.enabled {
            findings.push(SecurityFinding {
                id: format!("cleartext-srv-{}", d.id),
                severity: Severity::High,
                dev_id: Some(d.id),
                dev_name: d.name.clone(),
                protocol: "FTP / TFTP".into(),
                title: "Включены небезопасные открытые сервисы FTP/TFTP".into(),
                recommendation: "Отключите FTP и TFTP, перейдите на защищённые протоколы (SFTP/HTTPS/SCP).".into(),
                cli_hint: "no service ftp; no service tftp".into(),
                npa_ref: "ФСТЭК № 17 / № 21 (ЗИС)",
                fix: Some(HardeningFix::DisableCleartextServices(d.id)),
            });
        }

        // IoT и СКЗИ (защита вычисляется из подключённого СКЗИ / IPsec / Wi-Fi)
        if d.server.iot.enabled {
            let (eff_srv, _) = engine::effective_iot_server_crypto(topo, d.id);
            add_proto(
                "L7",
                eff_srv.protocol_label(),
                eff_srv.is_encrypted(),
                "IoT-платформа управления",
            );
            if !eff_srv.is_encrypted() {
                findings.push(SecurityFinding {
                    id: format!("iot-srv-plain-{}", d.id),
                    severity: Severity::Critical,
                    dev_id: Some(d.id),
                    dev_name: d.name.clone(),
                    protocol: "IoT (plain)".into(),
                    title: "IoT-сервер не защищён СКЗИ/шифрованием (открытый канал управления)".into(),
                    recommendation: "Подключите «СКЗИ ГОСТ-шлюз» из палитры «СЗИ (ИБ)» или настройте IPsec/Wi-Fi WPA3 на шлюзе перед IoT-сервером.".into(),
                    cli_hint: "Подключите CryptoGateway (ГОСТ Кузнечик/Магма) или настройте crypto map IPsec".into(),
                    npa_ref: "ФСБ № 378 / ГОСТ Р 34.12-2015",
                    fix: None,
                });
            }
        }
        if d.kind.is_iot() {
            let (eff_dev, _) = engine::effective_iot_crypto(topo, d.id);
            add_proto(
                "L7",
                eff_dev.protocol_label(),
                eff_dev.is_encrypted(),
                "Телеметрия и управление IoT",
            );
            if !eff_dev.is_encrypted() {
                findings.push(SecurityFinding {
                    id: format!("iot-dev-plain-{}", d.id),
                    severity: Severity::High,
                    dev_id: Some(d.id),
                    dev_name: d.name.clone(),
                    protocol: "IoT Device".into(),
                    title: "Канал IoT-устройства не защищён (СКЗИ / IPsec / WPA2-3 не подключены)".into(),
                    recommendation: "Подключите устройство через СКЗИ ГОСТ-шлюз («Магма»/«Кузнечик»), маршрутизатор с IPsec или защищённый Wi-Fi WPA3.".into(),
                    cli_hint: "Установите CryptoGateway (СЗИ) или настройте IPsec/WPA3 на пути к IoT-серверу".into(),
                    npa_ref: "ФСБ № 378 / 187-ФЗ",
                    fix: None,
                });
            }
        }
    }

    // Общесетевые рекомендации (наличие СЗИ)
    if topo.devices.len() >= 3 && !has_siem {
        findings.push(SecurityFinding {
            id: "topo-no-siem".into(),
            severity: Severity::Medium,
            dev_id: None,
            dev_name: "Вся топология".into(),
            protocol: "Syslog / SIEM".into(),
            title: "В топологии отсутствует SIEM-сервер для сбора и корреляции событий ИБ".into(),
            recommendation: "Добавьте устройство «SIEM Сервер» из категории «СЗИ (ИБ)» для централизованной регистрации инцидентов.".into(),
            cli_hint: "logging host <siem-ip>; snmp-server enable traps".into(),
            npa_ref: "ФСТЭК № 21 (РСБ) / № 239",
            fix: None,
        });
    }
    if topo.devices.len() >= 3 && !has_ngfw_or_ips {
        findings.push(SecurityFinding {
            id: "topo-no-ngfw".into(),
            severity: Severity::Medium,
            dev_id: None,
            dev_name: "Вся топология".into(),
            protocol: "NGFW / IDS-IPS".into(),
            title: "В сети отсутствуют выделенные СЗИ (NGFW или сенсор IDS/IPS)".into(),
            recommendation: "Разместите межсетевой экран NGFW на границе сети или сенсор IDS/IPS в критичном сегменте.".into(),
            cli_hint: "Добавьте NGFW / IDS-IPS из палитры «СЗИ (ИБ)»".into(),
            npa_ref: "152-ФЗ / 187-ФЗ / ФСТЭК № 21",
            fix: None,
        });
    }

    findings.sort_by_key(|f| f.severity);

    let mut critical_count = 0;
    let mut high_count = 0;
    let mut medium_count = 0;
    let mut low_count = 0;
    let mut total_penalty: u16 = 0;
    for f in &findings {
        match f.severity {
            Severity::Critical => critical_count += 1,
            Severity::High => high_count += 1,
            Severity::Medium => medium_count += 1,
            Severity::Low => low_count += 1,
        }
        total_penalty = total_penalty.saturating_add(f.severity.penalty() as u16);
    }
    let score = 100u8.saturating_sub(total_penalty.min(100) as u8);

    let protocols = proto_map
        .into_iter()
        .map(|((layer, name), (devices_count, encrypted, status_note))| ProtocolInventory {
            layer,
            name,
            devices_count,
            encrypted,
            status_note,
        })
        .collect();

    SecurityPostureReport {
        score,
        protocols,
        findings,
        szi_count,
        critical_count,
        high_count,
        medium_count,
        low_count,
    }
}

/// Автоматически применяет выбранную рекомендацию Hardening Advisor к топологии.
pub fn apply_hardening_fix(topo: &mut Topology, fix: &HardeningFix) -> String {
    match *fix {
        HardeningFix::SwitchSnmpToV3(id) => {
            if let Some(d) = topo.device_mut(id) {
                d.snmp.version = "3".to_string();
                if d.snmp.community.eq_ignore_ascii_case("public")
                    || d.snmp.community.eq_ignore_ascii_case("private")
                {
                    d.snmp.community = "NTS_V3_AUTHPRIV".to_string();
                }
                d.snmp.communities.retain(|(c, _)| {
                    !c.eq_ignore_ascii_case("public") && !c.eq_ignore_ascii_case("private")
                });
                return format!("{}: переведён на SNMPv3 (authPriv), удалены default community", d.name);
            }
        }
        HardeningFix::DisableCleartextServices(id) => {
            if let Some(d) = topo.device_mut(id) {
                d.server.ftp.enabled = false;
                d.server.tftp.enabled = false;
                return format!("{}: отключены открытые сервисы FTP и TFTP", d.name);
            }
        }
        HardeningFix::HardenWifiWpa3(id) => {
            if let Some(d) = topo.device_mut(id) {
                d.wireless.security = "wpa3".to_string();
                if d.wireless.password.len() < 12 {
                    d.wireless.password = "NTS-Strong-WPA3!2026".to_string();
                }
                return format!("{}: включено шифрование WPA3 со стойким ключом", d.name);
            }
        }
        HardeningFix::EnableSwitchL2Defense(id) => {
            if let Some(d) = topo.device_mut(id) {
                d.security.dhcp_snooping = true;
                d.security.dai_enabled = true;
                d.security.port_security = true;
                return format!("{}: включены DHCP Snooping, DAI и Port Security", d.name);
            }
        }
        HardeningFix::ShutdownUnusedSwitchPorts(id) => {
            let unused: Vec<usize> = topo
                .device(id)
                .map(|d| {
                    d.ports
                        .iter()
                        .enumerate()
                        .filter(|(pi, p)| {
                            p.enabled
                                && topo.link_at_port(id, *pi).is_none()
                                && matches!(p.mode, PortMode::Access(1))
                        })
                        .map(|(pi, _)| pi)
                        .collect()
                })
                .unwrap_or_default();
            if let Some(d) = topo.device_mut(id) {
                for pi in &unused {
                    d.ports[*pi].enabled = false;
                }
                return format!("{}: отключены неиспользуемые порты ({} шт.)", d.name, unused.len());
            }
        }
        HardeningFix::EnableRouterUrpfAndAcl(id) => {
            if let Some(d) = topo.device_mut(id) {
                d.security.urpf_enabled = true;
                if d.acl("EDGE_HARDEN").is_none() {
                    let mut acl = Acl::new("EDGE_HARDEN", AclKind::Extended);
                    acl.rules.push(AclRule {
                        action: AclAction::Permit,
                        proto: "ip".to_string(),
                        src: None,
                        dst: None,
                        dst_port: None,
                    });
                    d.acls.push(acl);
                }
                if let Some(p) = d.ports.iter_mut().find(|p| p.enabled && p.acl_in.is_none()) {
                    p.acl_in = Some("EDGE_HARDEN".to_string());
                }
                return format!("{}: включены uRPF и базовый ACL EDGE_HARDEN", d.name);
            }
        }
        HardeningFix::EnableIotGostCrypto(id) => {
            let is_iot_srv = topo
                .device(id)
                .map(|d| d.server.iot.enabled)
                .unwrap_or(false);
            let mode = if is_iot_srv {
                IotCryptoMode::GostKuznechik
            } else {
                IotCryptoMode::GostMagma
            };
            if is_iot_srv {
                // Синхронизируем сервер и все зарегистрированные на нём IoT-устройства
                if let Some(s) = topo.device_mut(id) {
                    s.server.iot.crypto_mode = mode;
                }
                let devs: Vec<DevId> = topo
                    .devices
                    .values()
                    .filter(|d| d.iot.server == Some(id))
                    .map(|d| d.id)
                    .collect();
                for did in devs {
                    if let Some(iot) = topo.device_mut(did) {
                        iot.iot.crypto_mode = mode;
                    }
                }
                let name = topo.device(id).map(|d| d.name.clone()).unwrap_or_default();
                return format!("{name}: включено СКЗИ {} на сервере и привязанных IoT-устройствах", mode.title_ru());
            } else if let Some(d) = topo.device_mut(id) {
                let srv_mode = d
                    .iot
                    .server
                    .and_then(|sid| topo.device(sid))
                    .map(|s| s.server.iot.crypto_mode)
                    .filter(|m| m.is_encrypted())
                    .unwrap_or(mode);
                let d_mut = topo.device_mut(id).unwrap();
                d_mut.iot.crypto_mode = srv_mode;
                return format!("{}: включено СКЗИ {}", d_mut.name, srv_mode.title_ru());
            }
        }
        HardeningFix::EnableIpsInline(id) => {
            if let Some(d) = topo.device_mut(id) {
                d.security.ips_enabled = true;
                d.security.ips_inline_block = true;
                return format!("{}: включён активный режим IPS (inline block)", d.name);
            }
        }
    }
    "Устройство не найдено".to_string()
}

// ===========================================================================
// 3. ИМИТАЦИЯ АТАК (ATTACK SIMULATOR) И ВЕРИФИКАЦИЯ СЗИ
// ===========================================================================

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AttackKind {
    ArpSpoofing,
    MacFlooding,
    RogueDhcp,
    PortScanSynFlood,
    IpSpoofing,
    TrafficSniffing,
    RogueApDeauth,
}

impl AttackKind {
    pub const ALL: [AttackKind; 7] = [
        AttackKind::ArpSpoofing,
        AttackKind::MacFlooding,
        AttackKind::RogueDhcp,
        AttackKind::PortScanSynFlood,
        AttackKind::IpSpoofing,
        AttackKind::TrafficSniffing,
        AttackKind::RogueApDeauth,
    ];

    pub fn title_ru(self) -> &'static str {
        match self {
            AttackKind::ArpSpoofing => "L2: ARP Spoofing / MITM",
            AttackKind::MacFlooding => "L2: MAC Flooding (переполнение CAM)",
            AttackKind::RogueDhcp => "L2: Rogue DHCP Server",
            AttackKind::PortScanSynFlood => "L3/L4: Port Scan / SYN Flood",
            AttackKind::IpSpoofing => "L3: IP Spoofing (подмена адреса)",
            AttackKind::TrafficSniffing => "L7: Перехват открытого трафика (Sniffing)",
            AttackKind::RogueApDeauth => "Wi-Fi: Rogue AP / Deauth-атака",
        }
    }

    pub fn proto_tag(self) -> &'static str {
        match self {
            AttackKind::ArpSpoofing => "ARP",
            AttackKind::MacFlooding => "Ethernet",
            AttackKind::RogueDhcp => "DHCP",
            AttackKind::PortScanSynFlood => "TCP",
            AttackKind::IpSpoofing => "IPv4",
            AttackKind::TrafficSniffing => "L7-Sniff",
            AttackKind::RogueApDeauth => "802.11",
        }
    }
}

#[derive(Clone, Debug)]
pub struct AttackResult {
    pub kind: AttackKind,
    pub attacker: DevId,
    pub target: DevId,
    /// true = атака успешно ЗАБЛОКИРОВАНА СЗИ/контрмерами; false = атака ПРОШЛА (успешный взлом/перехват).
    pub blocked: bool,
    pub blocker: String,
    pub path: Vec<DevId>,
    pub summary: String,
    pub countermeasure_hint: String,
}

/// Кратчайший физический/беспроводной путь между двумя устройствами в графе топологии (для L2/визуализации).
fn graph_path(topo: &Topology, start: DevId, goal: DevId) -> Vec<DevId> {
    if start == goal {
        return vec![start];
    }
    let mut adj: BTreeMap<DevId, Vec<DevId>> = BTreeMap::new();
    for l in &topo.links {
        let a_up = topo
            .device(l.a.dev)
            .and_then(|d| d.ports.get(l.a.port))
            .map(|p| p.enabled)
            .unwrap_or(false);
        let b_up = topo
            .device(l.b.dev)
            .and_then(|d| d.ports.get(l.b.port))
            .map(|p| p.enabled)
            .unwrap_or(false);
        if a_up && b_up {
            adj.entry(l.a.dev).or_default().push(l.b.dev);
            adj.entry(l.b.dev).or_default().push(l.a.dev);
        }
    }
    // Добавляем активные беспроводные ассоциации
    for d in topo.devices.values() {
        if let Some(peer) = engine::wireless_peer(topo, d.id) {
            adj.entry(d.id).or_default().push(peer.ap);
            adj.entry(peer.ap).or_default().push(d.id);
        }
    }
    let mut q = VecDeque::new();
    let mut parent: BTreeMap<DevId, DevId> = BTreeMap::new();
    q.push_back(start);
    parent.insert(start, start);
    while let Some(u) = q.pop_front() {
        if u == goal {
            break;
        }
        if let Some(nbs) = adj.get(&u) {
            for &v in nbs {
                if !parent.contains_key(&v) {
                    parent.insert(v, u);
                    q.push_back(v);
                }
            }
        }
    }
    if !parent.contains_key(&goal) {
        return Vec::new();
    }
    let mut path = Vec::new();
    let mut cur = goal;
    while cur != start {
        path.push(cur);
        cur = parent[&cur];
    }
    path.push(start);
    path.reverse();
    path
}

/// Записывает сетевой поток в NetFlow-лог и обновляет счётчики устройств.
pub fn record_flow(
    topo: &mut Topology,
    src: DevId,
    dst: DevId,
    proto: &str,
    port: Option<u16>,
    action: &str,
    path: &[DevId],
    bytes: u64,
) {
    let (src_name, src_ip) = topo
        .device(src)
        .map(|d| {
            let ip = d
                .l3_ifaces()
                .first()
                .map(|(_, n)| n.addr.to_string())
                .unwrap_or_else(|| "—".into());
            (d.name.clone(), ip)
        })
        .unwrap_or_else(|| ("?".into(), "—".into()));
    let (dst_name, dst_ip) = topo
        .device(dst)
        .map(|d| {
            let ip = d
                .l3_ifaces()
                .first()
                .map(|(_, n)| n.addr.to_string())
                .unwrap_or_else(|| "—".into());
            (d.name.clone(), ip)
        })
        .unwrap_or_else(|| ("?".into(), "—".into()));

    for (idx, &did) in path.iter().enumerate() {
        if let Some(d) = topo.device_mut(did) {
            if idx == 0 {
                d.security.tx_packets = d.security.tx_packets.saturating_add(1);
            } else {
                d.security.rx_packets = d.security.rx_packets.saturating_add(1);
                if idx + 1 < path.len() {
                    d.security.tx_packets = d.security.tx_packets.saturating_add(1);
                }
            }
            if action == "Deny" || action == "AttackBlocked" {
                d.security.acl_drops = d.security.acl_drops.saturating_add(1);
            } else if action == "Encrypt" {
                d.security.ipsec_encrypted_bytes =
                    d.security.ipsec_encrypted_bytes.saturating_add(bytes);
            } else if action == "NAT" {
                d.security.nat_translations = d.security.nat_translations.saturating_add(1);
            }
        }
    }

    let id = topo.flow_log.last().map(|f| f.id + 1).unwrap_or(1);
    topo.flow_log.push(FlowRecord {
        id,
        src_name,
        src_ip,
        dst_name,
        dst_ip,
        proto: proto.to_string(),
        port,
        action: action.to_string(),
        hops: path.len(),
        bytes,
    });
    if topo.flow_log.len() > 250 {
        topo.flow_log.remove(0);
    }
}

/// Запускает симуляцию атаки от `attacker` на `target`, проверяет СЗИ и записывает инцидент в SIEM.
pub fn simulate_attack(
    topo: &mut Topology,
    attacker: DevId,
    target: DevId,
    kind: AttackKind,
) -> AttackResult {
    let atk_name = topo
        .device(attacker)
        .map(|d| d.name.clone())
        .unwrap_or_else(|| format!("#{attacker}"));
    let tgt_name = topo
        .device(target)
        .map(|d| d.name.clone())
        .unwrap_or_else(|| format!("#{target}"));

    let target_ip = topo
        .device(target)
        .and_then(|d| d.l3_ifaces().first().map(|(_, n)| n.addr));

    // Определяем путь: для L3/L4 пробуем L3-симуляцию, иначе граф L2
    let mut path = graph_path(topo, attacker, target);
    if path.is_empty() {
        return AttackResult {
            kind,
            attacker,
            target,
            blocked: true,
            blocker: "Физическая изоляция".into(),
            path: vec![attacker],
            summary: format!("Атака {} невозможна: нет связности между {atk_name} и {tgt_name}", kind.title_ru()),
            countermeasure_hint: "Узлы изолированы физически или порты выключены.".into(),
        };
    }

    // Проверка наличия активного IPS на пути (или подключённого к коммутатору на пути)
    let find_inline_ips = |p: &[DevId]| -> Option<String> {
        for &did in p {
            if let Some(d) = topo.device(did) {
                if matches!(d.kind, DevKind::Ngfw | DevKind::IdsIps)
                    && d.security.ips_enabled
                    && d.security.ips_inline_block
                {
                    return Some(format!("{} (IPS inline)", d.name));
                }
            }
        }
        None
    };

    let (blocked, blocker, summary, hint) = match kind {
        AttackKind::ArpSpoofing => {
            if let Some(l2_p) = engine::l2_same_domain_path(topo, attacker, target) {
                path = l2_p;
                if let Some(sw) = path.iter().find_map(|&did| {
                    let d = topo.device(did)?;
                    (d.kind.is_switch() && d.security.dai_enabled).then(|| d.name.clone())
                }) {
                    (
                        true,
                        format!("{sw} (DAI)"),
                        format!("ЗАБЛОКИРОВАНО: {sw} отклонил поддельный ARP-ответ (Dynamic ARP Inspection)."),
                        "DAI активен — L2 MITM предотвращён.".into(),
                    )
                } else if let Some(ips) = find_inline_ips(&path) {
                    (
                        true,
                        ips.clone(),
                        format!("ЗАБЛОКИРОВАНО: {ips} пресёк аномалию ARP Spoofing."),
                        "IPS inline активен.".into(),
                    )
                } else {
                    (
                        false,
                        "Нет защиты".into(),
                        format!("УСПЕШНАЯ АТАКА: {atk_name} отравил ARP-кэш {tgt_name} и перехватил L2-трафик (MITM)!"),
                        "Включите Dynamic ARP Inspection (DAI) на коммутаторе или добавьте сенсор IDS/IPS.".into(),
                    )
                }
            } else {
                path = vec![attacker];
                (
                    true,
                    "Сегментация L2 / VLAN / Маршрутизатор".into(),
                    format!("ЗАБЛОКИРОВАНО: ARP Spoofing невозможен — {atk_name} и {tgt_name} в разных L2-доменах/VLAN или разделены маршрутизатором."),
                    "L2-изоляция VLAN/L3 предотвращает ARP Spoofing.".into(),
                )
            }
        }
        AttackKind::MacFlooding => {
            if let Some(l2_p) = engine::l2_same_domain_path(topo, attacker, target) {
                path = l2_p;
                if let Some(sw) = path.iter().find_map(|&did| {
                    let d = topo.device(did)?;
                    (d.kind.is_switch() && d.security.port_security).then(|| d.name.clone())
                }) {
                    (
                        true,
                        format!("{sw} (Port Security)"),
                        format!("ЗАБЛОКИРОВАНО: {sw} ограничил число MAC-адресов на порту (Port Security)."),
                        "Port Security активен.".into(),
                    )
                } else {
                    (
                        false,
                        "Нет защиты".into(),
                        format!("УСПЕШНАЯ АТАКА: {atk_name} переполнил таблицу MAC-адресов коммутатора (переход в режим хаба)!"),
                        "Включите Port Security на коммутаторе (вкладка «Мониторинг ИБ» → «Применить»).".into(),
                    )
                }
            } else {
                path = vec![attacker];
                (
                    true,
                    "Сегментация L2 / VLAN / Маршрутизатор".into(),
                    format!("ЗАБЛОКИРОВАНО: MAC Flooding не распространяется за пределы L2-домена/VLAN от {atk_name} к {tgt_name}."),
                    "Граница L2/VLAN изолирует CAM-атаки.".into(),
                )
            }
        }
        AttackKind::RogueDhcp => {
            if let Some(l2_p) = engine::l2_same_domain_path(topo, attacker, target) {
                path = l2_p;
                if let Some(sw) = path.iter().find_map(|&did| {
                    let d = topo.device(did)?;
                    (d.kind.is_switch() && d.security.dhcp_snooping).then(|| d.name.clone())
                }) {
                    (
                        true,
                        format!("{sw} (DHCP Snooping)"),
                        format!("ЗАБЛОКИРОВАНО: {sw} отбросил DHCP Offer с недоверенного порта (DHCP Snooping)."),
                        "DHCP Snooping активен.".into(),
                    )
                } else {
                    (
                        false,
                        "Нет защиты".into(),
                        format!("УСПЕШНАЯ АТАКА: {atk_name} выдал {tgt_name} поддельный шлюз по умолчанию (Rogue DHCP)!"),
                        "Включите DHCP Snooping на коммутаторах доступа.".into(),
                    )
                }
            } else {
                path = vec![attacker];
                (
                    true,
                    "Сегментация L2 / VLAN / Маршрутизатор".into(),
                    format!("ЗАБЛОКИРОВАНО: Rogue DHCP (broadcast) не проходит через маршрутизатор/другой VLAN к {tgt_name}."),
                    "L2-изоляция VLAN блокирует широковещательные DHCP-подмены.".into(),
                )
            }
        }
        AttackKind::PortScanSynFlood => {
            let l3_res = target_ip.map(|ip| {
                engine::simulate_transport(topo, attacker, ip, None, "tcp", Some(80))
            });
            if let Some(ref r) = l3_res {
                if !r.path.is_empty() {
                    path = r.path.clone();
                }
            }
            if let Some(ips) = find_inline_ips(&path) {
                (
                    true,
                    ips.clone(),
                    format!("ЗАБЛОКИРОВАНО: {ips} заблокировал Port Scan / SYN Flood по сигнатуре."),
                    "NGFW/IPS inline успешно отразил атаку.".into(),
                )
            } else if let Some(ref r) = l3_res {
                if !r.success {
                    (
                        true,
                        "ACL / Маршрутизация".into(),
                        format!("ЗАБЛОКИРОВАНО: пакеты SYN не дошли до {tgt_name} ({}).", r.message),
                        "Фильтрация ACL или сегментация сработала.".into(),
                    )
                } else {
                    (
                        false,
                        "Нет защиты".into(),
                        format!("УСПЕШНАЯ АТАКА: {atk_name} просканировал порты {tgt_name} и инициировал SYN Flood!"),
                        "Установите NGFW / IDS-IPS в режиме inline-block или настройте ограничивающий ACL.".into(),
                    )
                }
            } else {
                (
                    false,
                    "Нет защиты".into(),
                    format!("УСПЕШНАЯ АТАКА: {atk_name} провёл сканирование узла {tgt_name} без противодействия СЗИ."),
                    "Настройте ACL и NGFW/IPS.".into(),
                )
            }
        }
        AttackKind::IpSpoofing => {
            let l3_res = target_ip.map(|ip| {
                engine::simulate_transport(topo, attacker, ip, None, "icmp", None)
            });
            if let Some(ref r) = l3_res {
                if !r.path.is_empty() {
                    path = r.path.clone();
                }
            }
            if let Some(rtr) = path.iter().find_map(|&did| {
                let d = topo.device(did)?;
                (d.kind.supports_routing() && d.security.urpf_enabled).then(|| d.name.clone())
            }) {
                (
                    true,
                    format!("{rtr} (uRPF)"),
                    format!("ЗАБЛОКИРОВАНО: {rtr} отбросил пакет с подменённым Src IP (Unicast RPF)."),
                    "uRPF активен на границе.".into(),
                )
            } else if let Some(ips) = find_inline_ips(&path) {
                (
                    true,
                    ips.clone(),
                    format!("ЗАБЛОКИРОВАНО: {ips} выявил и отбросил спуфинг-пакет."),
                    "IPS активен.".into(),
                )
            } else if l3_res.as_ref().map(|r| !r.success).unwrap_or(false) {
                let msg = l3_res.map(|r| r.message).unwrap_or_default();
                (
                    true,
                    "ACL / Маршрутизация".into(),
                    format!("ЗАБЛОКИРОВАНО: спуфинг-пакет не дошёл до {tgt_name} ({msg})."),
                    "Маршрутизация/ACL остановили пакет.".into(),
                )
            } else {
                (
                    false,
                    "Нет защиты".into(),
                    format!("УСПЕШНАЯ АТАКА: {atk_name} отправил пакет с подменённым IP-адресом в сторону {tgt_name}!"),
                    "Включите Unicast RPF (uRPF) на маршрутизаторах или установите NGFW.".into(),
                )
            }
        }
        AttackKind::TrafficSniffing => {
            let same_l2 = engine::l2_same_domain_path(topo, attacker, target);
            let l3_res = target_ip.map(|ip| engine::simulate_ping(topo, attacker, ip, None));
            let ipsec_enc = l3_res.as_ref().map(|r| r.encrypted).unwrap_or(false);
            let has_crypto_gw = path.iter().any(|&did| {
                topo.device(did)
                    .map(|d| d.kind == DevKind::CryptoGateway)
                    .unwrap_or(false)
            });
            let tgt_dev = topo.device(target);
            let (iot_eff_mode, iot_eff_src) = tgt_dev
                .map(|d| {
                    if d.kind.is_iot() {
                        engine::effective_iot_crypto(topo, target)
                    } else if d.server.iot.enabled {
                        engine::effective_iot_server_crypto(topo, target)
                    } else {
                        (IotCryptoMode::None, String::new())
                    }
                })
                .unwrap_or((IotCryptoMode::None, String::new()));
            let iot_enc = iot_eff_mode.is_encrypted();
            let snmp_v3 = tgt_dev
                .map(|d| d.snmp.enabled && d.snmp.version == "3")
                .unwrap_or(false);
            let atk_on_path = same_l2.is_some()
                || topo
                    .device(attacker)
                    .map(|d| d.kind.supports_routing() || d.kind.is_switch())
                    .unwrap_or(false);

            if !atk_on_path {
                (
                    true,
                    "Сегментация сети (L2/L3)".into(),
                    format!("ЗАБЛОКИРОВАНО: {atk_name} не находится в L2-домене {tgt_name} и не стоит на транзитном пути трафика."),
                    "Сегментация сети исключает пассивный перехват из другого VLAN/подсети.".into(),
                )
            } else if ipsec_enc || has_crypto_gw {
                (
                    true,
                    "IPsec / СКЗИ ГОСТ".into(),
                    format!("ЗАБЛОКИРОВАНО (ШИФРОВАНИЕ): трафик к {tgt_name} защищён IPsec/СКЗИ ГОСТ — перехват дал только шифртекст."),
                    "Криптозащита канала (ФСБ № 378 / ГОСТ) работает корректно.".into(),
                )
            } else if iot_enc {
                (
                    true,
                    format!("IoT {}", iot_eff_mode.title_ru()),
                    format!("ЗАБЛОКИРОВАНО (СКЗИ IoT): трафик {tgt_name} защищён ({iot_eff_src}), перехват команд невозможен."),
                    "СКЗИ / защита канала IoT успешно работает.".into(),
                )
            } else if snmp_v3
                && !tgt_dev
                    .map(|d| d.server.http.enabled || d.server.ftp.enabled)
                    .unwrap_or(false)
            {
                (
                    true,
                    "SNMPv3 authPriv".into(),
                    format!("ЗАБЛОКИРОВАНО: трафик управления {tgt_name} защищён SNMPv3."),
                    "Используются защищённые протоколы.".into(),
                )
            } else {
                (
                    false,
                    "Нет шифрования".into(),
                    format!("УСПЕШНЫЙ ПЕРЕХВАТ: {atk_name} перехватил открытый трафик {tgt_name} (HTTP/SNMPv2c/FTP/IoT plain)!"),
                    "Включите IPsec/СКЗИ ГОСТ-шлюз, SNMPv3 или СКЗИ ГОСТ «Кузнечик»/«Магма» для IoT.".into(),
                )
            }
        }
        AttackKind::RogueApDeauth => {
            let tgt_dev = topo.device(target);
            let has_wifi = tgt_dev
                .map(|d| engine::wlan_port_index(d).is_some() && d.wireless.enabled)
                .unwrap_or(false);
            if !has_wifi {
                (
                    true,
                    "Нет Wi-Fi интерфейса".into(),
                    format!("НЕ ПРИМЕНИМО: у цели {tgt_name} нет активного беспроводного интерфейса 802.11."),
                    "Атака Rogue AP / Deauth применима только к узлам с Wi-Fi.".into(),
                )
            } else {
                let sec = tgt_dev
                    .map(|d| d.wireless.security.to_ascii_lowercase())
                    .unwrap_or_default();
                if sec == "wpa3" {
                    (
                        true,
                        format!("{tgt_name} (WPA3 PMF)"),
                        format!("ЗАБЛОКИРОВАНО: {tgt_name} использует WPA3 (Protected Management Frames) — Deauth/Rogue AP отклонён."),
                        "WPA3 с PMF защищает от деаутентификации.".into(),
                    )
                } else if let Some(ips) = find_inline_ips(&path) {
                    (
                        true,
                        ips.clone(),
                        format!("ЗАБЛОКИРОВАНО: {ips} обнаружил и подавил Rogue AP."),
                        "WIDS/IPS активен.".into(),
                    )
                } else {
                    (
                        false,
                        "Нет защиты Wi-Fi".into(),
                        format!("УСПЕШНАЯ АТАКА: {atk_name} выполнил Deauth/Rogue AP на {tgt_name} (режим: {})!", if sec.is_empty() { "нет WPA3" } else { &sec }),
                        "Переведите точку доступа на WPA3 со стойким ключом или установите IDS/IPS.".into(),
                    )
                }
            }
        }
    };

    // Проверяем наличие и достижимость SIEM-сервера в топологии
    let siem_target = topo
        .devices
        .values()
        .find(|d| d.kind == DevKind::SiemServer)
        .map(|s| (s.id, s.name.clone(), s.l3_ifaces().first().map(|(_, n)| n.addr)));
    let siem_note = match siem_target {
        Some((sid, sname, Some(sip))) => {
            let reachable = engine::simulate_ping(topo, target, sip, None).success
                || !graph_path(topo, target, sid).is_empty();
            if reachable {
                format!(" [SIEM: {sname}]")
            } else {
                format!(" [SIEM {sname} недоступен — локальный журнал СЗИ]")
            }
        }
        Some((_, sname, None)) => format!(" [SIEM {sname} без IP — локальный журнал СЗИ]"),
        None => " [Нет SIEM-сервера — локальный буфер]".to_string(),
    };

    // Регистрируем инцидент в SIEM и в NetFlow
    topo.security_tick = topo.security_tick.saturating_add(1);
    let tick = topo.security_tick;
    let siem_id = topo.siem_events.last().map(|e| e.id + 1).unwrap_or(1);
    topo.siem_events.push(SiemEvent {
        id: siem_id,
        tick,
        severity: if blocked { "Info".into() } else { "Critical".into() },
        source_dev: atk_name.clone(),
        target_dev: tgt_name.clone(),
        category: kind.title_ru().to_string(),
        blocked,
        blocker: blocker.clone(),
        details: format!("{summary}{siem_note}"),
    });
    if topo.siem_events.len() > 250 {
        topo.siem_events.remove(0);
    }

    record_flow(
        topo,
        attacker,
        target,
        kind.proto_tag(),
        if kind == AttackKind::PortScanSynFlood { Some(80) } else { None },
        if blocked { "AttackBlocked" } else { "AttackSuccess" },
        &path,
        128,
    );

    AttackResult {
        kind,
        attacker,
        target,
        blocked,
        blocker,
        path,
        summary,
        countermeasure_hint: hint,
    }
}

// ===========================================================================
// 4. АНАЛИТИКА ОБОРУДОВАНИЯ И ТРАФИКА
// ===========================================================================

#[derive(Clone, Debug)]
pub struct DeviceTrafficRow {
    pub dev_id: DevId,
    pub name: String,
    pub model: String,
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub acl_drops: u64,
    pub nat_translations: u64,
    pub ipsec_encrypted_bytes: u64,
    pub stp_blocked_ports: usize,
}

/// Собирает аналитическую таблицу по устройствам (включая реальные STP-заблокированные порты).
pub fn device_traffic_summary(topo: &Topology) -> Vec<DeviceTrafficRow> {
    let blocked_links = engine::stp_blocked_links(topo);
    topo.devices
        .values()
        .map(|d| {
            let stp_blk = d
                .ports
                .iter()
                .enumerate()
                .filter(|(pi, _)| {
                    topo.link_at_port(d.id, *pi)
                        .map(|l| blocked_links.contains(&l.id))
                        .unwrap_or(false)
                })
                .count();
            DeviceTrafficRow {
                dev_id: d.id,
                name: d.name.clone(),
                model: d.kind.model().to_string(),
                rx_packets: d.security.rx_packets,
                tx_packets: d.security.tx_packets,
                acl_drops: d.security.acl_drops,
                nat_translations: d.security.nat_translations,
                ipsec_encrypted_bytes: d.security.ipsec_encrypted_bytes,
                stp_blocked_ports: stp_blk,
            }
        })
        .collect()
}

// ===========================================================================
// ТЕСТЫ МОДУЛЯ БЕЗОПАСНОСТИ
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{CableType, Endpoint, Ipv4Net};
    use std::net::Ipv4Addr;

    #[test]
    fn security_posture_hardening_and_attacks_before_after() {
        let mut t = Topology::empty();
        let atk = t.add_device(DevKind::Pc, (0.0, 0.0));
        let sw = t.add_device(DevKind::Mes2408, (180.0, 0.0));
        let srv = t.add_device(DevKind::Server, (360.0, 0.0));
        let cam = t.add_device(DevKind::IotCamera, (360.0, 140.0));
        t.connect(Endpoint { dev: atk, port: 0 }, Endpoint { dev: sw, port: 0 }, CableType::Straight).unwrap();
        t.connect(Endpoint { dev: sw, port: 1 }, Endpoint { dev: srv, port: 0 }, CableType::Straight).unwrap();
        t.connect(Endpoint { dev: sw, port: 2 }, Endpoint { dev: cam, port: 0 }, CableType::Straight).unwrap();

        {
            let d = t.device_mut(atk).unwrap();
            d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 10, 50), 24));
        }
        {
            let d = t.device_mut(srv).unwrap();
            d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 10, 10), 24));
            d.snmp.enabled = true;
            d.snmp.version = "2c".into();
            d.snmp.community = "public".into();
            d.server.ftp.enabled = true;
            d.server.dns.enabled = true;
            d.server.dns.records.push((d.name.clone(), Ipv4Addr::new(192, 168, 10, 10)));
            d.server.iot.enabled = true;
            d.server.iot.remote_api = true;
        }
        {
            let d = t.device_mut(cam).unwrap();
            d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 10, 20), 24));
            d.dns = Some(Ipv4Addr::new(192, 168, 10, 10));
        }
        engine::iot_register(&mut t, cam, srv).unwrap();

        // 1. Аудит ИБ ДО исправлений должен найти критические и высокие уязвимости
        let report_before = security_audit(&t);
        assert!(report_before.critical_count >= 2, "Ожидаются Critical (SNMP public, IoT plain)");
        assert!(report_before.score < 70, "Оценка до харденинга должна быть снижена: {}", report_before.score);

        // 2. Атаки ДО контрмер проходят успешно
        let arp_before = simulate_attack(&mut t, atk, srv, AttackKind::ArpSpoofing);
        assert!(!arp_before.blocked, "ARP Spoofing должен проходить без DAI");
        let sniff_before = simulate_attack(&mut t, atk, cam, AttackKind::TrafficSniffing);
        assert!(!sniff_before.blocked, "Sniffing IoT должен проходить без СКЗИ");
        assert!(t.siem_events.len() >= 2, "SIEM должен фиксировать инциденты");

        // 3. Применяем все автоматические рекомендации Hardening Advisor
        for f in &report_before.findings {
            if let Some(fix) = &f.fix {
                let _ = apply_hardening_fix(&mut t, fix);
            }
        }
        let report_after = security_audit(&t);
        assert!(
            report_after.score > report_before.score,
            "После харденинга оценка ИБ должна вырасти ({} -> {})",
            report_before.score,
            report_after.score
        );

        // 4. Атаки ПОСЛЕ контрмер блокируются
        let arp_after = simulate_attack(&mut t, atk, srv, AttackKind::ArpSpoofing);
        assert!(arp_after.blocked, "ARP Spoofing должен блокироваться DAI");

        // 5. Подключаем реальный СКЗИ ГОСТ-шлюз (CryptoGateway) к IoT-камере — защита
        //    должна определиться АВТОМАТИЧЕСКИ из подключённого СКЗИ, а не ручным выбором!
        let ngfw = t.add_device(DevKind::Ngfw, (500.0, 0.0));
        let cgw = t.add_device(DevKind::CryptoGateway, (650.0, 0.0));
        // До подключения СКЗИ защита = None
        assert_eq!(engine::effective_iot_crypto(&t, cam).0, IotCryptoMode::None);
        // Подключаем CryptoGateway ко второму свободному порту (или через доп. линк к sw/cam)
        t.device_mut(cam).unwrap().ports.push(crate::model::Port {
            name: "eth1".into(),
            mac: crate::model::make_mac(cam, 1),
            media: crate::model::PortMedia::Copper,
            enabled: true,
            desc: "СКЗИ uplink".into(),
            mode: PortMode::Routed,
            ip: None,
            acl_in: None,
            acl_out: None,
            ospf_area: None,
            crypto_map: None,
        });
        t.connect(Endpoint { dev: cam, port: 1 }, Endpoint { dev: cgw, port: 0 }, CableType::Straight).unwrap();
        let (eff_cam, eff_src) = engine::effective_iot_crypto(&t, cam);
        assert_eq!(eff_cam, IotCryptoMode::GostKuznechik, "Защита IoT должна вычисляться из подключённого СКЗИ: {eff_src}");

        let sniff_after = simulate_attack(&mut t, atk, cam, AttackKind::TrafficSniffing);
        assert!(sniff_after.blocked, "Sniffing IoT должен блокироваться подключённым СКЗИ ГОСТ");

        // 6. Мониторинг IoT с ПК/сервера: в состоянии off устройство не откликается,
        //    а после включения (on) — отвечает и фиксирует актора и авто-СКЗИ в журнале аудита.
        let read_off = engine::iot_read_by(&mut t, cam, Some(atk));
        assert!(read_off.is_err(), "Выключенное IoT-устройство (off) не должно откликаться на мониторинг");
        engine::iot_toggle_by(&mut t, cam, Some(atk)).expect("Включение IoT должно работать");
        let read_res = engine::iot_read_by(&mut t, cam, Some(atk));
        assert!(read_res.is_ok(), "Опрос включённого IoT с ПК должен работать: {:?}", read_res);
        let log = &t.device(cam).unwrap().iot.access_log;
        assert!(
            log.iter().any(|e| e.action == "Read" && e.allowed && e.actor_dev == Some(atk) && e.crypto_used.contains("Кузнечик")),
            "Журнал доступа IoT должен зафиксировать опрос с ПК и авто-СКЗИ ГОСТ «Кузнечик»"
        );

        // 7. Проверка НПА РФ и сохранения/загрузки .ept
        let legal_cgw = legal_info_for_device(t.device(cgw).unwrap());
        assert!(legal_cgw.iter().any(|r| r.doc_id.contains("378")));
        let legal_ngfw = legal_info_for_device(t.device(ngfw).unwrap());
        assert!(legal_ngfw.iter().any(|r| r.doc_id.contains("152-ФЗ")));

        let saved = crate::format::save(&t);
        let loaded = crate::format::load(&saved).expect("Загрузка .ept с СЗИ и СКЗИ должна работать");
        assert_eq!(loaded.device(ngfw).unwrap().kind, DevKind::Ngfw);
        assert_eq!(loaded.device(cgw).unwrap().security.gost_class, "КС2");
        assert!(loaded.device(sw).unwrap().security.dai_enabled);
        assert_eq!(engine::effective_iot_crypto(&loaded, cam).0, IotCryptoMode::GostKuznechik);
        assert!(!loaded.siem_events.is_empty(), "SIEM-журнал должен сохраняться в .ept");
        assert!(!loaded.flow_log.is_empty(), "NetFlow-журнал должен сохраняться в .ept");
        assert!(
            !loaded.device(cam).unwrap().iot.access_log.is_empty(),
            "Журнал доступа IoT должен сохраняться в .ept"
        );
    }

    #[test]
    fn audit4_l2_boundaries_ngfw_urpf_cryptogw_wifi_and_ips() {
        let mut t = Topology::empty();
        let pc1 = t.add_device(DevKind::Pc, (0.0, 0.0));
        let sw = t.add_device(DevKind::Mes2408, (150.0, 0.0));
        let pc2 = t.add_device(DevKind::Pc, (150.0, 140.0));
        let ngfw = t.add_device(DevKind::Ngfw, (300.0, 0.0));
        let cgw = t.add_device(DevKind::CryptoGateway, (450.0, 0.0));
        let srv = t.add_device(DevKind::Server, (600.0, 0.0));

        t.connect(Endpoint { dev: pc1, port: 0 }, Endpoint { dev: sw, port: 0 }, CableType::Straight).unwrap();
        t.connect(Endpoint { dev: pc2, port: 0 }, Endpoint { dev: sw, port: 1 }, CableType::Straight).unwrap();
        t.connect(Endpoint { dev: sw, port: 2 }, Endpoint { dev: ngfw, port: 0 }, CableType::Straight).unwrap();
        t.connect(Endpoint { dev: ngfw, port: 1 }, Endpoint { dev: cgw, port: 0 }, CableType::Crossover).unwrap();
        t.connect(Endpoint { dev: cgw, port: 1 }, Endpoint { dev: srv, port: 0 }, CableType::Straight).unwrap();

        // pc1 в VLAN 10, pc2 в VLAN 20 (изоляция L2!)
        t.device_mut(sw).unwrap().ports[0].mode = PortMode::Access(10);
        t.device_mut(sw).unwrap().ports[1].mode = PortMode::Access(20);
        t.device_mut(sw).unwrap().ports[2].mode = PortMode::Access(10);

        t.device_mut(pc1).unwrap().ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(10, 1, 0, 10), 24));
        t.device_mut(pc1).unwrap().gateway = Some(Ipv4Addr::new(10, 1, 0, 1));
        t.device_mut(pc2).unwrap().ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(10, 2, 0, 10), 24));

        {
            let d = t.device_mut(ngfw).unwrap();
            d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(10, 1, 0, 1), 24));
            d.ports[1].ip = Some(Ipv4Net::new(Ipv4Addr::new(172, 16, 0, 1), 30));
            d.routes.push(crate::model::Route::static_route(
                Ipv4Net::new(Ipv4Addr::new(10, 99, 0, 0), 24),
                Some(Ipv4Addr::new(172, 16, 0, 2)),
                None,
            ));
        }
        {
            let d = t.device_mut(cgw).unwrap();
            d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(172, 16, 0, 2), 30));
            d.ports[1].ip = Some(Ipv4Net::new(Ipv4Addr::new(10, 99, 0, 1), 24));
            d.routes.push(crate::model::Route::static_route(
                Ipv4Net::new(Ipv4Addr::new(10, 1, 0, 0), 24),
                Some(Ipv4Addr::new(172, 16, 0, 1)),
                None,
            ));
        }
        {
            let d = t.device_mut(srv).unwrap();
            d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(10, 99, 0, 10), 24));
            d.gateway = Some(Ipv4Addr::new(10, 99, 0, 1));
        }

        // 1. L2-атака между разными VLAN (pc1 VLAN 10 -> pc2 VLAN 20) блокируется
        let arp_vlan = simulate_attack(&mut t, pc1, pc2, AttackKind::ArpSpoofing);
        assert!(arp_vlan.blocked, "ARP Spoofing не должен проходить между VLAN 10 и VLAN 20");
        // И L2-атака сквозь маршрутизатор/NGFW (pc1 -> srv) тоже блокируется
        let dhcp_l3 = simulate_attack(&mut t, pc1, srv, AttackKind::RogueDhcp);
        assert!(dhcp_l3.blocked, "Rogue DHCP не должен проходить через маршрутизатор");

        // 2. IpSpoofing блокируется uRPF на NGFW
        let spoof = simulate_attack(&mut t, pc1, srv, AttackKind::IpSpoofing);
        assert!(spoof.blocked && spoof.blocker.contains("uRPF"), "IpSpoofing должен блокироваться uRPF на NGFW: {}", spoof.blocker);

        // 3. RogueApDeauth неприменим к проводному серверу без Wi-Fi
        let wifi_wired = simulate_attack(&mut t, pc1, srv, AttackKind::RogueApDeauth);
        assert!(wifi_wired.blocked && wifi_wired.blocker.contains("Wi-Fi"));

        // 4. Реальный ping через CryptoGateway выставляет encrypted = true
        let ping_res = engine::simulate_ping(&t, pc1, Ipv4Addr::new(10, 99, 0, 10), None);
        assert!(ping_res.success, "Ping через NGFW и CryptoGateway должен проходить: {}", ping_res.message);
        assert!(ping_res.encrypted, "Трафик через CryptoGateway должен помечаться как зашифрованный");

        // 5. NGFW IPS inline блокирует небезопасный TCP/23 (Telnet)
        let telnet_res = engine::simulate_transport(&t, pc1, Ipv4Addr::new(10, 99, 0, 10), None, "tcp", Some(23));
        assert!(!telnet_res.success && telnet_res.message.contains("IPS"), "NGFW IPS должен блокировать TCP/23");
    }
}
