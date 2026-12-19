//! SNMP Agent, MIB-II дерево, MIB Browser клиент (Get / GetNext / GetBulk / Walk / Set)
//! и SNMP Manager / Trap Receiver (UDP 161 / UDP 162) в стиле Cisco Packet Tracer.

use crate::engine;
use crate::model::*;
use std::net::Ipv4Addr;

/// Статический узел дерева MIB для отображения в левой панели MIB Browser.
#[derive(Clone, Debug)]
pub struct MibTreeSpec {
    pub oid: &'static str,
    pub name: &'static str,
    pub access: &'static str,
    pub syntax: &'static str,
    pub description: &'static str,
    pub children: &'static [MibTreeSpec],
}

pub static MIB_TREE: &[MibTreeSpec] = &[MibTreeSpec {
    oid: ".1.3.6.1.2.1",
    name: "mib-2 (RFC1213-MIB)",
    access: "—",
    syntax: "Subtree",
    description: "Стандартное дерево управления TCP/IP (iso.org.dod.internet.mgmt.mib-2).",
    children: &[
        MibTreeSpec {
            oid: ".1.3.6.1.2.1.1",
            name: "system",
            access: "—",
            syntax: "Group",
            description: "Общие системные параметры устройства (имя, описание, аптайм, контакты).",
            children: &[
                MibTreeSpec {
                    oid: ".1.3.6.1.2.1.1.1.0",
                    name: "sysDescr.0",
                    access: "read-only",
                    syntax: "OctetString",
                    description: "Текстовое описание аппаратной и программной платформы устройства.",
                    children: &[],
                },
                MibTreeSpec {
                    oid: ".1.3.6.1.2.1.1.2.0",
                    name: "sysObjectID.0",
                    access: "read-only",
                    syntax: "ObjectID",
                    description: "Идентификатор производителя/модели устройства в дереве OID.",
                    children: &[],
                },
                MibTreeSpec {
                    oid: ".1.3.6.1.2.1.1.3.0",
                    name: "sysUpTime.0",
                    access: "read-only",
                    syntax: "TimeTicks",
                    description: "Время работы SNMP-агента с момента запуска (в сотых долях секунды).",
                    children: &[],
                },
                MibTreeSpec {
                    oid: ".1.3.6.1.2.1.1.4.0",
                    name: "sysContact.0",
                    access: "read-write",
                    syntax: "OctetString",
                    description: "Контактное лицо администратора устройства (доступно для SNMP Set).",
                    children: &[],
                },
                MibTreeSpec {
                    oid: ".1.3.6.1.2.1.1.5.0",
                    name: "sysName.0",
                    access: "read-write",
                    syntax: "OctetString",
                    description: "Административное имя узла / hostname (доступно для SNMP Set).",
                    children: &[],
                },
                MibTreeSpec {
                    oid: ".1.3.6.1.2.1.1.6.0",
                    name: "sysLocation.0",
                    access: "read-write",
                    syntax: "OctetString",
                    description: "Физическое расположение устройства (доступно для SNMP Set).",
                    children: &[],
                },
                MibTreeSpec {
                    oid: ".1.3.6.1.2.1.1.7.0",
                    name: "sysServices.0",
                    access: "read-only",
                    syntax: "Integer",
                    description: "Битовая маска уровней OSI, обслуживаемых устройством (78=L3, 2=L2, 72=Host).",
                    children: &[],
                },
            ],
        },
        MibTreeSpec {
            oid: ".1.3.6.1.2.1.2",
            name: "interfaces",
            access: "—",
            syntax: "Group",
            description: "Сетевые интерфейсы устройства и таблица ifTable.",
            children: &[
                MibTreeSpec {
                    oid: ".1.3.6.1.2.1.2.1.0",
                    name: "ifNumber.0",
                    access: "read-only",
                    syntax: "Integer",
                    description: "Общее количество сетевых интерфейсов на устройстве.",
                    children: &[],
                },
                MibTreeSpec {
                    oid: ".1.3.6.1.2.1.2.2.1",
                    name: "ifTable (ifEntry)",
                    access: "—",
                    syntax: "Table",
                    description: "Строки интерфейсов (.1..N): индекс, имя, MAC, ifAdminStatus, ifOperStatus.",
                    children: &[
                        MibTreeSpec {
                            oid: ".1.3.6.1.2.1.2.2.1.1",
                            name: "ifIndex",
                            access: "read-only",
                            syntax: "Integer",
                            description: "Уникальный индекс интерфейса (1..ifNumber).",
                            children: &[],
                        },
                        MibTreeSpec {
                            oid: ".1.3.6.1.2.1.2.2.1.2",
                            name: "ifDescr",
                            access: "read-only",
                            syntax: "OctetString",
                            description: "Имя и описание интерфейса (например gi1/0/1).",
                            children: &[],
                        },
                        MibTreeSpec {
                            oid: ".1.3.6.1.2.1.2.2.1.3",
                            name: "ifType",
                            access: "read-only",
                            syntax: "Integer",
                            description: "Тип физического канала (6=ethernetCsmacd, 71=ieee80211).",
                            children: &[],
                        },
                        MibTreeSpec {
                            oid: ".1.3.6.1.2.1.2.2.1.4",
                            name: "ifMtu",
                            access: "read-only",
                            syntax: "Integer",
                            description: "Максимальный размер пакета (MTU, 1500 байт).",
                            children: &[],
                        },
                        MibTreeSpec {
                            oid: ".1.3.6.1.2.1.2.2.1.5",
                            name: "ifSpeed",
                            access: "read-only",
                            syntax: "Gauge32",
                            description: "Скорость интерфейса в бит/с.",
                            children: &[],
                        },
                        MibTreeSpec {
                            oid: ".1.3.6.1.2.1.2.2.1.6",
                            name: "ifPhysAddress",
                            access: "read-only",
                            syntax: "OctetString",
                            description: "Аппаратный MAC-адрес интерфейса.",
                            children: &[],
                        },
                        MibTreeSpec {
                            oid: ".1.3.6.1.2.1.2.2.1.7",
                            name: "ifAdminStatus",
                            access: "read-write",
                            syntax: "Integer",
                            description: "Административный статус порта: 1=up, 2=down (SNMP Set включает/выключает порт и шлёт linkUp/linkDown Trap!).",
                            children: &[],
                        },
                        MibTreeSpec {
                            oid: ".1.3.6.1.2.1.2.2.1.8",
                            name: "ifOperStatus",
                            access: "read-only",
                            syntax: "Integer",
                            description: "Оперативный статус канала: 1=up (кабель/линк активен), 2=down.",
                            children: &[],
                        },
                    ],
                },
            ],
        },
        MibTreeSpec {
            oid: ".1.3.6.1.2.1.4",
            name: "ip",
            access: "—",
            syntax: "Group",
            description: "Параметры IPv4, таблица IP-адресов (ipAddrTable) и таблица маршрутов (ipRouteTable).",
            children: &[
                MibTreeSpec {
                    oid: ".1.3.6.1.2.1.4.1.0",
                    name: "ipForwarding.0",
                    access: "read-only",
                    syntax: "Integer",
                    description: "Режим маршрутизации IP: 1=forwarding (роутер), 2=not-forwarding (хост/L2).",
                    children: &[],
                },
                MibTreeSpec {
                    oid: ".1.3.6.1.2.1.4.2.0",
                    name: "ipDefaultTTL.0",
                    access: "read-only",
                    syntax: "Integer",
                    description: "Значение TTL по умолчанию для исходящих IP-пакетов.",
                    children: &[],
                },
                MibTreeSpec {
                    oid: ".1.3.6.1.2.1.4.20.1",
                    name: "ipAddrTable",
                    access: "read-only",
                    syntax: "Table",
                    description: "IPv4-адреса и маски, назначенные на интерфейсах устройства.",
                    children: &[],
                },
                MibTreeSpec {
                    oid: ".1.3.6.1.2.1.4.21.1",
                    name: "ipRouteTable",
                    access: "read-only",
                    syntax: "Table",
                    description: "Таблица IPv4-маршрутизации (connected, static, OSPF, RIP).",
                    children: &[],
                },
            ],
        },
        MibTreeSpec {
            oid: ".1.3.6.1.2.1.11",
            name: "snmp",
            access: "—",
            syntax: "Group",
            description: "Статистика SNMP-агента: входящие/исходящие PDU, ошибки community, отправленные Traps.",
            children: &[
                MibTreeSpec {
                    oid: ".1.3.6.1.2.1.11.1.0",
                    name: "snmpInPkts.0",
                    access: "read-only",
                    syntax: "Counter32",
                    description: "Число принятых SNMP-пакетов агентом.",
                    children: &[],
                },
                MibTreeSpec {
                    oid: ".1.3.6.1.2.1.11.2.0",
                    name: "snmpOutPkts.0",
                    access: "read-only",
                    syntax: "Counter32",
                    description: "Число отправленных SNMP-пакетов (ответы + ловушки).",
                    children: &[],
                },
                MibTreeSpec {
                    oid: ".1.3.6.1.2.1.11.4.0",
                    name: "snmpInBadCommunityNames.0",
                    access: "read-only",
                    syntax: "Counter32",
                    description: "Число запросов с неверной community-строкой.",
                    children: &[],
                },
                MibTreeSpec {
                    oid: ".1.3.6.1.2.1.11.29.0",
                    name: "snmpOutTraps.0",
                    access: "read-only",
                    syntax: "Counter32",
                    description: "Число сгенерированных SNMP Trap-уведомлений.",
                    children: &[],
                },
                MibTreeSpec {
                    oid: ".1.3.6.1.2.1.11.30.0",
                    name: "snmpEnableAuthenTraps.0",
                    access: "read-only",
                    syntax: "Integer",
                    description: "Генерация authenticationFailure Trap: 1=enabled, 2=disabled.",
                    children: &[],
                },
            ],
        },
        MibTreeSpec {
            oid: ".1.3.6.1.2.1.14",
            name: "ospf",
            access: "—",
            syntax: "Group",
            description: "Параметры процесса OSPF (ospfRouterId, ospfAdminStat).",
            children: &[
                MibTreeSpec {
                    oid: ".1.3.6.1.2.1.14.1.1.0",
                    name: "ospfRouterId.0",
                    access: "read-only",
                    syntax: "IpAddress",
                    description: "Идентификатор маршрутизатора OSPF.",
                    children: &[],
                },
                MibTreeSpec {
                    oid: ".1.3.6.1.2.1.14.1.2.0",
                    name: "ospfAdminStat.0",
                    access: "read-only",
                    syntax: "Integer",
                    description: "Статус процесса OSPF: 1=enabled, 2=disabled.",
                    children: &[],
                },
            ],
        },
    ],
}];

#[derive(Clone, Debug)]
pub struct MibObject {
    pub oid_vec: Vec<u32>,
    pub oid: String,
    pub name: String,
    pub asn_type: &'static str,
    pub value: String,
    pub writable: bool,
}

#[derive(Clone, Debug)]
pub enum SnmpOp {
    Get,
    GetNext,
    GetBulk { max_repetitions: usize },
    Walk,
    Set { value_type: String, value: String },
}

impl SnmpOp {
    pub fn pdu_name(&self) -> &'static str {
        match self {
            SnmpOp::Get => "GetRequest",
            SnmpOp::GetNext => "GetNextRequest",
            SnmpOp::GetBulk { .. } => "GetBulkRequest",
            SnmpOp::Walk => "GetNextRequest (Walk)",
            SnmpOp::Set { .. } => "SetRequest",
        }
    }
}

#[derive(Clone, Debug)]
pub struct SnmpRequest {
    pub target: String,
    pub port: u16,
    pub community: String,
    /// "1" | "2c" | "3"
    pub version: String,
    pub oid: String,
    pub op: SnmpOp,
}

#[derive(Clone, Debug)]
pub struct SnmpResultRow {
    pub oid: String,
    pub name: String,
    pub asn_type: String,
    pub value: String,
}

#[derive(Clone, Debug)]
pub struct SnmpQueryResult {
    pub agent_id: DevId,
    pub agent_name: String,
    pub target_ip: Ipv4Addr,
    pub rows: Vec<SnmpResultRow>,
    /// Следующий OID (для удобного пошагового нажатия Get Next в MIB Browser).
    pub next_oid: Option<String>,
    pub summary: String,
}

/// Парсит числовой OID или символическое имя MIB в вектор чисел.
pub fn parse_oid(input: &str) -> Option<Vec<u32>> {
    let s = input.trim();
    if s.is_empty() {
        return None;
    }
    let mapped = match s.to_ascii_lowercase().as_str() {
        "mib-2" | "mib2" => ".1.3.6.1.2.1".to_string(),
        "system" => ".1.3.6.1.2.1.1".to_string(),
        "sysdescr" | "sysdescr.0" => ".1.3.6.1.2.1.1.1.0".to_string(),
        "sysobjectid" | "sysobjectid.0" => ".1.3.6.1.2.1.1.2.0".to_string(),
        "sysuptime" | "sysuptime.0" => ".1.3.6.1.2.1.1.3.0".to_string(),
        "syscontact" | "syscontact.0" => ".1.3.6.1.2.1.1.4.0".to_string(),
        "sysname" | "sysname.0" => ".1.3.6.1.2.1.1.5.0".to_string(),
        "syslocation" | "syslocation.0" => ".1.3.6.1.2.1.1.6.0".to_string(),
        "sysservices" | "sysservices.0" => ".1.3.6.1.2.1.1.7.0".to_string(),
        "interfaces" => ".1.3.6.1.2.1.2".to_string(),
        "ifnumber" | "ifnumber.0" => ".1.3.6.1.2.1.2.1.0".to_string(),
        "iftable" | "ifentry" => ".1.3.6.1.2.1.2.2.1".to_string(),
        "ip" => ".1.3.6.1.2.1.4".to_string(),
        "ipforwarding" | "ipforwarding.0" => ".1.3.6.1.2.1.4.1.0".to_string(),
        "ipaddrtable" => ".1.3.6.1.2.1.4.20.1".to_string(),
        "iproutetable" => ".1.3.6.1.2.1.4.21.1".to_string(),
        "snmp" => ".1.3.6.1.2.1.11".to_string(),
        "snmpinpkts" | "snmpinpkts.0" => ".1.3.6.1.2.1.11.1.0".to_string(),
        "snmpoutpkts" | "snmpoutpkts.0" => ".1.3.6.1.2.1.11.2.0".to_string(),
        "snmpinbadcommunitynames" | "snmpinbadcommunitynames.0" => ".1.3.6.1.2.1.11.4.0".to_string(),
        "snmpouttraps" | "snmpouttraps.0" => ".1.3.6.1.2.1.11.29.0".to_string(),
        "snmpenableauthentraps" | "snmpenableauthentraps.0" => ".1.3.6.1.2.1.11.30.0".to_string(),
        "ospf" => ".1.3.6.1.2.1.14".to_string(),
        other => {
            if let Some(idx) = other.strip_prefix("ifindex.") {
                format!(".1.3.6.1.2.1.2.2.1.1.{idx}")
            } else if let Some(idx) = other.strip_prefix("ifdescr.") {
                format!(".1.3.6.1.2.1.2.2.1.2.{idx}")
            } else if let Some(idx) = other.strip_prefix("ifadminstatus.") {
                format!(".1.3.6.1.2.1.2.2.1.7.{idx}")
            } else if let Some(idx) = other.strip_prefix("ifoperstatus.") {
                format!(".1.3.6.1.2.1.2.2.1.8.{idx}")
            } else {
                s.to_string()
            }
        }
    };
    let trimmed = mapped.trim_start_matches('.');
    if trimmed.is_empty() {
        return None;
    }
    let mut out = Vec::new();
    for part in trimmed.split('.') {
        out.push(part.parse::<u32>().ok()?);
    }
    Some(out)
}

pub fn format_oid(v: &[u32]) -> String {
    let mut s = String::new();
    for n in v {
        s.push('.');
        s.push_str(&n.to_string());
    }
    s
}

fn push_obj(
    list: &mut Vec<MibObject>,
    oid_str: &str,
    name: String,
    asn_type: &'static str,
    value: String,
    writable: bool,
) {
    if let Some(oid_vec) = parse_oid(oid_str) {
        let oid = format_oid(&oid_vec);
        list.push(MibObject {
            oid_vec,
            oid,
            name,
            asn_type,
            value,
            writable,
        });
    }
}

fn port_has_carrier(topo: &Topology, dev_id: DevId, port_idx: usize) -> bool {
    let Some(dev) = topo.device(dev_id) else {
        return false;
    };
    let Some(port) = dev.ports.get(port_idx) else {
        return false;
    };
    if !port.enabled {
        return false;
    }
    if port.media == PortMedia::Wireless {
        return dev.wireless.enabled;
    }
    for link in &topo.links {
        if let Some(other) = link.other(dev_id, port_idx) {
            if let Some(peer) = topo.device(other.dev) {
                if peer.ports.get(other.port).map(|p| p.enabled).unwrap_or(false) {
                    return true;
                }
            }
        }
    }
    false
}

/// Строит актуальный отсортированный снимок всех объектов MIB-2 устройства.
pub fn build_device_mib(topo: &Topology, dev_id: DevId) -> Vec<MibObject> {
    let mut out = Vec::new();
    let Some(dev) = topo.device(dev_id) else {
        return out;
    };

    // 1. system (.1.3.6.1.2.1.1)
    let sys_descr = format!(
        "NTS Network OS Software, {} ({}), Version 1.4.9, GPL-3.0",
        dev.model(),
        dev.name
    );
    let model_oid_suffix = (dev.kind as u32) + 1;
    let uptime_ticks = 12_000u32 + (dev.snmp.in_pkts + dev.snmp.out_traps) * 100;
    let hours = (uptime_ticks / 100) / 3600;
    let mins = ((uptime_ticks / 100) % 3600) / 60;
    let secs = (uptime_ticks / 100) % 60;
    let sys_services = if dev.kind.is_router() || dev.kind.is_wireless_router() {
        "78"
    } else if dev.kind.is_switch() {
        "2"
    } else {
        "72"
    };

    push_obj(&mut out, ".1.3.6.1.2.1.1.1.0", "sysDescr.0".into(), "OctetString", sys_descr, false);
    push_obj(
        &mut out,
        ".1.3.6.1.2.1.1.2.0",
        "sysObjectID.0".into(),
        "ObjectID",
        format!(".1.3.6.1.4.1.35265.1.{model_oid_suffix}"),
        false,
    );
    push_obj(
        &mut out,
        ".1.3.6.1.2.1.1.3.0",
        "sysUpTime.0".into(),
        "TimeTicks",
        format!("{uptime_ticks} ({hours:02}:{mins:02}:{secs:02}.00)"),
        false,
    );
    push_obj(
        &mut out,
        ".1.3.6.1.2.1.1.4.0",
        "sysContact.0".into(),
        "OctetString",
        dev.snmp.contact.clone(),
        true,
    );
    push_obj(
        &mut out,
        ".1.3.6.1.2.1.1.5.0",
        "sysName.0".into(),
        "OctetString",
        dev.name.clone(),
        true,
    );
    push_obj(
        &mut out,
        ".1.3.6.1.2.1.1.6.0",
        "sysLocation.0".into(),
        "OctetString",
        dev.snmp.location.clone(),
        true,
    );
    push_obj(
        &mut out,
        ".1.3.6.1.2.1.1.7.0",
        "sysServices.0".into(),
        "Integer",
        sys_services.into(),
        false,
    );

    // 2. interfaces (.1.3.6.1.2.1.2)
    push_obj(
        &mut out,
        ".1.3.6.1.2.1.2.1.0",
        "ifNumber.0".into(),
        "Integer",
        dev.ports.len().to_string(),
        false,
    );
    for (i, p) in dev.ports.iter().enumerate() {
        let idx = i + 1;
        let descr = if p.desc.is_empty() {
            p.name.clone()
        } else {
            format!("{} ({})", p.name, p.desc)
        };
        let if_type = match p.media {
            PortMedia::Copper | PortMedia::Fiber => "6 (ethernetCsmacd)",
            PortMedia::Wireless => "71 (ieee80211)",
        };
        let speed = match p.media {
            PortMedia::Fiber => "10000000000",
            PortMedia::Copper => "1000000000",
            PortMedia::Wireless => "300000000",
        };
        let admin = if p.enabled { "1 (up)" } else { "2 (down)" };
        let oper = if port_has_carrier(topo, dev_id, i) {
            "1 (up)"
        } else {
            "2 (down)"
        };
        push_obj(
            &mut out,
            &format!(".1.3.6.1.2.1.2.2.1.1.{idx}"),
            format!("ifIndex.{idx}"),
            "Integer",
            idx.to_string(),
            false,
        );
        push_obj(
            &mut out,
            &format!(".1.3.6.1.2.1.2.2.1.2.{idx}"),
            format!("ifDescr.{idx}"),
            "OctetString",
            descr,
            false,
        );
        push_obj(
            &mut out,
            &format!(".1.3.6.1.2.1.2.2.1.3.{idx}"),
            format!("ifType.{idx}"),
            "Integer",
            if_type.into(),
            false,
        );
        push_obj(
            &mut out,
            &format!(".1.3.6.1.2.1.2.2.1.4.{idx}"),
            format!("ifMtu.{idx}"),
            "Integer",
            "1500".into(),
            false,
        );
        push_obj(
            &mut out,
            &format!(".1.3.6.1.2.1.2.2.1.5.{idx}"),
            format!("ifSpeed.{idx}"),
            "Gauge32",
            speed.into(),
            false,
        );
        push_obj(
            &mut out,
            &format!(".1.3.6.1.2.1.2.2.1.6.{idx}"),
            format!("ifPhysAddress.{idx}"),
            "OctetString",
            p.mac.clone(),
            false,
        );
        push_obj(
            &mut out,
            &format!(".1.3.6.1.2.1.2.2.1.7.{idx}"),
            format!("ifAdminStatus.{idx}"),
            "Integer",
            admin.into(),
            true,
        );
        push_obj(
            &mut out,
            &format!(".1.3.6.1.2.1.2.2.1.8.{idx}"),
            format!("ifOperStatus.{idx}"),
            "Integer",
            oper.into(),
            false,
        );
    }

    // 3. ip (.1.3.6.1.2.1.4)
    let forwarding = if dev.kind.is_router() || dev.kind.is_wireless_router() {
        "1 (forwarding)"
    } else {
        "2 (not-forwarding)"
    };
    push_obj(
        &mut out,
        ".1.3.6.1.2.1.4.1.0",
        "ipForwarding.0".into(),
        "Integer",
        forwarding.into(),
        false,
    );
    push_obj(
        &mut out,
        ".1.3.6.1.2.1.4.2.0",
        "ipDefaultTTL.0".into(),
        "Integer",
        "255".into(),
        false,
    );
    for (idx_1, (ifname, net)) in dev.l3_ifaces().into_iter().enumerate() {
        let ip_s = net.addr.to_string();
        let mask_s = prefix_to_mask(net.prefix).to_string();
        let if_idx = dev
            .port_index(&ifname)
            .map(|i| i + 1)
            .unwrap_or(100 + idx_1 + 1);
        push_obj(
            &mut out,
            &format!(".1.3.6.1.2.1.4.20.1.1.{ip_s}"),
            format!("ipAdEntAddr.{ip_s}"),
            "IpAddress",
            ip_s.clone(),
            false,
        );
        push_obj(
            &mut out,
            &format!(".1.3.6.1.2.1.4.20.1.2.{ip_s}"),
            format!("ipAdEntIfIndex.{ip_s}"),
            "Integer",
            if_idx.to_string(),
            false,
        );
        push_obj(
            &mut out,
            &format!(".1.3.6.1.2.1.4.20.1.3.{ip_s}"),
            format!("ipAdEntNetMask.{ip_s}"),
            "IpAddress",
            mask_s,
            false,
        );
    }
    for r in &dev.routes {
        let dst_s = r.dest.network().to_string();
        let mask_s = prefix_to_mask(r.dest.prefix).to_string();
        let nh = r.via.unwrap_or(Ipv4Addr::UNSPECIFIED).to_string();
        let rtype = if r.via.is_some() { "4 (indirect)" } else { "3 (direct)" };
        push_obj(
            &mut out,
            &format!(".1.3.6.1.2.1.4.21.1.1.{dst_s}"),
            format!("ipRouteDest.{dst_s}"),
            "IpAddress",
            dst_s.clone(),
            false,
        );
        push_obj(
            &mut out,
            &format!(".1.3.6.1.2.1.4.21.1.7.{dst_s}"),
            format!("ipRouteNextHop.{dst_s}"),
            "IpAddress",
            nh,
            false,
        );
        push_obj(
            &mut out,
            &format!(".1.3.6.1.2.1.4.21.1.8.{dst_s}"),
            format!("ipRouteType.{dst_s}"),
            "Integer",
            rtype.into(),
            false,
        );
        push_obj(
            &mut out,
            &format!(".1.3.6.1.2.1.4.21.1.9.{dst_s}"),
            format!("ipRouteProto.{dst_s}"),
            "Integer",
            "2 (netmgmt/static)".into(),
            false,
        );
        push_obj(
            &mut out,
            &format!(".1.3.6.1.2.1.4.21.1.11.{dst_s}"),
            format!("ipRouteMask.{dst_s}"),
            "IpAddress",
            mask_s,
            false,
        );
    }

    // 4. snmp (.1.3.6.1.2.1.11)
    push_obj(
        &mut out,
        ".1.3.6.1.2.1.11.1.0",
        "snmpInPkts.0".into(),
        "Counter32",
        dev.snmp.in_pkts.to_string(),
        false,
    );
    push_obj(
        &mut out,
        ".1.3.6.1.2.1.11.2.0",
        "snmpOutPkts.0".into(),
        "Counter32",
        dev.snmp.out_pkts.to_string(),
        false,
    );
    push_obj(
        &mut out,
        ".1.3.6.1.2.1.11.4.0",
        "snmpInBadCommunityNames.0".into(),
        "Counter32",
        dev.snmp.bad_communities.to_string(),
        false,
    );
    push_obj(
        &mut out,
        ".1.3.6.1.2.1.11.29.0",
        "snmpOutTraps.0".into(),
        "Counter32",
        dev.snmp.out_traps.to_string(),
        false,
    );
    push_obj(
        &mut out,
        ".1.3.6.1.2.1.11.30.0",
        "snmpEnableAuthenTraps.0".into(),
        "Integer",
        if dev.snmp.traps { "1 (enabled)" } else { "2 (disabled)" }.into(),
        false,
    );

    // 5. ospf (.1.3.6.1.2.1.14)
    let rid = dev
        .ospf
        .router_id
        .or_else(|| dev.l3_ifaces().first().map(|(_, n)| n.addr))
        .unwrap_or(Ipv4Addr::UNSPECIFIED);
    push_obj(
        &mut out,
        ".1.3.6.1.2.1.14.1.1.0",
        "ospfRouterId.0".into(),
        "IpAddress",
        rid.to_string(),
        false,
    );
    push_obj(
        &mut out,
        ".1.3.6.1.2.1.14.1.2.0",
        "ospfAdminStat.0".into(),
        "Integer",
        if dev.ospf.enabled { "1 (enabled)" } else { "2 (disabled)" }.into(),
        false,
    );

    out.sort_by(|a, b| a.oid_vec.cmp(&b.oid_vec));
    out
}

fn resolve_target_ip(topo: &Topology, target: &str) -> Result<Ipv4Addr, String> {
    let t = target.trim();
    if t.is_empty() {
        return Err("Укажите IP-адрес или DNS-имя SNMP-агента".to_string());
    }
    if let Some(ip) = parse_ip(t) {
        return Ok(ip);
    }
    if let Some(ip) = engine::dns_lookup(topo, t) {
        return Ok(ip);
    }
    Err(format!("Не удалось разрешить адрес «{t}» (проверьте IP или DNS)"))
}

fn primary_ip_of(dev: &Device) -> Option<Ipv4Addr> {
    dev.l3_ifaces().first().map(|(_, n)| n.addr)
}

/// Выполняет запрос MIB Browser / CLI (Get, GetNext, GetBulk, Walk, Set) через сетевой движок.
pub fn execute_request(
    topo: &mut Topology,
    manager_dev: DevId,
    req: &SnmpRequest,
) -> Result<SnmpQueryResult, String> {
    let target_ip = resolve_target_ip(topo, &req.target)?;
    let port = if req.port == 0 { 161 } else { req.port };
    let ver = if req.version.trim().is_empty() {
        "2c".to_string()
    } else {
        req.version.trim().trim_start_matches('v').to_string()
    };

    if matches!(req.op, SnmpOp::GetBulk { .. }) && ver == "1" {
        return Err("SNMP Error: GetBulk не поддерживается в SNMPv1 (выберите версию v2c или v3)".to_string());
    }

    let query_oid = parse_oid(&req.oid)
        .ok_or_else(|| format!("Некорректный OID: «{}» (пример: .1.3.6.1.2.1.1.5.0)", req.oid))?;
    let query_oid_str = format_oid(&query_oid);

    // 1. Проверяем двустороннюю сетевую связность UDP (порт 161) между менеджером и агентом.
    let net_res =
        engine::simulate_transport_bidirectional(topo, manager_dev, target_ip, None, "udp", Some(port));
    if !net_res.success {
        topo.snmp_events.push(SnmpNetEvent {
            src_dev: manager_dev,
            src_ip: net_res.source,
            dst_ip: target_ip,
            pdu_type: req.op.pdu_name().to_string(),
            version: ver,
            community: req.community.clone(),
            src_port: 54161,
            dst_port: port,
            oid_summary: query_oid_str,
            value_summary: "нет доставки".to_string(),
            success: false,
            fail_reason: net_res.message.clone(),
            rtt_ms: net_res.rtt_ms,
            encrypted: net_res.encrypted,
            tunnel: net_res.tunnel,
            nat: net_res.nat.clone(),
            l3_path: net_res.path.clone(),
            round_trip: false,
        });
        return Err(format!("SNMP Timeout ({target_ip}:{port}): {}", net_res.message));
    }

    let Some(agent_id) = engine::device_by_ip(topo, target_ip) else {
        return Err(format!("SNMP Timeout: узел {target_ip} не найден"));
    };

    if port != 161 {
        topo.snmp_events.push(SnmpNetEvent {
            src_dev: manager_dev,
            src_ip: net_res.source,
            dst_ip: target_ip,
            pdu_type: req.op.pdu_name().to_string(),
            version: ver,
            community: req.community.clone(),
            src_port: 54161,
            dst_port: port,
            oid_summary: query_oid_str,
            value_summary: format!("порт UDP {port} закрыт"),
            success: false,
            fail_reason: format!("SNMP-агент слушает UDP 161 (запрошен порт {port})"),
            rtt_ms: net_res.rtt_ms,
            encrypted: net_res.encrypted,
            tunnel: net_res.tunnel,
            nat: net_res.nat.clone(),
            l3_path: net_res.path.clone(),
            round_trip: false,
        });
        return Err(format!(
            "SNMP Timeout: порт UDP {port} не отвечает (агент слушает порт 161)"
        ));
    }

    // Проверяем, включён ли SNMP-агент на целевом устройстве.
    let (agent_enabled, can_read, can_write, agent_name) = {
        let Some(ag) = topo.device_mut(agent_id) else {
            return Err("Целевое устройство не найдено".to_string());
        };
        if ag.snmp.enabled {
            ag.snmp.in_pkts = ag.snmp.in_pkts.saturating_add(1);
        }
        (
            ag.snmp.enabled,
            ag.snmp.allows_read(&req.community),
            ag.snmp.allows_write(&req.community),
            ag.name.clone(),
        )
    };

    if !agent_enabled {
        topo.snmp_events.push(SnmpNetEvent {
            src_dev: manager_dev,
            src_ip: net_res.source,
            dst_ip: target_ip,
            pdu_type: req.op.pdu_name().to_string(),
            version: ver,
            community: req.community.clone(),
            src_port: 54161,
            dst_port: 161,
            oid_summary: query_oid_str,
            value_summary: "SNMP-агент выключен".to_string(),
            success: false,
            fail_reason: format!("{agent_name}: SNMP-агент не настроен / выключен"),
            rtt_ms: net_res.rtt_ms,
            encrypted: net_res.encrypted,
            tunnel: net_res.tunnel,
            nat: net_res.nat.clone(),
            l3_path: net_res.path.clone(),
            round_trip: false,
        });
        return Err(format!(
            "SNMP Timeout: на устройстве {agent_name} ({target_ip}) SNMP-агент выключен"
        ));
    }

    // Проверка community и прав доступа (при нарушении — счётчик и authenticationFailure Trap!).
    let mgr_ip_str = net_res
        .source
        .map(|i| i.to_string())
        .unwrap_or_else(|| "unknown".to_string());
    match &req.op {
        SnmpOp::Set { .. } => {
            if !can_write {
                if !can_read {
                    if let Some(ag) = topo.device_mut(agent_id) {
                        ag.snmp.bad_communities = ag.snmp.bad_communities.saturating_add(1);
                    }
                }
                let reason = if can_read {
                    format!(
                        "попытка SNMP Set от {mgr_ip_str} с read-only community «{}»",
                        req.community
                    )
                } else {
                    format!(
                        "неверная community «{}» от {mgr_ip_str} (Set)",
                        req.community
                    )
                };
                let traps_sent = emit_trap(
                    topo,
                    agent_id,
                    SnmpTrapKind::AuthFailure,
                    &format!("authenticationFailure: {reason}"),
                    vec![(
                        ".1.3.6.1.2.1.11.4.0".into(),
                        "snmpAuthFailSource".into(),
                        format!("OctetString: {mgr_ip_str} (community={})", req.community),
                    )],
                );
                let trap_note = if traps_sent > 0 {
                    " [отправлен Trap authenticationFailure]"
                } else {
                    ""
                };
                topo.snmp_events.push(SnmpNetEvent {
                    src_dev: manager_dev,
                    src_ip: net_res.source,
                    dst_ip: target_ip,
                    pdu_type: "SetRequest".into(),
                    version: ver,
                    community: req.community.clone(),
                    src_port: 54161,
                    dst_port: 161,
                    oid_summary: query_oid_str,
                    value_summary: "отказ доступа (noAccess)".into(),
                    success: false,
                    fail_reason: format!("SNMP Set отклонён: требуется community с правами rw{trap_note}"),
                    rtt_ms: net_res.rtt_ms,
                    encrypted: net_res.encrypted,
                    tunnel: net_res.tunnel,
                    nat: net_res.nat.clone(),
                    l3_path: net_res.path.clone(),
                    round_trip: false,
                });
                return Err(if can_read {
                    format!(
                        "SNMP Error (noAccess / readOnly): community «{}» имеет права только ro, для Set требуется rw{trap_note}",
                        req.community
                    )
                } else {
                    format!(
                        "SNMP Authorization Error: неверная community-строка «{}»{trap_note}",
                        req.community
                    )
                });
            }
        }
        _ => {
            if !can_read {
                if let Some(ag) = topo.device_mut(agent_id) {
                    ag.snmp.bad_communities = ag.snmp.bad_communities.saturating_add(1);
                }
                let traps_sent = emit_trap(
                    topo,
                    agent_id,
                    SnmpTrapKind::AuthFailure,
                    &format!(
                        "authenticationFailure: запрос от {mgr_ip_str} с неверной community «{}»",
                        req.community
                    ),
                    vec![(
                        ".1.3.6.1.2.1.11.4.0".into(),
                        "snmpAuthFailSource".into(),
                        format!("OctetString: {mgr_ip_str} (community={})", req.community),
                    )],
                );
                let trap_note = if traps_sent > 0 {
                    " [отправлен Trap authenticationFailure]"
                } else {
                    ""
                };
                topo.snmp_events.push(SnmpNetEvent {
                    src_dev: manager_dev,
                    src_ip: net_res.source,
                    dst_ip: target_ip,
                    pdu_type: req.op.pdu_name().into(),
                    version: ver,
                    community: req.community.clone(),
                    src_port: 54161,
                    dst_port: 161,
                    oid_summary: query_oid_str,
                    value_summary: "неверная community".into(),
                    success: false,
                    fail_reason: format!("SNMP Auth Failure: неверная community «{}»{trap_note}", req.community),
                    rtt_ms: net_res.rtt_ms,
                    encrypted: net_res.encrypted,
                    tunnel: net_res.tunnel,
                    nat: net_res.nat.clone(),
                    l3_path: net_res.path.clone(),
                    round_trip: false,
                });
                return Err(format!(
                    "SNMP Timeout / Auth Error: неверная community-строка «{}»{trap_note}",
                    req.community
                ));
            }
        }
    }

    // Выполнение самой операции MIB.
    let mut rows = Vec::new();
    let mut next_oid: Option<String> = None;

    match &req.op {
        SnmpOp::Get => {
            let mib = build_device_mib(topo, agent_id);
            if let Some(obj) = mib.into_iter().find(|o| o.oid_vec == query_oid) {
                rows.push(SnmpResultRow {
                    oid: obj.oid,
                    name: obj.name,
                    asn_type: obj.asn_type.into(),
                    value: obj.value,
                });
            } else {
                return Err(format!(
                    "SNMP Error (noSuchObject / noSuchInstance): OID {query_oid_str} не найден (для поддерева используйте Get Next или Walk)"
                ));
            }
        }
        SnmpOp::GetNext => {
            let mib = build_device_mib(topo, agent_id);
            if let Some(obj) = mib.into_iter().find(|o| o.oid_vec > query_oid) {
                next_oid = Some(obj.oid.clone());
                rows.push(SnmpResultRow {
                    oid: obj.oid,
                    name: obj.name,
                    asn_type: obj.asn_type.into(),
                    value: obj.value,
                });
            } else {
                return Err("SNMP endOfMibView: достигнут конец дерева MIB".to_string());
            }
        }
        SnmpOp::GetBulk { max_repetitions } => {
            let limit = (*max_repetitions).clamp(1, 50);
            let mib = build_device_mib(topo, agent_id);
            for obj in mib.into_iter().filter(|o| o.oid_vec > query_oid).take(limit) {
                next_oid = Some(obj.oid.clone());
                rows.push(SnmpResultRow {
                    oid: obj.oid,
                    name: obj.name,
                    asn_type: obj.asn_type.into(),
                    value: obj.value,
                });
            }
            if rows.is_empty() {
                return Err("SNMP endOfMibView: нет объектов после указанного OID".to_string());
            }
        }
        SnmpOp::Walk => {
            let mib = build_device_mib(topo, agent_id);
            for obj in mib.into_iter() {
                if obj.oid_vec.starts_with(&query_oid) {
                    rows.push(SnmpResultRow {
                        oid: obj.oid,
                        name: obj.name,
                        asn_type: obj.asn_type.into(),
                        value: obj.value,
                    });
                }
            }
            if rows.is_empty() {
                return Err(format!(
                    "SNMP Walk: в поддереве {query_oid_str} объекты не найдены"
                ));
            }
        }
        SnmpOp::Set { value_type, value } => {
            let _ = value_type;
            apply_snmp_set(topo, agent_id, &query_oid, &query_oid_str, value)?;
            let mib = build_device_mib(topo, agent_id);
            if let Some(obj) = mib.into_iter().find(|o| o.oid_vec == query_oid) {
                rows.push(SnmpResultRow {
                    oid: obj.oid,
                    name: obj.name,
                    asn_type: obj.asn_type.into(),
                    value: obj.value,
                });
            }
        }
    }

    if let Some(ag) = topo.device_mut(agent_id) {
        ag.snmp.out_pkts = ag.snmp.out_pkts.saturating_add(1);
    }

    let final_agent_name = topo
        .device(agent_id)
        .map(|d| d.name.clone())
        .unwrap_or(agent_name);
    let val_preview = rows
        .first()
        .map(|r| format!("{} = {}", r.name, r.value))
        .unwrap_or_default();
    let summary = format!(
        "SNMP {} {} ({target_ip}): {} объект(ов) · {}",
        req.op.pdu_name(),
        final_agent_name,
        rows.len(),
        val_preview
    );

    topo.snmp_events.push(SnmpNetEvent {
        src_dev: manager_dev,
        src_ip: net_res.source,
        dst_ip: target_ip,
        pdu_type: req.op.pdu_name().into(),
        version: ver,
        community: req.community.clone(),
        src_port: 54161,
        dst_port: 161,
        oid_summary: query_oid_str,
        value_summary: val_preview,
        success: true,
        fail_reason: String::new(),
        rtt_ms: net_res.rtt_ms,
        encrypted: net_res.encrypted,
        tunnel: net_res.tunnel,
        nat: net_res.nat,
        l3_path: net_res.path,
        round_trip: true,
    });

    Ok(SnmpQueryResult {
        agent_id,
        agent_name: final_agent_name,
        target_ip,
        rows,
        next_oid,
        summary,
    })
}

fn apply_snmp_set(
    topo: &mut Topology,
    agent_id: DevId,
    oid: &[u32],
    oid_str: &str,
    raw_value: &str,
) -> Result<(), String> {
    let val = raw_value.trim();
    match oid {
        // sysContact.0
        [1, 3, 6, 1, 2, 1, 1, 4, 0] => {
            if let Some(d) = topo.device_mut(agent_id) {
                d.snmp.contact = val.to_string();
            }
            notify_config_change(topo, agent_id, &format!("SNMP Set sysContact.0 = «{val}»"));
            Ok(())
        }
        // sysName.0
        [1, 3, 6, 1, 2, 1, 1, 5, 0] => {
            if val.is_empty() {
                return Err("SNMP Error (badValue): sysName.0 не может быть пустым".to_string());
            }
            if let Some(d) = topo.device_mut(agent_id) {
                d.name = val.to_string();
            }
            notify_config_change(topo, agent_id, &format!("SNMP Set sysName.0 = «{val}»"));
            Ok(())
        }
        // sysLocation.0
        [1, 3, 6, 1, 2, 1, 1, 6, 0] => {
            if let Some(d) = topo.device_mut(agent_id) {
                d.snmp.location = val.to_string();
            }
            notify_config_change(topo, agent_id, &format!("SNMP Set sysLocation.0 = «{val}»"));
            Ok(())
        }
        // ifAdminStatus.<idx>
        [1, 3, 6, 1, 2, 1, 2, 2, 1, 7, idx] => {
            let new_en = match val.to_ascii_lowercase().as_str() {
                "1" | "up" | "1 (up)" => true,
                "2" | "down" | "2 (down)" => false,
                _ => {
                    return Err(
                        "SNMP Error (badValue): для ifAdminStatus допустимы значения 1 (up) или 2 (down)"
                            .to_string(),
                    )
                }
            };
            let port_idx = (*idx as usize).checked_sub(1).ok_or_else(|| {
                format!("SNMP Error (noSuchInstance): интерфейс с индексом {idx} не существует")
            })?;
            let changed = {
                let Some(d) = topo.device_mut(agent_id) else {
                    return Err("Устройство не найдено".to_string());
                };
                let Some(p) = d.ports.get_mut(port_idx) else {
                    return Err(format!(
                        "SNMP Error (noSuchInstance): интерфейс ifIndex.{idx} не существует"
                    ));
                };
                let prev = p.enabled;
                p.enabled = new_en;
                prev != new_en
            };
            if changed {
                notify_port_state_change(topo, agent_id, port_idx, new_en);
            }
            Ok(())
        }
        _ => {
            let mib = build_device_mib(topo, agent_id);
            if mib.iter().any(|o| o.oid_vec == oid) {
                Err(format!(
                    "SNMP Error (notWritable): объект {oid_str} доступен только для чтения (read-only)"
                ))
            } else {
                Err(format!(
                    "SNMP Error (noSuchObject): объект {oid_str} не существует"
                ))
            }
        }
    }
}

/// Генерирует SNMP Trap и отправляет его через симулируемую сеть (UDP 162) на все `snmp-server host`.
/// Возвращает количество SNMP Manager-приёмников, успешно получивших Trap.
pub fn emit_trap(
    topo: &mut Topology,
    agent_id: DevId,
    kind: SnmpTrapKind,
    summary: &str,
    extra_varbinds: Vec<(String, String, String)>,
) -> usize {
    let (enabled, traps_on, hosts, agent_name, src_ip_fallback, uptime_ticks) = {
        let Some(ag) = topo.device(agent_id) else {
            return 0;
        };
        (
            ag.snmp.enabled,
            ag.snmp.traps,
            ag.snmp.effective_trap_hosts(),
            ag.name.clone(),
            primary_ip_of(ag),
            12_000u32 + (ag.snmp.in_pkts + ag.snmp.out_traps + 1) * 100,
        )
    };
    if !enabled || !traps_on || hosts.is_empty() {
        return 0;
    }

    let mut delivered = 0usize;
    for (host_ip, ver, comm) in hosts {
        if let Some(ag) = topo.device_mut(agent_id) {
            ag.snmp.out_traps = ag.snmp.out_traps.saturating_add(1);
            ag.snmp.out_pkts = ag.snmp.out_pkts.saturating_add(1);
        }

        let net_res = engine::simulate_transport(topo, agent_id, host_ip, None, "udp", Some(162));
        let actual_src = net_res
            .source
            .or(src_ip_fallback)
            .unwrap_or(Ipv4Addr::UNSPECIFIED);
        let trap_oid = kind.oid().to_string();

        if !net_res.success {
            topo.snmp_events.push(SnmpNetEvent {
                src_dev: agent_id,
                src_ip: Some(actual_src),
                dst_ip: host_ip,
                pdu_type: "SNMPv2-Trap".into(),
                version: ver,
                community: comm,
                src_port: 161,
                dst_port: 162,
                oid_summary: format!("{} ({})", kind.name(), trap_oid),
                value_summary: summary.to_string(),
                success: false,
                fail_reason: net_res.message.clone(),
                rtt_ms: net_res.rtt_ms,
                encrypted: net_res.encrypted,
                tunnel: net_res.tunnel,
                nat: net_res.nat,
                l3_path: net_res.path,
                round_trip: false,
            });
            continue;
        }

        let Some(mgr_id) = engine::device_by_ip(topo, host_ip) else {
            continue;
        };

        let (mgr_accepts, filter_err) = {
            let Some(mgr) = topo.device(mgr_id) else {
                continue;
            };
            if !mgr.snmp_manager.enabled {
                (
                    false,
                    format!("{}: приёмник SNMP Manager (UDP 162) выключен", mgr.name),
                )
            } else if mgr.snmp_manager.port != 162 {
                (
                    false,
                    format!(
                        "{}: SNMP Manager слушает порт {}, а Trap отправлен на UDP 162",
                        mgr.name, mgr.snmp_manager.port
                    ),
                )
            } else if !mgr.snmp_manager.community_filter.is_empty()
                && mgr.snmp_manager.community_filter != comm
            {
                (
                    false,
                    format!(
                        "{}: фильтр community ожидает «{}», получен «{comm}»",
                        mgr.name, mgr.snmp_manager.community_filter
                    ),
                )
            } else {
                (true, String::new())
            }
        };

        if !mgr_accepts {
            topo.snmp_events.push(SnmpNetEvent {
                src_dev: agent_id,
                src_ip: Some(actual_src),
                dst_ip: host_ip,
                pdu_type: "SNMPv2-Trap".into(),
                version: ver,
                community: comm,
                src_port: 161,
                dst_port: 162,
                oid_summary: format!("{} ({})", kind.name(), trap_oid),
                value_summary: summary.to_string(),
                success: false,
                fail_reason: filter_err,
                rtt_ms: net_res.rtt_ms,
                encrypted: net_res.encrypted,
                tunnel: net_res.tunnel,
                nat: net_res.nat,
                l3_path: net_res.path,
                round_trip: false,
            });
            continue;
        }

        let mut varbinds = vec![
            (
                ".1.3.6.1.2.1.1.3.0".to_string(),
                "sysUpTime.0".to_string(),
                format!("TimeTicks: {uptime_ticks}"),
            ),
            (
                ".1.3.6.1.6.3.1.1.4.1.0".to_string(),
                "snmpTrapOID.0".to_string(),
                format!("OID: {trap_oid} ({})", kind.name()),
            ),
            (
                ".1.3.6.1.2.1.1.5.0".to_string(),
                "sysName.0".to_string(),
                format!("OctetString: {agent_name}"),
            ),
        ];
        varbinds.extend(extra_varbinds.clone());

        let trap_id = topo.next_trap_id;
        topo.next_trap_id = topo.next_trap_id.saturating_add(1);

        if let Some(mgr) = topo.device_mut(mgr_id) {
            mgr.snmp_manager.traps.push(SnmpTrapRecord {
                id: trap_id,
                uptime_ticks,
                agent_id,
                agent_name: agent_name.clone(),
                src_ip: actual_src,
                dst_ip: host_ip,
                version: ver.clone(),
                community: comm.clone(),
                kind,
                trap_oid: trap_oid.clone(),
                summary: summary.to_string(),
                varbinds,
            });
            if mgr.snmp_manager.traps.len() > 500 {
                mgr.snmp_manager.traps.remove(0);
            }
        }

        topo.snmp_events.push(SnmpNetEvent {
            src_dev: agent_id,
            src_ip: Some(actual_src),
            dst_ip: host_ip,
            pdu_type: "SNMPv2-Trap".into(),
            version: ver,
            community: comm,
            src_port: 161,
            dst_port: 162,
            oid_summary: format!("{} ({})", kind.name(), trap_oid),
            value_summary: summary.to_string(),
            success: true,
            fail_reason: String::new(),
            rtt_ms: net_res.rtt_ms,
            encrypted: net_res.encrypted,
            tunnel: net_res.tunnel,
            nat: net_res.nat,
            l3_path: net_res.path,
            round_trip: false,
        });
        delivered += 1;
    }

    delivered
}

/// Уведомление об изменении состояния физического/беспроводного порта (linkUp / linkDown Trap).
pub fn notify_port_state_change(
    topo: &mut Topology,
    agent_id: DevId,
    port_idx: usize,
    new_enabled: bool,
) -> usize {
    let Some(dev) = topo.device(agent_id) else {
        return 0;
    };
    let Some(port) = dev.ports.get(port_idx) else {
        return 0;
    };
    let if_idx = port_idx + 1;
    let pname = port.name.clone();
    let if_type = match port.media {
        PortMedia::Wireless => "71 (ieee80211)",
        _ => "6 (ethernetCsmacd)",
    };
    let admin_str = if new_enabled { "1 (up)" } else { "2 (down)" };
    let oper_str = if new_enabled && port_has_carrier(topo, agent_id, port_idx) {
        "1 (up)"
    } else {
        "2 (down)"
    };
    let kind = if new_enabled {
        SnmpTrapKind::LinkUp
    } else {
        SnmpTrapKind::LinkDown
    };
    let summary = format!(
        "{}: интерфейс {pname} (ifIndex={if_idx}) перешёл в состояние {}",
        kind.name(),
        if new_enabled { "UP" } else { "DOWN" }
    );
    let vbs = vec![
        (
            format!(".1.3.6.1.2.1.2.2.1.1.{if_idx}"),
            format!("ifIndex.{if_idx}"),
            format!("Integer: {if_idx}"),
        ),
        (
            format!(".1.3.6.1.2.1.2.2.1.2.{if_idx}"),
            format!("ifDescr.{if_idx}"),
            format!("OctetString: {pname}"),
        ),
        (
            format!(".1.3.6.1.2.1.2.2.1.3.{if_idx}"),
            format!("ifType.{if_idx}"),
            format!("Integer: {if_type}"),
        ),
        (
            format!(".1.3.6.1.2.1.2.2.1.7.{if_idx}"),
            format!("ifAdminStatus.{if_idx}"),
            format!("Integer: {admin_str}"),
        ),
        (
            format!(".1.3.6.1.2.1.2.2.1.8.{if_idx}"),
            format!("ifOperStatus.{if_idx}"),
            format!("Integer: {oper_str}"),
        ),
    ];
    emit_trap(topo, agent_id, kind, &summary, vbs)
}

/// Уведомление об изменении конфигурации устройства (entConfigChange / ciscoConfigManEvent).
pub fn notify_config_change(topo: &mut Topology, agent_id: DevId, detail: &str) -> usize {
    emit_trap(
        topo,
        agent_id,
        SnmpTrapKind::ConfigChange,
        &format!("entConfigChange: {detail}"),
        vec![(
            ".1.3.6.1.4.1.9.9.43.1.1.6.1.3.1".into(),
            "ccmHistoryEventCommandSource".into(),
            format!("OctetString: {detail}"),
        )],
    )
}

/// Ручная отправка тестового или coldStart Trap с агента (для быстрой проверки SNMP Manager).
pub fn emit_test_trap(
    topo: &mut Topology,
    agent_id: DevId,
    kind: SnmpTrapKind,
    note: &str,
) -> Result<usize, String> {
    let Some(dev) = topo.device(agent_id) else {
        return Err("Устройство не найдено".to_string());
    };
    if !dev.snmp.enabled {
        return Err("SNMP-агент выключен (включите: snmp-server community public ro)".to_string());
    }
    if !dev.snmp.traps {
        return Err("Ловушки SNMP выключены (включите: snmp-server enable traps)".to_string());
    }
    if dev.snmp.effective_trap_hosts().is_empty() {
        return Err("Не задан получатель ловушек (укажите: snmp-server host <IP>)".to_string());
    }
    let msg = if note.trim().is_empty() {
        format!("{}: диагностическое уведомление от {}", kind.name(), dev.name)
    } else {
        format!("{}: {}", kind.name(), note.trim())
    };
    let count = emit_trap(
        topo,
        agent_id,
        kind,
        &msg,
        vec![(
            ".1.3.6.1.4.1.35265.1.999.1.0".into(),
            "ntsTrapMessage.0".into(),
            format!("OctetString: {msg}"),
        )],
    );
    Ok(count)
}


#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::CliSession;
    use crate::format;

    fn make_snmp_lab() -> (Topology, DevId, DevId, DevId) {
        let mut t = Topology::empty();
        let mgr = t.add_device(DevKind::Pc, (100.0, 200.0));
        let sw = t.add_device(DevKind::Mes2408, (300.0, 200.0));
        let rtr = t.add_device(DevKind::Esr100, (500.0, 200.0));

        let _ = t.connect(
            Endpoint { dev: mgr, port: 0 },
            Endpoint { dev: sw, port: 0 },
            CableType::Straight,
        );
        let _ = t.connect(
            Endpoint { dev: sw, port: 1 },
            Endpoint { dev: rtr, port: 0 },
            CableType::Straight,
        );

        if let Some(d) = t.device_mut(mgr) {
            d.name = "SNMP-Manager-PC".to_string();
            d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 1, 10), 24));
            d.gateway = Some(Ipv4Addr::new(192, 168, 1, 1));
            d.snmp_manager.enabled = true;
        }
        if let Some(d) = t.device_mut(rtr) {
            d.name = "R1-Core".to_string();
            d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 1, 1), 24));
            d.ports[1].ip = Some(Ipv4Net::new(Ipv4Addr::new(10, 10, 10, 1), 30));
            d.snmp.set_community("public", "ro");
            d.snmp.set_community("private", "rw");
            d.snmp.location = "Server Room 1".to_string();
            d.snmp.contact = "admin@nts.local".to_string();
            d.snmp.traps = true;
            d.snmp.add_trap_host(Ipv4Addr::new(192, 168, 1, 10), Some("2c"), Some("public"));
        }
        (t, mgr, sw, rtr)
    }

    #[test]
    fn snmp_get_getnext_getbulk_and_walk() {
        let (mut t, mgr, _sw, rtr) = make_snmp_lab();

        // 1. Get sysName.0
        let get_name = SnmpRequest {
            target: "192.168.1.1".into(),
            port: 161,
            community: "public".into(),
            version: "2c".into(),
            oid: ".1.3.6.1.2.1.1.5.0".into(),
            op: SnmpOp::Get,
        };
        let r = execute_request(&mut t, mgr, &get_name).expect("Get sysName.0");
        assert_eq!(r.rows.len(), 1);
        assert_eq!(r.rows[0].name, "sysName.0");
        assert_eq!(r.rows[0].value, "R1-Core");

        // 2. GetNext от корня system (.1.3.6.1.2.1.1) должен вернуть sysDescr.0 (.1.3.6.1.2.1.1.1.0), затем sysObjectID.0
        let gn1 = execute_request(
            &mut t,
            mgr,
            &SnmpRequest {
                oid: ".1.3.6.1.2.1.1".into(),
                op: SnmpOp::GetNext,
                ..get_name.clone()
            },
        )
        .expect("GetNext 1");
        assert_eq!(gn1.rows[0].oid, ".1.3.6.1.2.1.1.1.0");
        assert_eq!(gn1.next_oid.as_deref(), Some(".1.3.6.1.2.1.1.1.0"));

        let gn2 = execute_request(
            &mut t,
            mgr,
            &SnmpRequest {
                oid: gn1.next_oid.unwrap(),
                op: SnmpOp::GetNext,
                ..get_name.clone()
            },
        )
        .expect("GetNext 2");
        assert_eq!(gn2.rows[0].oid, ".1.3.6.1.2.1.1.2.0");

        // 3. GetBulk: в SNMPv1 запрещён, в SNMPv2c возвращает пачку объектов
        let bulk_v1 = execute_request(
            &mut t,
            mgr,
            &SnmpRequest {
                version: "1".into(),
                oid: ".1.3.6.1.2.1.1".into(),
                op: SnmpOp::GetBulk { max_repetitions: 5 },
                ..get_name.clone()
            },
        );
        assert!(bulk_v1.is_err(), "GetBulk не должен работать в SNMPv1");

        let bulk_v2 = execute_request(
            &mut t,
            mgr,
            &SnmpRequest {
                version: "2c".into(),
                oid: ".1.3.6.1.2.1.1".into(),
                op: SnmpOp::GetBulk { max_repetitions: 5 },
                ..get_name.clone()
            },
        )
        .expect("GetBulk v2c");
        assert_eq!(bulk_v2.rows.len(), 5);

        // 4. Walk по группе system (.1.3.6.1.2.1.1) — ровно 7 стандартных объектов RFC1213
        let walk_sys = execute_request(
            &mut t,
            mgr,
            &SnmpRequest {
                oid: "system".into(),
                op: SnmpOp::Walk,
                ..get_name.clone()
            },
        )
        .expect("Walk system");
        assert_eq!(walk_sys.rows.len(), 7);

        // 5. Walk по группе interfaces (.1.3.6.1.2.1.2) — ifNumber.0 + 8 колонок * число портов
        let port_cnt = t.device(rtr).unwrap().ports.len();
        let walk_if = execute_request(
            &mut t,
            mgr,
            &SnmpRequest {
                oid: ".1.3.6.1.2.1.2".into(),
                op: SnmpOp::Walk,
                ..get_name
            },
        )
        .expect("Walk interfaces");
        assert_eq!(walk_if.rows.len(), 1 + 8 * port_cnt);
    }

    #[test]
    fn snmp_set_permissions_and_auth_failure_traps() {
        let (mut t, mgr, _sw, rtr) = make_snmp_lab();

        // 1. Запрос с чужой community "wrong" -> отказ, snmpInBadCommunityNames++, authenticationFailure Trap
        let bad_get = SnmpRequest {
            target: "192.168.1.1".into(),
            port: 161,
            community: "wrong".into(),
            version: "2c".into(),
            oid: "sysName.0".into(),
            op: SnmpOp::Get,
        };
        assert!(execute_request(&mut t, mgr, &bad_get).is_err());
        assert_eq!(t.device(rtr).unwrap().snmp.bad_communities, 1);
        assert_eq!(t.device(mgr).unwrap().snmp_manager.traps.len(), 1);
        assert_eq!(
            t.device(mgr).unwrap().snmp_manager.traps[0].kind,
            SnmpTrapKind::AuthFailure
        );

        // 2. Попытка Set с ro-community "public" -> ошибка readOnly + ещё один authenticationFailure Trap
        let ro_set = SnmpRequest {
            target: "192.168.1.1".into(),
            port: 161,
            community: "public".into(),
            version: "2c".into(),
            oid: "sysLocation.0".into(),
            op: SnmpOp::Set {
                value_type: "OctetString".into(),
                value: "Unauthorized".into(),
            },
        };
        assert!(execute_request(&mut t, mgr, &ro_set).is_err());
        assert_eq!(t.device(mgr).unwrap().snmp_manager.traps.len(), 2);

        // 3. Успешный Set с rw-community "private" меняет sysLocation.0 и sysName.0 + шлёт entConfigChange Trap
        let rw_set = SnmpRequest {
            target: "192.168.1.1".into(),
            port: 161,
            community: "private".into(),
            version: "2c".into(),
            oid: ".1.3.6.1.2.1.1.6.0".into(),
            op: SnmpOp::Set {
                value_type: "OctetString".into(),
                value: "Vladivostok DC-2".into(),
            },
        };
        execute_request(&mut t, mgr, &rw_set).expect("RW Set sysLocation.0");
        assert_eq!(t.device(rtr).unwrap().snmp.location, "Vladivostok DC-2");
        assert_eq!(
            t.device(mgr).unwrap().snmp_manager.traps.last().unwrap().kind,
            SnmpTrapKind::ConfigChange
        );

        // 4. Попытка Set на read-only объект sysDescr.0 с rw-community -> notWritable
        let ro_obj_set = SnmpRequest {
            target: "192.168.1.1".into(),
            port: 161,
            community: "private".into(),
            version: "2c".into(),
            oid: ".1.3.6.1.2.1.1.1.0".into(),
            op: SnmpOp::Set {
                value_type: "OctetString".into(),
                value: "Fake OS".into(),
            },
        };
        let err = execute_request(&mut t, mgr, &ro_obj_set).unwrap_err();
        assert!(err.contains("notWritable"), "{err}");
    }

    #[test]
    fn cli_traps_linkdown_linkup_write_and_end_device_snmp_cli() {
        let (mut t, mgr, _sw, rtr) = make_snmp_lab();

        // На маршрутизаторе через IOS CLI выключаем и включаем порт gi1/0/2, сохраняем конфиг и шлём coldStart
        let mut rs = CliSession::new(&t, rtr);
        rs.execute(&mut t, "enable");
        rs.execute(&mut t, "configure terminal");
        rs.execute(&mut t, "interface gi1/0/2");
        rs.execute(&mut t, "shutdown");
        rs.execute(&mut t, "no shutdown");
        rs.execute(&mut t, "exit");
        rs.execute(&mut t, "hostname R1-Edge");
        rs.execute(&mut t, "end");
        rs.execute(&mut t, "write memory");
        rs.execute(&mut t, "test snmp trap coldstart");

        let traps = &t.device(mgr).unwrap().snmp_manager.traps;
        let kinds: Vec<SnmpTrapKind> = traps.iter().map(|x| x.kind).collect();
        assert!(kinds.contains(&SnmpTrapKind::LinkDown), "должен быть linkDown: {kinds:?}");
        assert!(kinds.contains(&SnmpTrapKind::LinkUp), "должен быть linkUp: {kinds:?}");
        assert!(kinds.contains(&SnmpTrapKind::ConfigChange), "должен быть entConfigChange: {kinds:?}");
        assert!(kinds.contains(&SnmpTrapKind::ColdStart), "должен быть coldStart: {kinds:?}");

        // На ПК-менеджере проверяем CLI команды snmpget, snmpset, snmpwalk и show snmp traps
        let mut ps = CliSession::new(&t, mgr);
        ps.execute(&mut t, "snmpget 192.168.1.1 public sysName.0");
        ps.execute(&mut t, "snmpset 192.168.1.1 private sysContact.0 noc-team@nts.local");
        assert_eq!(t.device(rtr).unwrap().snmp.contact, "noc-team@nts.local");

        let traps_text = crate::cli::show_snmp_traps(&t, mgr);
        assert!(traps_text.contains("linkDown"), "{traps_text}");
        assert!(traps_text.contains("linkUp"), "{traps_text}");
        assert!(traps_text.contains("coldStart"), "{traps_text}");
    }

    #[test]
    fn acl_filters_snmp_udp_161_and_traps_udp_162_independently_of_icmp() {
        let (mut t, mgr, _sw, rtr) = make_snmp_lab();

        // Применяем на входящем LAN-порту роутера extended ACL, запрещающий UDP 161, но разрешающий весь остальной IP (ICMP и исходящие Trap UDP 162)
        if let Some(r) = t.device_mut(rtr) {
            let mut acl = Acl::new("BLOCK_SNMP_QUERY", AclKind::Extended);
            acl.rules.push(AclRule {
                action: AclAction::Deny,
                proto: "udp".into(),
                src: None,
                dst: None,
                dst_port: Some(161),
            });
            acl.rules.push(AclRule {
                action: AclAction::Permit,
                proto: "ip".into(),
                src: None,
                dst: None,
                dst_port: None,
            });
            r.acls.push(acl);
            r.ports[0].acl_in = Some("BLOCK_SNMP_QUERY".into());
        }

        // ICMP ping продолжает работать!
        let ping_ok = engine::simulate_ping(&t, mgr, Ipv4Addr::new(192, 168, 1, 1), None);
        assert!(ping_ok.success, "ICMP не должен блокироваться правилом UDP 161");

        // А MIB Browser запрос (UDP 161) блокируется ACL!
        let get_blocked = execute_request(
            &mut t,
            mgr,
            &SnmpRequest {
                target: "192.168.1.1".into(),
                port: 161,
                community: "public".into(),
                version: "2c".into(),
                oid: "sysName.0".into(),
                op: SnmpOp::Get,
            },
        );
        assert!(get_blocked.is_err());
        assert!(get_blocked.unwrap_err().contains("BLOCK_SNMP_QUERY"));

        // Теперь блокируем исходящий UDP 162 (SNMP Trap) с роутера к менеджеру
        if let Some(r) = t.device_mut(rtr) {
            r.ports[0].acl_in = None;
            let mut acl_trap = Acl::new("BLOCK_SNMP_TRAP", AclKind::Extended);
            acl_trap.rules.push(AclRule {
                action: AclAction::Deny,
                proto: "udp".into(),
                src: None,
                dst: None,
                dst_port: Some(162),
            });
            acl_trap.rules.push(AclRule {
                action: AclAction::Permit,
                proto: "ip".into(),
                src: None,
                dst: None,
                dst_port: None,
            });
            r.acls.push(acl_trap);
            r.ports[0].acl_out = Some("BLOCK_SNMP_TRAP".into());
        }

        let before = t.device(mgr).unwrap().snmp_manager.traps.len();
        let delivered = notify_port_state_change(&mut t, rtr, 1, false);
        assert_eq!(delivered, 0, "ACL на UDP 162 обязан заблокировать доставку Trap");
        assert_eq!(t.device(mgr).unwrap().snmp_manager.traps.len(), before);
    }

    #[test]
    fn snmp_manager_toggle_filter_and_format_roundtrip() {
        let (mut t, mgr, _sw, rtr) = make_snmp_lab();

        // Фильтр community на SNMP Manager: ждём "secops", а роутер шлёт "public" -> не принимается
        if let Some(m) = t.device_mut(mgr) {
            m.snmp_manager.community_filter = "secops".into();
        }
        assert_eq!(notify_config_change(&mut t, rtr, "change 1"), 0);

        // Меняем фильтр на "public" -> принимается!
        if let Some(m) = t.device_mut(mgr) {
            m.snmp_manager.community_filter = "public".into();
        }
        assert_eq!(notify_config_change(&mut t, rtr, "change 2"), 1);

        // Выключаем SNMP Manager приёмник -> не принимается!
        if let Some(m) = t.device_mut(mgr) {
            m.snmp_manager.enabled = false;
        }
        assert_eq!(notify_config_change(&mut t, rtr, "change 3"), 0);

        // Проверяем сохранение и загрузку .ept (multi-community ro+rw, trap_hosts, SNMP_MGR)
        let saved = format::save(&t);
        let loaded = format::load(&saved).expect("format load snmp");
        let lr = loaded.device(rtr).unwrap();
        assert!(lr.snmp.allows_read("public"));
        assert!(!lr.snmp.allows_write("public"));
        assert!(lr.snmp.allows_write("private"));
        assert_eq!(lr.snmp.effective_trap_hosts().len(), 1);
        let lm = loaded.device(mgr).unwrap();
        assert!(!lm.snmp_manager.enabled);
        assert_eq!(lm.snmp_manager.community_filter, "public");
    }
}
