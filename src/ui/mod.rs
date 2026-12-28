//! GUI приложения: панели, палитра оборудования, инспектор, диалоги,
//! демонстрационная топология и связка с движком/CLI.

pub mod canvas;
pub mod device;
pub mod icons;
pub mod security;
pub mod shell;
pub mod terminal;
pub mod wifi;
pub mod theme;

use crate::cli::{self, CliSession, LineKind};
use crate::engine;
use crate::format;
use crate::model::*;
use crate::prog;
use crate::settings::{BgMode, Settings};
use egui::{Align, Align2, FontId, Frame, Layout, Margin, RichText, Sense, Stroke, Ui, Vec2};
use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

pub const APP_NAME: &str = "Net Topology Simulator (NTS)";
pub const APP_VERSION: &str = "2.0.0";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Tool {
    Select,
    Connect,
    Delete,
    SimplePdu,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum RightTab {
    Simulation,
    Device,
    Security,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BottomTab {
    Cli,
    Config,
    Program,
    Log,
    Pdu,
    Simulation,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Dialog {
    None,
    Open,
    SaveAs,
    Ping,
    Settings,
    About,
    Help,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CtxTarget {
    Device(DevId),
    Link(LinkId),
    Canvas,
}

#[derive(Clone, Copy, Debug)]
pub struct CtxMenu {
    pub pos: egui::Pos2,
    pub target: CtxTarget,
    pub opened_at: f32,
}

#[derive(Clone)]
pub struct PduRecord {
    pub text: String,
    pub src: Option<Ipv4Addr>,
    pub dst: Option<Ipv4Addr>,
    pub success: bool,
    pub rtt_ms: u32,
    pub encrypted: bool,
    pub tunnel: bool,
    pub nat: Vec<String>,
    pub fail_hop: Option<usize>,
    pub fail_reason: String,
    pub hops: Vec<String>,
    pub snmp: Option<SnmpNetEvent>,
}

pub fn sim_protocol_list() -> Vec<(String, bool)> {
    [
        "Ethernet", "IPv4", "ICMP", "ARP", "802.1Q (VLAN)", "NAT (PAT)", "GRE",
        "ESP (IPsec)", "OSPF", "RIP", "DHCP", "DNS", "HTTP", "LLDP", "SNMP", "STP", "CDP", "DTP",
    ]
    .iter()
    .map(|s| ((*s).to_string(), false))
    .collect()
}

fn pseudo_checksum(seed: u32) -> String {
    format!("0x{:04X}", (seed ^ 0x5a5a) & 0xffff)
}

fn pseudo_hex(seed: u32, bytes: usize) -> String {
    let mut s = String::new();
    let mut x = seed | 1;
    for _ in 0..bytes {
        x = x.wrapping_mul(1103515245).wrapping_add(12345);
        s.push_str(&format!("{:02X} ", (x >> 16) & 0xff));
    }
    s.trim().to_string()
}

/// Вычисляет состояние шифрования IPsec на конкретном хопе (входящем и исходящем)
/// для текущего плеча (прямого или обратного):
/// - до шифрующего маршрутизатора: (false, false)
/// - на шифрующем маршрутизаторе: (false, true) — вошёл открытым, вышел зашифрованным ESP
/// - на транзите между маршрутизаторами (Media Bridge и др.): (true, true) — полностью зашифрован
/// - на расшифровывающем маршрутизаторе: (true, false) — вошёл зашифрованным ESP, вышел открытым
/// - после расшифровывающего маршрутизатора: (false, false) — снова открытый пакет в LAN.
fn ipsec_hop_state(
    topo: &Topology,
    path: &[DevId],
    hop: usize,
    encrypted: bool,
) -> (bool, bool, Option<(Device, CryptoMap)>) {
    if !encrypted || path.is_empty() {
        return (false, false, None);
    }
    let has_repeat = path.len() >= 3
        && path.iter().any(|id| path.iter().filter(|x| **x == *id).count() > 1);
    let dst_idx = if has_repeat {
        path.len() / 2
    } else {
        path.len().saturating_sub(1)
    };
    let (leg_start, leg_end) = if has_repeat && hop > dst_idx {
        (dst_idx, path.len() - 1)
    } else {
        (0, dst_idx.min(path.len() - 1))
    };

    let crypto_hops: Vec<usize> = (leg_start..=leg_end)
        .filter(|&i| {
            topo.device(path[i])
                .map(|d| d.ipsec.maps.iter().any(|m| m.enabled))
                .unwrap_or(false)
        })
        .collect();

    if crypto_hops.is_empty() {
        return (false, false, None);
    }
    let enc_hop = crypto_hops[0];
    let dec_hop = *crypto_hops.last().unwrap();
    let enc_dev_and_map = topo.device(path[enc_hop]).and_then(|d| {
        let m = d.ipsec.maps.iter().find(|m| m.enabled)?;
        Some((d.clone(), m.clone()))
    });

    if enc_hop == dec_hop {
        // Только один крипто-маршрутизатор на плече (например, обрыв на полпути).
        let in_enc = hop > enc_hop;
        let out_enc = hop >= enc_hop;
        return (in_enc, out_enc, enc_dev_and_map);
    }
    let in_enc = hop > enc_hop && hop <= dec_hop;
    let out_enc = hop >= enc_hop && hop < dec_hop;
    (in_enc, out_enc, enc_dev_and_map)
}

fn build_packet_info(app: &App, rec: &PduRecord, hop: usize, path: &[DevId]) -> PacketInfoData {
    let dev_id = path.get(hop).copied().unwrap_or(0);
    let dev = app.topo.device(dev_id);
    let dev_name = dev.map(|d| d.name.clone()).unwrap_or_else(|| "?".to_string());
    let is_call = rec.text.starts_with("CALL");
    let orig_src = rec.src.unwrap_or(Ipv4Addr::UNSPECIFIED);
    let orig_dst = rec.dst.unwrap_or(Ipv4Addr::UNSPECIFIED);
    // Обратное плечо round-trip: адреса меняются местами (Echo Reply).
    let has_repeat = path.len() >= 3
        && path.iter().any(|id| path.iter().filter(|x| **x == *id).count() > 1);
    let dst_idx = if has_repeat {
        path.len() / 2
    } else {
        path.len().saturating_sub(1)
    };
    let return_leg = has_repeat && hop > dst_idx;
    let (src_ip, dst_ip) = if return_leg {
        (orig_dst, orig_src)
    } else {
        (orig_src, orig_dst)
    };
    let seq = (hop + 1) as u16;

    let port_between = |a: DevId, b: DevId| -> Option<(usize, usize)> {
        if let Some(link) = app
            .topo
            .links
            .iter()
            .find(|l| (l.a.dev == a && l.b.dev == b) || (l.a.dev == b && l.b.dev == a))
        {
            return if link.a.dev == a {
                Some((link.a.port, link.b.port))
            } else {
                Some((link.b.port, link.a.port))
            };
        }
        // Беспроводной хоп: wlan-порты обоих устройств.
        let wa = app.topo.device(a)?.ports.iter().position(|p| p.media == PortMedia::Wireless)?;
        let wb = app.topo.device(b)?.ports.iter().position(|p| p.media == PortMedia::Wireless)?;
        Some((wa, wb))
    };
    let mac_of = |dev_id: DevId, port: usize| -> String {
        app.topo
            .device(dev_id)
            .and_then(|d| d.ports.get(port))
            .map(|p| p.mac.clone())
            .unwrap_or_else(|| "—".to_string())
    };
    let in_port = if hop > 0 {
        path.get(hop - 1).and_then(|prev| port_between(*prev, dev_id)).map(|(_, p)| p)
    } else {
        None
    };
    let out_port = path
        .get(hop + 1)
        .and_then(|next| port_between(dev_id, *next))
        .map(|(p, _)| p);
    let src_mac = match (path.first(), in_port) {
        (Some(first), Some(ip)) if hop == 0 => mac_of(*first, ip),
        (_, Some(ip)) => mac_of(dev_id, ip),
        (Some(first), None) => mac_of(*first, 0),
        _ => "—".to_string(),
    };
    let dst_mac = match (path.last(), out_port) {
        (Some(last), Some(op)) if hop + 1 >= path.len() => mac_of(*last, op),
        (_, Some(op)) => mac_of(dev_id, op),
        (Some(last), None) => mac_of(*last, 0),
        _ => "—".to_string(),
    };

    let mut layers: Vec<(String, Vec<(String, String)>)> = Vec::new();
    layers.push((
        "Ethernet II".to_string(),
        vec![
            ("PREAMBLE".into(), "10101010 10101010 ... 10101011 (7 байт)".into()),
            ("SFD".into(), "10101011".into()),
            ("DEST ADDR".into(), dst_mac.clone()),
            ("SRC ADDR".into(), src_mac.clone()),
            ("TYPE".into(), "0x0800 (IPv4)".into()),
            ("DATA".into(), "переменная длина".into()),
            ("FCS".into(), pseudo_checksum(u32::from(dst_ip) ^ seq as u32)),
        ],
    ));

    // 802.1Q, если входной или выходной порт устройства — trunk/access с VLAN
    let mut vid: Option<u16> = None;
    if let Some(d) = dev {
        for idx in [in_port, out_port].into_iter().flatten() {
            if let Some(port) = d.ports.get(idx) {
                match port.mode {
                    PortMode::Trunk { native, .. } => vid = Some(native),
                    PortMode::Access(v) if v != 1 => vid = Some(v),
                    _ => {}
                }
            }
        }
    }
    if let Some(v) = vid {
        layers.push((
            "802.1Q (VLAN)".to_string(),
            vec![
                ("TPID".into(), "0x8100".into()),
                ("PCP".into(), "0".into()),
                ("DEI".into(), "0".into()),
                ("VID".into(), v.to_string()),
            ],
        ));
    }

    // IPsec: точное пошаговое состояние шифрования (входящий / исходящий пакет на текущем хопе).
    let (in_encrypted, out_encrypted, ipsec_dev) =
        ipsec_hop_state(&app.topo, path, hop, rec.encrypted);
    let encrypted_transit = in_encrypted && out_encrypted;
    let encrypting_here = !in_encrypted && out_encrypted;
    let decrypting_here = in_encrypted && !out_encrypted;
    let any_ipsec_here = in_encrypted || out_encrypted;

    let outer_pair: Option<(Ipv4Addr, Ipv4Addr)> = if any_ipsec_here {
        ipsec_dev.as_ref().map(|(pd, map)| {
            let osrc = pd
                .tunnels
                .iter()
                .find(|t| t.enabled)
                .and_then(|t| t.source)
                .or_else(|| pd.l3_ifaces().first().map(|(_, n)| n.addr))
                .unwrap_or(src_ip);
            (osrc, map.peer)
        })
    } else {
        None
    };

    if any_ipsec_here {
        if let Some((_, map)) = &ipsec_dev {
            let (outer_src, outer_dst) = outer_pair.unwrap_or((src_ip, map.peer));
            layers.push((
                "IPv4 (внешний, IPsec-туннель)".to_string(),
                vec![
                    ("VER".into(), "4".into()),
                    ("IHL".into(), "5".into()),
                    ("TTL".into(), (255usize.saturating_sub(hop)).to_string()),
                    ("PROTOCOL".into(), "50 (ESP)".into()),
                    ("SRC IP".into(), outer_src.to_string()),
                    ("DST IP".into(), outer_dst.to_string()),
                    ("HEADER CHECKSUM".into(), pseudo_checksum(u32::from(outer_src))),
                ],
            ));
            let seed = u32::from(dst_ip) ^ (seq as u32) << 8;
            layers.push((
                "ESP (IPsec)".to_string(),
                vec![
                    ("SPI".into(), format!("0x{:08X}", seed)),
                    ("SEQ NUMBER".into(), seq.to_string()),
                    ("Криптография".into(), format!("{} · peer {}", map.transform, outer_dst)),
                    ("Ключ (PSK)".into(), "*****".into()),
                    ("DATA (зашифрованная полезная нагрузка)".into(), pseudo_hex(seed, 24)),
                    ("ICV".into(), pseudo_checksum(seed ^ 0xE59)),
                ],
            ));
        }
    }

    // GRE
    if rec.tunnel && any_ipsec_here {
        if let Some(d) = dev {
            if let Some(tun) = d.tunnels.iter().find(|t| t.enabled) {
                layers.push((
                    "GRE".to_string(),
                    vec![
                        ("SOURCE".into(), tun.source.map(|i| i.to_string()).unwrap_or_else(|| "—".into())),
                        ("DESTINATION".into(), tun.dest.map(|i| i.to_string()).unwrap_or_else(|| "—".into())),
                        ("PROTOCOL TYPE".into(), "0x0800 (IPv4 внутри)".into()),
                        ("Флаги".into(), if tun.keepalive { "keepalive" } else { "—" }.into()),
                    ],
                ));
            }
        }
    }

    // NAT
    if !rec.nat.is_empty() && dev.map(|d| d.nat.enabled).unwrap_or(false) {
        let mut fields = Vec::new();
        for (i, line) in rec.nat.iter().enumerate() {
            fields.push((format!("Трансляция {}", i + 1), line.clone()));
        }
        layers.push(("NAT (PAT)".to_string(), fields));
    }

    if rec.text.starts_with("ARP") {
        let is_reply = rec.text.starts_with("ARP Reply");
        layers.push((
            "ARP".to_string(),
            vec![
                ("HW TYPE".into(), "1 (Ethernet)".into()),
                ("PROTOCOL TYPE".into(), "0x0800 (IPv4)".into()),
                ("OP".into(), if is_reply { "2 (ARP Reply)".into() } else { "1 (ARP Request)".into() }),
                ("SHA (Sender MAC)".into(), src_mac.clone()),
                ("SPA (Sender IP)".into(), src_ip.to_string()),
                (
                    "THA (Target MAC)".into(),
                    if is_reply { dst_mac.clone() } else { "FF:FF:FF:FF:FF:FF (broadcast)".into() },
                ),
                ("TPA (Target IP)".into(), dst_ip.to_string()),
            ],
        ));
    }
    let inner_encrypted = encrypted_transit;
    if !inner_encrypted && !rec.text.starts_with("ARP") {
        let is_snmp = rec.snmp.is_some();
        let txt_up = rec.text.to_ascii_uppercase();
        let is_http = txt_up.contains("HTTP") || txt_up.contains("TCP");
        let is_dns = txt_up.contains("DNS");
        let is_dhcp = txt_up.contains("DHCP");
        let is_ospf = txt_up.contains("OSPF");
        let is_rip = txt_up.contains("RIP");
        let is_iot = txt_up.contains("IOT");
        let proto = if is_ospf {
            "89 (OSPF)"
        } else if is_http || is_iot {
            "6 (TCP)"
        } else if is_call || is_snmp || is_dns || is_dhcp || is_rip {
            "17 (UDP)"
        } else {
            "1 (ICMP)"
        };
        layers.push((
            "IPv4".to_string(),
            vec![
                ("VER".into(), "4".into()),
                ("IHL".into(), "5".into()),
                ("TOTAL LENGTH".into(), if is_snmp { "96".into() } else if is_http { "128".into() } else if is_call { "64".into() } else { "52".into() }),
                ("TTL".into(), (255usize.saturating_sub(hop)).to_string()),
                ("PROTOCOL".into(), proto.into()),
                ("SRC IP".into(), src_ip.to_string()),
                ("DST IP".into(), dst_ip.to_string()),
                ("HEADER CHECKSUM".into(), pseudo_checksum(u32::from(src_ip) ^ u32::from(dst_ip))),
                ("FLAGS".into(), "0x0000".into()),
                ("FRAGMENT OFFSET".into(), "0x0000".into()),
            ],
        ));
        if let Some(sn) = &rec.snmp {
            let (sport, dport) = if return_leg {
                (sn.dst_port, sn.src_port)
            } else {
                (sn.src_port, sn.dst_port)
            };
            let pdu_kind = if return_leg {
                "GetResponse".to_string()
            } else {
                sn.pdu_type.clone()
            };
            layers.push((
                "UDP".to_string(),
                vec![
                    ("SRC PORT".into(), sport.to_string()),
                    (
                        "DST PORT".into(),
                        if dport == 161 {
                            "161 (SNMP Agent)".into()
                        } else if dport == 162 {
                            "162 (SNMP Trap Receiver)".into()
                        } else {
                            dport.to_string()
                        },
                    ),
                    ("LENGTH".into(), "76".into()),
                    ("CHECKSUM".into(), pseudo_checksum(seq as u32 ^ dport as u32)),
                ],
            ));
            layers.push((
                "SNMP".to_string(),
                vec![
                    ("VERSION".into(), format!("SNMPv{}", sn.version)),
                    ("COMMUNITY".into(), sn.community.clone()),
                    ("PDU TYPE".into(), pdu_kind),
                    ("REQUEST ID".into(), format!("0x{:04X}", 0x1610u32 ^ seq as u32)),
                    ("ERROR STATUS".into(), if sn.success { "0 (noError)".into() } else { sn.fail_reason.clone() }),
                    ("OID / TRAP".into(), sn.oid_summary.clone()),
                    ("VARBIND / VALUE".into(), sn.value_summary.clone()),
                ],
            ));
        } else if is_http || is_iot {
            let dport = if txt_up.contains("HTTPS") || txt_up.contains("TLS") || txt_up.contains("ГОСТ") {
                "443 (HTTPS / TLS)"
            } else {
                "80 (HTTP)"
            };
            layers.push((
                "TCP".to_string(),
                vec![
                    ("SRC PORT".into(), (49152 + (seq % 1000)).to_string()),
                    ("DST PORT".into(), dport.into()),
                    ("FLAGS".into(), if return_leg { "SYN, ACK (0x12)".into() } else { "SYN / PSH, ACK".into() }),
                    ("SEQ NUMBER".into(), (1000 + seq as u32 * 64).to_string()),
                    ("WINDOW".into(), "65535".into()),
                ],
            ));
            layers.push((
                if is_iot { "IoT Application / СКЗИ".into() } else { "HTTP / L7".into() },
                vec![
                    ("PAYLOAD".into(), rec.text.clone()),
                    ("CRYPTO".into(), if dport.contains("443") { "Зашифровано (TLS / СКЗИ ГОСТ)".into() } else { "Открытый текст".into() }),
                ],
            ));
        } else if is_dns {
            layers.push((
                "UDP".to_string(),
                vec![
                    ("SRC PORT".into(), "53120".into()),
                    ("DST PORT".into(), "53 (DNS)".into()),
                    ("LENGTH".into(), "48".into()),
                ],
            ));
            layers.push((
                "DNS".to_string(),
                vec![
                    ("TYPE".into(), if return_leg { "Standard query response (A)".into() } else { "Standard query (A)".into() }),
                    ("QUERY".into(), rec.text.clone()),
                ],
            ));
        } else if is_dhcp {
            layers.push((
                "UDP".to_string(),
                vec![
                    ("SRC PORT".into(), "68 (BOOTP Client)".into()),
                    ("DST PORT".into(), "67 (BOOTP Server)".into()),
                    ("LENGTH".into(), "308".into()),
                ],
            ));
            layers.push((
                "DHCP (DORA)".to_string(),
                vec![
                    ("MESSAGE".into(), if return_leg { "DHCP Offer / ACK".into() } else { "DHCP Discover / Request".into() }),
                    ("INFO".into(), rec.text.clone()),
                ],
            ));
        } else if is_ospf {
            layers.push((
                "OSPFv2".to_string(),
                vec![
                    ("TYPE".into(), "Hello / LSA Update".into()),
                    ("AREA".into(), "0.0.0.0".into()),
                    ("MULTICAST".into(), "224.0.0.5 (AllSPFRouters)".into()),
                ],
            ));
        } else if is_rip {
            layers.push((
                "UDP / RIPv2".to_string(),
                vec![
                    ("SRC/DST PORT".into(), "520 → 520".into()),
                    ("MULTICAST".into(), "224.0.0.9".into()),
                ],
            ));
        } else if is_call {
            layers.push((
                "UDP".to_string(),
                vec![
                    ("SRC PORT".into(), "5060".into()),
                    ("DST PORT".into(), "5060 (SIP) / 16384 (RTP)".into()),
                    ("LENGTH".into(), "28".into()),
                    ("CHECKSUM".into(), pseudo_checksum(seq as u32)),
                ],
            ));
            layers.push((
                "SIP / RTP".to_string(),
                vec![
                    ("Метод".into(), "INVITE (SIP) / RTP media".into()),
                    ("Seq".into(), seq.to_string()),
                    ("SSRC".into(), format!("0x{:08X}", 0x4e545300u32 ^ seq as u32)),
                ],
            ));
        } else {
            layers.push((
                "ICMP".to_string(),
                vec![
                    (
                        "TYPE".into(),
                        if return_leg {
                            "0 (Echo Reply)".into()
                        } else {
                            "8 (Echo Request)".into()
                        },
                    ),
                    ("CODE".into(), "0".into()),
                    ("CHECKSUM".into(), pseudo_checksum((seq as u32) << 16 ^ 0x0800)),
                    ("IDENTIFIER".into(), "0x4E54".into()),
                    ("SEQUENCE NUMBER".into(), seq.to_string()),
                    ("DATA".into(), "NTS-PDU-PACKET".into()),
                ],
            ));
        }
    }

    let mut notes: Vec<String> = Vec::new();
    if encrypting_here {
        notes.push(
            "IPsec: пакет пришёл из LAN в открытом виде, зашифрован ESP на этом маршрутизаторе и уходит в защищённый туннель."
                .to_string(),
        );
    } else if encrypted_transit {
        notes.push(
            "IPsec: пакет идёт в зашифрованном виде ESP — внутренние IP/ICMP скрыты до расшифровки на ответном маршрутизаторе."
                .to_string(),
        );
    } else if decrypting_here {
        notes.push(
            "IPsec: пакет прибыл зашифрованным (ESP), расшифрован на этом маршрутизаторе и далее идёт в LAN в открытом виде."
                .to_string(),
        );
    }
    if rec.tunnel && any_ipsec_here {
        notes.push("GRE: внутренний пакет инкапсулирован во внешний IPv4.".to_string());
    }
    if !rec.nat.is_empty() && dev.map(|d| d.nat.enabled).unwrap_or(false) {
        notes.push("NAT PAT: адрес отправителя заменён внешним IP маршрутизатора с портом.".to_string());
    }

    // OSI / Inbound / Outbound детали
    let fail_here = rec.fail_hop == Some(hop);
    let in_name = in_port
        .and_then(|i| dev.and_then(|d| d.ports.get(i)))
        .map(|p| p.name.clone())
        .unwrap_or_else(|| "— (источник)".to_string());
    let out_name = out_port
        .and_then(|i| dev.and_then(|d| d.ports.get(i)))
        .map(|p| p.name.clone())
        .unwrap_or_else(|| "— (получатель)".to_string());
    let ttl_in = 255usize.saturating_sub(hop);
    let ttl_out = if hop == 0 { 255 } else { ttl_in.saturating_sub(1) };
    let next_name = path
        .get(hop + 1)
        .and_then(|id| app.topo.device(*id))
        .map(|d| d.name.clone())
        .unwrap_or_else(|| "—".to_string());
    let media_ru = out_port
        .and_then(|i| dev.and_then(|d| d.ports.get(i)))
        .map(|p| match p.media {
            PortMedia::Copper => "медь (UTP)",
            PortMedia::Fiber => "оптика",
            PortMedia::Wireless => "Wi-Fi",
        })
        .unwrap_or("—");
    let drop_suffix = if fail_here {
        format!(" · ОТБРОШЕНО: {}", rec.fail_reason)
    } else {
        String::new()
    };
    let esp_seed = u32::from(dst_ip) ^ ((seq as u32) << 8);
    let esp_hex = pseudo_hex(esp_seed, 24);
    let l3_text = if encrypted_transit {
        match outer_pair {
            Some((osrc, odst)) => {
                format!("{osrc} -> {odst}, PROTO 50 (ESP), полезная нагрузка зашифрована{drop_suffix}")
            }
            None => format!("PROTO 50 (ESP), полезная нагрузка зашифрована{drop_suffix}"),
        }
    } else if encrypting_here {
        match outer_pair {
            Some((osrc, odst)) => format!(
                "Вход: {src_ip} -> {dst_ip} · Выход: шифрование ESP {osrc} -> {odst}{drop_suffix}"
            ),
            None => format!("{src_ip} -> {dst_ip} (шифрование ESP на выходе){drop_suffix}"),
        }
    } else if decrypting_here {
        format!("{src_ip} -> {dst_ip}, TTL {ttl_in} (расшифрован из ESP){drop_suffix}")
    } else {
        format!("{src_ip} -> {dst_ip}, TTL {ttl_in}{drop_suffix}")
    };
    let osi = vec![
        (
            "Layer 7 · Application".to_string(),
            if encrypted_transit {
                "— (зашифровано ESP: полезная нагрузка не видна)".to_string()
            } else if let Some(sn) = &rec.snmp {
                let pdu_kind = if return_leg { "GetResponse" } else { sn.pdu_type.as_str() };
                format!("SNMPv{} {pdu_kind} · {} · {}", sn.version, sn.oid_summary, sn.value_summary)
            } else if is_call {
                "SIP INVITE / RTP media".to_string()
            } else if rec.text.starts_with("ARP") {
                "—".to_string()
            } else if return_leg {
                "ICMP Echo Reply (данные NTS-PDU-PACKET)".to_string()
            } else {
                "ICMP Echo Request (данные NTS-PDU-PACKET)".to_string()
            },
        ),
        ("Layer 6 · Presentation".to_string(), "—".to_string()),
        ("Layer 5 · Session".to_string(), "—".to_string()),
        (
            "Layer 4 · Transport".to_string(),
            if encrypted_transit {
                format!("ESP · SPI 0x{esp_seed:08X} · SEQ {seq}")
            } else if let Some(sn) = &rec.snmp {
                let (sp, dp) = if return_leg { (sn.dst_port, sn.src_port) } else { (sn.src_port, sn.dst_port) };
                format!("UDP: {sp} -> {dp}")
            } else if is_call {
                "UDP: 5060 (SIP) / 16384 (RTP)".to_string()
            } else {
                "— (ICMP без портов)".to_string()
            },
        ),
        ("Layer 3 · Network".to_string(), l3_text),
        (
            "Layer 2 · Data Link".to_string(),
            format!("Ethernet {src_mac} -> {dst_mac}{}", if let Some(v) = vid { format!(" · 802.1Q VID {v}") } else { String::new() }),
        ),
        (
            "Layer 1 · Physical".to_string(),
            format!("{media_ru} · Preamble/SFD · исходящий порт {out_name}"),
        ),
    ];
    let mut inbound = vec![
        ("Входящий порт".into(), in_name.clone()),
        ("SRC MAC".into(), src_mac.clone()),
        ("DST MAC".into(), dst_mac.clone()),
        ("TTL (входящий)".into(), ttl_in.to_string()),
    ];
    if in_encrypted {
        if let Some((osrc, odst)) = outer_pair {
            inbound.push(("SRC IP (внешний)".into(), osrc.to_string()));
            inbound.push(("DST IP (внешний)".into(), odst.to_string()));
        }
        inbound.push(("PROTOCOL".into(), "50 (ESP)".into()));
        inbound.push(("DATA (зашифровано)".into(), esp_hex.clone()));
        inbound.push((
            "Шифрование".into(),
            if decrypting_here {
                "пакет прибыл зашифрованным (ESP), расшифрован на этом маршрутизаторе".into()
            } else {
                "ESP активен: внутренний IP/ICMP на этом устройстве не виден".into()
            },
        ));
    } else {
        inbound.push(("SRC IP".into(), src_ip.to_string()));
        inbound.push(("DST IP".into(), dst_ip.to_string()));
    }
    inbound.push((
        "Действие устройства".into(),
        if fail_here {
            format!("ОТБРОШЕН: {}", rec.fail_reason)
        } else if hop + 1 >= path.len() {
            "Доставлено получателю (decapsulation)".into()
        } else {
            "Переслано дальше (decapsulation -> маршрутизация -> encapsulation)".into()
        },
    ));
    let mut outbound: Vec<(String, String)> = if fail_here {
        vec![
            ("Исходящий порт".into(), "— (нет)".into()),
            ("SRC MAC".into(), src_mac.clone()),
            ("DST MAC".into(), dst_mac.clone()),
            ("TTL (исходящий)".into(), "—".into()),
            ("Следующее устройство".into(), "—".into()),
            ("Действие".into(), format!("ОТБРОШЕНО: {}", rec.fail_reason)),
        ]
    } else {
        vec![
            ("Исходящий порт".into(), out_name.clone()),
            ("SRC MAC".into(), src_mac.clone()),
            ("DST MAC".into(), dst_mac.clone()),
            ("TTL (исходящий)".into(), ttl_out.to_string()),
            ("Следующее устройство".into(), next_name.clone()),
        ]
    };
    if !fail_here {
        if out_encrypted {
            if let Some((osrc, odst)) = outer_pair {
                outbound.push(("SRC IP (внешний)".into(), osrc.to_string()));
                outbound.push(("DST IP (внешний)".into(), odst.to_string()));
            }
            outbound.push(("PROTOCOL".into(), "50 (ESP)".into()));
            outbound.push(("DATA (зашифровано)".into(), esp_hex.clone()));
            outbound.push((
                "ESP (IPsec)".into(),
                if encrypting_here {
                    "пакет зашифрован ESP на этом маршрутизаторе и уходит в туннель".into()
                } else {
                    "пакет уходит зашифрованным (ESP)".into()
                },
            ));
        } else {
            outbound.push(("SRC IP".into(), src_ip.to_string()));
            outbound.push(("DST IP".into(), dst_ip.to_string()));
            if decrypting_here {
                outbound.push((
                    "После расшифровки ESP".into(),
                    format!("{src_ip} -> {dst_ip} (открытый пакет в LAN)"),
                ));
            }
        }
    }
    if rec.tunnel && any_ipsec_here {
        outbound.push(("GRE".into(), "инкапсуляция во внешний IPv4".into()));
    }
    if !rec.nat.is_empty() && dev.map(|d| d.nat.enabled).unwrap_or(false) {
        outbound.push(("NAT PAT".into(), rec.nat.join("; ")));
    }

    PacketInfoData {
        title: format!("PDU Information at Device: {dev_name}"),
        layers,
        osi,
        inbound,
        outbound,
        note: if notes.is_empty() { None } else { Some(notes.join(" ")) },
        fail_note: if fail_here {
            Some(format!("Пакет отброшен на устройстве {dev_name}: {}", rec.fail_reason))
        } else {
            None
        },
    }
}

#[derive(Clone)]
pub enum SimTask {
    Ping(DevId, Ipv4Addr),
    ArpRequest { from: DevId, to: DevId, ip: Ipv4Addr },
    ArpReply { from: DevId, to: DevId, ip: Ipv4Addr },
    Snmp(SnmpNetEvent),
}

#[derive(Clone)]
pub struct PacketCapture {
    pub time_sec: f32,
    pub dev_id: DevId,
    pub device: String,
    pub layers: Vec<String>,
    pub text: String,
    pub rec_index: usize,
    pub hop: usize,
    pub path: Vec<DevId>,
}

#[derive(Clone)]
pub struct PacketInfoData {
    pub title: String,
    pub layers: Vec<(String, Vec<(String, String)>)>,
    pub osi: Vec<(String, String)>,
    pub inbound: Vec<(String, String)>,
    pub outbound: Vec<(String, String)>,
    pub note: Option<String>,
    pub fail_note: Option<String>,
}

pub struct Anim {
    pub fail_hop: Option<usize>,
    pub emitted: Vec<bool>,
    pub path: Vec<DevId>,
    pub t: f32,
    pub success: bool,
    pub label: String,
}

pub struct App {
    pub topo: Topology,
    pub file: Option<PathBuf>,
    pub dirty: bool,
    pub selected: Option<DevId>,
    pub selected_link: Option<LinkId>,
    pub tool: Tool,
    pub cable: CableType,
    pub pending: Option<Endpoint>,
    pub iface_picker: Option<DevId>,
    pub placing: Option<DevKind>,
    pub zoom: f32,
    pub pan: Vec2,
    pub palette_cat: Category,
    pub sessions: BTreeMap<DevId, CliSession>,
    pub cli_dev: Option<DevId>,
    pub cli_tabs: Vec<DevId>,
    pub cli_paste_open: bool,
    pub cli_paste_buf: String,
    pub bottom_tab: BottomTab,
    pub dialog: Dialog,
    pub dialog_text: String,
    pub status: String,
    pub log: Vec<String>,
    pub pdu: Vec<String>,
    pub pdu_records: Vec<PduRecord>,
    pub pdu_selected: Option<usize>,
    pub captures: Vec<PacketCapture>,
    pub sim_filter_open: bool,
    pub sim_filters: Vec<(String, bool)>,
    pub packet_info: Option<PacketInfoData>,
    pub packet_info_tab: u8,
    pub anim_env: Option<(egui::Rect, usize)>,
    pub sim_queue: std::collections::VecDeque<SimTask>,
    pub simple_src: Option<DevId>,
    pub scenario: Option<(String, String, bool)>,
    pub sim_next_at: f32,
    pub anim: Option<Anim>,
    pub settings: Settings,
    pub ctx_menu: Option<CtxMenu>,
    pub prog_out: BTreeMap<DevId, Vec<String>>,
    pub voip_number: String,
    pub voip_server: String,
    pub voip_protocol: String,
    pub voip_codec: String,
    pub call_target: String,
    pub ext_num: String,
    pub ext_ip: String,
    pub new_vlan: String,
    pub dev_window: Option<DevId>,
    pub dev_ui: Option<device::DeviceUi>,
    pub cli_window: Option<DevId>,
    pub cli_size: u8,
    pub cli_w: f32,
    pub cli_h: f32,
    pub cli_font: f32,
    pub cli_w_edit: f32,
    pub cli_h_edit: f32,
    pub cli_font_edit: f32,
    pub cli_settings_open: bool,
    pub cli_rev: u32,
    pub bg_tex: Option<egui::TextureHandle>,
    pub bg_key: String,
    pub glass_now: Option<u8>,
    pub bg_path_applied: String,
    pub close_confirm: bool,
    pub close_pending: bool,
    pub theme_dirty: bool,
    pub undo_stack: Vec<String>,
    pub redo_stack: Vec<String>,
    pub last_snapshot: String,
    pub last_track: f32,
    pub restoring: bool,
    pub simulation: bool,
    pub sim_paused: bool,
    pub canvas_rect: egui::Rect,
    pub name_buf: String,
    pub name_for: Option<DevId>,
    pub ip_buf: String,
    pub mask_buf: String,
    pub gw_buf: String,
    pub dns_buf: String,
    pub ping_src: Option<DevId>,
    pub ping_dst: String,
    pub last_dir: PathBuf,
    pub time: f32,
    pub focus_cli: bool,
    pub drag: Option<DragState>,
    pub fit_pending: bool,
    pub shot_path: Option<PathBuf>,
    pub shot_requested: bool,
    pub shot_wait: f32,
    pub file_rx: Option<std::sync::mpsc::Receiver<Option<PathBuf>>>,
    pub file_kind: u8,
    pub window_hwnd: usize,
    pub sec_ui: security::SecurityCenterUi,
    pub right_tab: RightTab,
    pub dock_open: bool,
    pub selected_rack_port: usize,
    pub cable_picker_open: bool,
    pub cmd_palette_open: bool,
    pub cmd_palette_query: String,
    pub cmd_palette_focus: bool,
}

#[derive(Clone, Copy)]
pub struct DragState {
    pub dev: Option<DevId>,
    pub last: egui::Pos2,
}

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>, shot: Option<PathBuf>, open: Option<PathBuf>) -> Self {
        let settings = Settings::load();
        let bg_path_applied = settings.bg_image.clone();
        theme::install_full(
            &cc.egui_ctx,
            settings.theme,
            settings.style_preset,
            settings.accent,
            settings.ui_scale,
            settings.density,
        );
        let topo = Topology::empty();
        let mut app = Self {
            topo,
            file: None,
            dirty: false,
            selected: None,
            selected_link: None,
            tool: Tool::Select,
            cable: CableType::Straight,
            pending: None,
            iface_picker: None,
            placing: None,
            zoom: 1.0,
            pan: Vec2::new(40.0, 10.0),
            palette_cat: Category::Routers,
            sessions: BTreeMap::new(),
            cli_dev: None,
            cli_tabs: Vec::new(),
            cli_paste_open: false,
            cli_paste_buf: String::new(),
            bottom_tab: BottomTab::Cli,
            dialog: Dialog::None,
            dialog_text: String::new(),
            status: "Пустая топология. Добавьте оборудование из палитры или нажмите F5 для демо."
                .to_string(),
            log: vec!["Запуск Net Topology Simulator (NTS)".to_string()],
            pdu: Vec::new(),
            pdu_records: Vec::new(),
            pdu_selected: None,
            captures: Vec::new(),
            sim_filter_open: false,
            sim_filters: sim_protocol_list(),
            packet_info: None,
            packet_info_tab: 0,
            anim_env: None,
            sim_queue: std::collections::VecDeque::new(),
            simple_src: None,
            scenario: None,
            sim_next_at: 0.0,
            anim: None,
            settings,
            ctx_menu: None,
            prog_out: BTreeMap::new(),
            voip_number: String::new(),
            voip_server: String::new(),
            voip_protocol: "sip".to_string(),
            voip_codec: "g711".to_string(),
            call_target: String::new(),
            ext_num: String::new(),
            ext_ip: String::new(),
            new_vlan: String::new(),
            dev_window: None,
            dev_ui: None,
            cli_window: None,
            cli_size: 1,
            cli_w: 860.0,
            cli_h: 560.0,
            cli_font: 12.5,
            cli_w_edit: 860.0,
            cli_h_edit: 560.0,
            cli_font_edit: 12.5,
            cli_settings_open: false,
            cli_rev: 0,
            bg_tex: None,
            bg_key: String::new(),
            glass_now: None,
            bg_path_applied,
            close_confirm: false,
            close_pending: false,
            theme_dirty: false,
            undo_stack: Vec::new(),
            redo_stack: Vec::new(),
            last_snapshot: String::new(),
            last_track: 0.0,
            restoring: false,
            simulation: false,
            sim_paused: false,
            canvas_rect: egui::Rect::from_min_size(egui::Pos2::ZERO, Vec2::new(800.0, 600.0)),
            name_buf: String::new(),
            name_for: None,
            ip_buf: String::new(),
            mask_buf: "255.255.255.0".to_string(),
            gw_buf: String::new(),
            dns_buf: String::new(),
            ping_src: None,
            ping_dst: String::new(),
            last_dir: save_dir(),
            time: 0.0,
            focus_cli: false,
            drag: None,
            fit_pending: true,
            shot_path: shot,
            shot_requested: false,
            shot_wait: 0.0,
            file_rx: None,
            file_kind: 0,
            window_hwnd: 0,
            sec_ui: security::SecurityCenterUi::default(),
            right_tab: RightTab::Device,
            dock_open: false,
            selected_rack_port: 0,
            cable_picker_open: false,
            cmd_palette_open: false,
            cmd_palette_query: String::new(),
            cmd_palette_focus: false,
        };
        app.ping_src = app.topo.devices.keys().next().copied();
        if let Some(path) = open {
            app.open_path(path);
        }
        app.last_snapshot = format::save(&app.topo);
        // Предзагрузка shell-диалогов: первый «Обзор…» не тормозит на инициализации COM.
        #[cfg(windows)]
        std::thread::spawn(|| unsafe {
            let _ = windows::Win32::System::Com::CoInitializeEx(
                None,
                windows::Win32::System::Com::COINIT_APARTMENTTHREADED,
            );
            let _warm = rfd::FileDialog::new();
            windows::Win32::System::Com::CoUninitialize();
        });
        app
    }

    // -----------------------------------------------------------------------
    // Служебные
    // -----------------------------------------------------------------------

    pub fn log_line(&mut self, s: impl Into<String>) {
        let s = s.into();
        self.log.push(s.clone());
        if self.log.len() > 500 {
            self.log.remove(0);
        }
        self.status = s;
    }

    pub fn select(&mut self, id: Option<DevId>) {
        self.selected = id;
        self.selected_link = None;
        self.name_for = None;
        self.selected_rack_port = 0;
        if let Some(id) = id {
            if let Some(d) = self.topo.device(id) {
                self.name_buf = d.name.clone();
                self.name_for = Some(id);
                if let Some(ip) = d.ports.first().and_then(|p| p.ip) {
                    self.ip_buf = ip.addr.to_string();
                    self.mask_buf = ip.mask().to_string();
                } else {
                    self.ip_buf.clear();
                    self.mask_buf = "255.255.255.0".to_string();
                }
                self.gw_buf = d.gateway.map(|g| g.to_string()).unwrap_or_default();
                self.dns_buf = d.dns.map(|g| g.to_string()).unwrap_or_default();
                self.voip_number = d.voip.number.clone();
                self.voip_server = d
                    .voip
                    .registrar
                    .map(|r| r.to_string())
                    .unwrap_or_default();
                self.voip_protocol = d.voip.protocol.clone();
                self.voip_codec = d.voip.codec.clone();
                if self.ping_src.is_none() {
                    self.ping_src = Some(id);
                }
            }
        } else {
            self.name_buf.clear();
            self.ip_buf.clear();
            self.gw_buf.clear();
            self.dns_buf.clear();
        }
    }

    pub fn open_cli(&mut self, id: DevId) {
        if let Some(d) = self.topo.device(id) {
            if !d.powered_on {
                let name = d.name.clone();
                let msg = format!("Невозможно открыть CLI: устройство {name} выключено (PWR OFF)");
                self.status = msg.clone();
                self.log_line(msg);
                self.select(Some(id));
                return;
            }
        }
        self.cli_dev = Some(id);
        if !self.cli_tabs.contains(&id) {
            self.cli_tabs.push(id);
        }
        self.bottom_tab = BottomTab::Cli;
        self.focus_cli = true;
        if !self.sessions.contains_key(&id) {
            let s = CliSession::new(&self.topo, id);
            self.sessions.insert(id, s);
        }
        if !self.settings.show_bottom {
            self.settings.show_bottom = true;
        }
        self.dock_open = false;
        self.cable_picker_open = false;
        if let Some(d) = self.topo.device(id) {
            let name = d.name.clone();
            self.log_line(format!("Открыта консоль {name}"));
        }
        self.select(Some(id));
    }

    pub(super) fn spawn_file_dialog(&mut self, kind: u8, file_name: String) {
        if self.file_rx.is_some() {
            return;
        }
        let (tx, rx) = std::sync::mpsc::channel();
        let dir = self.last_dir.clone();
        let name = file_name;
        let hwnd = self.window_hwnd;
        std::thread::spawn(move || {
            #[cfg(windows)]
            unsafe {
                let _ = windows::Win32::System::Com::CoInitializeEx(
                    None,
                    windows::Win32::System::Com::COINIT_APARTMENTTHREADED,
                );
            }
            let mut dlg = rfd::FileDialog::new().set_title(match kind {
                0 => "Открыть проект",
                1 => "Сохранить проект",
                2 => "Выбрать изображение",
                3 => "Экспорт PDU (TXT)",
                _ => "Экспорт PDU (pcap)",
            });
            #[cfg(windows)]
            if hwnd != 0 {
                dlg = dlg.set_parent(&ParentWin(hwnd));
            }
            let result = match kind {
                0 => {
                    dlg = dlg.add_filter("Проект NTS", &["ept"]);
                    if dir.is_dir() {
                        dlg = dlg.set_directory(&dir);
                    }
                    dlg.pick_file()
                }
                1 => {
                    dlg = dlg.add_filter("Проект NTS", &["ept"]);
                    if !name.is_empty() {
                        dlg = dlg.set_file_name(&name);
                    }
                    if dir.is_dir() {
                        dlg = dlg.set_directory(&dir);
                    }
                    dlg.save_file()
                }
                2 => {
                    dlg = dlg.add_filter("Изображения", &["png", "jpg", "jpeg", "bmp"]);
                    dlg.pick_file()
                }
                3 => dlg
                    .add_filter("Текст", &["txt"])
                    .set_file_name("nts_pdu.txt")
                    .save_file(),
                _ => dlg
                    .add_filter("pcap", &["pcap"])
                    .set_file_name("nts_pdu.pcap")
                    .save_file(),
            };
            let _ = tx.send(result);
            #[cfg(windows)]
            unsafe {
                windows::Win32::System::Com::CoUninitialize();
            }
        });
        self.file_rx = Some(rx);
        self.file_kind = kind;
    }

    fn poll_file_dialog(&mut self, ctx: &egui::Context) {
        let Some(rx) = &self.file_rx else { return };
        let res = match rx.try_recv() {
            Ok(r) => r,
            Err(std::sync::mpsc::TryRecvError::Empty) => return,
            Err(_) => {
                self.file_rx = None;
                return;
            }
        };
        self.file_rx = None;
        let Some(path) = res else { return };
        match self.file_kind {
            0 => {
                if let Some(parent) = path.parent() {
                    self.last_dir = parent.to_path_buf();
                }
                self.open_path(path);
            }
            1 => {
                let mut p = path;
                if p.extension().is_none() {
                    p.set_extension("ept");
                }
                if let Some(parent) = p.parent() {
                    let _ = std::fs::create_dir_all(parent);
                    self.last_dir = parent.to_path_buf();
                }
                self.save_path(p);
                if self.close_pending {
                    self.close_pending = false;
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            }
            2 => {
                let s = path.display().to_string();
                self.settings.bg_image = s.clone();
                self.bg_path_applied = s;
                self.settings.bg_mode = crate::settings::BgMode::Image;
                if self.settings.panel_alpha == 0 {
                    self.settings.panel_alpha = 35;
                }
                self.bg_key.clear();
                self.settings.save();
                self.theme_dirty = true;
            }
            3 => match std::fs::write(&path, self.pdu.join("\n")) {
                Ok(()) => self.log_line(format!("PDU экспортированы: {}", path.display())),
                Err(e) => self.log_line(format!("Ошибка экспорта PDU: {e}")),
            },
            _ => {
                let packets = self.build_pcap_packets();
                if packets.is_empty() {
                    self.log_line("Нет PDU с IP-адресами для pcap".to_string());
                } else {
                    match crate::pcap::write_rich(&path, &packets) {
                        Ok(()) => self.log_line(format!(
                            "Экспортировано {} пакетов (802.1Q/ARP/TCP/UDP/ESP/ICMP): {}",
                            packets.len(),
                            path.display()
                        )),
                        Err(e) => self.log_line(format!("Ошибка pcap: {e}")),
                    }
                }
            }
        }
    }

    fn build_pcap_packets(&self) -> Vec<crate::pcap::RichPacket> {
        let mut packets = Vec::new();
        for (i, r) in self.pdu_records.iter().enumerate() {
            if let (Some(src), Some(dst)) = (r.src, r.dst) {
                let id = (i + 1) as u8;
                let src_mac = [0x02, 0, 0, 0, id, 1];
                let dst_mac = [0x02, 0, 0, 0, id, 2];
                let kind = if r.text.starts_with("ARP") {
                    crate::pcap::FrameKind::ArpRequest
                } else if r.encrypted {
                    crate::pcap::FrameKind::Esp {
                        spi: 0x4E545300 | (id as u32),
                        seq: id as u32,
                    }
                } else if let Some(sn) = &r.snmp {
                    crate::pcap::FrameKind::Udp {
                        src_port: sn.src_port,
                        dst_port: sn.dst_port,
                        payload: format!("SNMPv{} {} {}", sn.version, sn.pdu_type, sn.oid_summary).into_bytes(),
                    }
                } else if r.tunnel {
                    crate::pcap::FrameKind::Gre { inner_proto: 0x0800 }
                } else {
                    crate::pcap::FrameKind::IcmpEchoRequest {
                        id: 0x4e54,
                        seq: id as u16,
                    }
                };
                packets.push(crate::pcap::RichPacket {
                    src_mac,
                    dst_mac,
                    vlan_id: None,
                    src_ip: src,
                    dst_ip: dst,
                    ttl: 64,
                    kind,
                });
                if r.success && !r.text.starts_with("ARP") && !r.encrypted && r.snmp.is_none() && !r.tunnel {
                    packets.push(crate::pcap::RichPacket {
                        src_mac: dst_mac,
                        dst_mac: src_mac,
                        vlan_id: None,
                        src_ip: dst,
                        dst_ip: src,
                        ttl: 64,
                        kind: crate::pcap::FrameKind::IcmpEchoReply {
                            id: 0x4e54,
                            seq: id as u16,
                        },
                    });
                }
            }
        }
        packets
    }

    fn reset_history(&mut self) {
        self.undo_stack.clear();
        self.redo_stack.clear();
        self.last_snapshot = format::save(&self.topo);
        self.restoring = false;
    }

    /// Следит за изменениями топологии и складывает предыдущие состояния.
    fn track_history(&mut self) {
        // Не сериализуем во время перетаскивания/анимации и не чаще раза в 0.8 сек.
        if self.drag.is_some() || self.anim.is_some() || self.time - self.last_track < 0.8 {
            return;
        }
        self.last_track = self.time;
        let now = format::save(&self.topo);
        if now == self.last_snapshot {
            self.restoring = false;
            return;
        }
        if !self.restoring {
            self.undo_stack.push(self.last_snapshot.clone());
            if self.undo_stack.len() > 40 {
                self.undo_stack.remove(0);
            }
            self.redo_stack.clear();
        }
        self.last_snapshot = now;
        self.restoring = false;
    }

    /// Синхронно ограничивает кэш `pdu_records` (<= 200) и корректирует индексы `captures` / `pdu_selected`,
    /// чтобы вытеснение старых пакетов никогда не сбивало ссылки в Event List.
    fn trim_pdu_records(&mut self) {
        while self.pdu_records.len() > 200 {
            self.pdu_records.remove(0);
            self.captures.retain_mut(|c| {
                if c.rec_index == 0 {
                    false
                } else {
                    c.rec_index -= 1;
                    true
                }
            });
            if let Some(sel) = self.pdu_selected {
                self.pdu_selected = sel.checked_sub(1);
            }
        }
    }

    fn apply_snapshot(&mut self, text: String) {
        match format::load(&text) {
            Ok(topo) => {
                self.topo = topo;
                self.sessions.clear();
                self.cli_dev = None;
                self.dev_window = None;
                self.dev_ui = None;
                self.select(None);
                self.dirty = true;
                self.last_snapshot = text;
                self.restoring = true;
            }
            Err(e) => self.log_line(format!("Не удалось восстановить состояние: {e}")),
        }
    }

    pub fn undo(&mut self) {
        if let Some(prev) = self.undo_stack.pop() {
            let current = format::save(&self.topo);
            self.redo_stack.push(current);
            self.apply_snapshot(prev);
            self.log_line("Отменено".to_string());
        } else {
            self.log_line("История отмены пуста".to_string());
        }
    }

    pub fn redo(&mut self) {
        if let Some(next) = self.redo_stack.pop() {
            let current = format::save(&self.topo);
            self.undo_stack.push(current);
            self.apply_snapshot(next);
            self.log_line("Повторено".to_string());
        } else {
            self.log_line("История повтора пуста".to_string());
        }
    }

    pub fn duplicate_selected(&mut self) {
        let Some(id) = self.selected else {
            self.log_line("Выберите устройство для дублирования".to_string());
            return;
        };
        let Some(src) = self.topo.device(id).cloned() else {
            return;
        };
        let new_id = self
            .topo
            .add_device(src.kind, (src.pos.0 + 45.0, src.pos.1 + 45.0));
        if let Some(dst) = self.topo.device_mut(new_id) {
            *dst = src.clone();
            dst.id = new_id;
            dst.name = format!("{} copy", src.name);
            dst.pos = (src.pos.0 + 45.0, src.pos.1 + 45.0);
            dst.saved_config = None;
        }
        self.select(Some(new_id));
        self.dirty = true;
        self.log_line(format!("Создана копия {}", src.name));
    }

    fn random_index(&self, n: usize) -> usize {
        if n == 0 {
            return 0;
        }
        let seed = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos() as usize)
            .unwrap_or(1);
        seed % n
    }

    pub(super) fn inject_link_fault(&mut self) {
        if self.topo.links.is_empty() {
            self.log_line("Нет связей для имитации обрыва".to_string());
            return;
        }
        let i = self.random_index(self.topo.links.len());
        let link = self.topo.links[i].clone();
        for ep in [link.a, link.b] {
            if let Some(d) = self.topo.device_mut(ep.dev) {
                if let Some(p) = d.ports.get_mut(ep.port) {
                    p.enabled = false;
                }
            }
        }
        self.dirty = true;
        self.log_line(format!(
            "Неисправность: обрыв связи {}:{} — {}:{}",
            self.topo.device(link.a.dev).map(|d| d.name.clone()).unwrap_or_default(),
            link.a.port + 1,
            self.topo.device(link.b.dev).map(|d| d.name.clone()).unwrap_or_default(),
            link.b.port + 1
        ));
    }

    pub(super) fn inject_vlan_fault(&mut self) {
        let mut candidates: Vec<(DevId, usize)> = Vec::new();
        for d in self.topo.devices.values() {
            if d.kind.is_switch() {
                for (i, p) in d.ports.iter().enumerate() {
                    if matches!(p.mode, PortMode::Access(_)) {
                        candidates.push((d.id, i));
                    }
                }
            }
        }
        if candidates.is_empty() {
            self.log_line("Нет access-портов для VLAN-ошибки".to_string());
            return;
        }
        let (id, port) = candidates[self.random_index(candidates.len())];
        if let Some(d) = self.topo.device_mut(id) {
            if let Some(p) = d.ports.get_mut(port) {
                p.mode = PortMode::Access(999);
                p.desc = "FAULT: wrong VLAN".to_string();
            }
            let name = d.name.clone();
            self.log_line(format!("Неисправность: {name}:{} переведён в VLAN 999", port + 1));
        }
        self.dirty = true;
    }

    pub(super) fn inject_route_fault(&mut self) {
        let mut candidates: Vec<(DevId, usize)> = Vec::new();
        for d in self.topo.devices.values() {
            if d.kind.is_router() {
                for (i, r) in d.routes.iter().enumerate() {
                    if r.proto == RouteProto::Static && r.dest.prefix < 32 {
                        candidates.push((d.id, i));
                    }
                }
            }
        }
        if candidates.is_empty() {
            self.log_line("Нет статических маршрутов для удаления".to_string());
            return;
        }
        let (id, idx) = candidates[self.random_index(candidates.len())];
        if let Some(d) = self.topo.device_mut(id) {
            if idx < d.routes.len() {
                let r = d.routes.remove(idx);
                let name = d.name.clone();
                self.log_line(format!("Неисправность: {name}: удалён маршрут {}", r.dest));
            }
        }
        self.dirty = true;
    }

    pub fn new_topology(&mut self) {
        self.topo = Topology::empty();
        self.file = None;
        self.sessions.clear();
        self.cli_dev = None;
        self.select(None);
        self.zoom = 1.0;
        self.pan = Vec2::new(60.0, 60.0);
        self.anim = None;
        self.dirty = false;
        self.reset_history();
        self.log_line("Создана новая топология");
    }

    pub fn load_vpn_demo(&mut self) {
        self.topo = demo_vpn_topology();
        self.file = None;
        self.sessions.clear();
        self.cli_dev = None;
        self.select(None);
        self.zoom = 1.0;
        self.pan = Vec2::new(30.0, 20.0);
        self.anim = None;
        self.dirty = false;
        self.reset_history();
        self.fit_pending = true;
        self.log_line("Загружено VPN-демо: ACL + IPsec + GRE между сайтами".to_string());
    }

    pub fn load_pc_chain_demo(&mut self) {
        self.topo = demo_pc_chain_topology();
        self.file = None;
        self.sessions.clear();
        self.cli_dev = None;
        self.select(None);
        self.zoom = 1.0;
        self.pan = Vec2::new(30.0, 20.0);
        self.anim = None;
        self.dirty = false;
        self.reset_history();
        self.fit_pending = true;
        self.log_line("Загружено демо: ПК — коммутатор — Wi-Fi Router — Media Bridge — коммутатор — ПК".to_string());
    }

    pub fn load_nat_demo(&mut self) {
        self.topo = demo_nat_topology();
        self.file = None;
        self.sessions.clear();
        self.cli_dev = None;
        self.select(None);
        self.zoom = 1.0;
        self.pan = Vec2::new(40.0, 10.0);
        self.anim = None;
        self.dirty = false;
        self.reset_history();
        self.fit_pending = true;
        self.log_line("Загружено NAT-демо: PAT на Wi-Fi Router".to_string());
    }

    pub fn load_wifi_demo(&mut self) {
        self.topo = demo_wifi_topology();
        self.file = None;
        self.sessions.clear();
        self.cli_dev = None;
        self.select(None);
        self.zoom = 1.0;
        self.pan = Vec2::new(40.0, 10.0);
        self.anim = None;
        self.dirty = false;
        self.reset_history();
        self.fit_pending = true;
        self.log_line("Загружено Wi-Fi-демо: беспроводной маршрутизатор + WPA2".to_string());
    }

    pub fn load_bridge_demo(&mut self) {
        self.topo = demo_bridge_topology();
        self.file = None;
        self.sessions.clear();
        self.cli_dev = None;
        self.select(None);
        self.zoom = 1.0;
        self.pan = Vec2::new(40.0, 10.0);
        self.anim = None;
        self.dirty = false;
        self.reset_history();
        self.fit_pending = true;
        self.log_line("Загружено Media Bridge демо: AP-мост к Wi-Fi Router".to_string());
    }

    pub fn load_demo(&mut self) {
        self.topo = demo_topology();
        self.file = None;
        self.sessions.clear();
        self.cli_dev = None;
        self.select(None);
        self.zoom = 1.0;
        self.pan = Vec2::new(40.0, 10.0);
        self.anim = None;
        self.dirty = false;
        self.reset_history();
        self.fit_pending = true;
        self.log_line("Демо-топология: VLAN, OSPF, ACL, GRE, IPsec, SNMP");
    }

    pub fn load_snmp_demo(&mut self) {
        self.topo = demo_snmp_topology();
        self.file = None;
        self.sessions.clear();
        self.cli_dev = None;
        self.select(None);
        self.zoom = 1.0;
        self.pan = Vec2::new(40.0, 10.0);
        self.anim = None;
        self.dirty = false;
        self.reset_history();
        self.fit_pending = true;
        self.log_line("Загружено SNMP-демо: MIB Browser (Get/Walk/Set) и SNMP Manager (Traps UDP 162)".to_string());
    }

    pub fn load_mirror_vpn_bridge_demo(&mut self) {
        self.topo = demo_mirror_vpn_bridge_topology();
        self.file = None;
        self.sessions.clear();
        self.cli_dev = None;
        self.select(None);
        self.zoom = 1.0;
        self.pan = Vec2::new(40.0, 10.0);
        self.anim = None;
        self.dirty = false;
        self.reset_history();
        self.fit_pending = true;
        self.log_line("Загружено демо: ПК—SW—R1(IPsec/VPN/ACL)—Media Bridge—R2(зеркально)—SW—ПК".to_string());
    }

    fn open_path(&mut self, path: PathBuf) {
        match std::fs::read_to_string(&path) {
            Ok(text) => match format::load(&text) {
                Ok(topo) => {
                    self.topo = topo;
                    self.sessions.clear();
                    self.cli_dev = None;
                    self.file = Some(path.clone());
                    self.select(None);
                    self.reset_history();
                    self.anim = None;
                    self.dirty = false;
                    self.fit_pending = true;
                    self.log_line(format!("Открыт проект {}", path.display()));
                }
                Err(e) => self.log_line(format!("Ошибка загрузки: {e}")),
            },
            Err(e) => self.log_line(format!("Не удалось прочитать файл: {e}")),
        }
    }

    fn save_path(&mut self, path: PathBuf) {
        let text = format::save(&self.topo);
        match std::fs::write(&path, text) {
            Ok(_) => {
                self.file = Some(path.clone());
                self.dirty = false;
                self.log_line(format!("Сохранено: {}", path.display()));
            }
            Err(e) => self.log_line(format!("Ошибка сохранения: {e}")),
        }
    }

    pub(super) fn save_current(&mut self) {
        if let Some(p) = self.file.clone() {
            self.save_path(p);
        } else {
            let name = default_path(&self.topo.title)
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_default();
            self.spawn_file_dialog(1, name);
        }
    }

    fn add_device(&mut self, kind: DevKind) {
        let center = canvas::s2w(self, self.canvas_rect, self.canvas_rect.center());
        let pos = (center.x, center.y);
        let id = self.topo.add_device(kind, pos);
        self.dirty = true;
        self.select(Some(id));
        if let Some(d) = self.topo.device(id) {
            self.log_line(format!("Добавлено: {} ({})", d.name, d.model()));
        }
        self.bottom_tab = BottomTab::Config;
    }

    pub(super) fn delete_selected(&mut self) {
        if let Some(id) = self.selected {
            if let Some(d) = self.topo.device(id) {
                let name = d.name.clone();
                self.topo.remove_device(id);
                self.sessions.remove(&id);
                self.cli_tabs.retain(|&x| x != id);
                if self.cli_dev == Some(id) {
                    self.cli_dev = self.cli_tabs.last().copied();
                }
                self.select(None);
                self.dirty = true;
                self.log_line(format!("Удалено устройство {name}"));
            }
        } else if let Some(lid) = self.selected_link {
            self.topo.disconnect(lid);
            self.selected_link = None;
            self.dirty = true;
            self.log_line("Связь удалена");
        }
    }

    pub(super) fn set_simulation(&mut self, on: bool) {
        self.simulation = on;
        if on {
            self.right_tab = RightTab::Simulation;
            self.settings.show_inspector = true;
            self.log_line("Режим симуляции: пакеты идут по шагам, захватываются по хопам".to_string());
        } else {
            self.sim_queue.clear();
            self.sim_paused = false;
            self.anim = None;
            self.anim_env = None;
            self.log_line("Режим реального времени".to_string());
        }
    }

    fn run_ping(&mut self, src: DevId, dst: Ipv4Addr) {
        const MAX_SIM_QUEUE: usize = 64;
        if self.simulation {
            self.right_tab = RightTab::Simulation;
            self.settings.show_inspector = true;
            if self.sim_queue.len() >= MAX_SIM_QUEUE {
                self.log_line(format!(
                    "Очередь симуляции переполнена (макс. {MAX_SIM_QUEUE} пакетов) — дождитесь завершения или нажмите «Сброс»"
                ));
                return;
            }
            let mut tasks: Vec<SimTask> = Vec::new();
            if let Some((tip, tdev)) = self.arp_needed(src, dst) {
                let arp_already_queued = self.sim_queue.iter().any(|t| {
                    matches!(t, SimTask::ArpRequest { from, ip, .. } if *from == src && *ip == tip)
                });
                if !arp_already_queued {
                    tasks.push(SimTask::ArpRequest { from: src, to: tdev, ip: tip });
                    tasks.push(SimTask::ArpReply { from: tdev, to: src, ip: tip });
                }
            }
            tasks.push(SimTask::Ping(src, dst));
            let queued_before = self.sim_queue.len();
            for task in tasks {
                if self.sim_queue.len() < MAX_SIM_QUEUE {
                    self.sim_queue.push_back(task);
                }
            }
            if queued_before > 0 || self.anim.is_some() {
                let name = self
                    .topo
                    .device(src)
                    .map(|d| d.name.clone())
                    .unwrap_or_default();
                self.log_line(format!(
                    "Пакет {name} -> {dst} в очереди симуляции (всего в очереди: {})",
                    self.sim_queue.len()
                ));
            } else if self.anim.is_none() {
                self.pop_dispatch_next();
            }
            return;
        }
        self.dispatch_ping(src, dst);
    }

    fn flush_queued_cli_ping(&mut self) {
        let Some(dev) = self.cli_dev else { return };
        let queued = self
            .sessions
            .get_mut(&dev)
            .and_then(|s| s.queued_sim_ping.take());
        if let Some((ip, count)) = queued {
            for _ in 0..count.min(20) {
                self.run_ping(dev, ip);
            }
        }
    }

    fn pop_dispatch_next(&mut self) {
        if self.anim.is_some() {
            return;
        }
        if let Some(task) = self.sim_queue.pop_front() {
            match task {
                SimTask::Ping(s, d) => self.dispatch_ping(s, d),
                SimTask::ArpRequest { from, to, ip } => self.dispatch_arp_request(from, to, ip),
                SimTask::ArpReply { from, to, ip } => self.dispatch_arp_reply(from, to, ip),
                SimTask::Snmp(ev) => self.dispatch_snmp_event(ev),
            }
        }
    }

    fn dev_ip_of(&self, dev: DevId) -> Option<Ipv4Addr> {
        let d = self.topo.device(dev)?;
        d.ports.iter().find_map(|p| p.ip).map(|n| n.addr).or_else(|| {
            d.vlans.values().find_map(|v| v.ip).map(|n| n.addr)
        })
    }

    fn dev_mac_of_ip(&self, dev: DevId, ip: Ipv4Addr) -> String {
        if let Some(d) = self.topo.device(dev) {
            if let Some(p) = d.ports.iter().find(|p| p.ip.map(|n| n.addr) == Some(ip)) {
                return p.mac.clone();
            }
            if let Some(p) = d.ports.first() {
                return p.mac.clone();
            }
        }
        "—".to_string()
    }

    fn arp_target_ip(&self, src: DevId, dst: Ipv4Addr) -> Option<Ipv4Addr> {
        let d = self.topo.device(src)?;
        let src_ip = self.dev_ip_of(src)?;
        let in_subnet = d
            .l3_ifaces()
            .into_iter()
            .any(|(_, n)| n.contains(dst));
        let _ = src_ip;
        if in_subnet {
            Some(dst)
        } else {
            d.gateway
        }
    }

    fn owner_dev_of_ip(&self, ip: Ipv4Addr) -> Option<DevId> {
        self.topo
            .devices
            .values()
            .find(|d| {
                d.ports.iter().any(|p| p.ip.map(|n| n.addr) == Some(ip))
                    || d.vlans.values().any(|v| v.ip.map(|n| n.addr) == Some(ip))
            })
            .map(|d| d.id)
    }

    fn arp_needed(&self, src: DevId, dst: Ipv4Addr) -> Option<(Ipv4Addr, DevId)> {
        let tip = self.arp_target_ip(src, dst)?;
        let tdev = self.owner_dev_of_ip(tip)?;
        if tdev == src {
            return None;
        }
        let known = self
            .topo
            .device(src)
            .map(|d| d.arp.iter().any(|(ip, _)| *ip == tip))
            .unwrap_or(false);
        if known {
            return None;
        }
        if engine::simulate_ping(&self.topo, src, tip, None).success {
            Some((tip, tdev))
        } else {
            None
        }
    }

    fn arp_learn(&mut self, dev: DevId, ip: Ipv4Addr, mac: String) {
        if let Some(d) = self.topo.device_mut(dev) {
            if !d.arp.iter().any(|(i, _)| *i == ip) {
                d.arp.push((ip, mac));
                if d.arp.len() > 256 {
                    d.arp.remove(0);
                }
            }
        }
    }

    fn learn_arp_after_ping(&mut self, src: DevId, dst: Ipv4Addr) {
        let Some(tip) = self.arp_target_ip(src, dst) else {
            return;
        };
        let Some(tdev) = self.owner_dev_of_ip(tip) else {
            return;
        };
        let tmac = self.dev_mac_of_ip(tdev, tip);
        self.arp_learn(src, tip, tmac);
        if let (Some(sip), Some(smac)) = (self.dev_ip_of(src), {
            let ip = self.dev_ip_of(src);
            ip.map(|i| self.dev_mac_of_ip(src, i))
        }) {
            self.arp_learn(tdev, sip, smac);
        }
    }

    fn dispatch_arp_request(&mut self, from: DevId, to: DevId, ip: Ipv4Addr) {
        let res = engine::simulate_ping(&self.topo, from, ip, None);
        if !res.success {
            return;
        }
        let src_ip = self.dev_ip_of(from).unwrap_or(Ipv4Addr::UNSPECIFIED);
        let text = format!("ARP Request: Who has {ip}? Tell {src_ip}");
        self.push_pdu_record(text.clone(), Some(src_ip), Some(ip), true, 1, res.path.clone());
        let smac = self.dev_mac_of_ip(from, src_ip);
        self.arp_learn(to, src_ip, smac);
        let apath = engine::display_path(&self.topo, &res, ip);
        self.anim = Some(Anim {
            fail_hop: None,
            emitted: vec![false; apath.len()],
            path: apath,
            t: 0.0,
            success: true,
            label: format!("ARP -> {ip}"),
        });
    }

    fn dispatch_arp_reply(&mut self, from: DevId, to: DevId, ip: Ipv4Addr) {
        let dst_ip = self.dev_ip_of(to).unwrap_or(Ipv4Addr::UNSPECIFIED);
        let res = engine::simulate_ping(&self.topo, from, dst_ip, None);
        if !res.success {
            return;
        }
        let mac = self.dev_mac_of_ip(from, ip);
        let text = format!("ARP Reply: {ip} is-at {mac}");
        self.push_pdu_record(text.clone(), Some(ip), Some(dst_ip), true, 1, res.path.clone());
        self.arp_learn(to, ip, mac);
        let apath = engine::display_path(&self.topo, &res, dst_ip);
        self.anim = Some(Anim {
            fail_hop: None,
            emitted: vec![false; apath.len()],
            path: apath,
            t: 0.0,
            success: true,
            label: format!("ARP Reply <- {ip}"),
        });
    }

    fn push_pdu_record(
        &mut self,
        text: String,
        src: Option<Ipv4Addr>,
        dst: Option<Ipv4Addr>,
        success: bool,
        rtt_ms: u32,
        path: Vec<DevId>,
    ) {
        let hops: Vec<String> = path
            .iter()
            .filter_map(|id| self.topo.device(*id))
            .map(|d| d.name.clone())
            .collect();
        self.pdu.push(text.clone());
        self.pdu_records.push(PduRecord {
            text,
            src,
            dst,
            success,
            rtt_ms,
            encrypted: false,
            tunnel: false,
            nat: Vec::new(),
            fail_hop: None,
            fail_reason: String::new(),
            hops,
            snmp: None,
        });
        self.trim_pdu_records();
        if self.pdu.len() > 200 {
            self.pdu.remove(0);
        }
        self.pdu_selected = Some(self.pdu_records.len().saturating_sub(1));
    }

    fn dispatch_ping(&mut self, src: DevId, dst: Ipv4Addr) {
        let res = engine::simulate_ping(&self.topo, src, dst, None);
        let src_name = self
            .topo
            .device(src)
            .map(|d| d.name.clone())
            .unwrap_or_default();
        let text = if res.success {
            format!(
                "PING {src_name} -> {dst}: успешно, {} шагов, {} мс{}",
                res.hops.len(),
                res.rtt_ms,
                if res.encrypted { ", IPsec" } else { "" }
            )
        } else {
            format!("PING {src_name} -> {dst}: ОШИБКА — {}", res.message)
        };
        self.pdu.push(text.clone());
        if self.pdu.len() > 200 {
            self.pdu.remove(0);
        }
        self.pdu_records.push(PduRecord {
            text: text.clone(),
            src: res.source,
            dst: res.target.or(Some(dst)),
            success: res.success,
            rtt_ms: res.rtt_ms,
            encrypted: res.encrypted,
            tunnel: res.tunnel,
            nat: res.nat.clone(),
            fail_hop: if res.success { None } else { Some(res.path.len().saturating_sub(1)) },
            fail_reason: if res.success { String::new() } else { res.message.clone() },
            hops: res
                .hops
                .iter()
                .map(|h| {
                    format!(
                        "{} ({}){}",
                        h.name,
                        h.ip.map(|i| i.to_string()).unwrap_or_else(|| "—".to_string()),
                        if h.note.is_empty() { String::new() } else { format!(" · {}", h.note) }
                    )
                })
                .collect(),
            snmp: None,
        });
        self.trim_pdu_records();
        self.pdu_selected = Some(self.pdu_records.len().saturating_sub(1));
        self.log_line(text);
        let dst_dev_id = engine::device_by_ip(&self.topo, dst)
            .or_else(|| res.path.last().copied())
            .unwrap_or(src);
        let flow_action = if !res.success {
            "Deny"
        } else if res.encrypted {
            "Encrypt"
        } else if !res.nat.is_empty() {
            "NAT"
        } else {
            "Permit"
        };
        crate::security::record_flow(
            &mut self.topo,
            src,
            dst_dev_id,
            "ICMP",
            None,
            flow_action,
            &res.path,
            64,
        );
        self.scenario = Some((src_name.clone(), dst.to_string(), res.success));
        // Успешный ping идёт туда-обратно: Echo Request до получателя,
        // затем Echo Reply с поменянными IP/MAC обратно к отправителю.
        let mut anim_path = engine::display_path(&self.topo, &res, dst);
        if res.success && anim_path.len() >= 2 {
            let back: Vec<DevId> = anim_path.iter().rev().skip(1).copied().collect();
            anim_path.extend(back);
        }
        let anim_fail_hop = if res.success {
            None
        } else {
            // Устройство отказа — последнее из L3-пути; в display-пути оно последнее.
            if anim_path.len() > 1 {
                Some(anim_path.len() - 1)
            } else {
                Some(0)
            }
        };
        self.anim = Some(Anim {
            fail_hop: anim_fail_hop,
            emitted: vec![false; anim_path.len()],
            path: anim_path,
            t: 0.0,
            success: res.success,
            label: format!("ICMP -> {dst}"),
        });
        if res.success {
            self.learn_arp_after_ping(src, dst);
        }
        if res.success {
            if let Some(session) = self.cli_dev.and_then(|d| self.sessions.get_mut(&d)) {
                session.push(LineKind::Ok, format!("[PING] {src_name} -> {dst}: успешно"));
            }
        }
    }

    fn run_call(&mut self, src: DevId, number: &str) {
        let res = engine::simulate_call(&self.topo, src, number);
        let name = self
            .topo
            .device(src)
            .map(|d| d.name.clone())
            .unwrap_or_default();
        let text = if res.success {
            format!("CALL {name} → {number}: {}", res.message)
        } else {
            format!("CALL {name} → {number}: ОШИБКА — {}", res.message)
        };
        self.log_line(text.clone());
        self.pdu.push(text.clone());
        self.pdu_records.push(PduRecord {
            text: text.clone(),
            src: None,
            dst: None,
            success: res.success,
            rtt_ms: 0,
            encrypted: false,
            tunnel: false,
            nat: Vec::new(),
            fail_hop: if res.success { None } else { Some(res.path.len().saturating_sub(1)) },
            fail_reason: if res.success { String::new() } else { res.message.clone() },
            hops: res
                .path
                .iter()
                .filter_map(|id| self.topo.device(*id).map(|d| d.name.clone()))
                .collect(),
            snmp: None,
        });
        self.trim_pdu_records();
        self.pdu_selected = Some(self.pdu_records.len().saturating_sub(1));
        self.anim = Some(Anim {
            fail_hop: if res.success { None } else { Some(res.path.len().saturating_sub(1)) },
            emitted: vec![false; res.path.len()],
            path: res.path.clone(),
            t: 0.0,
            success: res.success,
            label: format!("SIP/RTP → {number}"),
        });
        if let Some(session) = self.cli_dev.and_then(|d| self.sessions.get_mut(&d)) {
            if res.success {
                session.push(LineKind::Ok, res.message.clone());
            } else {
                session.push(LineKind::Error, res.message.clone());
            }
        }
    }

    pub(super) fn fit_view(&mut self) {
        if self.topo.devices.is_empty() {
            self.zoom = 1.0;
            self.pan = Vec2::new(100.0, 80.0);
            return;
        }
        let (mut min, mut max) = (
            egui::Pos2::new(f32::MAX, f32::MAX),
            egui::Pos2::new(f32::MIN, f32::MIN),
        );
        for d in self.topo.devices.values() {
            min.x = min.x.min(d.pos.0 - 44.0);
            min.y = min.y.min(d.pos.1 - 44.0);
            max.x = max.x.max(d.pos.0 + if self.settings.label_side { 140.0 } else { 54.0 });
            max.y = max.y.max(d.pos.1 + 52.0);
        }
        let left_pad = 78.0;
        let right_pad = if self.settings.show_inspector { 368.0 } else { 32.0 };
        let top_pad = 72.0;
        let bottom_pad = 96.0;
        let avail_x = (self.canvas_rect.width() - left_pad - right_pad).max(200.0);
        let avail_y = (self.canvas_rect.height() - top_pad - bottom_pad).max(180.0);
        let w = (max.x - min.x).max(1.0);
        let h = (max.y - min.y).max(1.0);
        let z = ((avail_x - 32.0) / w)
            .min((avail_y - 32.0) / h)
            .clamp(0.35, 1.5);
        self.zoom = z;
        self.pan = Vec2::new(
            left_pad + (avail_x - w * z) * 0.5 - min.x * z,
            top_pad + (avail_y - h * z) * 0.5 - min.y * z,
        );
    }

    // -----------------------------------------------------------------------
    // Цикл отрисовки
    // -----------------------------------------------------------------------

    fn protocols_of_record(&self, rec: &PduRecord, hop: usize) -> Vec<String> {
        if rec.text.starts_with("ARP") {
            return vec!["Ethernet".into(), "ARP".into()];
        }
        let mut v: Vec<String> = Vec::new();
        if rec.text.starts_with("CALL") {
            v.push("Ethernet".into());
            v.push("IPv4".into());
            v.push("UDP".into());
            v.push("SIP/RTP".into());
            return v;
        }
        v.push("Ethernet".into());
        // 802.1Q: если хоть один порт на пути — trunk или access VLAN != 1
        let mut tagged = false;
        if let Some(anim) = &self.anim {
            for id in &anim.path {
                if let Some(d) = self.topo.device(*id) {
                    for port in &d.ports {
                        match port.mode {
                            PortMode::Trunk { .. } => tagged = true,
                            PortMode::Access(v) if v != 1 => tagged = true,
                            _ => {}
                        }
                    }
                }
            }
        }
        let _ = hop;
        if tagged {
            v.push("802.1Q (VLAN)".into());
        }
        v.push("IPv4".into());
        let (in_enc, out_enc, _) = if let Some(anim) = &self.anim {
            ipsec_hop_state(&self.topo, &anim.path, hop, rec.encrypted)
        } else {
            (false, false, None)
        };
        if in_enc || out_enc {
            v.push("ESP (IPsec)".into());
            if rec.tunnel {
                v.push("GRE".into());
            }
        }
        if !rec.nat.is_empty() {
            v.push("NAT (PAT)".into());
        }
        if !(in_enc && out_enc) {
            if rec.snmp.is_some() {
                v.push("UDP".into());
                v.push("SNMP".into());
            } else {
                v.push("ICMP".into());
            }
        }
        v
    }

    fn emit_capture(&mut self, dev_id: DevId, hop: usize) {
        let Some(rec) = self.pdu_records.last().cloned() else {
            return;
        };
        let rec_index = self.pdu_records.len() - 1;
        let device = self
            .topo
            .device(dev_id)
            .map(|d| d.name.clone())
            .unwrap_or_default();
        let layers = self.protocols_of_record(&rec, hop);
        let path = self
            .anim
            .as_ref()
            .map(|a| a.path.clone())
            .unwrap_or_else(|| vec![dev_id]);
        let has_repeat = path.iter().any(|id| path.iter().filter(|x| **x == *id).count() > 1);
        let dst_idx = if has_repeat {
            path.len() / 2
        } else {
            path.len().saturating_sub(1)
        };
        let cap_text = if has_repeat && hop > dst_idx {
            if rec.snmp.is_some() {
                format!("{} · GetResponse", rec.text)
            } else {
                format!("{} · Echo Reply", rec.text)
            }
        } else {
            rec.text.clone()
        };
        self.captures.push(PacketCapture {
            time_sec: self.time,
            dev_id,
            device,
            layers,
            text: cap_text,
            rec_index,
            hop,
            path,
        });
        if self.captures.len() > 300 {
            self.captures.remove(0);
        }
    }

    pub(super) fn capture_visible(&self, cap: &PacketCapture) -> bool {
        let checked: Vec<&str> = self
            .sim_filters
            .iter()
            .filter(|(_, on)| *on)
            .map(|(n, _)| n.as_str())
            .collect();
        if checked.is_empty() {
            return true; // фильтр пуст: обычный ping работает штатно
        }
        cap.layers.iter().any(|l| checked.contains(&l.as_str()))
    }

    pub(super) fn open_packet_info(&mut self, rec_index: usize, hop: usize, path: &[DevId]) {
        // Защита от «фантомного» окна `PDU Information at Device: ?`:
        // без валидного пути и реально существующего устройства на хопе окно не открываем.
        let Some(&dev_id) = path.get(hop) else {
            return;
        };
        if self.topo.device(dev_id).is_none() {
            return;
        }
        let Some(rec) = self.pdu_records.get(rec_index).cloned() else {
            return;
        };
        self.packet_info_tab = 0;
        self.packet_info = Some(build_packet_info(self, &rec, hop, path));
    }

    pub(super) fn simulation_view(&mut self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            let mut sim = self.simulation;
            if ui.checkbox(&mut sim, "Режим симуляции").changed() {
                self.set_simulation(sim);
            }
            if ui.button("Отправить ping…").clicked() {
                self.dialog = Dialog::Ping;
            }
            if ui.button(if self.sim_paused { "Продолжить" } else { "Пауза" }).clicked() {
                self.sim_paused = !self.sim_paused;
            }
            if ui.button("Capture / Forward").clicked() {
                self.sim_paused = true;
                if let Some(anim) = &mut self.anim {
                    anim.t = (anim.t.floor() + 1.0).min(anim.path.len().saturating_sub(1) as f32);
                }
            }
            ui.add(
                egui::Slider::new(&mut self.settings.anim_speed, 0.2..=3.0).text("Скорость"),
            );
            if ui.button("Сброс").clicked() {
                self.captures.clear();
                self.anim = None;
                self.anim_env = None;
                self.packet_info = None;
                self.sim_queue.clear();
                ui.ctx().request_repaint();
            }
            ui.separator();
            if ui.button("Edit Filter").clicked() {
                self.sim_filter_open = true;
            }
            if ui.button("Show/Hide Filter").clicked() {
                self.sim_filter_open = !self.sim_filter_open;
            }
            ui.label(
                RichText::new("пустой фильтр = обычный ping без ограничений")
                    .small()
                    .color(theme::muted()),
            );
            if let Some((sname, dst, ok)) = &self.scenario {
                ui.label(
                    RichText::new(format!(
                        "Scenario 0: {sname} -> {dst} — {}",
                        if *ok { "Successful" } else { "Failed" }
                    ))
                    .small()
                    .color(if *ok { theme::ok() } else { theme::err() }),
                );
            }
        });
        if self.sim_filter_open {
            ui.horizontal_wrapped(|ui| {
                let mut changed = false;
                for (name, on) in self.sim_filters.iter_mut() {
                    if ui.checkbox(on, name.as_str()).changed() {
                        changed = true;
                    }
                }
                if ui.button("Сбросить фильтр").clicked() {
                    for (_, on) in self.sim_filters.iter_mut() {
                        *on = false;
                    }
                    changed = true;
                }
                let _ = changed;
            });
            ui.separator();
        }
        egui::ScrollArea::vertical()
            .id_salt("sim_events")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                egui::Grid::new("sim_event_grid")
                    .num_columns(4)
                    .striped(true)
                    .spacing([14.0, 4.0])
                    .show(ui, |ui| {
                        ui.label(RichText::new("Время (сек)").small().color(theme::muted()));
                        ui.label(RichText::new("Устройство").small().color(theme::muted()));
                        ui.label(RichText::new("Протоколы").small().color(theme::muted()));
                        ui.label(RichText::new("Событие").small().color(theme::muted()));
                        ui.end_row();
                        let caps: Vec<PacketCapture> = self.captures.clone();
                        let mut open: Option<(usize, usize)> = None;
                        for cap in &caps {
                            if !self.capture_visible(cap) {
                                continue;
                            }
                            ui.label(format!("{:.2}", cap.time_sec));
                            ui.label(&cap.device);
                            ui.label(cap.layers.join(" · "));
                            if ui.selectable_label(false, &cap.text).clicked() {
                                open = Some((cap.rec_index, cap.hop));
                            }
                            ui.end_row();
                        }
                        if let Some((ri, hop)) = open {
                            let path = caps
                                .iter()
                                .find(|c| c.rec_index == ri && c.hop == hop)
                                .map(|c| c.path.clone())
                                .unwrap_or_default();
                            self.open_packet_info(ri, hop, &path);
                        }
                    });
                if self.captures.is_empty() {
                    ui.label(
                        RichText::new("Нет захваченных пакетов. Включите режим симуляции, затем отправьте ping из инспектора или кнопкой выше. Клик по конверту на канвасе открывает информацию о пакете.")
                            .small()
                            .color(theme::muted()),
                    );
                }
            });
    }

    fn packet_info_window(&mut self, ctx: &egui::Context) {
        let Some(info) = self.packet_info.clone() else {
            return;
        };
        let mut open = true;
        let mut close = false;
        egui::Window::new(&info.title)
            .id(egui::Id::new("packet_info"))
            .default_size(egui::vec2(640.0, 520.0))
            .min_size(egui::vec2(440.0, 320.0))
            .resizable(true)
            .open(&mut open)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    for (i, name) in ["OSI Model", "Inbound PDU Details", "Outbound PDU Details", "Заголовки"]
                        .iter()
                        .enumerate()
                    {
                        if ui.selectable_label(self.packet_info_tab == i as u8, *name).clicked() {
                            self.packet_info_tab = i as u8;
                        }
                    }
                });
                if let Some(fail) = &info.fail_note {
                    ui.label(RichText::new(fail).strong().color(theme::err()));
                }
                ui.separator();
                if self.packet_info_tab == 1 || self.packet_info_tab == 2 {
                    let fields = if self.packet_info_tab == 1 { &info.inbound } else { &info.outbound };
                    egui::ScrollArea::vertical()
                        .id_salt("packet_info_flat")
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            egui::Grid::new("pkt_flat")
                                .num_columns(2)
                                .striped(true)
                                .spacing([16.0, 3.0])
                                .show(ui, |ui| {
                                    for (k, v) in fields {
                                        ui.label(RichText::new(k).monospace().size(12.0).color(theme::muted()));
                                        ui.label(RichText::new(v).monospace().size(12.0));
                                        ui.end_row();
                                    }
                                });
                        });
                } else if self.packet_info_tab == 0 {
                    egui::ScrollArea::vertical()
                        .id_salt("packet_info_osi")
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            for (k, v) in &info.osi {
                                ui.horizontal(|ui| {
                                    ui.label(RichText::new(k).strong().size(12.0));
                                    ui.label(RichText::new(v).size(12.0));
                                });
                            }
                        });
                } else {
                egui::ScrollArea::vertical()
                    .id_salt("packet_info_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        for (i, (layer, fields)) in info.layers.iter().enumerate() {
                            egui::CollapsingHeader::new(RichText::new(layer).strong())
                                .default_open(i < 4)
                                .show(ui, |ui| {
                                    egui::Grid::new(("pkt_layer", i))
                                        .num_columns(2)
                                        .striped(true)
                                        .spacing([16.0, 3.0])
                                        .show(ui, |ui| {
                                            for (k, v) in fields {
                                                ui.label(RichText::new(k).monospace().size(12.0).color(theme::muted()));
                                                ui.label(RichText::new(v).monospace().size(12.0));
                                                ui.end_row();
                                            }
                                        });
                                });
                        }
                    });
                }
                ui.separator();
                if let Some(note) = &info.note {
                    ui.label(RichText::new(note).small().color(theme::accent()));
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.button("Закрыть").clicked() {
                        close = true;
                    }
                });
            });
        if close || !open {
            self.packet_info = None;
        }
    }

    fn enqueue_sim_task(&mut self, task: SimTask) {
        const MAX_SIM_QUEUE: usize = 64;
        if self.sim_queue.len() >= MAX_SIM_QUEUE {
            return;
        }
        if let SimTask::ArpRequest { from, ip, .. } = &task {
            let dup = self.sim_queue.iter().any(|t| {
                matches!(t, SimTask::ArpRequest { from: f, ip: i, .. } if f == from && i == ip)
            });
            if dup {
                return;
            }
        }
        self.sim_queue.push_back(task);
    }

    fn drain_snmp_events(&mut self) {
        if self.topo.snmp_events.is_empty() {
            return;
        }
        let events: Vec<SnmpNetEvent> = self.topo.snmp_events.drain(..).collect();
        for ev in events {
            if self.simulation {
                if let Some((tip, tdev)) = self.arp_needed(ev.src_dev, ev.dst_ip) {
                    self.enqueue_sim_task(SimTask::ArpRequest {
                        from: ev.src_dev,
                        to: tdev,
                        ip: tip,
                    });
                    self.enqueue_sim_task(SimTask::ArpReply {
                        from: tdev,
                        to: ev.src_dev,
                        ip: tip,
                    });
                }
                self.enqueue_sim_task(SimTask::Snmp(ev));
            } else {
                self.dispatch_snmp_event(ev);
            }
        }
    }

    fn dispatch_snmp_event(&mut self, ev: SnmpNetEvent) {
        let res = engine::simulate_transport(
            &self.topo,
            ev.src_dev,
            ev.dst_ip,
            None,
            "udp",
            Some(ev.dst_port),
        );
        let src_name = self
            .topo
            .device(ev.src_dev)
            .map(|d| d.name.clone())
            .unwrap_or_default();
        let text = if ev.success {
            format!(
                "SNMP {} {src_name} -> {}:{}: {} ({})",
                ev.pdu_type, ev.dst_ip, ev.dst_port, ev.oid_summary, ev.value_summary
            )
        } else {
            format!(
                "SNMP {} {src_name} -> {}:{}: ОШИБКА — {}",
                ev.pdu_type, ev.dst_ip, ev.dst_port, ev.fail_reason
            )
        };
        self.log_line(text.clone());
        self.pdu.push(text.clone());
        if self.pdu.len() > 200 {
            self.pdu.remove(0);
        }
        let mut anim_path = engine::display_path(&self.topo, &res, ev.dst_ip);
        let dst_dev_id = engine::device_by_ip(&self.topo, ev.dst_ip)
            .or_else(|| res.path.last().copied())
            .unwrap_or(ev.src_dev);
        crate::security::record_flow(
            &mut self.topo,
            ev.src_dev,
            dst_dev_id,
            "SNMP",
            Some(ev.dst_port),
            if !ev.success {
                "Deny"
            } else if ev.encrypted {
                "Encrypt"
            } else if !ev.nat.is_empty() {
                "NAT"
            } else {
                "Permit"
            },
            &res.path,
            96,
        );
        if ev.success && ev.round_trip && anim_path.len() >= 2 {
            let back: Vec<DevId> = anim_path.iter().rev().skip(1).copied().collect();
            anim_path.extend(back);
        }
        let anim_fail_hop = if ev.success {
            None
        } else if anim_path.len() > 1 {
            Some(anim_path.len() - 1)
        } else {
            Some(0)
        };
        let hops: Vec<String> = anim_path
            .iter()
            .filter_map(|id| self.topo.device(*id).map(|d| d.name.clone()))
            .collect();
        self.pdu_records.push(PduRecord {
            text,
            src: ev.src_ip.or(res.source),
            dst: Some(ev.dst_ip),
            success: ev.success,
            rtt_ms: ev.rtt_ms,
            encrypted: ev.encrypted,
            tunnel: ev.tunnel,
            nat: ev.nat.clone(),
            fail_hop: anim_fail_hop,
            fail_reason: ev.fail_reason.clone(),
            hops,
            snmp: Some(ev.clone()),
        });
        self.trim_pdu_records();
        self.pdu_selected = Some(self.pdu_records.len().saturating_sub(1));
        self.scenario = Some((src_name, format!("{}:{}", ev.dst_ip, ev.dst_port), ev.success));
        self.anim = Some(Anim {
            fail_hop: anim_fail_hop,
            emitted: vec![false; anim_path.len()],
            path: anim_path,
            t: 0.0,
            success: ev.success,
            label: format!("SNMP {} -> {}", ev.pdu_type, ev.dst_ip),
        });
        if ev.success {
            self.learn_arp_after_ping(ev.src_dev, ev.dst_ip);
        }
    }

    fn tick(&mut self, ctx: &egui::Context) {
        self.drain_snmp_events();
        // В режиме симуляции беспроводная сеть работает как проводная:
        // ассоциация не зависит от расстояния/сигнала.
        self.topo.sim_wireless_unlimited = self.simulation;
        let dt = ctx.input(|i| i.stable_dt).min(0.08);
        self.time += dt;
        // Захваты пакетов в режиме симуляции: по прибытии на каждое устройство.
        if self.simulation {
            let ready: Vec<(usize, DevId)> = match &self.anim {
                Some(anim) => anim
                    .path
                    .iter()
                    .enumerate()
                    .filter(|(hop, _)| !anim.emitted.get(*hop).copied().unwrap_or(true) && anim.t >= *hop as f32)
                    .map(|(hop, id)| (hop, *id))
                    .collect(),
                None => Vec::new(),
            };
            for (hop, dev_id) in ready {
                if let Some(anim) = &mut self.anim {
                    if hop < anim.emitted.len() {
                        anim.emitted[hop] = true;
                    }
                }
                self.emit_capture(dev_id, hop);
            }
        }
        let mut anim_finished = false;
        if let Some(anim) = &mut self.anim {
            if !self.sim_paused {
                let hops = anim.path.len().saturating_sub(1).max(1) as f32;
                anim.t += dt * self.settings.anim_speed.max(0.2);
                if anim.t > hops + 0.6 {
                    anim_finished = true;
                }
                ctx.request_repaint();
            }
        }
        if anim_finished {
            self.anim = None;
            self.anim_env = None;
            self.sim_next_at = self.time + 0.4;
            ctx.request_repaint();
        }
        if !self.sim_paused
            && self.anim.is_none()
            && !self.sim_queue.is_empty()
            && self.time >= self.sim_next_at
        {
            self.pop_dispatch_next();
        }
        if self.theme_dirty {
            theme::apply_full(
                ctx,
                self.settings.theme,
                self.settings.style_preset,
                self.settings.accent,
                self.settings.ui_scale,
                self.settings.density,
            );
            self.settings.save();
            self.theme_dirty = false;
        }
    }

    pub fn set_workspace_mode(&mut self, mode: u8) {
        self.settings.style_preset = if mode == 2 { 2 } else { 0 };
        self.settings.accent = 0;
        match self.settings.style_preset {
            0 => {
                // Проект — проектирование топологии, расстановка и настройка оборудования
                self.settings.show_zones = false;
                self.tool = Tool::Select;
                self.status = "Режим «Проект»: проектирование топологии и настройка оборудования".to_string();
            }
            _ => {
                // ИБ / SOC — аудит безопасности, уязвимые и защищённые сегменты
                self.settings.show_zones = true;
                self.settings.show_sec_badges = true;
                self.settings.show_inspector = true;
                self.right_tab = RightTab::Security;
                self.status = "Режим «ИБ / SOC»: анализ уязвимостей и защищённых сегментов сети".to_string();
            }
        }
        self.theme_dirty = true;
        self.settings.save();
    }

    fn shortcuts(&mut self, ctx: &egui::Context) {
        // Ctrl+K — быстрый поиск / Command Palette (работает глобально)
        if ctx.input(|i| i.modifiers.ctrl && i.key_pressed(egui::Key::K)) {
            self.cmd_palette_open = !self.cmd_palette_open;
            if self.cmd_palette_open {
                self.cmd_palette_query.clear();
                self.cmd_palette_focus = true;
            }
            return;
        }
        if self.cmd_palette_open {
            if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
                self.cmd_palette_open = false;
            }
            return;
        }
        let cli_focused = self
            .cli_dev
            .map(|d| ctx.memory(|m| m.has_focus(egui::Id::new(("nts_inline_tty", d)))))
            .unwrap_or(false)
            || self
                .cli_window
                .map(|d| ctx.memory(|m| m.has_focus(egui::Id::new(("nts_inline_tty", d)))))
                .unwrap_or(false);
        if cli_focused {
            return;
        }
        let (ctrl, shift, alt, del, esc, f5, f6) = ctx.input(|i| {
            (
                i.modifiers.ctrl,
                i.modifiers.shift,
                i.modifiers.alt,
                i.key_pressed(egui::Key::Delete),
                i.key_pressed(egui::Key::Escape),
                i.key_pressed(egui::Key::F5),
                i.key_pressed(egui::Key::F6),
            )
        });
        if alt && !ctrl {
            if ctx.input(|i| i.key_pressed(egui::Key::Num1)) {
                self.set_workspace_mode(0);
                return;
            }
            if ctx.input(|i| i.key_pressed(egui::Key::Num2)) {
                self.set_workspace_mode(2);
                return;
            }
        }
        if ctrl && ctx.input(|i| i.key_pressed(egui::Key::S)) {
            self.save_current();
        }
        if ctrl && ctx.input(|i| i.key_pressed(egui::Key::O)) {
            self.spawn_file_dialog(0, String::new());
        }
        if ctrl && ctx.input(|i| i.key_pressed(egui::Key::N)) {
            self.new_topology();
        }
        if !ctrl && !alt && !ctx.wants_keyboard_input() {
            if shift && ctx.input(|i| i.key_pressed(egui::Key::S)) {
                self.set_simulation(!self.simulation);
            } else if ctx.input(|i| i.key_pressed(egui::Key::S)) {
                self.placing = Some(DevKind::Mes2408);
                self.tool = Tool::Select;
                self.dock_open = false;
                self.status = format!("Постановка: {} — кликните по холсту (Esc отмена)", DevKind::Mes2408.model());
            }
            if ctx.input(|i| i.key_pressed(egui::Key::V)) {
                self.tool = Tool::Select;
                self.placing = None;
            }
            if ctx.input(|i| i.key_pressed(egui::Key::C)) {
                self.tool = Tool::Connect;
                self.cable_picker_open = true;
                self.placing = None;
            }
            if ctx.input(|i| i.key_pressed(egui::Key::P)) {
                self.tool = Tool::SimplePdu;
                self.placing = None;
            }
            if ctx.input(|i| i.key_pressed(egui::Key::A)) {
                self.settings.show_inspector = true;
                self.right_tab = RightTab::Security;
            }
            if ctx.input(|i| i.key_pressed(egui::Key::D)) {
                self.tool = Tool::Delete;
                self.placing = None;
                self.cable_picker_open = false;
            }
            if ctx.input(|i| i.key_pressed(egui::Key::T)) {
                if let Some(id) = self.selected.or_else(|| self.topo.devices.keys().next().copied()) {
                    self.open_cli(id);
                }
            }
            // Быстрые хоткеи для расстановки оборудования
            let quick_dev = [
                (egui::Key::R, DevKind::Esr100),
                (egui::Key::H, DevKind::Pc),
                (egui::Key::L, DevKind::Laptop),
                (egui::Key::N, DevKind::Server),
                (egui::Key::W, DevKind::WifiRouter),
                (egui::Key::F, DevKind::Ngfw),
                (egui::Key::G, DevKind::CryptoGateway),
            ];
            for (key, kind) in quick_dev {
                if ctx.input(|i| i.key_pressed(key)) {
                    self.placing = Some(kind);
                    self.tool = Tool::Select;
                    self.dock_open = false;
                    self.status = format!("Постановка: {} — кликните по холсту (Esc отмена)", kind.model());
                }
            }
            // Цифры 1–7 открывают категории оборудования в нижнем доке
            let cat_keys = [
                (egui::Key::Num1, Category::Routers),
                (egui::Key::Num2, Category::Switches),
                (egui::Key::Num3, Category::Wireless),
                (egui::Key::Num4, Category::EndDevices),
                (egui::Key::Num5, Category::Telephony),
                (egui::Key::Num6, Category::Iot),
                (egui::Key::Num7, Category::Security),
            ];
            for (key, cat) in cat_keys {
                if ctx.input(|i| i.key_pressed(key)) {
                    if self.palette_cat == cat && self.dock_open {
                        self.dock_open = false;
                    } else {
                        self.palette_cat = cat;
                        self.dock_open = true;
                        self.settings.show_bottom = false;
                    }
                }
            }
        }
        if ctrl && !ctx.wants_keyboard_input() {
            if ctx.input(|i| i.key_pressed(egui::Key::Z)) {
                if shift { self.redo(); } else { self.undo(); }
            }
            if ctx.input(|i| i.key_pressed(egui::Key::Y)) {
                self.redo();
            }
            if ctx.input(|i| i.key_pressed(egui::Key::D)) {
                self.duplicate_selected();
            }
        }
        if del && !ctx.wants_keyboard_input() {
            self.delete_selected();
        }
        if esc {
            self.pending = None;
            self.iface_picker = None;
            self.placing = None;
            self.simple_src = None;
            self.dock_open = false;
            self.cable_picker_open = false;
            self.cmd_palette_open = false;
        }
        if f5 {
            self.load_demo();
        }
        if f6 {
            self.fit_view();
        }
    }

    fn top_panel(&mut self, ctx: &egui::Context) {
        let frame = Frame::new()
            .fill(theme::surface())
            .inner_margin(Margin::symmetric(12, 6))
            .stroke(Stroke::new(1.0_f32, theme::border()));
        egui::TopBottomPanel::top("menubar")
            .frame(frame)
            .show(ctx, |ui| {
                egui::menu::bar(ui, |ui| {
                    ui.menu_button("Файл", |ui| {
                        if ui.button("Новая топология    Ctrl+N").clicked() {
                            self.new_topology();
                            ui.close_menu();
                        }
                        if ui.button("Открыть…            Ctrl+O").clicked() {
                            self.spawn_file_dialog(0, String::new());
                            ui.close_menu();
                        }
                        if ui.button("Сохранить           Ctrl+S").clicked() {
                            self.save_current();
                            ui.close_menu();
                        }
                        if ui.button("Сохранить как…").clicked() {
                            let name = default_path(&self.topo.title)
                                .file_name()
                                .map(|s| s.to_string_lossy().to_string())
                                .unwrap_or_default();
                            self.spawn_file_dialog(1, name);
                            ui.close_menu();
                        }
                        ui.separator();
                        if ui.button("Демо-топология      F5").clicked() {
                            self.load_demo();
                            ui.close_menu();
                        }
                        if ui.button("Wi-Fi-демо: беспроводной маршрутизатор").clicked() {
                            self.load_wifi_demo();
                            ui.close_menu();
                        }
                        if ui.button("Media Bridge: AP-мост").clicked() {
                            self.load_bridge_demo();
                            ui.close_menu();
                        }
                        if ui.button("NAT-демо: PAT на маршрутизаторе").clicked() {
                            self.load_nat_demo();
                            ui.close_menu();
                        }
                        if ui.button("Media Bridge: ПК—коммутатор—роутер—мост—коммутатор—ПК").clicked() {
                            self.load_pc_chain_demo();
                            ui.close_menu();
                        }
                        if ui.button("VPN-демо: ACL + IPsec + GRE").clicked() {
                            self.load_vpn_demo();
                            ui.close_menu();
                        }
                        if ui.button("SNMP-демо: MIB Browser и SNMP Manager (Traps)").clicked() {
                            self.load_snmp_demo();
                            ui.close_menu();
                        }
                        if ui.button("Зеркальный VPN + Media Bridge (IPsec/VPN/ACL)").clicked() {
                            self.load_mirror_vpn_bridge_demo();
                            ui.close_menu();
                        }
                        ui.separator();
                        if ui.button("Выход").clicked() {
                            ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
                        }
                    });
                    ui.menu_button("Правка", |ui| {
                        if ui.button("Отменить           Ctrl+Z").clicked() {
                            self.undo();
                            ui.close_menu();
                        }
                        if ui.button("Повторить         Ctrl+Y").clicked() {
                            self.redo();
                            ui.close_menu();
                        }
                        if ui.button("Дублировать       Ctrl+D").clicked() {
                            self.duplicate_selected();
                            ui.close_menu();
                        }
                        ui.separator();
                        if ui.button("Удалить выделенное  Del").clicked() {
                            self.delete_selected();
                            ui.close_menu();
                        }
                        if ui.button("Снять выделение").clicked() {
                            self.select(None);
                            ui.close_menu();
                        }
                    });
                    ui.menu_button("Вид", |ui| {
                        ui.checkbox(&mut self.settings.grid, "Сетка");
                        ui.checkbox(&mut self.settings.labels, "Подписи устройств");
                        ui.checkbox(&mut self.settings.ports, "Точки портов");
                        ui.checkbox(&mut self.settings.curved_links, "Изогнутые связи");
                        ui.separator();
                        if ui.button("Внешний вид…").clicked() {
                            self.dialog = Dialog::Settings;
                            ui.close_menu();
                        }
                        ui.separator();
                        if ui.button("Масштаб 100%").clicked() {
                            self.zoom = 1.0;
                            ui.close_menu();
                        }
                        if ui.button("Показать всё        F6").clicked() {
                            self.fit_view();
                            ui.close_menu();
                        }
                    });
                    ui.menu_button("Инструменты", |ui| {
                        if ui.button("Пинг…").clicked() {
                            self.dialog = Dialog::Ping;
                            ui.close_menu();
                        }
                        let has = self.selected.is_some();
                        if ui
                            .add_enabled(has, egui::Button::new("Открыть CLI"))
                            .clicked()
                        {
                            if let Some(id) = self.selected {
                                self.open_cli(id);
                            }
                            ui.close_menu();
                        }
                        if ui.button("Проверить связность всех ПК").clicked() {
                            self.check_all_pcs();
                            ui.close_menu();
                        }
                        ui.separator();
                        ui.menu_button("Неисправности", |ui| {
                            if ui.button("Обрыв случайной связи").clicked() {
                                self.inject_link_fault();
                                ui.close_menu();
                            }
                            if ui.button("Случайная VLAN-ошибка").clicked() {
                                self.inject_vlan_fault();
                                ui.close_menu();
                            }
                            if ui.button("Удалить случайный маршрут").clicked() {
                                self.inject_route_fault();
                                ui.close_menu();
                            }
                            ui.separator();
                            if ui.button("Отменить последнюю (Ctrl+Z)").clicked() {
                                self.undo();
                                ui.close_menu();
                            }
                        });
                        if ui.button("Сбросить анимацию").clicked() {
                            self.anim = None;
                            self.anim_env = None;
                            ui.close_menu();
                        }
                    });
                    ui.menu_button("Справка", |ui| {
                        if ui.button("Горячие клавиши и CLI").clicked() {
                            self.dialog = Dialog::Help;
                            ui.close_menu();
                        }
                        if ui.button("О программе").clicked() {
                            self.dialog = Dialog::About;
                            ui.close_menu();
                        }
                    });

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(
                            RichText::new(format!("{APP_NAME} {APP_VERSION}"))
                                .small()
                                .color(theme::muted()),
                        );
                    });
                });
                ui.separator();
                self.toolbar(ui);
            });
    }

    fn toolbar(&mut self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            if ui.button("Новый").on_hover_text("Новая топология (Ctrl+N)").clicked() {
                self.new_topology();
            }
            if ui
                .button("Открыть")
                .on_hover_text("Открыть проект .ept (Ctrl+O)")
                .clicked()
            {
                self.spawn_file_dialog(0, String::new());
            }
            if ui.button("Сохранить").on_hover_text("Ctrl+S").clicked() {
                self.save_current();
            }
            ui.separator();
            ui.selectable_value(&mut self.tool, Tool::Select, "Выбор")
                .on_hover_text("Перемещение устройств и выделение");
            ui.selectable_value(&mut self.tool, Tool::Connect, "Кабель")
                .on_hover_text("Соединить два устройства");
            ui.selectable_value(&mut self.tool, Tool::Delete, "Удалить")
                .on_hover_text("Удалить устройство или связь");
            ui.selectable_value(&mut self.tool, Tool::SimplePdu, "✉ PDU")
                .on_hover_text("Add Simple PDU (клавиша P): кликните отправителя, затем получателя");

            if self.tool == Tool::Connect {
                let cur = self.cable.title_ru();
                egui::ComboBox::from_id_salt("cable_type")
                    .selected_text(cur)
                    .width(180.0)
                    .show_ui(ui, |ui| {
                        ui.selectable_value(
                            &mut self.cable,
                            CableType::Straight,
                            "Прямой кабель",
                        );
                        ui.selectable_value(
                            &mut self.cable,
                            CableType::Crossover,
                            "Кросс-кабель",
                        );
                        ui.selectable_value(
                            &mut self.cable,
                            CableType::Fiber,
                            "Оптический патч-корд",
                        );
                    });
            }
            ui.separator();
            if ui.button("-").clicked() {
                self.zoom = (self.zoom * 0.85).clamp(0.3, 2.5);
            }
            ui.label(format!("{:.0}%", self.zoom * 100.0));
            if ui.button("+").clicked() {
                self.zoom = (self.zoom * 1.15).clamp(0.3, 2.5);
            }
            if ui.button("Вписать").on_hover_text("Показать всё (F6)").clicked() {
                self.fit_view();
            }
            ui.separator();
            let mut sim = self.simulation;
            if ui.checkbox(&mut sim, "Симуляция").changed() {
                self.set_simulation(sim);
            }
            if self.simulation && ui.button("Пауза").clicked() {
                self.sim_paused = !self.sim_paused;
            }
            if ui.button("Пинг…").clicked() {
                self.dialog = Dialog::Ping;
            }
            if ui
                .button("🛡 ИБ / Атаки")
                .on_hover_text("Центр безопасности: мониторинг ИБ, аналитика трафика (NetFlow), имитация атак и SIEM")
                .clicked()
            {
                self.sec_ui.open = !self.sec_ui.open;
            }
            if ui
                .button("Вид")
                .on_hover_text("Тема, акцент, масштаб, сетка, подписи")
                .clicked()
            {
                self.dialog = Dialog::Settings;
            }
        });
    }

    pub(super) fn check_all_pcs(&mut self) {
        let pcs: Vec<DevId> = self
            .topo
            .devices
            .values()
            .filter(|d| d.kind.is_end_device())
            .map(|d| d.id)
            .collect();
        if pcs.len() < 2 {
            self.log_line("Для проверки нужно минимум два конечных устройства");
            return;
        }
        let ip_of = |id: DevId, topo: &Topology| -> Option<Ipv4Addr> {
            topo.device(id)
                .and_then(|d| d.ports.iter().find_map(|p| p.ip.map(|n| n.addr)))
        };
        let (a, b) = (pcs[0], pcs[1]);
        if let Some(ipb) = ip_of(b, &self.topo) {
            let _ = ip_of(a, &self.topo);
            self.run_ping(a, ipb);
        }
    }

    // -----------------------------------------------------------------------
    // Палитра
    // -----------------------------------------------------------------------

    fn palette(&mut self, ctx: &egui::Context) {
        let frame = Frame::new()
            .fill(theme::surface())
            .inner_margin(Margin::symmetric(12, 10))
            .stroke(Stroke::new(1.0_f32, theme::border()));
        egui::SidePanel::left("palette")
            .frame(frame)
            .exact_width(232.0)
            .resizable(false)
            .show(ctx, |ui| {
                ui.label(
                    RichText::new("Оборудование NTS")
                        .small()
                        .strong()
                        .color(theme::muted()),
                );
                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    for cat in Category::all() {
                        let short = match cat {
                            Category::Routers => "Маршр.",
                            Category::Switches => "Комм.",
                            Category::Wireless => "Wi-Fi",
                            Category::EndDevices => "ПК",
                            Category::Telephony => "Тел.",
                            Category::Iot => "IoT",
                            Category::Security => "СЗИ",
                        };
                        ui.selectable_value(&mut self.palette_cat, cat, short);
                    }
                });
                ui.add_space(4.0);
                ui.separator();
                egui::ScrollArea::vertical()
                    .id_salt("palette_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        let kinds: Vec<DevKind> = DevKind::ALL
                            .iter()
                            .copied()
                            .filter(|k| k.category() == self.palette_cat)
                            .collect();
                        for kind in kinds {
                            if self.palette_tile(ui, kind) {
                                if self.placing == Some(kind) {
                                    self.placing = None;
                                    self.status = "Постановка отменена".to_string();
                                } else {
                                    self.placing = Some(kind);
                                    self.status =
                                        "Кликните по рабочей области, чтобы разместить устройство (Esc — отмена)"
                                            .to_string();
                                }
                            }
                        }
                        ui.add_space(6.0);
                        ui.separator();
                        ui.label(
                            RichText::new(
                                "Совет: кликните модель в палитре, затем кликните по рабочему полю, куда поставить устройство. Для кабеля выберите «Кабель» и щёлкните по двум устройствам — интерфейс подберётся в диалоге.",
                            )
                            .small()
                            .color(theme::muted()),
                        );
                    });
            });
    }

    fn palette_tile(&self, ui: &mut Ui, kind: DevKind) -> bool {
        let w = ui.available_width();
        let (rect, resp) = ui.allocate_exact_size(Vec2::new(w, 54.0), Sense::click());
        let p = ui.painter();
        let bg = if self.placing == Some(kind) {
            theme::panel3()
        } else if resp.hovered() {
            theme::panel3()
        } else {
            theme::panel2()
        };
        p.rect_filled(rect, egui::CornerRadius::same(6), bg);
        if resp.hovered() || self.placing == Some(kind) {
            p.rect_stroke(
                rect,
                egui::CornerRadius::same(6),
                Stroke::new(1.0_f32, theme::accent()),
                egui::StrokeKind::Inside,
            );
        }
        let icon_rect = egui::Rect::from_center_size(
            egui::Pos2::new(rect.left() + 30.0, rect.center().y),
            Vec2::new(58.0, 44.0),
        );
        icons::palette_icon(p, icon_rect, kind);
        p.text(
            egui::Pos2::new(rect.left() + 62.0, rect.center().y - 8.0),
            Align2::LEFT_CENTER,
            kind.model(),
            FontId::proportional(13.0),
            theme::text(),
        );
        p.text(
            egui::Pos2::new(rect.left() + 62.0, rect.center().y + 8.0),
            Align2::LEFT_CENTER,
            kind.title_ru(),
            FontId::proportional(10.0),
            theme::muted(),
        );
        resp.on_hover_text(kind.title_ru()).clicked()
    }

    // -----------------------------------------------------------------------
    // Инспектор
    // -----------------------------------------------------------------------

    fn inspector(&mut self, ctx: &egui::Context) {
        let frame = Frame::new()
            .fill(theme::surface())
            .inner_margin(Margin::symmetric(12, 10))
            .stroke(Stroke::new(1.0_f32, theme::border()));
        egui::SidePanel::right("inspector")
            .frame(frame)
            .default_width(338.0)
            .min_width(280.0)
            .resizable(true)
            .show(ctx, |ui| {
                egui::ScrollArea::vertical()
                    .id_salt("insp_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        if let Some(id) = self.selected {
                            self.inspector_device(ui, id);
                        } else if let Some(lid) = self.selected_link {
                            self.inspector_link(ui, lid);
                        } else {
                            self.inspector_empty(ui);
                        }
                    });
            });
    }

    pub(super) fn inspector_empty(&mut self, ui: &mut Ui) {
        ui.label(
            RichText::new("Устройство не выбрано")
                .font(theme::font_medium(13.0))
                .color(theme::text()),
        );
        ui.add_space(4.0);
        ui.label(
            RichText::new(
                "Выберите категорию на нижней панели, чтобы разместить оборудование.\n\
                 • Кабель (C) — соединить интерфейсы\n\
                 • Двойной клик — окно устройства и CLI\n\
                 • F5 — загрузить демо-топологию",
            )
            .small()
            .color(theme::muted()),
        );
        ui.add_space(10.0);
        ui.separator();
        ui.label(
            RichText::new("Топология")
                .small()
                .strong()
                .color(theme::muted()),
        );
        let mut title = self.topo.title.clone();
        let edit_w = (ui.available_width() - 4.0).max(120.0);
        if ui
            .add(
                egui::TextEdit::singleline(&mut title)
                    .desired_width(edit_w)
                    .clip_text(true),
            )
            .changed()
        {
            self.topo.title = title;
            self.dirty = true;
        }
        let (devs, links) = self.topo.stats();
        ui.label(format!("Устройств: {devs}   связей: {links}"));
        ui.add_space(6.0);
        ui.label(RichText::new("Легенда").small().strong().color(theme::muted()));
        ui.horizontal(|ui| {
            let (r, _) = ui.allocate_exact_size(Vec2::new(18.0, 8.0), Sense::hover());
            ui.painter().line_segment(
                [r.left_center(), r.right_center()],
                Stroke::new(2.5_f32, icons::cable_color(CableType::Straight)),
            );
            ui.label(RichText::new("медь").small().color(theme::muted()));
            let (r, _) = ui.allocate_exact_size(Vec2::new(18.0, 8.0), Sense::hover());
            ui.painter().line_segment(
                [r.left_center(), r.right_center()],
                Stroke::new(2.5_f32, icons::cable_color(CableType::Crossover)),
            );
            ui.label(RichText::new("кросс").small().color(theme::muted()));
            let (r, _) = ui.allocate_exact_size(Vec2::new(18.0, 8.0), Sense::hover());
            ui.painter().line_segment(
                [r.left_center(), r.right_center()],
                Stroke::new(2.5_f32, icons::cable_color(CableType::Fiber)),
            );
            ui.label(RichText::new("оптика").small().color(theme::muted()));
            let (r, _) = ui.allocate_exact_size(Vec2::new(18.0, 8.0), Sense::hover());
            let (l, rr) = (r.left_center(), r.right_center());
            let mid = egui::pos2((l.x + rr.x) / 2.0, l.y);
            ui.painter().line_segment([l, egui::pos2(mid.x - 3.0, mid.y)], Stroke::new(2.5_f32, theme::ok()));
            ui.painter().line_segment([egui::pos2(mid.x + 3.0, mid.y), rr], Stroke::new(2.5_f32, theme::ok()));
            ui.label(RichText::new("Wi-Fi").small().color(theme::muted()));
        });
        ui.add_space(8.0);
        ui.label(
            RichText::new(
                "Клавиши: F5 — демо, F6 — вписать, Ctrl+S — сохранить, TAB в CLI — автодополнение.",
            )
            .small()
            .color(theme::muted()),
        );
    }

    pub(super) fn inspector_link(&mut self, ui: &mut Ui, lid: LinkId) {
        let Some(link) = self.topo.links.iter().find(|l| l.id == lid).cloned() else {
            self.selected_link = None;
            return;
        };
        ui.label(RichText::new("Связь").small().color(theme::muted()));
        let desc = |ep: Endpoint, topo: &Topology| -> String {
            match topo.device(ep.dev) {
                Some(d) => format!(
                    "{} · {}",
                    d.name,
                    d.ports.get(ep.port).map(|p| p.name.clone()).unwrap_or_default()
                ),
                None => "?".to_string(),
            }
        };
        let a = desc(link.a, &self.topo);
        let b = desc(link.b, &self.topo);
        ui.label(format!("{a}  ↔  {b}"));
        ui.label(format!("Кабель: {}", link.cable.title_ru()));
        if link.cable == CableType::Straight {
            ui.label(
                RichText::new("Обычно используется между ПК и коммутатором.")
                    .small()
                    .color(theme::muted()),
            );
        }
        ui.add_space(6.0);
        if ui.button("Удалить связь").clicked() {
            self.topo.disconnect(lid);
            self.selected_link = None;
            self.dirty = true;
            self.log_line("Связь удалена");
        }
    }

    pub(super) fn inspector_device(&mut self, ui: &mut Ui, id: DevId) {
        let Some(dev) = self.topo.device(id).cloned() else {
            self.selected = None;
            return;
        };
        if !dev.powered_on {
            theme::recessed_frame().show(ui, |ui| {
                ui.label(
                    RichText::new("Питание выключено (PWR OFF)")
                        .font(theme::font_medium(12.5))
                        .color(theme::err()),
                );
                ui.label(
                    RichText::new("Устройство физически отключено. Настройка параметров и CLI недоступны.")
                        .small()
                        .color(theme::sec()),
                );
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if ui.button(RichText::new("Включить PWR").color(theme::ok())).clicked() {
                        if let Some(d) = self.topo.device_mut(id) {
                            d.powered_on = true;
                        }
                        self.dirty = true;
                        self.log_line(format!("Питание {} включено (PWR ON)", dev.name));
                    }
                    if ui.button(RichText::new("Удалить").color(theme::err())).clicked() {
                        self.delete_selected();
                    }
                });
            });
            return;
        }
        let badge = device::service_badge(&dev);
        if !badge.is_empty() {
            ui.label(RichText::new(badge).small().color(theme::ok()));
        }
        if dev.kind.is_iot() {
            ui.label(
                RichText::new(if dev.iot.registered {
                    format!(
                        "IoT: зарегистрировано ({}), состояние {}",
                        dev.iot.thing, dev.iot.state
                    )
                } else {
                    "IoT: не зарегистрировано".to_string()
                })
                .small()
                .color(if dev.iot.registered { theme::ok() } else { theme::muted() }),
            );
        }

        ui.horizontal(|ui| {
            ui.label("Имя:");
            let resp =
                ui.add(egui::TextEdit::singleline(&mut self.name_buf).desired_width(150.0));
            let enter = ui.input(|i| i.key_pressed(egui::Key::Enter));
            if ui.button("OK").clicked() || (resp.lost_focus() && enter) {
                let new_name = self.name_buf.trim().to_string();
                if !new_name.is_empty() {
                    let dup = self
                        .topo
                        .devices
                        .values()
                        .any(|d| d.id != id && d.name.eq_ignore_ascii_case(&new_name));
                    if dup {
                        self.log_line("Имя уже занято");
                    } else {
                        if let Some(d) = self.topo.device_mut(id) {
                            d.name = new_name.clone();
                        }
                        self.dirty = true;
                        self.log_line(format!("Устройство переименовано: {new_name}"));
                    }
                }
            }
        });

        ui.horizontal(|ui| {
            if ui.button("Конфигурация").clicked() {
                self.cli_dev = Some(id);
                self.bottom_tab = BottomTab::Config;
                self.settings.show_bottom = true;
            }
            if ui.button(RichText::new("Удалить").color(theme::err())).clicked() {
                self.delete_selected();
            }
        });
        ui.add_space(4.0);

        ui.group(|ui| {
            ui.label(
                RichText::new("Проверка связи")
                    .small()
                    .strong()
                    .color(theme::muted()),
            );
            ui.horizontal(|ui| {
                ui.label("IP:");
                ui.add(
                    egui::TextEdit::singleline(&mut self.ping_dst)
                        .hint_text("192.168.20.10")
                        .desired_width(140.0),
                );
                if ui.button("Ping").clicked() {
                    if let Some(ip) = parse_ip(&self.ping_dst) {
                        self.run_ping(id, ip);
                    } else {
                        self.log_line("Введите корректный IP-адрес");
                    }
                }
            });
        });

        if dev.kind.is_end_device() {
            ui.add_space(6.0);
            ui.group(|ui| {
                ui.label(
                    RichText::new("IP-конфигурация")
                        .small()
                        .color(theme::muted()),
                );
                egui::Grid::new("ipcfg")
                    .num_columns(2)
                    .spacing([8.0, 4.0])
                    .show(ui, |ui| {
                        ui.label("IP-адрес");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.ip_buf).desired_width(150.0),
                        );
                        ui.end_row();
                        ui.label("Маска");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.mask_buf).desired_width(150.0),
                        );
                        ui.end_row();
                        ui.label("Шлюз");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.gw_buf).desired_width(150.0),
                        );
                        ui.end_row();
                        ui.label("DNS");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.dns_buf).desired_width(150.0),
                        );
                        ui.end_row();
                    });
                if ui.button("Применить IP").clicked() {
                    self.apply_pc_ip(id);
                }
            });
        }

        ui.add_space(8.0);
        ui.separator();
        ui.label(RichText::new("Порты").small().color(theme::muted()));
        egui::Grid::new("ports")
            .striped(true)
            .num_columns(4)
            .spacing([6.0, 3.0])
            .show(ui, |ui| {
                ui.label(RichText::new("Порт").small().color(theme::muted()));
                ui.label(RichText::new("Режим").small().color(theme::muted()));
                ui.label(RichText::new("IP / VLAN").small().color(theme::muted()));
                ui.label(RichText::new("Линк").small().color(theme::muted()));
                ui.end_row();
                let mut toggles: Vec<(usize, bool)> = Vec::new();
                for (i, p) in dev.ports.iter().enumerate() {
                    let linked = self.topo.link_at_port(id, i).is_some();
                    ui.label(RichText::new(&p.name).monospace().size(11.5));
                    let mode = match &p.mode {
                        PortMode::Routed => "routed".to_string(),
                        PortMode::Access(v) => format!("access {v}"),
                        PortMode::Trunk { .. } => "trunk".to_string(),
                    };
                    ui.label(RichText::new(mode).size(11.0));
                    let ip = p
                        .ip
                        .map(|n| n.addr.to_string())
                        .or_else(|| match &p.mode {
                            PortMode::Access(v) => Some(format!("VLAN {v}")),
                            PortMode::Trunk { native, .. } => Some(format!("trunk {native}")),
                            PortMode::Routed => None,
                        })
                        .unwrap_or_else(|| "—".to_string());
                    ui.label(RichText::new(ip).size(11.0));
                    let mut en = p.enabled;
                    if ui
                        .add(egui::Checkbox::without_text(&mut en))
                        .on_hover_text(if linked { "link up" } else { "нет связи" })
                        .changed()
                    {
                        toggles.push((i, en));
                    }
                    ui.end_row();
                }
                for (i, en) in toggles {
                    if let Some(d) = self.topo.device_mut(id) {
                        d.ports[i].enabled = en;
                    }
                    self.dirty = true;
                }
            });

        if dev.kind.supports_switchport() {
            ui.add_space(6.0);
            ui.label(
                RichText::new("Назначение VLAN на портах")
                    .small()
                    .strong()
                    .color(theme::muted()),
            );
            ui.horizontal(|ui| {
                ui.label("Новый VLAN:");
                ui.add(
                    egui::TextEdit::singleline(&mut self.new_vlan)
                        .desired_width(60.0)
                        .hint_text("100"),
                );
                if ui.button("Создать").clicked() {
                    match self.new_vlan.trim().parse::<u16>() {
                        Ok(v) if (1..=4094).contains(&v) => {
                            if let Some(d) = self.topo.device_mut(id) {
                                d.ensure_vlan(v);
                            }
                            self.dirty = true;
                            self.log_line(format!("VLAN {v} создан"));
                            self.new_vlan.clear();
                        }
                        _ => self.log_line("VLAN: число 1-4094"),
                    }
                }
            });
            let vlan_ids: Vec<u16> = dev.vlans.keys().copied().collect();
            let mut changes: Vec<(usize, PortMode)> = Vec::new();
            egui::Grid::new("vlan_ports")
                .num_columns(2)
                .striped(true)
                .spacing([6.0, 2.0])
                .show(ui, |ui| {
                    for (i, p) in dev.ports.iter().enumerate() {
                        ui.label(RichText::new(&p.name).monospace().size(11.0));
                        let cur = match &p.mode {
                            PortMode::Routed => "routed".to_string(),
                            PortMode::Access(v) => format!("VLAN {v}"),
                            PortMode::Trunk { native, .. } => {
                                format!("trunk (native {native})")
                            }
                        };
                        let mut chosen: Option<PortMode> = None;
                        egui::ComboBox::from_id_salt(("vlan_port", id, i))
                            .selected_text(cur)
                            .width(160.0)
                            .show_ui(ui, |ui| {
                                for v in &vlan_ids {
                                    let sel =
                                        matches!(&p.mode, PortMode::Access(x) if x == v);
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
                if let Some(d) = self.topo.device_mut(id) {
                    d.ports[i].mode = m.clone();
                    if m != PortMode::Routed {
                        d.ports[i].ip = None;
                    }
                }
                self.dirty = true;
                self.log_line(format!("Порт изменён: VLAN-режим"));
            }
        }

        let mut conns: Vec<(String, String)> = Vec::new();
        for (i, p) in dev.ports.iter().enumerate() {
            if let Some(l) = self.topo.link_at_port(id, i) {
                let (od, op) = if l.a.dev == id {
                    (l.b.dev, l.b.port)
                } else {
                    (l.a.dev, l.a.port)
                };
                if let Some(other) = self.topo.device(od) {
                    conns.push((
                        p.name.clone(),
                        format!(
                            "{}:{}",
                            other.name,
                            other
                                .ports
                                .get(op)
                                .map(|q| q.name.clone())
                                .unwrap_or_default()
                        ),
                    ));
                }
            }
        }
        if !conns.is_empty() {
            ui.add_space(4.0);
            ui.label(
                RichText::new("Подключения")
                    .small()
                    .strong()
                    .color(theme::muted()),
            );
            for (local, peer) in conns {
                ui.label(
                    RichText::new(format!("{local} → {peer}"))
                        .monospace()
                        .size(11.0)
                        .color(theme::ok()),
                );
            }
        }

        if !dev.vlans.is_empty() {
            ui.add_space(6.0);
            let header = format!("VLAN ({})", dev.vlans.len());
            egui::CollapsingHeader::new(header)
                .default_open(false)
                .show(ui, |ui| {
                    for (vid, v) in &dev.vlans {
                        let ip = v.ip.map(|n| n.addr.to_string()).unwrap_or_default();
                        ui.label(
                            RichText::new(format!("{vid:>4}  {:<16} {}", v.name, ip))
                                .monospace()
                                .size(11.5),
                        );
                    }
                });
        }

        if dev.kind.supports_routing() {
            ui.add_space(6.0);
            let ospf = engine::ospf_routes(&self.topo, id);
            let rip = if dev.kind.supports_routing() {
                engine::rip_routes(&self.topo, id)
            } else {
                Vec::new()
            };
            let header = format!(
                "Маршруты ({} + OSPF {} + RIP {})",
                dev.routes.len(),
                ospf.len(),
                rip.len()
            );
            egui::CollapsingHeader::new(header)
                .default_open(false)
                .show(ui, |ui| {
                    for (net, iface) in dev.connected_nets() {
                        ui.label(
                            RichText::new(format!("C  {:<18} {}", net.network_str(), iface))
                                .monospace()
                                .size(11.0),
                        );
                    }
                    for r in &dev.routes {
                        ui.label(
                            RichText::new(format!(
                                "S  {:<18} via {}",
                                r.dest.network_str(),
                                r.via
                                    .map(|v| v.to_string())
                                    .unwrap_or_else(|| "iface".to_string())
                            ))
                            .monospace()
                            .size(11.0),
                        );
                    }
                    for r in ospf {
                        ui.label(
                            RichText::new(format!(
                                "O  {:<18} via {}",
                                r.dest.network_str(),
                                r.via
                                    .map(|v| v.to_string())
                                    .unwrap_or_default()
                            ))
                            .monospace()
                            .size(11.0),
                        );
                    }
                    for r in rip {
                        ui.label(
                            RichText::new(format!(
                                "R  {:<18} via {}",
                                r.dest.network_str(),
                                r.via
                                    .map(|v| v.to_string())
                                    .unwrap_or_default()
                            ))
                            .monospace()
                            .size(11.0),
                        );
                    }
                });
        }

        ui.add_space(6.0);
        egui::CollapsingHeader::new("Сервисы и безопасность")
            .default_open(false)
            .show(ui, |ui| {
                ui.label(format!(
                    "OSPF: {}   RIP: {}   STP: {}   SNMP: {}",
                    if dev.ospf.enabled { "вкл" } else { "выкл" },
                    if dev.rip.enabled { "вкл" } else { "выкл" },
                    if dev.stp.enabled { "вкл" } else { "выкл" },
                    if dev.snmp.enabled { "вкл" } else { "выкл" }
                ));
                ui.label(format!(
                    "ACL: {}   Туннели: {}   Crypto maps: {}",
                    dev.acls.len(),
                    dev.tunnels.len(),
                    dev.ipsec.maps.len()
                ));
                for a in &dev.acls {
                    ui.label(
                        RichText::new(format!("• {} ({})", a.name, a.kind_ru())).size(11.0),
                    );
                }
                for t in &dev.tunnels {
                    ui.label(
                        RichText::new(format!(
                            "• tunnel{}: {} -> {}",
                            t.id,
                            t.source
                                .map(|x| x.to_string())
                                .unwrap_or_else(|| "?".to_string()),
                            t.dest
                                .map(|x| x.to_string())
                                .unwrap_or_else(|| "?".to_string())
                        ))
                        .size(11.0),
                    );
                }
                for m in &dev.ipsec.maps {
                    ui.label(
                        RichText::new(format!(
                            "• crypto map {} {} peer {}",
                            m.name, m.seq, m.peer
                        ))
                        .size(11.0),
                    );
                }
            });

        if dev.kind.is_phone() {
            ui.add_space(6.0);
            ui.group(|ui| {
                ui.label(
                    RichText::new("IP-телефония")
                        .small()
                        .color(theme::muted()),
                );
                egui::Grid::new("voipcfg")
                    .num_columns(2)
                    .spacing([8.0, 4.0])
                    .show(ui, |ui| {
                        ui.label("Номер");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.voip_number)
                                .desired_width(120.0),
                        );
                        ui.end_row();
                        ui.label("Протокол");
                        egui::ComboBox::from_id_salt("voipproto")
                            .selected_text(self.voip_protocol.to_uppercase())
                            .width(120.0)
                            .show_ui(ui, |ui| {
                                ui.selectable_value(
                                    &mut self.voip_protocol,
                                    "sip".to_string(),
                                    "SIP",
                                );
                                ui.selectable_value(
                                    &mut self.voip_protocol,
                                    "sccp".to_string(),
                                    "SCCP",
                                );
                            });
                        ui.end_row();
                        ui.label("SIP-сервер");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.voip_server)
                                .desired_width(120.0)
                                .hint_text("192.168.20.5"),
                        );
                        ui.end_row();
                        ui.label("Кодек");
                        egui::ComboBox::from_id_salt("voipcodec")
                            .selected_text(self.voip_codec.to_uppercase())
                            .width(120.0)
                            .show_ui(ui, |ui| {
                                ui.selectable_value(
                                    &mut self.voip_codec,
                                    "g711".to_string(),
                                    "G.711",
                                );
                                ui.selectable_value(
                                    &mut self.voip_codec,
                                    "g729".to_string(),
                                    "G.729",
                                );
                            });
                        ui.end_row();
                    });
                ui.horizontal(|ui| {
                    if ui.button("Применить").clicked() {
                        let num = self.voip_number.trim().to_string();
                        let reg = parse_ip(&self.voip_server);
                        let proto = self.voip_protocol.clone();
                        let codec = self.voip_codec.clone();
                        if let Some(d) = self.topo.device_mut(id) {
                            d.voip.number = num;
                            d.voip.registrar = reg;
                            d.voip.protocol = proto;
                            d.voip.codec = codec;
                            d.voip.registered = false;
                        }
                        self.dirty = true;
                        self.log_line("Параметры IP-телефона обновлены");
                    }
                    if ui.button("Зарегистрировать").clicked() {
                        let reg = parse_ip(&self.voip_server);
                        let num = self.voip_number.trim().to_string();
                        match reg {
                            Some(ip) => {
                                let pbx_ok = self.topo.devices.values().any(|d| {
                                    d.kind.is_pbx()
                                        && d.l3_ifaces().iter().any(|(_, n)| n.addr == ip)
                                });
                                if !pbx_ok {
                                    self.log_line(format!("АТС {ip} не найдена"));
                                } else if num.is_empty() {
                                    self.log_line("Сначала задайте номер");
                                } else {
                                    if let Some(d) = self.topo.device_mut(id) {
                                        d.voip.registered = true;
                                    }
                                    self.log_line(format!(
                                        "{} зарегистрирован на {ip}, номер {num}",
                                        dev.name
                                    ));
                                }
                            }
                            None => self.log_line("Укажите корректный SIP-сервер"),
                        }
                    }
                });
                ui.horizontal(|ui| {
                    ui.label("Позвонить:");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.call_target)
                            .desired_width(80.0)
                            .hint_text("102"),
                    );
                    if ui.button("Вызов").clicked() {
                        let num = self.call_target.trim().to_string();
                        if num.is_empty() {
                            self.log_line("Укажите номер абонента");
                        } else {
                            self.run_call(id, &num);
                        }
                    }
                });
                ui.label(
                    RichText::new(if dev.voip.registered {
                        "Статус: зарегистрирован"
                    } else {
                        "Статус: не зарегистрирован"
                    })
                    .small()
                    .color(if dev.voip.registered {
                        theme::ok()
                    } else {
                        theme::warn()
                    }),
                );
            });
        }

        if dev.kind.is_pbx() {
            ui.add_space(6.0);
            ui.group(|ui| {
                ui.label(
                    RichText::new("АТС (SIP-регистратор)")
                        .small()
                        .strong()
                        .color(theme::muted()),
                );
                let ip = dev.connected_nets().first().map(|(n, _)| n.addr);
                match ip {
                    Some(ip) => {
                        ui.label(format!("Адрес АТС: {ip}"));
                        let dir = engine::phone_directory(&self.topo, ip);
                        ui.label(format!("Абонентов: {}", dir.len()));
                        for (num, p_ip, name) in dir.iter().take(8) {
                            ui.label(
                                RichText::new(format!("{num:<5} {p_ip:<15} {name}"))
                                    .monospace()
                                    .size(11.0),
                            );
                        }
                    }
                    None => {
                        ui.label("Задайте IP-адрес порту АТС");
                    }
                }
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.ext_num)
                            .desired_width(60.0)
                            .hint_text("103"),
                    );
                    ui.add(
                        egui::TextEdit::singleline(&mut self.ext_ip)
                            .desired_width(120.0)
                            .hint_text("IP телефона"),
                    );
                    if ui.button("Добавить абонента").clicked() {
                        let num = self.ext_num.trim().to_string();
                        if let (false, Some(ip)) = (num.is_empty(), parse_ip(&self.ext_ip)) {
                            if let Some(d) = self.topo.device_mut(id) {
                                d.pbx.extensions.retain(|(n, _)| n != &num);
                                d.pbx.extensions.push((num.clone(), ip));
                            }
                            self.dirty = true;
                            self.log_line(format!("Абонент {num} → {ip}"));
                        } else {
                            self.log_line("Нужны номер и IP абонента");
                        }
                    }
                });
            });
        }

        if dev.kind.is_iot() {
            ui.add_space(6.0);
            ui.group(|ui| {
                ui.label(
                    RichText::new("IoT-устройство")
                        .small()
                        .color(theme::muted()),
                );
                let what = match dev.kind {
                    DevKind::IotCamera => "камера (видеонаблюдение)",
                    DevKind::IotSensor => "датчик температуры/влажности",
                    DevKind::IotThermostat => "термостат",
                    DevKind::IotLight => "умная лампа",
                    _ => "IoT",
                };
                ui.label(format!("Тип: {what}"));
                ui.label("Протоколы: MQTT · HTTP · CoAP");
                if !dev.program.is_empty() {
                    ui.label(
                        RichText::new("Есть программа устройства")
                            .small()
                            .color(theme::ok()),
                    );
                }
            });
        }

        if dev.kind.is_programmable() {
            ui.add_space(6.0);
            if ui.button("Открыть программу").clicked() {
                self.bottom_tab = BottomTab::Program;
                self.settings.show_bottom = true;
            }
        }
    }

    fn apply_pc_ip(&mut self, id: DevId) {
        let ip = parse_ip(&self.ip_buf);
        let prefix = cli::parse_prefix(&self.mask_buf);
        let gw = if self.gw_buf.trim().is_empty() {
            Some(None)
        } else {
            parse_ip(&self.gw_buf).map(Some)
        };
        let dns = if self.dns_buf.trim().is_empty() {
            Some(None)
        } else {
            parse_ip(&self.dns_buf).map(Some)
        };
        let (Some(ip), Some(prefix), Some(gw), Some(dns)) = (ip, prefix, gw, dns) else {
            self.log_line("Проверьте IP/маску/шлюз");
            return;
        };
        if let Some(d) = self.topo.device_mut(id) {
            if let Some(p) = d.ports.first_mut() {
                p.ip = Some(Ipv4Net::new(ip, prefix));
                p.mode = PortMode::Routed;
            }
            d.gateway = gw;
            d.dns = dns;
        }
        self.dirty = true;
        self.log_line(format!("{ip}/{prefix} применён"));
    }

    // -----------------------------------------------------------------------
    // Нижняя панель
    // -----------------------------------------------------------------------

    fn bottom_panel(&mut self, ctx: &egui::Context) {
        let frame = Frame::new()
            .fill(theme::surface())
            .inner_margin(Margin::symmetric(10, 6))
            .stroke(Stroke::new(1.0_f32, theme::border()));
        egui::TopBottomPanel::bottom("console")
            .frame(frame)
            .exact_height(280.0)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.selectable_value(&mut self.bottom_tab, BottomTab::Cli, "CLI");
                    ui.selectable_value(&mut self.bottom_tab, BottomTab::Config, "Конфигурация");
                    ui.selectable_value(&mut self.bottom_tab, BottomTab::Program, "Программа");
                    ui.selectable_value(&mut self.bottom_tab, BottomTab::Log, "Журнал");
                    ui.selectable_value(
                        &mut self.bottom_tab,
                        BottomTab::Pdu,
                        format!("PDU ({})", self.pdu.len()),
                    );
                    ui.selectable_value(
                        &mut self.bottom_tab,
                        BottomTab::Simulation,
                        format!("Симуляция ({})", self.captures.len()),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if let Some(id) = self.cli_dev {
                            if let Some(d) = self.topo.device(id) {
                                ui.label(
                                    RichText::new(format!("{} · {}", d.name, d.model()))
                                        .small()
                                        .color(theme::muted()),
                                );
                            }
                        }
                    });
                });
                ui.separator();
                match self.bottom_tab {
                    BottomTab::Cli => terminal::cli_view(self, ui),
                    BottomTab::Config => self.config_view(ui),
                    BottomTab::Program => self.program_view(ui),
                    BottomTab::Log => self.log_view(ui),
                    BottomTab::Pdu => self.pdu_view(ui),
                    BottomTab::Simulation => self.simulation_view(ui),
                }
            });
    }

    pub(super) fn config_view(&mut self, ui: &mut Ui) {
        let id = self.cli_dev.or(self.selected);
        let Some(id) = id else {
            ui.label("Выберите устройство, чтобы увидеть конфигурацию.");
            return;
        };
        let (name, cfg) = match self.topo.device(id) {
            Some(d) => (d.name.clone(), d.running_config()),
            None => return,
        };
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(format!("running-config · {name}"))
                    .small()
                    .color(theme::muted()),
            );
            if ui.button("Сохранить в NVRAM").clicked() {
                if let Some(d) = self.topo.device_mut(id) {
                    d.saved_config = Some(d.running_config());
                }
                self.log_line("Конфигурация сохранена в NVRAM");
            }
            if ui.button("Копировать").clicked() {
                ui.ctx().copy_text(cfg.clone());
                self.log_line("Конфигурация скопирована в буфер обмена");
            }
        });
        ui.separator();
        egui::ScrollArea::both()
            .id_salt("cfg_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.add(
                    egui::Label::new(RichText::new(&cfg).monospace().size(12.0)).selectable(true),
                );
            });
    }

    pub(super) fn program_view(&mut self, ui: &mut Ui) {
        let id = self.selected.or(self.cli_dev);
        let Some(id) = id else {
            ui.label("Выберите конечное устройство, чтобы открыть его программу.");
            return;
        };
        let Some(dev) = self.topo.device(id).cloned() else {
            return;
        };
        if !dev.kind.is_programmable() {
            ui.label(format!(
                "{} не поддерживает программирование (доступно для ПК, телефонов и IoT).",
                dev.model()
            ));
            return;
        }
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(format!("Программа · {} ({})", dev.name, dev.model()))
                    .small()
                    .color(theme::muted()),
            );
            if ui.button("Шаблон").clicked() {
                if let Some(d) = self.topo.device_mut(id) {
                    d.program = prog::template(d.kind).to_string();
                }
                self.dirty = true;
            }
            if ui.button("Запустить").clicked() {
                let out = prog::run(&self.topo, id, &dev.program);
                self.log_line(format!("Программа {} выполнена", dev.name));
                self.prog_out.insert(id, out);
            }
            if ui.button("Очистить").clicked() {
                if let Some(d) = self.topo.device_mut(id) {
                    d.program.clear();
                }
                self.prog_out.remove(&id);
                self.dirty = true;
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.label(
                    RichText::new("print(\"…\") · ping(\"ip\") · call(\"номер\") · wait 500 · led on")
                        .small()
                        .color(theme::muted()),
                );
            });
        });
        ui.separator();
        let body_h = ui.available_height().max(90.0);
        ui.columns(2, |cols| {
            egui::ScrollArea::both()
                .id_salt("prog_edit")
                .max_height(body_h)
                .show(&mut cols[0], |ui| {
                    let mut code = dev.program.clone();
                    let resp = ui.add(
                        egui::TextEdit::multiline(&mut code)
                            .code_editor()
                            .desired_width(f32::INFINITY)
                            .desired_rows(7)
                            .hint_text("# программа устройства"),
                    );
                    if resp.changed() {
                        if let Some(d) = self.topo.device_mut(id) {
                            d.program = code;
                        }
                        self.dirty = true;
                    }
                });
            egui::ScrollArea::vertical()
                .id_salt("prog_out")
                .max_height(body_h)
                .stick_to_bottom(true)
                .show(&mut cols[1], |ui| {
                    ui.label(
                        RichText::new("Вывод")
                            .small()
                            .color(theme::muted()),
                    );
                    match self.prog_out.get(&id) {
                        Some(lines) => {
                            for l in lines {
                                let color = if l.starts_with('!') {
                                    theme::err()
                                } else if l.contains("ошибка") {
                                    theme::warn()
                                } else {
                                    theme::ok()
                                };
                                ui.label(RichText::new(l).monospace().size(12.0).color(color));
                            }
                        }
                        None => {
                            ui.label(
                                RichText::new("Нажмите «Запустить», чтобы увидеть результат.")
                                    .small()
                                    .color(theme::muted()),
                            );
                        }
                    }
                });
        });
    }

    pub(super) fn log_view(&mut self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            if ui.button("Очистить").clicked() {
                self.log.clear();
            }
            ui.label(RichText::new("События приложения").small().color(theme::muted()));
        });
        ui.separator();
        egui::ScrollArea::vertical()
            .id_salt("log_scroll")
            .stick_to_bottom(true)
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for (i, line) in self.log.iter().enumerate() {
                    ui.label(
                        RichText::new(format!("{:>4}  {}", i + 1, line))
                            .monospace()
                            .size(12.0)
                            .color(theme::text()),
                    );
                }
            });
    }

    pub(super) fn pdu_view(&mut self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            if ui.button("Очистить").clicked() {
                self.pdu.clear();
                self.pdu_records.clear();
                self.pdu_selected = None;
            }
            if ui.button("Копировать").clicked() {
                ui.ctx().copy_text(self.pdu.join("\n"));
            }
            if ui.button("Экспорт TXT…").clicked() {
                let empty = self.pdu.is_empty();
                if empty {
                    self.log_line("Нет PDU для экспорта".to_string());
                } else {
                    self.spawn_file_dialog(3, String::new());
                }
            }
            if ui.button("Экспорт pcap…").clicked() {
                if self.build_pcap_packets().is_empty() {
                    self.log_line("Нет PDU с IP-адресами для pcap".to_string());
                } else {
                    self.spawn_file_dialog(4, String::new());
                }
            }
            ui.label(
                RichText::new("PDU: ping, звонки и путь пакета")
                    .small()
                    .color(theme::muted()),
            );
        });
        ui.separator();
        if self.pdu_records.is_empty() {
            ui.label(
                RichText::new("Пока пусто. Запустите Ping из инспектора или меню.")
                    .small()
                    .color(theme::muted()),
            );
            return;
        }

        let selected = self.pdu_selected;
        let mut choose = None;
        let pdu_h = ui.available_height().max(90.0);
        ui.horizontal(|ui| {
            ui.allocate_ui(Vec2::new((ui.available_width() * 0.46).max(240.0), pdu_h), |ui| {
                egui::ScrollArea::vertical()
                    .id_salt("pdu_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        for (i, rec) in self.pdu_records.iter().enumerate() {
                            let color = if rec.success { theme::ok() } else { theme::err() };
                            if ui
                                .selectable_label(
                                    selected == Some(i),
                                    RichText::new(&rec.text).monospace().size(12.0).color(color),
                                )
                                .clicked()
                            {
                                choose = Some(i);
                            }
                        }
                    });
            });
            ui.separator();
            ui.allocate_ui(Vec2::new(ui.available_width().max(160.0), pdu_h), |ui| {
                egui::ScrollArea::vertical()
                    .id_salt("pdu_detail_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                if let Some(r) = selected.and_then(|i| self.pdu_records.get(i)).cloned() {
                    ui.label(
                        RichText::new(if r.success { "Успешно" } else { "Ошибка" })
                            .strong()
                            .color(if r.success { theme::ok() } else { theme::err() }),
                    );
                    if let (Some(s), Some(d)) = (r.src, r.dst) {
                        ui.label(
                            RichText::new(format!("{} → {}", s, d))
                                .monospace()
                                .size(12.0),
                        );
                    }
                    ui.label(
                        RichText::new(format!(
                            "RTT: {} мс{}",
                            r.rtt_ms,
                            if r.encrypted { " · IPsec" } else { "" }
                        ))
                        .small()
                        .color(theme::muted()),
                    );
                    ui.separator();
                    ui.label(RichText::new("Путь").small().strong());
                    for (i, h) in r.hops.iter().enumerate() {
                        ui.label(
                            RichText::new(format!("{:02}. {}", i + 1, h))
                                .monospace()
                                .size(11.5),
                        );
                    }
                    if !r.success {
                        ui.separator();
                        ui.label(
                            RichText::new(&r.text).small().color(theme::err()),
                        );
                    }
                } else {
                    ui.label(RichText::new("Выберите запись PDU").small().color(theme::muted()));
                }
                    });
            });
        });
        if let Some(i) = choose {
            self.pdu_selected = Some(i);
        }
    }

    fn status_bar(&mut self, ctx: &egui::Context) {
        let frame = Frame::new()
            .fill(theme::panel2())
            .inner_margin(Margin::symmetric(8, 2))
            .stroke(Stroke::new(1.0_f32, theme::border()));
        egui::TopBottomPanel::bottom("status")
            .frame(frame)
            .exact_height(24.0)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&self.status).small().color(theme::muted()));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(
                            RichText::new(format!(
                                "{} · {:.0}% · {}",
                                if self.dirty { "изменено" } else { "сохранено" },
                                self.zoom * 100.0,
                                if self.simulation {
                                    "симуляция"
                                } else {
                                    "реальное время"
                                }
                            ))
                            .small()
                            .color(theme::muted()),
                        );
                    });
                });
            });
    }

    // -----------------------------------------------------------------------
    // Снимок окна (используется для тестов интерфейса)
    // -----------------------------------------------------------------------

    fn refresh_background(&mut self, ctx: &egui::Context) {
        use crate::settings::BgMode;
        let mode = self.settings.bg_mode;
        let surface_alpha = if mode != BgMode::Theme && self.settings.panel_alpha > 0 {
            Some((255u16 - self.settings.panel_alpha as u16 * 200 / 100).max(80) as u8)
        } else {
            None
        };
        theme::set_glass(surface_alpha);
        if self.glass_now != surface_alpha {
            self.glass_now = surface_alpha;
            theme::refresh_glass(ctx);
        }
        let key = format!(
            "{}|{}|{}",
            mode.key(),
            self.bg_path_applied,
            self.settings.bg_blur
        );
        if key == self.bg_key {
            return;
        }
        self.bg_key = key;
        self.bg_tex = None;
        if mode != BgMode::Image {
            return;
        }
        let path = self.bg_path_applied.trim().to_string();
        if path.is_empty() {
            return;
        }
        let Ok(img) = image::open(&path) else {
            self.log_line(format!("Фон: не удалось открыть {path}"));
            return;
        };
        let rgba = img.to_rgba8();
        let (w, h) = rgba.dimensions();
        let scale = (480.0 / w as f32).min(480.0 / h as f32).min(1.0);
        let (tw, th) = (
            ((w as f32 * scale) as u32).max(8),
            ((h as f32 * scale) as u32).max(8),
        );
        let thumb = image::imageops::resize(&rgba, tw, th, image::imageops::FilterType::Triangle);
        let sigma = self.settings.bg_blur as f32 / 4.0;
        let thumb = if sigma > 0.1 {
            image::imageops::blur(&thumb, sigma)
        } else {
            thumb
        };
        let pixels = thumb.into_raw();
        let color_image = egui::ColorImage::from_rgba_unmultiplied(
            [tw as usize, th as usize],
            &pixels,
        );
        self.bg_tex = Some(ctx.load_texture(
            "app-background",
            color_image,
            egui::TextureOptions::LINEAR,
        ));
    }

    fn paint_background(&self, ctx: &egui::Context) {
        use crate::settings::BgMode;
        let mode = self.settings.bg_mode;
        if mode == BgMode::Theme {
            return;
        }
        let screen = ctx.screen_rect();
        let painter = ctx.layer_painter(egui::LayerId::background());
        if let Some(tex) = &self.bg_tex {
            let isize = tex.size_vec2();
            let screen_a = screen.width() / screen.height().max(1.0);
            let img_a = isize.x / isize.y.max(1.0);
            let uv = if img_a > screen_a {
                let vis = screen_a / img_a;
                let dx = (1.0 - vis) / 2.0;
                egui::Rect::from_min_max(egui::pos2(dx, 0.0), egui::pos2(1.0 - dx, 1.0))
            } else {
                let vis = img_a / screen_a;
                let dy = (1.0 - vis) / 2.0;
                egui::Rect::from_min_max(egui::pos2(0.0, dy), egui::pos2(1.0, 1.0 - dy))
            };
            painter.image(tex.id(), screen, uv, egui::Color32::WHITE);
        } else {
            painter.rect_filled(screen, 0.0, theme::bg());
        }
        if self.settings.bg_dim > 0 {
            let a = (self.settings.bg_dim as u16 * 255 / 100) as u8;
            painter.rect_filled(
                screen,
                0.0,
                egui::Color32::from_rgba_unmultiplied(0, 0, 0, a.min(180)),
            );
        }
    }

    fn shot_step(&mut self, ctx: &egui::Context) {
        let Some(path) = self.shot_path.clone() else {
            return;
        };
        let dt = ctx.input(|i| i.stable_dt).min(0.1);
        self.shot_wait += dt;
        if !self.shot_requested {
            if self.shot_wait > 1.2 {
                ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot(
                    egui::UserData::default(),
                ));
                self.shot_requested = true;
            }
            ctx.request_repaint();
            return;
        }
        let mut got = None;
        ctx.input(|i| {
            for e in &i.events {
                if let egui::Event::Screenshot { image, .. } = e {
                    got = Some(image.clone());
                }
            }
        });
        if let Some(img) = got {
            let _ = write_bmp(&path, &img);
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        } else {
            ctx.request_repaint();
        }
    }

    // -----------------------------------------------------------------------
    // Диалоги
    // -----------------------------------------------------------------------

    fn dialogs(&mut self, ctx: &egui::Context) {
        match self.dialog {
            Dialog::Open | Dialog::SaveAs => {}
            Dialog::Ping => self.dialog_ping(ctx),
            Dialog::Settings => self.dialog_settings(ctx),
            Dialog::About => self.dialog_about(ctx),
            Dialog::Help => self.dialog_help(ctx),
            Dialog::None => {}
        }
    }

    fn dialog_settings(&mut self, ctx: &egui::Context) {
        let mut open = true;
        let mut reset = false;
        let mut save = false;
        let before = self.settings.clone();
        egui::Window::new("Внешний вид")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .default_width(440.0)
            .show(ctx, |ui| {
                ui.label(
                    RichText::new("Предпросмотр")
                        .small()
                        .color(theme::muted()),
                );
                let (prect, _) = ui.allocate_exact_size(
                    egui::vec2(400.0, 96.0),
                    egui::Sense::hover(),
                );
                let p = ui.painter();
                let corner = egui::CornerRadius::same(8);
                match self.settings.bg_mode {
                    BgMode::Image => {
                        if let Some(tex) = &self.bg_tex {
                            let isize = tex.size_vec2();
                            let a = prect.width() / prect.height();
                            let ia = isize.x / isize.y.max(1.0);
                            let uv = if ia > a {
                                let vis = a / ia;
                                let dx = (1.0 - vis) / 2.0;
                                egui::Rect::from_min_max(
                                    egui::pos2(dx, 0.0),
                                    egui::pos2(1.0 - dx, 1.0),
                                )
                            } else {
                                let vis = ia / a;
                                let dy = (1.0 - vis) / 2.0;
                                egui::Rect::from_min_max(
                                    egui::pos2(0.0, dy),
                                    egui::pos2(1.0, 1.0 - dy),
                                )
                            };
                            p.image(tex.id(), prect, uv, egui::Color32::WHITE);
                        } else {
                            p.rect_filled(prect, corner, theme::bg());
                            p.text(
                                prect.center(),
                                Align2::CENTER_CENTER,
                                "изображение не выбрано",
                                FontId::proportional(12.0),
                                theme::muted(),
                            );
                        }
                    }
                    BgMode::Theme => {
                        p.rect_filled(prect, corner, theme::canvas());
                    }
                }
                let panel = egui::Rect::from_min_size(
                    prect.left_top() + egui::vec2(14.0, 14.0),
                    egui::vec2(216.0, 68.0),
                );
                p.rect_filled(panel, corner, theme::surface());
                p.rect_stroke(
                    panel,
                    corner,
                    egui::Stroke::new(1.0_f32, theme::border()),
                    egui::StrokeKind::Inside,
                );
                p.text(
                    panel.left_top() + egui::vec2(12.0, 10.0),
                    Align2::LEFT_TOP,
                    "Панель",
                    FontId::proportional(13.0),
                    theme::text(),
                );
                p.text(
                    panel.left_top() + egui::vec2(12.0, 29.0),
                    Align2::LEFT_TOP,
                    "Настройки применяются сразу",
                    FontId::proportional(11.0),
                    theme::muted(),
                );
                p.rect_filled(
                    egui::Rect::from_min_size(
                        panel.left_top() + egui::vec2(12.0, 48.0),
                        egui::vec2(64.0, 10.0),
                    ),
                    egui::CornerRadius::same(4),
                    theme::accent(),
                );
                ui.add_space(6.0);
                let max_grid_h = (ctx.screen_rect().height() - 260.0).clamp(240.0, 480.0);
                egui::ScrollArea::vertical()
                    .id_salt("settings_grid_scroll")
                    .max_height(max_grid_h)
                    .show(ui, |ui| {
                egui::Grid::new("appearance")
                    .num_columns(2)
                    .spacing([10.0, 8.0])
                    .show(ui, |ui| {
                        ui.label("Стиль (unslop)");
                        ui.horizontal(|ui| {
                            ui.selectable_value(&mut self.settings.style_preset, 0, "Проект (холст)");
                            ui.selectable_value(&mut self.settings.style_preset, 2, "ИБ / SOC (зоны)");
                        });
                        ui.end_row();

                        ui.label("Стиль терминала (CLI)");
                        egui::ComboBox::from_id_salt("cli_skin_sel")
                            .selected_text(match self.settings.cli_skin {
                                1 => "Windows Terminal (CMD / IOS)",
                                2 => "Linux Konsole / tmux (bash / IOS)",
                                3 => "macOS Terminal (zsh / IOS)",
                                _ => "Cisco IOS / PuTTY Serial",
                            })
                            .width(248.0)
                            .show_ui(ui, |ui| {
                                ui.selectable_value(&mut self.settings.cli_skin, 0, "Cisco IOS / PuTTY Serial");
                                ui.selectable_value(&mut self.settings.cli_skin, 1, "Windows Terminal (CMD / IOS)");
                                ui.selectable_value(&mut self.settings.cli_skin, 2, "Linux Konsole / tmux (bash / IOS)");
                                ui.selectable_value(&mut self.settings.cli_skin, 3, "macOS Terminal (zsh / IOS)");
                            });
                        ui.end_row();

                        ui.label("Тема");
                        egui::ComboBox::from_id_salt("theme")
                            .selected_text(match self.settings.theme {
                                1 => "Светлая",
                                2 => "Контрастная",
                                _ => "Тёмная",
                            })
                            .show_ui(ui, |ui| {
                                ui.selectable_value(&mut self.settings.theme, 0, "Тёмная");
                                ui.selectable_value(&mut self.settings.theme, 1, "Светлая");
                                ui.selectable_value(&mut self.settings.theme, 2, "Контрастная");
                            });
                        ui.end_row();

                        ui.label("Акцент");
                        ui.horizontal(|ui| {
                            for (i, name) in [
                                "авто",
                                "кобальт",
                                "янтарь",
                                "бирюза",
                                "изумруд",
                                "красный",
                            ]
                            .iter()
                            .enumerate()
                            {
                                ui.selectable_value(
                                    &mut self.settings.accent,
                                    i as u8,
                                    *name,
                                );
                            }
                        });
                        ui.end_row();

                        ui.label("Масштаб интерфейса");
                        ui.add(
                            egui::Slider::new(&mut self.settings.ui_scale, 0.8..=1.5)
                                .step_by(0.05)
                                .suffix("×"),
                        );
                        ui.end_row();

                        ui.label("Размер иконок");
                        ui.add(
                            egui::Slider::new(&mut self.settings.icon_scale, 0.7..=1.4)
                                .step_by(0.05)
                                .suffix("×"),
                        );
                        ui.end_row();

                        ui.label("Сетка");
                        ui.horizontal(|ui| {
                            ui.checkbox(&mut self.settings.grid, "показывать");
                            ui.add(
                                egui::Slider::new(&mut self.settings.grid_step, 20.0..=80.0)
                                    .step_by(5.0)
                                    .suffix(" px"),
                            );
                        });
                        ui.end_row();

                        ui.label("Подписи");
                        ui.horizontal(|ui| {
                            ui.checkbox(&mut self.settings.labels, "имена");
                            ui.checkbox(&mut self.settings.label_side, "справа");
                            ui.checkbox(&mut self.settings.show_model, "модель");
                            ui.checkbox(&mut self.settings.show_ip, "IP");
                        });
                        ui.end_row();

                        ui.label("Связи и зоны");
                        ui.horizontal(|ui| {
                            ui.checkbox(&mut self.settings.curved_links, "S-кривые");
                            ui.checkbox(&mut self.settings.ports, "LED портов");
                            ui.checkbox(&mut self.settings.show_zones, "зоны ИБ");
                        });
                        ui.end_row();

                        ui.label("Интерфейсы подключения");
                        ui.horizontal(|ui| {
                            ui.checkbox(
                                &mut self.settings.port_labels,
                                "показывать подписи портов",
                            );
                        });
                        ui.end_row();

                        ui.label("Окна настроек");
                        ui.horizontal(|ui| {
                            ui.checkbox(&mut self.settings.show_inspector, "инспектор");
                            ui.checkbox(&mut self.settings.show_bottom, "нижняя панель");
                        });
                        ui.end_row();

                        ui.label("Фон");
                        ui.horizontal(|ui| {
                            ui.selectable_value(
                                &mut self.settings.bg_mode,
                                BgMode::Theme,
                                "Тема",
                            );
                            ui.selectable_value(
                                &mut self.settings.bg_mode,
                                BgMode::Image,
                                "Изображение",
                            );
                        });
                        ui.end_row();

                        ui.label("Файл фона");
                        ui.horizontal(|ui| {
                            ui.add(
                                egui::TextEdit::singleline(&mut self.settings.bg_image)
                                    .desired_width(190.0)
                                    .hint_text("C:\\Pictures\\background.png"),
                            );
                            if ui.button("Обзор…").clicked() {
                                self.spawn_file_dialog(2, String::new());
                            }
                            if ui.button("Проводник").clicked() {
                                reveal_file(&self.settings.bg_image);
                            }
                            if ui.button("Применить").clicked() {
                                self.bg_path_applied = self.settings.bg_image.clone();
                                self.settings.bg_mode = BgMode::Image;
                                if self.settings.panel_alpha == 0 {
                                    self.settings.panel_alpha = 35;
                                }
                                self.bg_key.clear();
                                self.settings.save();
                            }
                        });
                        ui.end_row();

                        ui.label("Размытие фона");
                        ui.add(
                            egui::Slider::new(&mut self.settings.bg_blur, 0..=30)
                                .suffix(" px"),
                        );
                        ui.end_row();

                        ui.label("Затемнение фона");
                        ui.add(
                            egui::Slider::new(&mut self.settings.bg_dim, 0..=70)
                                .suffix(" %"),
                        );
                        ui.end_row();

                        ui.label("Прозрачность панелей");
                        ui.add(
                            egui::Slider::new(&mut self.settings.panel_alpha, 0..=70)
                                .suffix(" %"),
                        );
                        ui.end_row();

                        ui.label("Плотность интерфейса");
                        ui.add(
                            egui::Slider::new(&mut self.settings.density, 0.8..=1.2)
                                .step_by(0.05)
                                .suffix("×"),
                        );
                        ui.end_row();

                        ui.label("Скорость анимации");
                        ui.add(
                            egui::Slider::new(&mut self.settings.anim_speed, 0.2..=4.0)
                                .step_by(0.1)
                                .suffix("×"),
                        );
                        ui.end_row();
                    });
                    });
                ui.separator();
                ui.horizontal(|ui| {
                    if ui.button("Сбросить").clicked() {
                        reset = true;
                    }
                    if ui.button("Сохранить").clicked() {
                        save = true;
                    }
                    ui.label(
                        RichText::new("Настройки применяются сразу и сохраняются в профиль.")
                            .small()
                            .color(theme::muted()),
                    );
                });
            });
        if reset {
            self.settings = Settings::default();
            self.theme_dirty = true;
            self.bg_key.clear();
        } else {
            let changed = self.settings != before;
            if changed {
                self.theme_dirty = true;
                if self.settings.bg_mode != before.bg_mode {
                    if self.settings.bg_mode == BgMode::Image && self.settings.bg_dim < 30 {
                        self.settings.bg_dim = 40;
                    }
                    self.bg_key.clear();
                }
                if self.settings.bg_image != before.bg_image {
                    self.bg_key.clear();
                }
            }
            if save || (!open && changed) {
                if self.settings.bg_mode == BgMode::Image
                    && !self.settings.bg_image.trim().is_empty()
                {
                    self.bg_path_applied = self.settings.bg_image.clone();
                }
                self.settings.save();
            }
        }
        if !open {
            self.dialog = Dialog::None;
        }
    }

    fn close_prompt(&mut self, ctx: &egui::Context) {
        if !self.close_confirm {
            return;
        }
        let mut action = 0u8; // 1 — сохранить, 2 — не сохранять, 3 — отмена
        egui::Window::new("Сохранить файл?")
            .id(egui::Id::new("close_prompt"))
            .collapsible(false)
            .resizable(false)
            .default_width(380.0)
            .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
            .show(ctx, |ui| {
                ui.label("В проекте есть несохранённые изменения.");
                ui.label(
                    RichText::new(if let Some(f) = &self.file {
                        format!("Файл: {}", f.display())
                    } else {
                        "Файл ещё не сохранён".to_string()
                    })
                    .small()
                    .color(theme::muted()),
                );
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui.button("Сохранить").clicked() {
                        action = 1;
                    }
                    if ui.button("Не сохранять").clicked() {
                        action = 2;
                    }
                    if ui.button("Отмена").clicked() {
                        action = 3;
                    }
                });
            });
        match action {
            1 => {
                if let Some(p) = self.file.clone() {
                    self.save_path(p);
                    self.close_confirm = false;
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                } else {
                    self.close_pending = true;
                    self.close_confirm = false;
                    let name = default_path(&self.topo.title)
                        .file_name()
                        .map(|s| s.to_string_lossy().to_string())
                        .unwrap_or_default();
                    self.spawn_file_dialog(1, name);
                }
            }
            2 => {
                self.dirty = false;
                self.close_confirm = false;
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
            3 => {
                self.close_confirm = false;
            }
            _ => {}
        }
    }

    fn dialog_ping(&mut self, ctx: &egui::Context) {
        let mut open = true;
        let mut run = false;
        let names: Vec<(DevId, String)> = self
            .topo
            .devices
            .values()
            .map(|d| (d.id, format!("{} ({})", d.name, d.model())))
            .collect();
        egui::Window::new("Проверка доступности (ping)")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .default_width(380.0)
            .show(ctx, |ui| {
                egui::Grid::new("ping_dlg")
                    .num_columns(2)
                    .spacing([8.0, 6.0])
                    .show(ui, |ui| {
                        ui.label("Источник:");
                        let cur = self
                            .ping_src
                            .and_then(|id| self.topo.device(id))
                            .map(|d| d.name.clone())
                            .unwrap_or_else(|| "—".to_string());
                        egui::ComboBox::from_id_salt("ping_src")
                            .selected_text(cur)
                            .show_ui(ui, |ui| {
                                for (id, name) in &names {
                                    ui.selectable_value(&mut self.ping_src, Some(*id), name);
                                }
                            });
                        ui.end_row();
                        ui.label("Адрес назначения:");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.ping_dst)
                                .hint_text("192.168.20.10"),
                        );
                        ui.end_row();
                    });
                ui.add_space(6.0);
                ui.label(
                    RichText::new(
                        "Проверяется L2-достижимость с учётом VLAN, таблицы маршрутизации (connected/static/OSPF), ACL, GRE-туннелей и IPsec.",
                    )
                    .small()
                    .color(theme::muted()),
                );
                ui.horizontal(|ui| {
                    if ui.button("Запустить").clicked() {
                        run = true;
                    }
                    if ui.button("Закрыть").clicked() {
                        self.dialog = Dialog::None;
                    }
                });
            });
        if run {
            if let (Some(src), Some(ip)) = (self.ping_src, parse_ip(&self.ping_dst)) {
                self.run_ping(src, ip);
                self.dialog = Dialog::None;
            } else {
                self.log_line("Укажите источник и корректный IP");
            }
        }
        if !open {
            self.dialog = Dialog::None;
        }
    }

    fn dialog_about(&mut self, ctx: &egui::Context) {
        let mut open = true;
        egui::Window::new("О программе")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .default_width(460.0)
            .show(ctx, |ui| {
                ui.heading(RichText::new(APP_NAME).color(theme::accent()));
                ui.label(format!("Версия {APP_VERSION} · Rust + egui"));
                ui.add_space(6.0);
                ui.label(
                    "Альтернатива Cisco Packet Tracer с открытым кодом: маршрутизаторы, коммутаторы, точки доступа AP Wi-Fi, ПК, серверы и IoT. Проект развивается и пока не является полной заменой.",
                );
                ui.add_space(6.0);
                ui.label(RichText::new("Возможности:").strong());
                for s in [
                    "• топология drag&drop, кабели, порты;",
                    "• CLI с IOS-подобным синтаксисом: режимы, сокращения, TAB, история;",
                    "• VLAN, trunk/access, SVI;",
                    "• статическая маршрутизация, OSPF и RIPv2;",
                    "• ACL standard/extended с фильтрацией ping;",
                    "• GRE/IPIP-туннели, IPsec (IKE/SA);",
                    "• SNMP-агент, MIB Browser (Get/Walk/Set), SNMP Manager (Traps), LLDP, STP;",
                    "• IP-телефония: SIP/SCCP, номера, АТС, звонки, RTP;",
                    "• IoT-устройства, шлюз и серверные сервисы;",
                    "• подписи интерфейсов подключения прямо на устройствах;",
                    "• фон, размытие и прозрачность панелей;",
                    "• симуляция ping/traceroute и анимация пакетов;",
                    "• сохранение проекта в .ept.",
                ] {
                    ui.label(RichText::new(s).small());
                }
                ui.add_space(6.0);
                ui.label(
                    RichText::new(
                        "Net Topology Simulator (NTS) — собственный проект с открытым кодом: код, интерфейс и логика написаны с нуля. Распространяется по лицензии GPL-3.0-or-later.",
                    )
                    .small()
                    .color(theme::muted()),
                );
            });
        if !open {
            self.dialog = Dialog::None;
        }
    }

    fn dialog_help(&mut self, ctx: &egui::Context) {
        let mut open = true;
        egui::Window::new("Справка")
            .open(&mut open)
            .collapsible(false)
            .resizable(true)
            .default_width(520.0)
            .show(ctx, |ui| {
                egui::ScrollArea::vertical()
                    .id_salt("help_dlg_scroll")
                    .max_height((ctx.screen_rect().height() - 160.0).clamp(260.0, 520.0))
                    .show(ui, |ui| {
                ui.label(RichText::new("Горячие клавиши").strong());
                for s in [
                    "Ctrl+N — новая топология, Ctrl+O — открыть, Ctrl+S — сохранить",
                    "F5 — демо-топология, F6 — вписать всё в окно",
                    "Del — удалить выделенное, Esc — отменить соединение",
                    "Двойной клик по устройству — открыть CLI",
                ] {
                    ui.label(RichText::new(s).small());
                }
                ui.add_space(6.0);
                ui.label(RichText::new("CLI").strong());
                for s in [
                    "TAB — автодополнение команды/интерфейса, ↑/↓ — история",
                    "TAB также дополняет VLAN, ACL, in/out, sip/sccp, кодеки, IP",
                    "help — шаблоны команд для текущего типа устройства",
                    "Двойной клик — окно устройства: Physical / Config / Desktop / Services / CLI / Attributes",
                    "ПК: Desktop → Command Prompt, Web Browser, IP Configuration, Email, TFTP",
                    "Сервер: Services → DHCP, DNS, HTTP, TFTP, Email, FTP, NTP, AAA, IoT",
                    "IoT: палитра IoT → Home Gateway; регистрация требует DNS-записи",
                    "IoT-управление: браузер → http://<сервер>/iot (Remote Control API)",
                    "Config → быстрые настройки: IP портов, маршруты, VLAN, режимы портов",
                    "CLI в окне устройства открывается отдельным окном (кнопка «В док»)",
                    "Внешний вид → скрыть/показать инспектор и нижнюю панель",
                    "? или help — подсказка по командам текущего режима",
                    "enable → configure terminal → interface gi1/0/1",
                    "ip address 192.168.10.1 255.255.255.0",
                    "ip route 0.0.0.0 0.0.0.0 10.0.0.2",
                    "ip access-list extended BLOCK; deny icmp any any",
                    "ip ospf 1 area 0 / router ospf 1 / network ... area 0",
                    "snmp-server community public ro",
                    "crypto map CM 10 ipsec-isakmp → set peer / set psk",
                    "sip-server 192.168.20.5; number 101; protocol sip; codec g711",
                    "extension 101 192.168.20.11; call 102; show pbx",
                    "write / wr / copy run start — сохранить конфигурацию",
                    "show interfaces trunk — состояние магистральных портов",
                    "router rip → version 2 → network <сеть> — включить RIPv2",
                    "show running-config, show ip route, show vlan, show crypto map",
                ] {
                    ui.label(RichText::new(s).monospace().size(12.0));
                }
                ui.add_space(6.0);
                ui.label(
                    RichText::new(
                        "Сокращения работают как в IOS: «sh ip int br», «conf t», «int gi1/0/1».",
                    )
                    .small()
                    .color(theme::muted()),
                );
                    });
            });
        if !open {
            self.dialog = Dialog::None;
        }
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, frame: &mut eframe::Frame) {
        #[cfg(windows)]
        {
            use raw_window_handle::HasWindowHandle;
            if let Ok(h) = frame.window_handle() {
                if let raw_window_handle::RawWindowHandle::Win32(w) = h.as_raw() {
                    self.window_hwnd = w.hwnd.get() as usize;
                }
            }
        }
        let _ = frame;
        self.shot_step(ctx);
        self.poll_file_dialog(ctx);
        if ctx.input(|i| i.viewport().close_requested())
            && self.dirty
            && !self.close_confirm
        {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.close_confirm = true;
        }
        self.tick(ctx);
        self.shortcuts(ctx);
        self.refresh_background(ctx);
        self.paint_background(ctx);
        shell::top_bar(self, ctx);
        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(
                if self.settings.bg_mode == crate::settings::BgMode::Theme {
                    theme::canvas()
                } else {
                    egui::Color32::TRANSPARENT
                },
            ))
            .show(ctx, |ui| {
                self.canvas_rect = ui.max_rect();
                canvas::show(self, ui);
            });
        shell::floating_mode_pill(self, ctx);
        shell::floating_left_rail(self, ctx);
        shell::floating_bottom_drawer(self, ctx);
        shell::floating_bottom_dock(self, ctx);
        shell::floating_right_panel(self, ctx);
        shell::floating_command_palette(self, ctx);
        self.dialogs(ctx);
        device::show(self, ctx);
        security::draw_security_center(self, ctx);
        self.packet_info_window(ctx);
        self.flush_queued_cli_ping();
        terminal::cli_window(self, ctx);
        self.track_history();
        self.close_prompt(ctx);
    }
}

// ---------------------------------------------------------------------------
// Файлы
// ---------------------------------------------------------------------------

pub fn save_dir() -> PathBuf {
    #[cfg(not(windows))]
    {
        if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
            if !xdg.is_empty() {
                let dir = PathBuf::from(xdg).join("nts").join("saves");
                let _ = std::fs::create_dir_all(&dir);
                return dir;
            }
        }
        if let Ok(home) = std::env::var("HOME") {
            if !home.is_empty() {
                let dir = PathBuf::from(home)
                    .join(".local")
                    .join("share")
                    .join("nts")
                    .join("saves");
                let _ = std::fs::create_dir_all(&dir);
                return dir;
            }
        }
    }
    let base = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|x| x.to_path_buf()))
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    let dir = base.join("Сохранения");
    let _ = std::fs::create_dir_all(&dir);
    dir
}

fn reveal_file(path: &str) {
    if path.trim().is_empty() {
        return;
    }
    #[cfg(windows)]
    {
        let _ = std::process::Command::new("explorer.exe")
            .arg(format!("/select,{}", path))
            .spawn();
    }
    #[cfg(not(windows))]
    {
        let p = std::path::Path::new(path);
        let target = if p.is_dir() {
            p
        } else {
            p.parent().unwrap_or(p)
        };
        let _ = std::process::Command::new("xdg-open").arg(target).spawn();
    }
}

pub fn desktop_dir() -> PathBuf {
    #[cfg(windows)]
    if let Ok(home) = std::env::var("USERPROFILE") {
        let d = PathBuf::from(home).join("Desktop");
        if d.exists() {
            return d;
        }
    }
    #[cfg(not(windows))]
    {
        if let Ok(d) = std::env::var("XDG_DESKTOP_DIR") {
            let p = PathBuf::from(d);
            if p.exists() {
                return p;
            }
        }
        if let Ok(home) = std::env::var("HOME") {
            for sub in ["Desktop", "Рабочий стол"] {
                let d = PathBuf::from(&home).join(sub);
                if d.exists() {
                    return d;
                }
            }
            let h = PathBuf::from(home);
            if h.exists() {
                return h;
            }
        }
    }
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

pub(super) fn default_path(title: &str) -> PathBuf {
    let safe: String = title
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || c == ' ' || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    save_dir().join(format!("{}.ept", safe.trim()))
}
fn list_ept(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_file()
                && p.extension()
                    .map(|x| x.eq_ignore_ascii_case("ept"))
                    .unwrap_or(false)
            {
                out.push(p);
            }
        }
    }
    out.sort();
    out
}

// ---------------------------------------------------------------------------
// Демонстрационная топология
// ---------------------------------------------------------------------------

pub fn demo_topology() -> Topology {
    let mut t = Topology::empty();
    t.title = "Демо: VLAN + OSPF + ACL + GRE + IPsec + IoT".to_string();

    let r1 = t.add_device(DevKind::Esr100, (230.0, 170.0));
    let r2 = t.add_device(DevKind::Esr100, (690.0, 170.0));
    let sw1 = t.add_device(DevKind::Mes2408, (230.0, 350.0));
    let sw2 = t.add_device(DevKind::Mes2408, (690.0, 350.0));
    let pc1 = t.add_device(DevKind::Pc, (110.0, 510.0));
    let pc2 = t.add_device(DevKind::Pc, (810.0, 510.0));

    let _ = t.connect(
        Endpoint { dev: r1, port: 0 },
        Endpoint { dev: sw1, port: 0 },
        CableType::Straight,
    );
    let _ = t.connect(
        Endpoint { dev: sw1, port: 1 },
        Endpoint { dev: pc1, port: 0 },
        CableType::Straight,
    );
    let _ = t.connect(
        Endpoint { dev: r1, port: 1 },
        Endpoint { dev: r2, port: 0 },
        CableType::Crossover,
    );
    let _ = t.connect(
        Endpoint { dev: sw1, port: 2 },
        Endpoint { dev: sw2, port: 2 },
        CableType::Crossover,
    );
    let _ = t.connect(
        Endpoint { dev: r2, port: 1 },
        Endpoint { dev: sw2, port: 0 },
        CableType::Straight,
    );
    let _ = t.connect(
        Endpoint { dev: sw2, port: 1 },
        Endpoint { dev: pc2, port: 0 },
        CableType::Straight,
    );

    {
        let d = t.device_mut(r1).unwrap();
        d.name = "Router 1".to_string();
        d.ports[0].desc = "LAN VLAN10".to_string();
        d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 10, 1), 24));
        d.ports[0].ospf_area = Some(0);
        d.ports[1].desc = "WAN to R2".to_string();
        d.ports[1].ip = Some(Ipv4Net::new(Ipv4Addr::new(10, 0, 0, 1), 30));
        d.ports[1].ospf_area = Some(0);
        d.ports[1].crypto_map = Some("CM".to_string());
        d.ospf.enabled = true;
        d.ospf.process = 1;
        d.ospf.router_id = Some(Ipv4Addr::new(1, 1, 1, 1));
        d.ospf
            .networks
            .push((Ipv4Net::new(Ipv4Addr::new(192, 168, 10, 0), 24), 0));
        d.ospf
            .networks
            .push((Ipv4Net::new(Ipv4Addr::new(10, 0, 0, 0), 30), 0));
        d.snmp.set_community("public", "ro");
        d.snmp.set_community("private", "rw");
        d.snmp.location = "Office".to_string();
        d.snmp.contact = "admin@nts.local".to_string();
        d.snmp.traps = true;
        d.snmp.add_trap_host(Ipv4Addr::new(192, 168, 10, 10), Some("2c"), Some("public"));
        d.tunnels.push(Tunnel {
            id: 1,
            mode: TunnelMode::Gre,
            source: Some(Ipv4Addr::new(10, 0, 0, 1)),
            dest: Some(Ipv4Addr::new(10, 0, 0, 2)),
            ip: Some(Ipv4Net::new(Ipv4Addr::new(172, 16, 0, 1), 30)),
            enabled: true,
            keepalive: false,
        });
        d.ipsec.isakmp_policy = Some("10".to_string());
        d.ipsec.transform_sets.push("TS-AES256".to_string());
        d.ipsec.maps.push(CryptoMap {
            name: "CM".to_string(),
            seq: 10,
            peer: Ipv4Addr::new(10, 0, 0, 2),
            transform: "TS-AES256".to_string(),
            acl: Some("IPSEC_TRAFFIC".to_string()),
            psk: "nts-psk".to_string(),
            enabled: true,
        });
        let mut acl = Acl::new("BLOCK_TELNET", AclKind::Extended);
        acl.rules.push(AclRule {
            action: AclAction::Deny,
            proto: "tcp".to_string(),
            src: None,
            dst: None,
            dst_port: Some(23),
        });
        acl.rules.push(AclRule {
            action: AclAction::Permit,
            proto: "ip".to_string(),
            src: None,
            dst: None,
            dst_port: None,
        });
        d.acls.push(acl);
        d.ports[1].acl_in = Some("BLOCK_TELNET".to_string());
        let mut iacl = Acl::new("IPSEC_TRAFFIC", AclKind::Extended);
        iacl.rules.push(AclRule {
            action: AclAction::Permit,
            proto: "ip".to_string(),
            src: Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 10, 0), 24)),
            dst: Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 20, 0), 24)),
            dst_port: None,
        });
        d.acls.push(iacl);
    }

    {
        let d = t.device_mut(r2).unwrap();
        d.name = "Router 2".to_string();
        d.ports[0].desc = "WAN to R1".to_string();
        d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(10, 0, 0, 2), 30));
        d.ports[0].ospf_area = Some(0);
        d.ports[0].crypto_map = Some("CM".to_string());
        d.ports[1].desc = "LAN VLAN20".to_string();
        d.ports[1].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 20, 1), 24));
        d.ports[1].ospf_area = Some(0);
        d.ospf.enabled = true;
        d.ospf.process = 1;
        d.ospf.router_id = Some(Ipv4Addr::new(2, 2, 2, 2));
        d.ospf
            .networks
            .push((Ipv4Net::new(Ipv4Addr::new(192, 168, 20, 0), 24), 0));
        d.ospf
            .networks
            .push((Ipv4Net::new(Ipv4Addr::new(10, 0, 0, 0), 30), 0));
        d.tunnels.push(Tunnel {
            id: 1,
            mode: TunnelMode::Gre,
            source: Some(Ipv4Addr::new(10, 0, 0, 2)),
            dest: Some(Ipv4Addr::new(10, 0, 0, 1)),
            ip: Some(Ipv4Net::new(Ipv4Addr::new(172, 16, 0, 2), 30)),
            enabled: true,
            keepalive: false,
        });
        d.ipsec.isakmp_policy = Some("10".to_string());
        d.ipsec.transform_sets.push("TS-AES256".to_string());
        d.ipsec.maps.push(CryptoMap {
            name: "CM".to_string(),
            seq: 10,
            peer: Ipv4Addr::new(10, 0, 0, 1),
            transform: "TS-AES256".to_string(),
            acl: Some("IPSEC_TRAFFIC".to_string()),
            psk: "nts-psk".to_string(),
            enabled: true,
        });
        let mut iacl = Acl::new("IPSEC_TRAFFIC", AclKind::Extended);
        iacl.rules.push(AclRule {
            action: AclAction::Permit,
            proto: "ip".to_string(),
            src: Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 20, 0), 24)),
            dst: Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 10, 0), 24)),
            dst_port: None,
        });
        d.acls.push(iacl);
    }

    for (id, vid, name) in [(sw1, 10u16, "OFFICE"), (sw1, 20, "SERVERS")] {
        if let Some(d) = t.device_mut(id) {
            d.ensure_vlan(vid).name = name.to_string();
        }
    }
    for (id, vid, name) in [(sw2, 10u16, "OFFICE"), (sw2, 20, "SERVERS")] {
        if let Some(d) = t.device_mut(id) {
            d.ensure_vlan(vid).name = name.to_string();
        }
    }
    if let Some(d) = t.device_mut(sw1) {
        d.ports[0].mode = PortMode::Access(10);
        d.ports[1].mode = PortMode::Access(10);
        d.ports[2].mode = PortMode::Trunk {
            native: 1,
            allowed: vec![10, 20],
        };
        d.ports[2].desc = "Trunk to SW2".to_string();
    }
    if let Some(d) = t.device_mut(sw2) {
        d.ports[0].mode = PortMode::Access(20);
        d.ports[1].mode = PortMode::Access(20);
        d.ports[2].mode = PortMode::Trunk {
            native: 1,
            allowed: vec![10, 20],
        };
        d.ports[2].desc = "Trunk to SW1".to_string();
    }

    if let Some(d) = t.device_mut(pc1) {
        d.name = "PC 1".to_string();
        d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 10, 10), 24));
        d.gateway = Some(Ipv4Addr::new(192, 168, 10, 1));
        d.dns = Some(Ipv4Addr::new(192, 168, 10, 20));
    }
    if let Some(d) = t.device_mut(pc2) {
        d.name = "PC 2".to_string();
        d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 20, 10), 24));
        d.gateway = Some(Ipv4Addr::new(192, 168, 20, 1));
        d.dns = Some(Ipv4Addr::new(192, 168, 10, 20));
    }

    // ---- телефония и IoT ----
    let pbx = t.add_device(DevKind::Pbx, (560.0, 640.0));
    let ph1 = t.add_device(DevKind::IpPhone, (430.0, 760.0));
    let ph2 = t.add_device(DevKind::IpPhone, (610.0, 760.0));
    let cam = t.add_device(DevKind::IotCamera, (250.0, 640.0));
    let _ = t.connect(
        Endpoint { dev: sw2, port: 3 },
        Endpoint { dev: pbx, port: 0 },
        CableType::Straight,
    );
    let _ = t.connect(
        Endpoint { dev: sw2, port: 4 },
        Endpoint { dev: ph1, port: 0 },
        CableType::Straight,
    );
    let _ = t.connect(
        Endpoint { dev: sw2, port: 5 },
        Endpoint { dev: ph2, port: 0 },
        CableType::Straight,
    );
    let _ = t.connect(
        Endpoint { dev: sw1, port: 3 },
        Endpoint { dev: cam, port: 0 },
        CableType::Straight,
    );
    if let Some(d) = t.device_mut(sw2) {
        d.ports[3].mode = PortMode::Access(20);
        d.ports[4].mode = PortMode::Access(20);
        d.ports[5].mode = PortMode::Access(20);
    }
    if let Some(d) = t.device_mut(sw1) {
        d.ports[3].mode = PortMode::Access(10);
    }
    if let Some(d) = t.device_mut(pbx) {
        d.name = "PBX 1".to_string();
        d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 20, 5), 24));
        d.gateway = Some(Ipv4Addr::new(192, 168, 20, 1));
        d.pbx.domain = "branch.nts.local".to_string();
    }
    for (id, name, number, ip) in [
        (ph1, "IP Phone 1", "101", Ipv4Addr::new(192, 168, 20, 11)),
        (ph2, "IP Phone 2", "102", Ipv4Addr::new(192, 168, 20, 12)),
    ] {
        if let Some(d) = t.device_mut(id) {
            d.name = name.to_string();
            d.ports[0].ip = Some(Ipv4Net::new(ip, 24));
            d.gateway = Some(Ipv4Addr::new(192, 168, 20, 1));
            d.voip.protocol = "sip".to_string();
            d.voip.number = number.to_string();
            d.voip.registrar = Some(Ipv4Addr::new(192, 168, 20, 5));
            d.voip.codec = "g711".to_string();
            d.voip.registered = true;
            d.program = format!(
                "# Скрипт телефона {number}\nprint(\"телефон {number} готов\")\ncall(\"102\")\n"
            );
        }
    }
    if let Some(d) = t.device_mut(cam) {
        d.name = "Camera 1".to_string();
        d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 10, 60), 24));
        d.gateway = Some(Ipv4Addr::new(192, 168, 10, 1));
        d.dns = Some(Ipv4Addr::new(192, 168, 10, 20));
        d.program = "# IP-камера\nprint(\"камера онлайн\")\nping(\"192.168.10.1\")\nled(on)\n"
            .to_string();
    }

    // ---- сервер сервисов и IoT-шлюз ----
    let srv = t.add_device(DevKind::Server, (110.0, 640.0));
    let gw = t.add_device(DevKind::HomeGateway, (390.0, 900.0));
    let sensor = t.add_device(DevKind::IotSensor, (540.0, 900.0));
    let light = t.add_device(DevKind::IotLight, (690.0, 900.0));
    let thermo = t.add_device(DevKind::IotThermostat, (840.0, 900.0));
    let _ = t.connect(
        Endpoint { dev: sw1, port: 4 },
        Endpoint { dev: srv, port: 0 },
        CableType::Straight,
    );
    let _ = t.connect(
        Endpoint { dev: sw1, port: 5 },
        Endpoint { dev: gw, port: 0 },
        CableType::Straight,
    );
    for (port, dev) in [(1usize, sensor), (2, light), (3, thermo)] {
        let _ = t.connect(
            Endpoint { dev: gw, port },
            Endpoint { dev, port: 0 },
            CableType::Straight,
        );
    }
    if let Some(d) = t.device_mut(sw1) {
        d.ports[4].mode = PortMode::Access(10);
        d.ports[5].mode = PortMode::Access(10);
    }
    if let Some(d) = t.device_mut(gw) {
        d.name = "Gateway 1".to_string();
        for p in &mut d.ports {
            p.mode = PortMode::Access(10);
        }
        d.ensure_vlan(10).ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 10, 30), 24));
        d.gateway = Some(Ipv4Addr::new(192, 168, 10, 1));
        d.dns = Some(Ipv4Addr::new(192, 168, 10, 20));
        d.server.iot.enabled = true;
        d.server.http.enabled = true;
        d.server.dhcp.enabled = true;
        d.server.dhcp.network = Ipv4Net::new(Ipv4Addr::new(192, 168, 10, 0), 24);
        d.server.dhcp.start = Ipv4Addr::new(192, 168, 10, 150);
        d.server.dhcp.size = 20;
        d.server.dhcp.gateway = Some(Ipv4Addr::new(192, 168, 10, 1));
        d.server.dhcp.dns = Some(Ipv4Addr::new(192, 168, 10, 20));
    }
    if let Some(d) = t.device_mut(srv) {
        d.name = "Server 1".to_string();
        d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 10, 20), 24));
        d.gateway = Some(Ipv4Addr::new(192, 168, 10, 1));
        d.dns = Some(Ipv4Addr::new(192, 168, 10, 20));
        d.server.dhcp.enabled = true;
        d.server.dhcp.network = Ipv4Net::new(Ipv4Addr::new(192, 168, 10, 0), 24);
        d.server.dhcp.start = Ipv4Addr::new(192, 168, 10, 100);
        d.server.dhcp.size = 50;
        d.server.dhcp.gateway = Some(Ipv4Addr::new(192, 168, 10, 1));
        d.server.dhcp.dns = Some(Ipv4Addr::new(192, 168, 10, 20));
        d.server.dns.enabled = true;
        d.server
            .dns
            .records
            .push(("Server 1".to_string(), Ipv4Addr::new(192, 168, 10, 20)));
        d.server
            .dns
            .records
            .push(("Gateway 1".to_string(), Ipv4Addr::new(192, 168, 10, 30)));
        d.server.http.enabled = true;
        d.server.http.pages.push(WebPage {
            path: "iot.html".to_string(),
            title: "IoT-панель".to_string(),
            body: "Управление IoT-устройствами через IoT Server.".to_string(),
        });
        d.server.iot.enabled = true;
        d.server.iot.remote_api = true;
        d.server.email.enabled = true;
        d.server.email.domain = "nts.local".to_string();
        d.server.email.users.push("admin@nts.local".to_string());
        d.server.tftp.enabled = true;
        d.server
            .tftp
            .files
            .push(("config.txt".to_string(), "hostname SRV-Office\n".to_string()));
        d.server.ntp.enabled = true;
        d.server.aaa.enabled = true;
        d.server.aaa.users.push(("admin".to_string(), "admin".to_string()));
        d.server.ftp.enabled = true;
        d.server
            .ftp
            .files
            .push(("readme.txt".to_string(), "NTS FTP".to_string()));
    }
    for (id, name, ip, state) in [
        (sensor, "Sensor 1", Ipv4Addr::new(192, 168, 10, 61), "on"),
        (light, "Light 1", Ipv4Addr::new(192, 168, 10, 62), "off"),
        (thermo, "Thermostat 1", Ipv4Addr::new(192, 168, 10, 63), "on"),
    ] {
        if let Some(d) = t.device_mut(id) {
            d.name = name.to_string();
            d.ports[0].ip = Some(Ipv4Net::new(ip, 24));
            d.gateway = Some(Ipv4Addr::new(192, 168, 10, 1));
            d.dns = Some(Ipv4Addr::new(192, 168, 10, 20));
            d.iot.state = state.to_string();
            d.iot.thing = name.to_string();
        }
    }
    let _ = engine::iot_register(&mut t, cam, srv);
    let _ = engine::iot_register(&mut t, sensor, gw);
    let _ = engine::iot_register(&mut t, light, gw);
    let _ = engine::iot_register(&mut t, thermo, srv);
    t
}

fn parse_ip(s: &str) -> Option<Ipv4Addr> {
    s.trim().parse().ok()
}

/// Запись BMP (24 бита) — снимок окна для проверки интерфейса.
/// Демо защищённой беспроводной сети: Wi-Fi Router + сервер + ноутбук/смартфон.
/// Демо Media Bridge: AP работает клиент-мостом к Wi-Fi Router,
/// проводной ПК за точкой доступа попадает в LAN маршрутизатора.
pub fn demo_bridge_topology() -> Topology {
    let mut t = Topology::empty();
    t.title = "Демо Media Bridge: AP-мост -> Wi-Fi Router".to_string();

    let wr = t.add_device(DevKind::WifiRouter, (430.0, 240.0));
    let srv = t.add_device(DevKind::Server, (430.0, 450.0));
    let ap = t.add_device(DevKind::Wep3ax, (760.0, 240.0));
    let pc = t.add_device(DevKind::Pc, (760.0, 440.0));
    let lap = t.add_device(DevKind::Laptop, (220.0, 450.0));

    // Проводные связи: Wi-Fi Router LAN -> сервер; Media Bridge AP -> ПК за мостом.
    let _ = t.connect(
        Endpoint { dev: wr, port: 1 },
        Endpoint { dev: srv, port: 0 },
        CableType::Straight,
    );
    let _ = t.connect(
        Endpoint { dev: ap, port: 0 },
        Endpoint { dev: pc, port: 0 },
        CableType::Straight,
    );

    if let Some(d) = t.device_mut(wr) {
        d.name = "Wi-Fi Router 1".to_string();
        d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 100, 1), 24));
        d.ensure_vlan(1).ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 50, 1), 24));
        d.wireless.enabled = true;
        d.wireless.mode = "ap".to_string();
        d.wireless.ssid = "HomeWiFi".to_string();
        d.wireless.security = "wpa2".to_string();
        d.wireless.password = "secret123".to_string();
        d.wireless.channel = 6;
    }
    if let Some(d) = t.device_mut(ap) {
        d.name = "AP Media Bridge".to_string();
        d.wireless.enabled = true;
        d.wireless.mode = "client-bridge".to_string();
        d.wireless.ssid = "HomeWiFi".to_string();
        d.wireless.security = "wpa2".to_string();
        d.wireless.password = "secret123".to_string();
        d.wireless.channel = 6;
    }
    if let Some(d) = t.device_mut(srv) {
        d.name = "Server Wi-Fi".to_string();
        d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 50, 10), 24));
        d.gateway = Some(Ipv4Addr::new(192, 168, 50, 1));
        d.server.http.enabled = true;
    }
    if let Some(d) = t.device_mut(pc) {
        d.name = "PC за мостом".to_string();
        d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 50, 30), 24));
        d.gateway = Some(Ipv4Addr::new(192, 168, 50, 1));
    }
    if let Some(d) = t.device_mut(lap) {
        d.name = "Laptop Wi-Fi".to_string();
        let widx = d.ports.iter().position(|p| p.media == PortMedia::Wireless).unwrap();
        d.ports[widx].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 50, 20), 24));
        d.gateway = Some(Ipv4Addr::new(192, 168, 50, 1));
        d.wireless.enabled = true;
        d.wireless.ssid = "HomeWiFi".to_string();
        d.wireless.security = "wpa2".to_string();
        d.wireless.password = "secret123".to_string();
    }
    t
}

/// Демо NAT (PAT): LAN за Wi-Fi Router ходит в «интернет» через один внешний IP,
/// входящие пакеты снаружи без сессии отбрасываются.
/// Демо цепочки: ПК — коммутатор — Wi-Fi Router (AP) — Media Bridge —
/// коммутатор — ПК. Ping слева направо и обратно идёт через беспроводной мост.
/// VPN-демо на базе основной топологии: трафик между сайтами идёт через
/// GRE-туннель, защищённый IPsec (crypto map на WAN-портах), а ACL
/// BLOCK_HOST на Router 2 отбрасывает ICMP от PC 2 в левую сеть.
pub fn demo_vpn_topology() -> Topology {
    let mut t = demo_topology();
    t.title = "Демо VPN: ACL + IPsec + GRE между сайтами".to_string();

    let r1 = t.devices.values().find(|d| d.name == "Router 1").unwrap().id;
    let r2 = t.devices.values().find(|d| d.name == "Router 2").unwrap().id;

    // Статические маршруты через GRE-туннель выигрывают у OSPF (admin 1 < 110).
    if let Some(d) = t.device_mut(r1) {
        d.routes.push(Route::static_route(
            Ipv4Net::new(Ipv4Addr::new(192, 168, 20, 0), 24),
            Some(Ipv4Addr::new(172, 16, 0, 2)),
            Some("tunnel1".to_string()),
        ));
    }
    if let Some(d) = t.device_mut(r2) {
        d.routes.push(Route::static_route(
            Ipv4Net::new(Ipv4Addr::new(192, 168, 10, 0), 24),
            Some(Ipv4Addr::new(172, 16, 0, 1)),
            Some("tunnel1".to_string()),
        ));
        let mut acl = Acl::new("BLOCK_HOST", AclKind::Extended);
        acl.rules.push(AclRule {
            action: AclAction::Permit,
            proto: "icmp-reply".to_string(),
            src: None,
            dst: None,
            dst_port: None,
        });
        acl.rules.push(AclRule {
            action: AclAction::Deny,
            proto: "icmp".to_string(),
            src: Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 20, 10), 32)),
            dst: Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 10, 0), 24)),
            dst_port: None,
        });
        acl.rules.push(AclRule {
            action: AclAction::Permit,
            proto: "ip".to_string(),
            src: None,
            dst: None,
            dst_port: None,
        });
        d.acls.push(acl);
        d.ports[1].acl_in = Some("BLOCK_HOST".to_string());
    }
    t
}

pub fn demo_pc_chain_topology() -> Topology {
    // Усиленная цепочка: ПК — коммутатор — Wi-Fi Router — Media Bridge —
    // коммутатор — Router 2 — ПК. Между Router 1 (Wi-Fi Router) и Router 2
    // поверх беспроводного моста подняты GRE-туннель и IPsec (ESP поверх GRE),
    // на Router 2 ACL BLOCK_HOST отбрасывает ICMP от правого ПК.
    let mut t = Topology::empty();
    t.title = "Media Bridge: ПК - коммутатор - роутер - мост - коммутатор - ПК + IPsec/ACL".to_string();

    let pc1 = t.add_device(DevKind::Pc, (95.0, 330.0));
    let sw1 = t.add_device(DevKind::Mes2408, (265.0, 330.0));
    let wr = t.add_device(DevKind::WifiRouter, (450.0, 330.0));
    let br = t.add_device(DevKind::Wep3ax, (640.0, 330.0));
    let sw2 = t.add_device(DevKind::Mes2408, (830.0, 330.0));
    let r2 = t.add_device(DevKind::Esr100, (1000.0, 330.0));
    let pc2 = t.add_device(DevKind::Pc, (1170.0, 330.0));

    let _ = t.connect(Endpoint { dev: pc1, port: 0 }, Endpoint { dev: sw1, port: 0 }, CableType::Straight);
    let _ = t.connect(Endpoint { dev: sw1, port: 1 }, Endpoint { dev: wr, port: 1 }, CableType::Straight);
    let _ = t.connect(Endpoint { dev: br, port: 0 }, Endpoint { dev: sw2, port: 0 }, CableType::Straight);
    let _ = t.connect(Endpoint { dev: sw2, port: 1 }, Endpoint { dev: r2, port: 0 }, CableType::Straight);
    let _ = t.connect(Endpoint { dev: r2, port: 1 }, Endpoint { dev: pc2, port: 0 }, CableType::Straight);

    if let Some(d) = t.device_mut(pc1) {
        d.name = "PC Left".to_string();
        d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 80, 20), 24));
        d.gateway = Some(Ipv4Addr::new(192, 168, 80, 1));
    }
    if let Some(d) = t.device_mut(sw1) {
        d.name = "Switch Left".to_string();
    }
    if let Some(d) = t.device_mut(wr) {
        d.name = "Wi-Fi Router".to_string();
        d.ports[1].desc = "LAN -> Switch Left".to_string();
        d.ensure_vlan(1).ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 80, 1), 24));
        d.wireless.enabled = true;
        d.wireless.mode = "ap".to_string();
        d.wireless.ssid = "HomeWiFi".to_string();
        d.wireless.security = "wpa2".to_string();
        d.wireless.password = "secret123".to_string();
        d.wireless.channel = 6;
        // IPsec на беспроводном интерфейсе (peer — Router 2 за мостом).
        if let Some(wi) = d.ports.iter().position(|p| p.media == PortMedia::Wireless) {
            d.ports[wi].crypto_map = Some("CM".to_string());
        }
        d.ipsec.isakmp_policy = Some("10".to_string());
        d.ipsec.transform_sets.push("TS-AES256".to_string());
        d.ipsec.maps.push(CryptoMap {
            name: "CM".to_string(),
            seq: 10,
            peer: Ipv4Addr::new(192, 168, 80, 2),
            transform: "TS-AES256".to_string(),
            acl: Some("IPSEC_TRAFFIC".to_string()),
            psk: "nts-psk".to_string(),
            enabled: true,
        });
        let mut iacl = Acl::new("IPSEC_TRAFFIC", AclKind::Extended);
        iacl.rules.push(AclRule {
            action: AclAction::Permit,
            proto: "ip".to_string(),
            src: Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 80, 0), 24)),
            dst: Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 90, 0), 24)),
            dst_port: None,
        });
        d.acls.push(iacl);
        d.tunnels.push(Tunnel {
            id: 1,
            mode: TunnelMode::Gre,
            source: Some(Ipv4Addr::new(192, 168, 80, 1)),
            dest: Some(Ipv4Addr::new(192, 168, 80, 2)),
            ip: Some(Ipv4Net::new(Ipv4Addr::new(172, 16, 0, 1), 30)),
            enabled: true,
            keepalive: false,
        });
        d.routes.push(Route::static_route(
            Ipv4Net::new(Ipv4Addr::new(192, 168, 90, 0), 24),
            Some(Ipv4Addr::new(172, 16, 0, 2)),
            Some("tunnel1".to_string()),
        ));
    }
    if let Some(d) = t.device_mut(br) {
        d.name = "Media Bridge".to_string();
        d.ports[0].desc = "LAN -> Switch Right".to_string();
        d.wireless.enabled = true;
        d.wireless.mode = "client-bridge".to_string();
        d.wireless.ssid = "HomeWiFi".to_string();
        d.wireless.security = "wpa2".to_string();
        d.wireless.password = "secret123".to_string();
        d.wireless.channel = 6;
    }
    if let Some(d) = t.device_mut(sw2) {
        d.name = "Switch Right".to_string();
    }
    if let Some(d) = t.device_mut(r2) {
        d.name = "Router 2".to_string();
        d.ports[0].desc = "К Media Bridge (транзит 192.168.80.0/24)".to_string();
        d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 80, 2), 24));
        d.ports[0].crypto_map = Some("CM".to_string());
        d.ports[1].desc = "LAN -> PC Right".to_string();
        d.ports[1].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 90, 1), 24));
        d.ipsec.isakmp_policy = Some("10".to_string());
        d.ipsec.transform_sets.push("TS-AES256".to_string());
        d.ipsec.maps.push(CryptoMap {
            name: "CM".to_string(),
            seq: 10,
            peer: Ipv4Addr::new(192, 168, 80, 1),
            transform: "TS-AES256".to_string(),
            acl: Some("IPSEC_TRAFFIC".to_string()),
            psk: "nts-psk".to_string(),
            enabled: true,
        });
        let mut iacl = Acl::new("IPSEC_TRAFFIC", AclKind::Extended);
        iacl.rules.push(AclRule {
            action: AclAction::Permit,
            proto: "ip".to_string(),
            src: Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 90, 0), 24)),
            dst: Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 80, 0), 24)),
            dst_port: None,
        });
        d.acls.push(iacl);
        let mut acl = Acl::new("BLOCK_HOST", AclKind::Extended);
        acl.rules.push(AclRule {
            action: AclAction::Permit,
            proto: "icmp-reply".to_string(),
            src: None,
            dst: None,
            dst_port: None,
        });
        acl.rules.push(AclRule {
            action: AclAction::Deny,
            proto: "icmp".to_string(),
            src: Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 90, 10), 32)),
            dst: Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 80, 0), 24)),
            dst_port: None,
        });
        acl.rules.push(AclRule {
            action: AclAction::Permit,
            proto: "ip".to_string(),
            src: None,
            dst: None,
            dst_port: None,
        });
        d.acls.push(acl);
        d.ports[1].acl_in = Some("BLOCK_HOST".to_string());
        d.tunnels.push(Tunnel {
            id: 1,
            mode: TunnelMode::Gre,
            source: Some(Ipv4Addr::new(192, 168, 80, 2)),
            dest: Some(Ipv4Addr::new(192, 168, 80, 1)),
            ip: Some(Ipv4Net::new(Ipv4Addr::new(172, 16, 0, 2), 30)),
            enabled: true,
            keepalive: false,
        });
        d.routes.push(Route::static_route(
            Ipv4Net::new(Ipv4Addr::new(192, 168, 80, 0), 24),
            Some(Ipv4Addr::new(172, 16, 0, 1)),
            Some("tunnel1".to_string()),
        ));
    }
    if let Some(d) = t.device_mut(pc2) {
        d.name = "PC Right".to_string();
        d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 90, 10), 24));
        d.gateway = Some(Ipv4Addr::new(192, 168, 90, 1));
    }
    t
}

pub fn demo_nat_topology() -> Topology {
    let mut t = Topology::empty();
    t.title = "Демо NAT: PAT на Wi-Fi Router".to_string();

    let inet = t.add_device(DevKind::Server, (430.0, 150.0));
    let wr = t.add_device(DevKind::WifiRouter, (430.0, 310.0));
    let pc = t.add_device(DevKind::Pc, (240.0, 480.0));
    let lap = t.add_device(DevKind::Laptop, (620.0, 480.0));

    let _ = t.connect(
        Endpoint { dev: inet, port: 0 },
        Endpoint { dev: wr, port: 0 },
        CableType::Straight,
    );
    let _ = t.connect(
        Endpoint { dev: wr, port: 1 },
        Endpoint { dev: pc, port: 0 },
        CableType::Straight,
    );

    if let Some(d) = t.device_mut(inet) {
        d.name = "Internet Server".to_string();
        d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(203, 0, 113, 10), 24));
        d.gateway = Some(Ipv4Addr::new(203, 0, 113, 1));
        d.server.http.enabled = true;
    }
    if let Some(d) = t.device_mut(wr) {
        d.name = "Wi-Fi Router NAT".to_string();
        d.ports[0].desc = "WAN outside 203.0.113.1".to_string();
        d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(203, 0, 113, 1), 24));
        d.ensure_vlan(1).ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 50, 1), 24));
        d.nat.enabled = true;
        d.nat.inside = "vlan1".to_string();
        d.nat.outside = "gi1/0/1".to_string();
        d.wireless.enabled = true;
        d.wireless.mode = "ap".to_string();
        d.wireless.ssid = "HomeWiFi".to_string();
        d.wireless.security = "wpa2".to_string();
        d.wireless.password = "secret123".to_string();
        d.wireless.channel = 6;
    }
    if let Some(d) = t.device_mut(pc) {
        d.name = "PC LAN".to_string();
        d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 50, 20), 24));
        d.gateway = Some(Ipv4Addr::new(192, 168, 50, 1));
    }
    if let Some(d) = t.device_mut(lap) {
        d.name = "Laptop Wi-Fi".to_string();
        let widx = d.ports.iter().position(|p| p.media == PortMedia::Wireless).unwrap();
        d.ports[widx].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 50, 21), 24));
        d.gateway = Some(Ipv4Addr::new(192, 168, 50, 1));
        d.wireless.enabled = true;
        d.wireless.ssid = "HomeWiFi".to_string();
        d.wireless.security = "wpa2".to_string();
        d.wireless.password = "secret123".to_string();
    }
    t
}

pub fn demo_wifi_topology() -> Topology {
    let mut t = Topology::empty();
    t.title = "Демо Wi-Fi: беспроводной маршрутизатор + WPA2".to_string();

    let wr = t.add_device(DevKind::WifiRouter, (430.0, 240.0));
    let srv = t.add_device(DevKind::Server, (430.0, 450.0));
    let lap = t.add_device(DevKind::Laptop, (260.0, 430.0));
    let phone = t.add_device(DevKind::Smartphone, (600.0, 430.0));

    // LAN-порт беспроводного маршрутизатора (индекс 1) -> сервер.
    let _ = t.connect(
        Endpoint { dev: wr, port: 1 },
        Endpoint { dev: srv, port: 0 },
        CableType::Straight,
    );

    if let Some(d) = t.device_mut(wr) {
        d.name = "Wi-Fi Router 1".to_string();
        d.ports[0].desc = "WAN 192.168.100.1/24".to_string();
        d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 100, 1), 24));
        d.ensure_vlan(1).ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 50, 1), 24));
        d.wireless.enabled = true;
        d.wireless.ssid = "HomeWiFi".to_string();
        d.wireless.security = "wpa2".to_string();
        d.wireless.password = "secret123".to_string();
        d.wireless.channel = 6;
        d.snmp.enabled = true;
        d.snmp.location = "Wi-Fi lab".to_string();
    }
    if let Some(d) = t.device_mut(srv) {
        d.name = "Server Wi-Fi".to_string();
        d.ports[0].desc = "LAN 192.168.50.10".to_string();
        d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 50, 10), 24));
        d.gateway = Some(Ipv4Addr::new(192, 168, 50, 1));
        d.dns = Some(Ipv4Addr::new(192, 168, 50, 1));
        d.server.http.enabled = true;
        d.server.dns.enabled = true;
        d.server.dns.records.push(("server.wifi".to_string(), Ipv4Addr::new(192, 168, 50, 10)));
    }
    for (id, ip, name) in [
        (lap, Ipv4Addr::new(192, 168, 50, 20), "Laptop Wi-Fi"),
        (phone, Ipv4Addr::new(192, 168, 50, 21), "Smartphone Wi-Fi"),
    ] {
        if let Some(d) = t.device_mut(id) {
            d.name = name.to_string();
            let widx = d.ports.iter().position(|p| p.media == PortMedia::Wireless).unwrap();
            d.ports[widx].desc = "Wi-Fi HomeWiFi (WPA2)".to_string();
            d.ports[widx].ip = Some(Ipv4Net::new(ip, 24));
            d.gateway = Some(Ipv4Addr::new(192, 168, 50, 1));
            d.dns = Some(Ipv4Addr::new(192, 168, 50, 1));
            d.wireless.enabled = true;
            d.wireless.ssid = "HomeWiFi".to_string();
            d.wireless.security = "wpa2".to_string();
            d.wireless.password = "secret123".to_string();
        }
    }
    t
}

pub fn write_bmp(path: &Path, img: &egui::ColorImage) -> std::io::Result<()> {
    let [w, h] = img.size;
    let row = (w * 3 + 3) & !3;
    let data_size = row * h;
    let file_size = 54 + data_size;
    let mut buf: Vec<u8> = Vec::with_capacity(file_size);
    buf.extend_from_slice(b"BM");
    buf.extend_from_slice(&(file_size as u32).to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&54u32.to_le_bytes());
    buf.extend_from_slice(&40u32.to_le_bytes());
    buf.extend_from_slice(&(w as i32).to_le_bytes());
    buf.extend_from_slice(&(h as i32).to_le_bytes());
    buf.extend_from_slice(&1u16.to_le_bytes());
    buf.extend_from_slice(&24u16.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&(data_size as u32).to_le_bytes());
    buf.extend_from_slice(&2835i32.to_le_bytes());
    buf.extend_from_slice(&2835i32.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    for y in (0..h).rev() {
        for x in 0..w {
            let c = img.pixels[y * w + x];
            buf.extend_from_slice(&[c.b(), c.g(), c.r()]);
        }
        for _ in 0..(row - w * 3) {
            buf.push(0);
        }
    }
    std::fs::write(path, buf)
}


#[cfg(test)]
mod bridge_demo_tests {
    use super::*;

    fn wr(t: &Topology) -> DevId {
        t.devices.values().find(|d| d.kind == DevKind::WifiRouter).unwrap().id
    }
    fn ap(t: &Topology) -> DevId {
        t.devices.values().find(|d| d.kind == DevKind::Wep3ax).unwrap().id
    }

    #[test]
    fn bridge_associates_to_upstream() {
        let t = demo_bridge_topology();
        let a = ap(&t);
        let peer = engine::wireless_peer(&t, a).expect("bridge peer");
        assert_eq!(peer.ap, wr(&t));
        assert!(engine::wireless_clients_of(&t, wr(&t)).contains(&a));
    }

    #[test]
    fn wired_pc_behind_bridge_reaches_server_and_laptop() {
        let t = demo_bridge_topology();
        let pc = t.devices.values().find(|d| d.name == "PC за мостом").unwrap().id;
        let r1 = engine::simulate_ping(&t, pc, Ipv4Addr::new(192, 168, 50, 10), None);
        assert!(r1.success, "pc->server: {}", r1.message);
        let r2 = engine::simulate_ping(&t, pc, Ipv4Addr::new(192, 168, 50, 20), None);
        assert!(r2.success, "pc->laptop: {}", r2.message);
    }

    #[test]
    fn bridge_wrong_uplink_password_blocks() {
        let mut t = demo_bridge_topology();
        let a = ap(&t);
        if let Some(d) = t.device_mut(a) {
            d.wireless.password = "wrongpass".to_string();
        }
        assert!(engine::wireless_peer(&t, a).is_none());
        let pc = t.devices.values().find(|d| d.name == "PC за мостом").unwrap().id;
        let r = engine::simulate_ping(&t, pc, Ipv4Addr::new(192, 168, 50, 10), None);
        assert!(!r.success, "ping через неподнятый мост должен падать: {}", r.message);
    }

    #[test]
    fn bridge_project_roundtrip() {
        let t = demo_bridge_topology();
        let text = format::save(&t);
        let back = format::load(&text).expect("bridge load");
        let a = back.devices.values().find(|d| d.kind == DevKind::Wep3ax).unwrap();
        assert_eq!(a.wireless.mode, "client-bridge");
        assert!(engine::wireless_peer(&back, a.id).is_some());
    }
}

#[cfg(test)]
mod wifi_demo_tests {
    use super::*;

    fn wr_id(t: &Topology) -> DevId {
        t.devices.values().find(|d| d.kind == DevKind::WifiRouter).unwrap().id
    }
    fn lap_id(t: &Topology) -> DevId {
        t.devices.values().find(|d| d.kind == DevKind::Laptop).unwrap().id
    }

    #[test]
    fn wifi_demo_clients_associate() {
        let t = demo_wifi_topology();
        let wr = wr_id(&t);
        for d in t.devices.values() {
            if d.kind.is_wireless_client() {
                let peer = engine::wireless_peer(&t, d.id).expect("association");
                assert_eq!(peer.ap, wr);
                assert!(peer.signal >= 20);
            }
        }
    }

    #[test]
    fn wifi_demo_ping_over_wireless() {
        let t = demo_wifi_topology();
        let lap = lap_id(&t);
        let server = Ipv4Addr::new(192, 168, 50, 10);
        let res = engine::simulate_ping(&t, lap, server, None);
        assert!(res.success, "{}", res.message);
        let phone_ip = Ipv4Addr::new(192, 168, 50, 21);
        let res2 = engine::simulate_ping(&t, lap, phone_ip, None);
        assert!(res2.success, "{}", res2.message);
    }

    #[test]
    fn wifi_wrong_password_blocks() {
        let mut t = demo_wifi_topology();
        let lap = lap_id(&t);
        if let Some(d) = t.device_mut(lap) {
            d.wireless.password = "wrongpass".to_string();
        }
        assert!(engine::wireless_peer(&t, lap).is_none());
        let reason = engine::wireless_block_reason(&t, lap).unwrap_or_default();
        assert!(reason.contains("парол") || reason.contains("безопасности"), "{reason}");
        let res = engine::simulate_ping(&t, lap, Ipv4Addr::new(192, 168, 50, 10), None);
        assert!(!res.success, "ping must fail with wrong password: {}", res.message);
    }

    #[test]
    fn wifi_open_network_allows_any_password() {
        let mut t = demo_wifi_topology();
        let wr = wr_id(&t);
        let lap = lap_id(&t);
        if let Some(d) = t.device_mut(wr) {
            d.wireless.security = "open".to_string();
        }
        if let Some(d) = t.device_mut(lap) {
            d.wireless.password = "whatever1".to_string();
        }
        assert!(engine::wireless_peer(&t, lap).is_some());
    }

    #[test]
    fn wifi_project_roundtrip() {
        let t = demo_wifi_topology();
        let text = format::save(&t);
        let back = format::load(&text).expect("wifi load");
        let wr = back.devices.values().find(|d| d.kind == DevKind::WifiRouter).unwrap();
        assert_eq!(wr.wireless.ssid, "HomeWiFi");
        assert_eq!(wr.wireless.security, "wpa2");
        assert_eq!(wr.wireless.password, "secret123");
        let lap = back.devices.values().find(|d| d.kind == DevKind::Laptop).unwrap();
        assert!(engine::wireless_peer(&back, lap.id).is_some());
    }
}

#[cfg(windows)]
struct ParentWin(usize);

#[cfg(windows)]
impl raw_window_handle::HasWindowHandle for ParentWin {
    fn window_handle(
        &self,
    ) -> Result<raw_window_handle::WindowHandle, raw_window_handle::HandleError> {
        use std::num::NonZeroIsize;
        let raw = NonZeroIsize::new(self.0 as isize)
            .ok_or(raw_window_handle::HandleError::Unavailable)?;
        Ok(unsafe {
            raw_window_handle::WindowHandle::borrow_raw(
                raw_window_handle::RawWindowHandle::Win32(
                    raw_window_handle::Win32WindowHandle::new(raw),
                ),
            )
        })
    }
}

#[cfg(windows)]
impl raw_window_handle::HasDisplayHandle for ParentWin {
    fn display_handle(
        &self,
    ) -> Result<raw_window_handle::DisplayHandle, raw_window_handle::HandleError> {
        Ok(unsafe {
            raw_window_handle::DisplayHandle::borrow_raw(
                raw_window_handle::RawDisplayHandle::Windows(
                    raw_window_handle::WindowsDisplayHandle::new(),
                ),
            )
        })
    }
}


#[cfg(test)]
mod nat_bridge_tests {
    use super::*;

    fn by_name(t: &Topology, name: &str) -> DevId {
        t.devices.values().find(|d| d.name == name).unwrap().id
    }

    #[test]
    fn nat_outbound_pat_and_inbound_drop() {
        let t = demo_nat_topology();
        let pc = by_name(&t, "PC LAN");
        let inet_ip = Ipv4Addr::new(203, 0, 113, 10);
        let out = engine::simulate_ping(&t, pc, inet_ip, None);
        assert!(out.success, "{}", out.message);
        let joined = out.nat.join(" ");
        assert!(joined.contains("NAT PAT 192.168.50.20"), "{joined}");
        assert!(joined.contains("203.0.113.1"), "{joined}");

        let inet = by_name(&t, "Internet Server");
        let inbound = engine::simulate_ping(&t, inet, Ipv4Addr::new(192, 168, 50, 21), None);
        assert!(!inbound.success, "NAT должен отбросить входящий без сессии");
        assert!(inbound.message.contains("NAT"), "{}", inbound.message);
    }

    #[test]
    fn nat_disabled_allows_inbound() {
        let mut t = demo_nat_topology();
        for d in t.devices.values_mut() {
            d.nat.enabled = false;
        }
        let inet = by_name(&t, "Internet Server");
        let r = engine::simulate_ping(&t, inet, Ipv4Addr::new(192, 168, 50, 20), None);
        assert!(r.success, "без NAT маршрутизация проходит: {}", r.message);
    }

    #[test]
    fn wifi_router_as_media_bridge() {
        let mut t = Topology::empty();
        let up = t.add_device(DevKind::WifiRouter, (300.0, 220.0));
        let down = t.add_device(DevKind::WifiRouter, (650.0, 220.0));
        let srv = t.add_device(DevKind::Server, (300.0, 430.0));
        let pc = t.add_device(DevKind::Pc, (650.0, 430.0));
        let _ = t.connect(Endpoint { dev: up, port: 1 }, Endpoint { dev: srv, port: 0 }, CableType::Straight);
        let _ = t.connect(Endpoint { dev: down, port: 1 }, Endpoint { dev: pc, port: 0 }, CableType::Straight);
        if let Some(d) = t.device_mut(up) {
            d.name = "Wi-Fi Router Up".to_string();
            d.ensure_vlan(1).ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 60, 1), 24));
            d.wireless.enabled = true;
            d.wireless.mode = "ap".to_string();
            d.wireless.ssid = "HomeWiFi".to_string();
            d.wireless.security = "wpa2".to_string();
            d.wireless.password = "secret123".to_string();
        }
        if let Some(d) = t.device_mut(down) {
            d.name = "Wi-Fi Router Bridge".to_string();
            d.wireless.enabled = true;
            d.wireless.mode = "client-bridge".to_string();
            d.wireless.ssid = "HomeWiFi".to_string();
            d.wireless.security = "wpa2".to_string();
            d.wireless.password = "secret123".to_string();
        }
        if let Some(d) = t.device_mut(srv) {
            d.name = "Server LAN".to_string();
            d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 60, 10), 24));
            d.gateway = Some(Ipv4Addr::new(192, 168, 60, 1));
        }
        if let Some(d) = t.device_mut(pc) {
            d.name = "PC behind bridge".to_string();
            d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 60, 20), 24));
            d.gateway = Some(Ipv4Addr::new(192, 168, 60, 1));
        }
        let peer = engine::wireless_peer(&t, down).expect("wifi router bridge association");
        assert_eq!(peer.ap, up);
        let r = engine::simulate_ping(&t, pc, Ipv4Addr::new(192, 168, 60, 10), None);
        assert!(r.success, "PC за Wi-Fi Router Media Bridge: {}", r.message);
    }

    #[test]
    fn wireless_far_client_works_only_in_simulation() {
        let mut t = Topology::empty();
        let up = t.add_device(DevKind::WifiRouter, (150.0, 200.0));
        let lap = t.add_device(DevKind::Laptop, (950.0, 200.0));
        let srv = t.add_device(DevKind::Server, (150.0, 420.0));
        let _ = t.connect(
            Endpoint { dev: up, port: 1 },
            Endpoint { dev: srv, port: 0 },
            CableType::Straight,
        );
        if let Some(d) = t.device_mut(up) {
            d.name = "Wi-Fi Router Far".to_string();
            d.ensure_vlan(1).ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 70, 1), 24));
            d.wireless.enabled = true;
            d.wireless.mode = "ap".to_string();
            d.wireless.ssid = "HomeWiFi".to_string();
            d.wireless.security = "wpa2".to_string();
            d.wireless.password = "secret123".to_string();
        }
        if let Some(d) = t.device_mut(lap) {
            d.name = "Laptop Far".to_string();
            let widx = d.ports.iter().position(|p| p.media == PortMedia::Wireless).unwrap();
            d.ports[widx].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 70, 20), 24));
            d.gateway = Some(Ipv4Addr::new(192, 168, 70, 1));
            d.wireless.enabled = true;
            d.wireless.ssid = "HomeWiFi".to_string();
            d.wireless.security = "wpa2".to_string();
            d.wireless.password = "secret123".to_string();
        }
        if let Some(d) = t.device_mut(srv) {
            d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 70, 10), 24));
            d.gateway = Some(Ipv4Addr::new(192, 168, 70, 1));
        }
        // Вне симуляции: слишком далеко — ассоциации нет, пакетов нет.
        assert!(engine::wireless_peer(&t, lap).is_none());
        let off = engine::simulate_ping(&t, lap, Ipv4Addr::new(192, 168, 70, 10), None);
        assert!(!off.success, "без режима симуляции далёкий клиент недоступен");
        // В режиме симуляции беспроводная связь работает как проводная.
        t.sim_wireless_unlimited = true;
        assert!(engine::wireless_peer(&t, lap).is_some());
        let on = engine::simulate_ping(&t, lap, Ipv4Addr::new(192, 168, 70, 10), None);
        assert!(on.success, "в симуляции беспроводной ping должен проходить: {}", on.message);
    }

    #[test]
    fn pc_switch_router_bridge_switch_pc_chain() {
        // ПК — Коммутатор — Wi-Fi Router (AP) — Media Bridge (AP client-bridge)
        //   — Коммутатор — ПК: ping в обе стороны.
        let mut t = Topology::empty();
        let pc1 = t.add_device(DevKind::Pc, (110.0, 320.0));
        let sw1 = t.add_device(DevKind::Mes2408, (290.0, 320.0));
        let wr = t.add_device(DevKind::WifiRouter, (480.0, 320.0));
        let br = t.add_device(DevKind::Wep3ax, (670.0, 320.0));
        let sw2 = t.add_device(DevKind::Mes2408, (860.0, 320.0));
        let pc2 = t.add_device(DevKind::Pc, (1040.0, 320.0));
        let _ = t.connect(Endpoint { dev: pc1, port: 0 }, Endpoint { dev: sw1, port: 0 }, CableType::Straight);
        let _ = t.connect(Endpoint { dev: sw1, port: 1 }, Endpoint { dev: wr, port: 1 }, CableType::Straight);
        let _ = t.connect(Endpoint { dev: br, port: 0 }, Endpoint { dev: sw2, port: 0 }, CableType::Straight);
        let _ = t.connect(Endpoint { dev: sw2, port: 1 }, Endpoint { dev: pc2, port: 0 }, CableType::Straight);
        if let Some(d) = t.device_mut(wr) {
            d.name = "Wi-Fi Router".to_string();
            d.ensure_vlan(1).ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 80, 1), 24));
            d.wireless.enabled = true;
            d.wireless.mode = "ap".to_string();
            d.wireless.ssid = "HomeWiFi".to_string();
            d.wireless.security = "wpa2".to_string();
            d.wireless.password = "secret123".to_string();
        }
        if let Some(d) = t.device_mut(br) {
            d.name = "Media Bridge".to_string();
            d.wireless.enabled = true;
            d.wireless.mode = "client-bridge".to_string();
            d.wireless.ssid = "HomeWiFi".to_string();
            d.wireless.security = "wpa2".to_string();
            d.wireless.password = "secret123".to_string();
        }
        if let Some(d) = t.device_mut(pc1) {
            d.name = "PC Left".to_string();
            d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 80, 20), 24));
            d.gateway = Some(Ipv4Addr::new(192, 168, 80, 1));
        }
        if let Some(d) = t.device_mut(pc2) {
            d.name = "PC Right".to_string();
            d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 80, 30), 24));
            d.gateway = Some(Ipv4Addr::new(192, 168, 80, 1));
        }
        assert!(engine::wireless_peer(&t, br).is_some(), "Media Bridge must associate");
        let fwd = engine::simulate_ping(&t, pc1, Ipv4Addr::new(192, 168, 80, 30), None);
        assert!(fwd.success, "PC Left -> PC Right: {}", fwd.message);
        let disp = engine::display_path(&t, &fwd, Ipv4Addr::new(192, 168, 80, 30));
        assert_eq!(disp, vec![pc1, sw1, wr, br, sw2, pc2], "display path: {disp:?}");
        // Путь L3 содержит только оконечные маршрутизируемые устройства;
        // коммутаторы и мост прозрачны на L2, поэтому проверяем сам факт доставки.
        let back = engine::simulate_ping(&t, pc2, Ipv4Addr::new(192, 168, 80, 20), None);
        assert!(back.success, "PC Right -> PC Left: {}", back.message);
    }

    #[test]
    fn pc_chain_via_wifi_router_bridge_wan_port() {
        // Тот же ПК—SW—WR—Media Bridge—SW—ПК, но мост — Wi-Fi Router
        // в client-bridge, подключённый к правому коммутатору кабелем
        // в первый порт (WAN): в режиме моста он обязан работать как LAN.
        let mut t = Topology::empty();
        let pc1 = t.add_device(DevKind::Pc, (110.0, 320.0));
        let sw1 = t.add_device(DevKind::Mes2408, (290.0, 320.0));
        let wr = t.add_device(DevKind::WifiRouter, (480.0, 320.0));
        let br = t.add_device(DevKind::WifiRouter, (670.0, 320.0));
        let sw2 = t.add_device(DevKind::Mes2408, (860.0, 320.0));
        let pc2 = t.add_device(DevKind::Pc, (1040.0, 320.0));
        let _ = t.connect(Endpoint { dev: pc1, port: 0 }, Endpoint { dev: sw1, port: 0 }, CableType::Straight);
        let _ = t.connect(Endpoint { dev: sw1, port: 1 }, Endpoint { dev: wr, port: 1 }, CableType::Straight);
        let _ = t.connect(Endpoint { dev: br, port: 0 }, Endpoint { dev: sw2, port: 0 }, CableType::Straight);
        let _ = t.connect(Endpoint { dev: sw2, port: 1 }, Endpoint { dev: pc2, port: 0 }, CableType::Straight);
        if let Some(d) = t.device_mut(wr) {
            d.ensure_vlan(1).ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 81, 1), 24));
            d.wireless.enabled = true;
            d.wireless.mode = "ap".to_string();
            d.wireless.ssid = "HomeWiFi".to_string();
            d.wireless.security = "wpa2".to_string();
            d.wireless.password = "secret123".to_string();
        }
        if let Some(d) = t.device_mut(br) {
            d.name = "Media Bridge Router".to_string();
            d.wireless.enabled = true;
            d.wireless.mode = "client-bridge".to_string();
            d.wireless.ssid = "HomeWiFi".to_string();
            d.wireless.security = "wpa2".to_string();
            d.wireless.password = "secret123".to_string();
        }
        if let Some(d) = t.device_mut(pc1) {
            d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 81, 20), 24));
            d.gateway = Some(Ipv4Addr::new(192, 168, 81, 1));
        }
        if let Some(d) = t.device_mut(pc2) {
            d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 81, 30), 24));
            d.gateway = Some(Ipv4Addr::new(192, 168, 81, 1));
        }
        let fwd = engine::simulate_ping(&t, pc1, Ipv4Addr::new(192, 168, 81, 30), None);
        assert!(fwd.success, "PC Left -> PC Right через WAN-порт моста: {}", fwd.message);
        let back = engine::simulate_ping(&t, pc2, Ipv4Addr::new(192, 168, 81, 20), None);
        assert!(back.success, "PC Right -> PC Left через WAN-порт моста: {}", back.message);
    }

    #[test]
    fn vpn_demo_gre_ipsec_and_acl() {
        let t = demo_vpn_topology();
        let pc1 = by_name(&t, "PC 1");
        let pc2 = by_name(&t, "PC 2");
        // PC1 -> PC2: через GRE-туннель, дополнительно зашифровано IPsec.
        let fwd = engine::simulate_ping(&t, pc1, Ipv4Addr::new(192, 168, 20, 10), None);
        assert!(fwd.success, "PC1->PC2 через VPN: {}", fwd.message);
        assert!(fwd.tunnel, "пакеты должны идти через GRE-туннель");
        assert!(fwd.encrypted, "пакеты должны быть зашифрованы IPsec");
        // PC2 -> PC1: ACL BLOCK_HOST отбрасывает ICMP от PC2 на Router 2.
        let back = engine::simulate_ping(&t, pc2, Ipv4Addr::new(192, 168, 10, 10), None);
        assert!(!back.success, "ACL должен отбросить обратный ping");
        assert!(
            back.message.contains("ACL") || back.message.contains("BLOCK_HOST"),
            "причина — ACL: {}",
            back.message
        );
    }

    #[test]
    fn pc_chain_demo_ipsec_gre_acl() {
        let t = demo_pc_chain_topology();
        let pc1 = by_name(&t, "PC Left");
        let pc2 = by_name(&t, "PC Right");
        let fwd = engine::simulate_ping(&t, pc1, Ipv4Addr::new(192, 168, 90, 10), None);
        assert!(fwd.success, "PC Left -> PC Right через мост+VPN: {}", fwd.message);
        assert!(fwd.tunnel, "трафик должен идти через GRE-туннель");
        assert!(fwd.encrypted, "трафик должен быть зашифрован IPsec");
        let disp = engine::display_path(&t, &fwd, Ipv4Addr::new(192, 168, 90, 10));
        for name in ["Switch Left", "Wi-Fi Router", "Media Bridge", "Switch Right", "Router 2"] {
            let id = by_name(&t, name);
            assert!(disp.contains(&id), "display path должен включать {name}: {disp:?}");
        }
        let back = engine::simulate_ping(&t, pc2, Ipv4Addr::new(192, 168, 80, 20), None);
        assert!(!back.success, "ACL BLOCK_HOST должен отбросить обратный ping");
        assert!(
            back.message.contains("ACL") || back.message.contains("BLOCK_HOST"),
            "причина — ACL: {}",
            back.message
        );
    }

    #[test]
    fn nat_project_roundtrip() {
        let t = demo_nat_topology();
        let text = format::save(&t);
        let back = format::load(&text).expect("nat load");
        let wr = back.devices.values().find(|d| d.kind == DevKind::WifiRouter).unwrap();
        assert!(wr.nat.enabled);
        assert_eq!(wr.nat.inside, "vlan1");
        assert_eq!(wr.nat.outside, "gi1/0/1");
    }

    #[test]
    fn snmp_demo_mib_browser_traps_and_sim_packet_info() {
        let mut t = demo_snmp_topology();
        let admin_pc = by_name(&t, "Admin PC");
        let nms_srv = by_name(&t, "NMS Server");
        let core_r1 = by_name(&t, "Core Router");
        let branch_r2 = by_name(&t, "Branch Router");

        // 1. MIB Browser Get по DNS-имени ("branch-r2" -> 192.168.20.1 через OSPF).
        let get_req = crate::snmp::SnmpRequest {
            target: "branch-r2".to_string(),
            port: 161,
            community: "public".to_string(),
            version: "2c".to_string(),
            oid: ".1.3.6.1.2.1.1.5.0".to_string(),
            op: crate::snmp::SnmpOp::Get,
        };
        let res = crate::snmp::execute_request(&mut t, admin_pc, &get_req).expect("SNMP Get DNS");
        assert_eq!(res.rows.len(), 1);
        assert_eq!(res.rows[0].value, "Branch Router");

        // 2. Попытка SNMP Set с read-only community "public" должна вернуть ошибку и прислать authenticationFailure Trap!
        let bad_set = crate::snmp::SnmpRequest {
            target: "192.168.20.1".to_string(),
            port: 161,
            community: "public".to_string(),
            version: "2c".to_string(),
            oid: ".1.3.6.1.2.1.1.6.0".to_string(),
            op: crate::snmp::SnmpOp::Set {
                value_type: "OctetString".to_string(),
                value: "Hacked".to_string(),
            },
        };
        let err = crate::snmp::execute_request(&mut t, admin_pc, &bad_set).unwrap_err();
        assert!(err.contains("noAccess") || err.contains("ro"), "{err}");
        assert!(
            t.device(nms_srv)
                .unwrap()
                .snmp_manager
                .traps
                .iter()
                .any(|tr| tr.kind == SnmpTrapKind::AuthFailure && tr.agent_id == branch_r2),
            "NMS Server должен получить authenticationFailure Trap от Branch Router"
        );

        // 3. SNMP Set с rw-community "private" на ifAdminStatus.2 = 2 (down) отключает порт и шлёт linkDown Trap!
        let shut_set = crate::snmp::SnmpRequest {
            target: "192.168.20.1".to_string(),
            port: 161,
            community: "private".to_string(),
            version: "2c".to_string(),
            oid: ".1.3.6.1.2.1.2.2.1.7.2".to_string(),
            op: crate::snmp::SnmpOp::Set {
                value_type: "Integer".to_string(),
                value: "2".to_string(),
            },
        };
        crate::snmp::execute_request(&mut t, admin_pc, &shut_set).expect("SNMP Set ifAdminStatus down");
        assert!(!t.device(branch_r2).unwrap().ports[1].enabled);
        let nms_traps = &t.device(nms_srv).unwrap().snmp_manager.traps;
        assert!(
            nms_traps.iter().any(|tr| tr.kind == SnmpTrapKind::LinkDown && tr.trap_oid == ".1.3.6.1.6.3.1.1.5.3"),
            "NMS Server должен получить linkDown Trap"
        );
        assert!(
            t.device(admin_pc)
                .unwrap()
                .snmp_manager
                .traps
                .iter()
                .any(|tr| tr.kind == SnmpTrapKind::LinkDown),
            "Admin PC также должен получить linkDown Trap"
        );

        // 4. Выключенный интерфейс 192.168.20.1 больше не отвечает; включаем порт обратно через активный WAN 10.0.0.2!
        let down_check = crate::snmp::execute_request(&mut t, admin_pc, &shut_set);
        assert!(down_check.is_err(), "выключенный интерфейс 192.168.20.1 не должен отвечать");
        let up_set = crate::snmp::SnmpRequest {
            target: "10.0.0.2".to_string(),
            port: 161,
            community: "private".to_string(),
            version: "2c".to_string(),
            oid: ".1.3.6.1.2.1.2.2.1.7.2".to_string(),
            op: crate::snmp::SnmpOp::Set {
                value_type: "Integer".to_string(),
                value: "1".to_string(),
            },
        };
        crate::snmp::execute_request(&mut t, admin_pc, &up_set).expect("SNMP Set ifAdminStatus up");
        assert!(
            t.device(nms_srv)
                .unwrap()
                .snmp_manager
                .traps
                .iter()
                .any(|tr| tr.kind == SnmpTrapKind::LinkUp && tr.trap_oid == ".1.3.6.1.6.3.1.1.5.4")
        );

        // 5. Проверка SNMP поверх GRE + IPsec VPN: пакеты помечаются encrypted=true, tunnel=true.
        let mut vpn = demo_vpn_topology();
        let vpn_pc1 = by_name(&vpn, "PC 1");
        let vpn_r2 = by_name(&vpn, "Router 2");
        if let Some(r2) = vpn.device_mut(vpn_r2) {
            r2.snmp.set_community("public", "ro");
            r2.snmp.traps = true;
            r2.snmp.add_trap_host(Ipv4Addr::new(192, 168, 10, 10), Some("2c"), Some("public"));
        }
        let vpn_get = crate::snmp::SnmpRequest {
            target: "192.168.20.1".to_string(),
            port: 161,
            community: "public".to_string(),
            version: "2c".to_string(),
            oid: ".1.3.6.1.2.1.1.5.0".to_string(),
            op: crate::snmp::SnmpOp::Get,
        };
        crate::snmp::execute_request(&mut vpn, vpn_pc1, &vpn_get).expect("SNMP over GRE+IPsec");
        let last_ev = vpn.snmp_events.last().expect("snmp net event");
        assert!(last_ev.tunnel, "SNMP должен идти через GRE-туннель");
        assert!(last_ev.encrypted, "SNMP должен шифроваться ESP (IPsec)");
        let _ = core_r1;
    }

    #[test]
    fn wireless_routers_ping_no_crash_and_bridge_works() {
        // 1. Два беспроводных роутера БЕЗ IP: раньше возвращался пустой path -> паника в canvas.rs!
        let mut t_no_ip = Topology::empty();
        let wr1 = t_no_ip.add_device(DevKind::WifiRouter, (200.0, 220.0));
        let wr2 = t_no_ip.add_device(DevKind::WifiRouter, (420.0, 220.0));
        let fail_res = engine::simulate_ping(&t_no_ip, wr1, Ipv4Addr::new(192, 168, 1, 2), None);
        assert!(!fail_res.success);
        assert!(!fail_res.path.is_empty(), "path при ошибке не должен быть пустым (защита от паники)");
        let disp_fail = engine::display_path(&t_no_ip, &fail_res, Ipv4Addr::new(192, 168, 1, 2));
        assert_eq!(disp_fail, vec![wr1]);

        // 2. Два беспроводных роутера в режиме AP + client-bridge с IP на vlan1 -> пинг в обе стороны работает!
        if let Some(d) = t_no_ip.device_mut(wr1) {
            d.ensure_vlan(1).ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 55, 1), 24));
            d.wireless.enabled = true;
            d.wireless.mode = "ap".to_string();
            d.wireless.ssid = "PtP-Link".to_string();
            d.wireless.security = "wpa2".to_string();
            d.wireless.password = "pass1234".to_string();
        }
        if let Some(d) = t_no_ip.device_mut(wr2) {
            d.ensure_vlan(1).ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 55, 2), 24));
            d.wireless.enabled = true;
            d.wireless.mode = "client-bridge".to_string();
            d.wireless.ssid = "PtP-Link".to_string();
            d.wireless.security = "wpa2".to_string();
            d.wireless.password = "pass1234".to_string();
        }
        let ok1 = engine::simulate_ping(&t_no_ip, wr1, Ipv4Addr::new(192, 168, 55, 2), None);
        assert!(ok1.success, "WR1 -> WR2: {}", ok1.message);
        let ok2 = engine::simulate_ping(&t_no_ip, wr2, Ipv4Addr::new(192, 168, 55, 1), None);
        assert!(ok2.success, "WR2 -> WR1: {}", ok2.message);

        // 3. Проверка лимита ping в скриптах (prog::run) — защита от перегрузки.
        let spam_script = "ping 192.168.55.2\n".repeat(35);
        let out = crate::prog::run(&t_no_ip, wr1, &spam_script);
        assert!(
            out.iter().any(|l| l.contains("лимит ping")),
            "скрипт должен останавливаться по лимиту ping: {out:?}"
        );
    }

    #[test]
    fn mirror_vpn_media_bridge_demo_bidirectional_ipsec_gre_acl() {
        let t = demo_mirror_vpn_bridge_topology();
        let pc1 = by_name(&t, "PC Left");
        let pc2 = by_name(&t, "PC Right");

        // Прямой путь PC Left -> PC Right через GRE + IPsec + Media Bridge.
        let fwd = engine::simulate_ping(&t, pc1, Ipv4Addr::new(192, 168, 20, 10), None);
        assert!(fwd.success, "PC Left -> PC Right: {}", fwd.message);
        assert!(fwd.tunnel, "прямой трафик должен идти через GRE VPN");
        assert!(fwd.encrypted, "прямой трафик должен шифроваться IPsec ESP");
        let disp_fwd = engine::display_path(&t, &fwd, Ipv4Addr::new(192, 168, 20, 10));
        for name in [
            "PC Left",
            "Switch Left",
            "Router 1 (VPN+Wi-Fi)",
            "Media Bridge",
            "Router 2 (Mirror VPN)",
            "Switch Right",
            "PC Right",
        ] {
            let id = by_name(&t, name);
            assert!(disp_fwd.contains(&id), "display_path должен содержать {name}: {disp_fwd:?}");
        }

        // Зеркальный обратный путь PC Right -> PC Left также через GRE + IPsec + Media Bridge.
        let back = engine::simulate_ping(&t, pc2, Ipv4Addr::new(192, 168, 10, 10), None);
        assert!(back.success, "PC Right -> PC Left: {}", back.message);
        assert!(back.tunnel, "обратный трафик должен идти через GRE VPN");
        assert!(back.encrypted, "обратный трафик должен шифроваться IPsec ESP");

        // Зеркальный ACL PROTECT_LAN блокирует Telnet (TCP 23) с обеих сторон!
        let telnet_fwd = engine::simulate_transport(
            &t,
            pc1,
            Ipv4Addr::new(192, 168, 20, 10),
            None,
            "tcp",
            Some(23),
        );
        assert!(!telnet_fwd.success, "ACL PROTECT_LAN на R1 должен блокировать Telnet (TCP 23)");
        assert!(telnet_fwd.message.contains("PROTECT_LAN"), "{}", telnet_fwd.message);

        let telnet_back = engine::simulate_transport(
            &t,
            pc2,
            Ipv4Addr::new(192, 168, 10, 10),
            None,
            "tcp",
            Some(23),
        );
        assert!(!telnet_back.success, "ACL PROTECT_LAN на R2 должен блокировать Telnet (TCP 23)");
        assert!(telnet_back.message.contains("PROTECT_LAN"), "{}", telnet_back.message);

        // Проверка пошагового шифрования/расшифровки на полном round-trip пути (13 хопов):
        // PC1(0) -> SW1(1) -> R1(2, enc) -> Bridge(3, transit) -> R2(4, dec) -> SW2(5) -> PC2(6)
        // -> SW2(7) -> R2(8, enc) -> Bridge(9, transit) -> R1(10, dec) -> SW1(11) -> PC1(12)
        let mut rt_path = disp_fwd.clone();
        rt_path.extend(disp_fwd.iter().rev().skip(1).copied());
        assert_eq!(rt_path.len(), 13, "полный round-trip путь должен содержать 13 хопов");
        let expected: [(bool, bool); 13] = [
            (false, false), // 0: PC Left (открытый)
            (false, false), // 1: Switch Left (открытый)
            (false, true),  // 2: Router 1 (вход открытый -> выход ESP)
            (true, true),   // 3: Media Bridge (транзит ESP)
            (true, false),  // 4: Router 2 (вход ESP -> выход открытый)
            (false, false), // 5: Switch Right (открытый)
            (false, false), // 6: PC Right (открытый)
            (false, false), // 7: Switch Right обратно (открытый)
            (false, true),  // 8: Router 2 обратно (вход открытый -> выход ESP)
            (true, true),   // 9: Media Bridge обратно (транзит ESP)
            (true, false),  // 10: Router 1 обратно (вход ESP -> выход открытый)
            (false, false), // 11: Switch Left обратно (открытый)
            (false, false), // 12: PC Left обратно (открытый)
        ];
        for (hop, &(exp_in, exp_out)) in expected.iter().enumerate() {
            let (got_in, got_out, enc_info) = ipsec_hop_state(&t, &rt_path, hop, true);
            assert_eq!(
                (got_in, got_out),
                (exp_in, exp_out),
                "хоп {hop}: ожидалось (in={exp_in}, out={exp_out}), получено (in={got_in}, out={got_out})"
            );
            if hop == 2 || hop == 3 || hop == 4 {
                assert_eq!(enc_info.as_ref().unwrap().1.peer, Ipv4Addr::new(10, 88, 0, 2));
            }
            if hop == 8 || hop == 9 || hop == 10 {
                assert_eq!(enc_info.as_ref().unwrap().1.peer, Ipv4Addr::new(10, 88, 0, 1));
            }
        }
    }
}

/// Демо-топология: ПК — Коммутатор — Маршрутизатор (IPsec, VPN/GRE, ACL, Wi-Fi AP)
/// — Media Bridge — Зеркальный маршрутизатор (IPsec, VPN/GRE, ACL) — Коммутатор — ПК.
pub fn demo_mirror_vpn_bridge_topology() -> Topology {
    let mut t = Topology::empty();
    t.title = "Зеркальный VPN + Media Bridge (IPsec, GRE, ACL)".to_string();

    let pc1 = t.add_device(DevKind::Pc, (70.0, 290.0));
    let sw1 = t.add_device(DevKind::Mes2408, (220.0, 290.0));
    let r1 = t.add_device(DevKind::WifiRouter, (390.0, 290.0));
    let br = t.add_device(DevKind::Wep3ax, (575.0, 290.0));
    let r2 = t.add_device(DevKind::Esr100, (755.0, 290.0));
    let sw2 = t.add_device(DevKind::Mes2408, (920.0, 290.0));
    let pc2 = t.add_device(DevKind::Pc, (1070.0, 290.0));

    // Левая сторона: PC Left -> Switch Left -> Router 1 (gi1/0/1 routed LAN 192.168.10.1/24)
    let _ = t.connect(Endpoint { dev: pc1, port: 0 }, Endpoint { dev: sw1, port: 0 }, CableType::Straight);
    let _ = t.connect(Endpoint { dev: sw1, port: 1 }, Endpoint { dev: r1, port: 0 }, CableType::Straight);
    // Беспроводной мост: Router 1 (wlan0 AP, vlan1 10.88.0.1/24) <~Wi-Fi~> Media Bridge (client-bridge)
    // Правая сторона: Media Bridge -> Router 2 (gi1/0/1 transit 10.88.0.2/24), Router 2 (gi1/0/2 LAN 192.168.20.1/24) -> Switch Right -> PC Right
    let _ = t.connect(Endpoint { dev: br, port: 0 }, Endpoint { dev: r2, port: 0 }, CableType::Straight);
    let _ = t.connect(Endpoint { dev: r2, port: 1 }, Endpoint { dev: sw2, port: 0 }, CableType::Straight);
    let _ = t.connect(Endpoint { dev: sw2, port: 1 }, Endpoint { dev: pc2, port: 0 }, CableType::Straight);

    let make_protect_acl = || {
        let mut acl = Acl::new("PROTECT_LAN", AclKind::Extended);
        acl.rules.push(AclRule {
            action: AclAction::Deny,
            proto: "tcp".to_string(),
            src: None,
            dst: None,
            dst_port: Some(23),
        });
        acl.rules.push(AclRule {
            action: AclAction::Permit,
            proto: "ip".to_string(),
            src: None,
            dst: None,
            dst_port: None,
        });
        acl
    };

    if let Some(d) = t.device_mut(pc1) {
        d.name = "PC Left".to_string();
        d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 10, 10), 24));
        d.gateway = Some(Ipv4Addr::new(192, 168, 10, 1));
    }
    if let Some(d) = t.device_mut(sw1) {
        d.name = "Switch Left".to_string();
    }
    if let Some(d) = t.device_mut(r1) {
        d.name = "Router 1 (VPN+Wi-Fi)".to_string();
        d.ports[0].desc = "LAN -> Switch Left".to_string();
        d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 10, 1), 24));
        d.ports[0].acl_in = Some("PROTECT_LAN".to_string());
        d.ensure_vlan(1).ip = Some(Ipv4Net::new(Ipv4Addr::new(10, 88, 0, 1), 24));
        d.wireless.enabled = true;
        d.wireless.mode = "ap".to_string();
        d.wireless.ssid = "VPN-Bridge".to_string();
        d.wireless.security = "wpa2".to_string();
        d.wireless.password = "bridge-vpn-2026".to_string();
        if let Some(wi) = d.ports.iter().position(|p| p.media == PortMedia::Wireless) {
            d.ports[wi].crypto_map = Some("CM".to_string());
        }
        d.tunnels.push(Tunnel {
            id: 1,
            mode: TunnelMode::Gre,
            source: Some(Ipv4Addr::new(10, 88, 0, 1)),
            dest: Some(Ipv4Addr::new(10, 88, 0, 2)),
            ip: Some(Ipv4Net::new(Ipv4Addr::new(172, 16, 10, 1), 30)),
            enabled: true,
            keepalive: true,
        });
        d.ipsec.isakmp_policy = Some("10".to_string());
        d.ipsec.transform_sets.push("TS-AES256".to_string());
        d.ipsec.maps.push(CryptoMap {
            name: "CM".to_string(),
            seq: 10,
            peer: Ipv4Addr::new(10, 88, 0, 2),
            transform: "TS-AES256".to_string(),
            acl: None,
            psk: "nts-mirror-psk".to_string(),
            enabled: true,
        });
        d.acls.push(make_protect_acl());
        d.routes.push(Route::static_route(
            Ipv4Net::new(Ipv4Addr::new(192, 168, 20, 0), 24),
            None,
            Some("tunnel1".to_string()),
        ));
    }
    if let Some(d) = t.device_mut(br) {
        d.name = "Media Bridge".to_string();
        d.ports[0].desc = "Ethernet -> Router 2".to_string();
        d.wireless.enabled = true;
        d.wireless.mode = "client-bridge".to_string();
        d.wireless.ssid = "VPN-Bridge".to_string();
        d.wireless.security = "wpa2".to_string();
        d.wireless.password = "bridge-vpn-2026".to_string();
    }
    if let Some(d) = t.device_mut(r2) {
        d.name = "Router 2 (Mirror VPN)".to_string();
        d.ports[0].desc = "Transit -> Media Bridge".to_string();
        d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(10, 88, 0, 2), 24));
        d.ports[0].crypto_map = Some("CM".to_string());
        d.ports[1].desc = "LAN -> Switch Right".to_string();
        d.ports[1].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 20, 1), 24));
        d.ports[1].acl_in = Some("PROTECT_LAN".to_string());
        d.tunnels.push(Tunnel {
            id: 1,
            mode: TunnelMode::Gre,
            source: Some(Ipv4Addr::new(10, 88, 0, 2)),
            dest: Some(Ipv4Addr::new(10, 88, 0, 1)),
            ip: Some(Ipv4Net::new(Ipv4Addr::new(172, 16, 10, 2), 30)),
            enabled: true,
            keepalive: true,
        });
        d.ipsec.isakmp_policy = Some("10".to_string());
        d.ipsec.transform_sets.push("TS-AES256".to_string());
        d.ipsec.maps.push(CryptoMap {
            name: "CM".to_string(),
            seq: 10,
            peer: Ipv4Addr::new(10, 88, 0, 1),
            transform: "TS-AES256".to_string(),
            acl: None,
            psk: "nts-mirror-psk".to_string(),
            enabled: true,
        });
        d.acls.push(make_protect_acl());
        d.routes.push(Route::static_route(
            Ipv4Net::new(Ipv4Addr::new(192, 168, 10, 0), 24),
            None,
            Some("tunnel1".to_string()),
        ));
    }
    if let Some(d) = t.device_mut(sw2) {
        d.name = "Switch Right".to_string();
    }
    if let Some(d) = t.device_mut(pc2) {
        d.name = "PC Right".to_string();
        d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 20, 10), 24));
        d.gateway = Some(Ipv4Addr::new(192, 168, 20, 1));
    }
    t
}

pub fn demo_snmp_topology() -> Topology {
    let mut t = Topology::empty();
    t.title = "SNMP-демо: MIB Browser и SNMP Manager (Traps)".to_string();

    let nms = t.add_device(DevKind::Server, (130.0, 170.0));
    let admin = t.add_device(DevKind::Pc, (130.0, 390.0));
    let sw = t.add_device(DevKind::Mes2408, (350.0, 280.0));
    let r1 = t.add_device(DevKind::Esr100, (590.0, 280.0));
    let r2 = t.add_device(DevKind::Esr100, (840.0, 280.0));
    let bpc = t.add_device(DevKind::Pc, (1070.0, 280.0));

    let _ = t.connect(Endpoint { dev: nms, port: 0 }, Endpoint { dev: sw, port: 0 }, CableType::Straight);
    let _ = t.connect(Endpoint { dev: admin, port: 0 }, Endpoint { dev: sw, port: 1 }, CableType::Straight);
    let _ = t.connect(Endpoint { dev: sw, port: 2 }, Endpoint { dev: r1, port: 0 }, CableType::Straight);
    let _ = t.connect(Endpoint { dev: r1, port: 1 }, Endpoint { dev: r2, port: 0 }, CableType::Crossover);
    let _ = t.connect(Endpoint { dev: r2, port: 1 }, Endpoint { dev: bpc, port: 0 }, CableType::Straight);

    if let Some(d) = t.device_mut(nms) {
        d.name = "NMS Server".to_string();
        d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 10, 100), 24));
        d.gateway = Some(Ipv4Addr::new(192, 168, 10, 1));
        d.dns = Some(Ipv4Addr::new(192, 168, 10, 100));
        d.snmp_manager.enabled = true;
        d.server.dns.enabled = true;
        d.server.dns.records = vec![
            ("nms.nts.local".to_string(), Ipv4Addr::new(192, 168, 10, 100)),
            ("core-r1".to_string(), Ipv4Addr::new(192, 168, 10, 1)),
            ("sw-access".to_string(), Ipv4Addr::new(192, 168, 10, 2)),
            ("branch-r2".to_string(), Ipv4Addr::new(192, 168, 20, 1)),
        ];
    }
    if let Some(d) = t.device_mut(admin) {
        d.name = "Admin PC".to_string();
        d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 10, 10), 24));
        d.gateway = Some(Ipv4Addr::new(192, 168, 10, 1));
        d.dns = Some(Ipv4Addr::new(192, 168, 10, 100));
        d.snmp_manager.enabled = true;
    }
    if let Some(d) = t.device_mut(sw) {
        d.name = "Access Switch".to_string();
        d.ensure_vlan(1).ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 10, 2), 24));
        d.gateway = Some(Ipv4Addr::new(192, 168, 10, 1));
        d.snmp.set_community("public", "ro");
        d.snmp.set_community("private", "rw");
        d.snmp.location = "Floor 1 Wiring Closet".to_string();
        d.snmp.contact = "netops@nts.local".to_string();
        d.snmp.traps = true;
        d.snmp.add_trap_host(Ipv4Addr::new(192, 168, 10, 100), Some("2c"), Some("public"));
        d.snmp.add_trap_host(Ipv4Addr::new(192, 168, 10, 10), Some("2c"), Some("public"));
    }
    if let Some(d) = t.device_mut(r1) {
        d.name = "Core Router".to_string();
        d.ports[0].desc = "LAN Mgmt & Users".to_string();
        d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 10, 1), 24));
        d.ports[0].ospf_area = Some(0);
        d.ports[1].desc = "WAN to Branch".to_string();
        d.ports[1].ip = Some(Ipv4Net::new(Ipv4Addr::new(10, 0, 0, 1), 30));
        d.ports[1].ospf_area = Some(0);
        d.ospf.enabled = true;
        d.ospf.process = 1;
        d.ospf.router_id = Some(Ipv4Addr::new(1, 1, 1, 1));
        d.ospf.networks.push((Ipv4Net::new(Ipv4Addr::new(192, 168, 10, 0), 24), 0));
        d.ospf.networks.push((Ipv4Net::new(Ipv4Addr::new(10, 0, 0, 0), 30), 0));
        d.snmp.set_community("public", "ro");
        d.snmp.set_community("private", "rw");
        d.snmp.location = "DC Rack A1".to_string();
        d.snmp.contact = "noc@nts.local".to_string();
        d.snmp.traps = true;
        d.snmp.add_trap_host(Ipv4Addr::new(192, 168, 10, 100), Some("2c"), Some("public"));
        d.snmp.add_trap_host(Ipv4Addr::new(192, 168, 10, 10), Some("2c"), Some("public"));
    }
    if let Some(d) = t.device_mut(r2) {
        d.name = "Branch Router".to_string();
        d.ports[0].desc = "WAN to Core".to_string();
        d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(10, 0, 0, 2), 30));
        d.ports[0].ospf_area = Some(0);
        d.ports[1].desc = "Branch LAN".to_string();
        d.ports[1].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 20, 1), 24));
        d.ports[1].ospf_area = Some(0);
        d.ospf.enabled = true;
        d.ospf.process = 1;
        d.ospf.router_id = Some(Ipv4Addr::new(2, 2, 2, 2));
        d.ospf.networks.push((Ipv4Net::new(Ipv4Addr::new(10, 0, 0, 0), 30), 0));
        d.ospf.networks.push((Ipv4Net::new(Ipv4Addr::new(192, 168, 20, 0), 24), 0));
        d.snmp.set_community("public", "ro");
        d.snmp.set_community("private", "rw");
        d.snmp.location = "Branch Office".to_string();
        d.snmp.contact = "branch-admin@nts.local".to_string();
        d.snmp.traps = true;
        d.snmp.add_trap_host(Ipv4Addr::new(192, 168, 10, 100), Some("2c"), Some("public"));
        d.snmp.add_trap_host(Ipv4Addr::new(192, 168, 10, 10), Some("2c"), Some("public"));
    }
    if let Some(d) = t.device_mut(bpc) {
        d.name = "Branch PC".to_string();
        d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 20, 10), 24));
        d.gateway = Some(Ipv4Addr::new(192, 168, 20, 1));
        d.dns = Some(Ipv4Addr::new(192, 168, 10, 100));
    }
    t
}
