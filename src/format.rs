//! Формат проекта `.ept`: построчный, с экранированием разделителя.
//! Человекочитаемый и устойчивый к спецсимволам в именах/описаниях.

use crate::model::*;
use std::net::Ipv4Addr;

const MAGIC: &str = "NTS|1";

fn enc(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('|', "\\p")
        .replace('\n', "\\n")
        .replace('\r', "")
}

fn dec(s: &str) -> String {    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('p') => out.push('|'),
                Some('n') => out.push('\n'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn enc2(s: &str) -> String {
    enc(&s.replace('%', "%25").replace(';', "%3B").replace('=', "%3D"))
}

fn dec2(s: &str) -> String {
    dec(s)
        .replace("%3B", ";")
        .replace("%3D", "=")
        .replace("%25", "%")
}

fn pairs(list: &[(String, String)]) -> String {
    if list.is_empty() {
        return "-".to_string();
    }
    list.iter()
        .map(|(a, b)| format!("{}={}", enc2(a), enc2(b)))
        .collect::<Vec<_>>()
        .join(";")
}

fn parse_pairs(s: &str) -> Vec<(String, String)> {
    if s == "-" || s.is_empty() {
        return Vec::new();
    }
    s.split(';')
        .filter_map(|item| {
            let (a, b) = item.split_once('=')?;
            Some((dec2(a), dec2(b)))
        })
        .collect()
}

fn opt(v: Option<String>) -> String {    v.map(|s| enc(&s)).unwrap_or_else(|| "-".to_string())
}

fn unopt(s: &str) -> Option<String> {
    if s == "-" || s.is_empty() {
        None
    } else {
        Some(dec(s))
    }
}

fn media_key(m: PortMedia) -> &'static str {
    match m {
        PortMedia::Copper => "copper",
        PortMedia::Fiber => "fiber",
        PortMedia::Wireless => "wireless",
    }
}

fn media_from(s: &str) -> PortMedia {
    match s {
        "fiber" => PortMedia::Fiber,
        "wireless" => PortMedia::Wireless,
        _ => PortMedia::Copper,
    }
}

fn mode_key(m: &PortMode) -> String {
    match m {
        PortMode::Routed => "routed".to_string(),
        PortMode::Access(v) => format!("access:{v}"),
        PortMode::Trunk { native, allowed } => {
            if allowed.is_empty() {
                format!("trunk:{native}:all")
            } else {
                format!("trunk:{native}:{}", vlan_list_str(allowed))
            }
        }
    }
}

fn mode_from(s: &str) -> PortMode {
    let parts: Vec<&str> = s.split(':').collect();
    match parts.first().copied() {
        Some("access") => PortMode::Access(parts.get(1).and_then(|x| x.parse().ok()).unwrap_or(1)),
        Some("trunk") => PortMode::Trunk {
            native: parts.get(1).and_then(|x| x.parse().ok()).unwrap_or(1),
            allowed: match parts.get(2) {
                Some(&"all") | None => Vec::new(),
                Some(list) => parse_vlan_list(list),
            },
        },
        _ => PortMode::Routed,
    }
}

fn proto_key(p: RouteProto) -> &'static str {
    match p {
        RouteProto::Connected => "connected",
        RouteProto::Static => "static",
        RouteProto::Ospf => "ospf",
        RouteProto::Rip => "rip",
    }
}

fn proto_from(s: &str) -> RouteProto {
    match s {
        "connected" => RouteProto::Connected,
        "ospf" => RouteProto::Ospf,
        "rip" => RouteProto::Rip,
        _ => RouteProto::Static,
    }
}

pub fn save(topo: &Topology) -> String {
    let mut out = String::new();
    out.push_str(MAGIC);
    out.push('\n');
    out.push_str(&format!(
        "T|{}|{}|{}\n",
        enc(&topo.title),
        topo.next_id,
        topo.next_link_id
    ));
    for d in topo.devices.values() {
        out.push_str(&format!(
            "D|{}|{}|{}|{:.1}|{:.1}|{}|{}\n",
            d.id,
            d.kind.key(),
            enc(&d.name),
            d.pos.0,
            d.pos.1,
            opt(d.gateway.map(|g| g.to_string())),
            opt(d.dns.map(|g| g.to_string()))
        ));
        for (i, p) in d.ports.iter().enumerate() {
            out.push_str(&format!(
                "P|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}\n",
                d.id,
                i,
                enc(&p.name),
                p.mac,
                media_key(p.media),
                if p.enabled { 1 } else { 0 },
                enc(&p.desc),
                mode_key(&p.mode),
                opt(p.ip.map(|n| n.to_string())),
                opt(p.acl_in.clone()),
                opt(p.acl_out.clone()),
                opt(p.ospf_area.map(|a| a.to_string())),
                opt(p.crypto_map.clone()),
                p.ip.map(|n| n.prefix).unwrap_or(255)
            ));
        }
        for v in d.vlans.values() {
            out.push_str(&format!(
                "V|{}|{}|{}|{}|{}\n",
                d.id,
                v.id,
                enc(&v.name),
                opt(v.ip.map(|n| n.to_string())),
                if v.enabled { 1 } else { 0 }
            ));
        }
        for r in &d.routes {
            out.push_str(&format!(
                "RT|{}|{}|{}|{}|{}|{}\n",
                d.id,
                r.dest.to_string(),
                opt(r.via.map(|v| v.to_string())),
                opt(r.iface.clone()),
                r.metric,
                proto_key(r.proto)
            ));
        }
        for a in &d.acls {
            out.push_str(&format!(
                "ACL|{}|{}|{}\n",
                d.id,
                enc(&a.name),
                if a.kind == AclKind::Standard {
                    "standard"
                } else {
                    "extended"
                }
            ));
            for rule in &a.rules {
                out.push_str(&format!(
                    "AR|{}|{}|{}|{}|{}|{}|{}\n",
                    d.id,
                    enc(&a.name),
                    rule.action.as_str(),
                    rule.proto,
                    opt(rule.src.map(|n| n.to_string())),
                    opt(rule.dst.map(|n| n.to_string())),
                    opt(rule.dst_port.map(|p| p.to_string()))
                ));
            }
        }
        for t in &d.tunnels {
            out.push_str(&format!(
                "TU|{}|{}|{}|{}|{}|{}|{}\n",
                d.id,
                t.id,
                match t.mode {
                    TunnelMode::Gre => "gre",
                    TunnelMode::Ipip => "ipip",
                },
                opt(t.source.map(|s| s.to_string())),
                opt(t.dest.map(|s| s.to_string())),
                opt(t.ip.map(|n| n.to_string())),
                if t.enabled { 1 } else { 0 }
            ));
        }
        out.push_str(&format!(
            "I|{}|{}|{}\n",
            d.id,
            opt(d.ipsec.isakmp_policy.clone()),
            if d.ipsec.transform_sets.is_empty() {
                "-".to_string()
            } else {
                enc(&d.ipsec.transform_sets.join(";"))
            }
        ));
        for m in &d.ipsec.maps {
            out.push_str(&format!(
                "CM|{}|{}|{}|{}|{}|{}|{}|{}\n",
                d.id,
                enc(&m.name),
                m.seq,
                m.peer,
                enc(&m.transform),
                opt(m.acl.clone()),
                enc(&m.psk),
                if m.enabled { 1 } else { 0 }
            ));
        }
        out.push_str(&format!(
            "SNMP|{}|{}|{}|{}|{}|{}|{}|{}|{}\n",
            d.id,
            if d.snmp.enabled { 1 } else { 0 },
            enc(&d.snmp.community),
            d.snmp.access,
            enc(&d.snmp.location),
            enc(&d.snmp.contact),
            if d.snmp.traps { 1 } else { 0 },
            opt(d.snmp.host.map(|h| h.to_string())),
            d.snmp.version
        ));
        for (comm, acc) in &d.snmp.communities {
            if !(comm == &d.snmp.community && acc == &d.snmp.access) {
                out.push_str(&format!("SNMP_COMM|{}|{}|{}\n", d.id, enc(comm), acc));
            }
        }
        for (hip, ver, comm) in &d.snmp.trap_hosts {
            out.push_str(&format!(
                "SNMP_HOST|{}|{}|{}|{}\n",
                d.id,
                hip,
                enc(ver),
                enc(comm)
            ));
        }
        let default_mgr_en = d.kind.category() == Category::EndDevices;
        if d.snmp_manager.enabled != default_mgr_en
            || d.snmp_manager.port != 162
            || !d.snmp_manager.community_filter.is_empty()
        {
            out.push_str(&format!(
                "SNMP_MGR|{}|{}|{}|{}\n",
                d.id,
                if d.snmp_manager.enabled { 1 } else { 0 },
                d.snmp_manager.port,
                enc(&d.snmp_manager.community_filter)
            ));
        }
        out.push_str(&format!(
            "OSPF|{}|{}|{}|{}|{}\n",
            d.id,
            if d.ospf.enabled { 1 } else { 0 },
            d.ospf.process,
            opt(d.ospf.router_id.map(|r| r.to_string())),
            if d.ospf.networks.is_empty() {
                "-".to_string()
            } else {
                d.ospf
                    .networks
                    .iter()
                    .map(|(n, a)| format!("{n},{a}"))
                    .collect::<Vec<_>>()
                    .join(";")
            }
        ));
        out.push_str(&format!(
            "RIP|{}|{}|{}|{}|{}\n",
            d.id,
            if d.rip.enabled { 1 } else { 0 },
            d.rip.version,
            if d.rip.auto_summary { 1 } else { 0 },
            if d.rip.networks.is_empty() {
                "-".to_string()
            } else {
                d.rip
                    .networks
                    .iter()
                    .map(|n| n.network_str())
                    .collect::<Vec<_>>()
                    .join(";")
            }
        ));
        out.push_str(&format!(
            "STP|{}|{}|{}|{}\n",
            d.id,
            if d.stp.enabled { 1 } else { 0 },
            d.stp.priority,
            enc(&d.stp.mode)
        ));
        out.push_str(&format!(
            "VOIP|{}|{}|{}|{}|{}|{}\n",
            d.id,
            enc(&d.voip.protocol),
            enc(&d.voip.number),
            opt(d.voip.registrar.map(|r| r.to_string())),
            enc(&d.voip.codec),
            if d.voip.registered { 1 } else { 0 }
        ));
        if d.kind.is_pbx() || !d.pbx.extensions.is_empty() || d.pbx.domain != "nts.local" {
            out.push_str(&format!(
                "PBX|{}|{}|{}\n",
                d.id,
                enc(&d.pbx.domain),
                if d.pbx.extensions.is_empty() {
                    "-".to_string()
                } else {
                    d.pbx
                        .extensions
                        .iter()
                        .map(|(n, ip)| format!("{n},{ip}"))
                        .collect::<Vec<_>>()
                        .join(";")
                }
            ));
        }
        if d.kind.is_server() || d.kind.is_iot_gateway() {
            out.push_str(&format!(
                "SRV|{}|{}|{}|{}|{}|{}|{}|{}|{}\n",
                d.id,
                if d.server.dhcp.enabled { 1 } else { 0 },
                d.server.dhcp.network.network(),
                d.server.dhcp.network.prefix,
                d.server.dhcp.start,
                d.server.dhcp.size,
                opt(d.server.dhcp.gateway.map(|x| x.to_string())),
                opt(d.server.dhcp.dns.map(|x| x.to_string())),
                pairs(
                    &d.server
                        .dhcp
                        .leases
                        .iter()
                        .map(|(m, ip)| (m.clone(), ip.to_string()))
                        .collect::<Vec<_>>()
                )
            ));
            out.push_str(&format!(
                "DNS|{}|{}|{}\n",
                d.id,
                if d.server.dns.enabled { 1 } else { 0 },
                pairs(
                    &d.server
                        .dns
                        .records
                        .iter()
                        .map(|(n, ip)| (n.clone(), ip.to_string()))
                        .collect::<Vec<_>>()
                )
            ));
            for p in &d.server.http.pages {
                out.push_str(&format!(
                    "WEB|{}|{}|{}|{}|{}|{}\n",
                    d.id,
                    if d.server.http.enabled { 1 } else { 0 },
                    if d.server.http.https { 1 } else { 0 },
                    enc2(&p.path),
                    enc2(&p.title),
                    enc(&p.body)
                ));
            }
            out.push_str(&format!(
                "TFTP|{}|{}|{}\n",
                d.id,
                if d.server.tftp.enabled { 1 } else { 0 },
                pairs(&d.server.tftp.files)
            ));
            out.push_str(&format!(
                "MAILCFG|{}|{}|{}|{}\n",
                d.id,
                if d.server.email.enabled { 1 } else { 0 },
                enc(&d.server.email.domain),
                d.server.email.users.iter().map(|u| enc2(u)).collect::<Vec<_>>().join(";")
            ));
            for m in &d.server.email.messages {
                out.push_str(&format!(
                    "MAILMSG|{}|{}|{}|{}|{}|{}\n",
                    d.id,
                    m.id,
                    enc2(&m.from),
                    enc2(&m.to),
                    enc2(&m.subject),
                    enc(&m.body)
                ));
            }
            out.push_str(&format!(
                "FTPCFG|{}|{}|{}|{}\n",
                d.id,
                if d.server.ftp.enabled { 1 } else { 0 },
                enc(&d.server.ftp.username),
                enc(&d.server.ftp.password)
            ));
            for (n, b) in &d.server.ftp.files {
                out.push_str(&format!(
                    "FTPFILE|{}|{}|{}\n",
                    d.id,
                    enc2(n),
                    enc(b)
                ));
            }
            out.push_str(&format!(
                "NTP|{}|{}\n",
                d.id,
                if d.server.ntp.enabled { 1 } else { 0 }
            ));
            out.push_str(&format!(
                "AAA|{}|{}|{}\n",
                d.id,
                if d.server.aaa.enabled { 1 } else { 0 },
                pairs(&d.server.aaa.users)
            ));
            out.push_str(&format!(
                "IOTS|{}|{}|{}|{}\n",
                d.id,
                if d.server.iot.enabled { 1 } else { 0 },
                if d.server.iot.remote_api { 1 } else { 0 },
                d.server.iot.crypto_mode.key()
            ));
        }
        if d.nat.enabled || !d.nat.inside.is_empty() || !d.nat.outside.is_empty() {
            out.push_str(&format!(
                "NAT|{}|{}|{}|{}\n",
                d.id,
                if d.nat.enabled { 1 } else { 0 },
                enc2(&d.nat.inside),
                enc2(&d.nat.outside)
            ));
        }
        if d.has_wireless() {
            out.push_str(&format!(
                "WIFI|{}|{}|{}|{}|{}|{}|{}|{}\n",
                d.id,
                if d.wireless.enabled { 1 } else { 0 },
                enc2(&d.wireless.ssid),
                enc2(&d.wireless.security),
                enc2(&d.wireless.password),
                d.wireless.channel,
                if d.wireless.hidden { 1 } else { 0 },
                enc2(&d.wireless.mode)
            ));
        }
        if !d.powered_on {
            out.push_str(&format!("PWR|{}|0\n", d.id));
        }
        for (si, slot) in d.module_slots.iter().enumerate() {
            if let Some(m) = slot.module {
                let pnames = if slot.port_names.is_empty() {
                    "-".to_string()
                } else {
                    slot.port_names.iter().map(|s| enc2(s)).collect::<Vec<_>>().join(";")
                };
                out.push_str(&format!("MOD|{}|{}|{}|{}\n", d.id, si, m.key(), pnames));
            }
        }
        if d.kind.is_iot() || d.kind.is_iot_gateway() {
            if d.iot.server.is_some()
                || d.iot.registered
                || !d.iot.thing.is_empty()
                || d.iot.crypto_mode != IotCryptoMode::None
            {
                out.push_str(&format!(
                    "IOT|{}|{}|{}|{}|{}|{}|{}\n",
                    d.id,
                    opt(d.iot.server.map(|x| x.to_string())),
                    if d.iot.registered { 1 } else { 0 },
                    if d.iot.remote_control { 1 } else { 0 },
                    enc(&d.iot.state),
                    enc(&d.iot.thing),
                    d.iot.crypto_mode.key()
                ));
            }
        }
        let sec = &d.security;
        if d.kind.is_security()
            || sec.dhcp_snooping
            || sec.dai_enabled
            || sec.port_security
            || sec.urpf_enabled
            || sec.ips_enabled
            || sec.ips_inline_block
            || sec.gost_class != "КС1"
            || sec.security_zone != "Trust"
        {
            out.push_str(&format!(
                "SEC|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}\n",
                d.id,
                if sec.dhcp_snooping { 1 } else { 0 },
                if sec.dai_enabled { 1 } else { 0 },
                if sec.port_security { 1 } else { 0 },
                if sec.urpf_enabled { 1 } else { 0 },
                if sec.ips_enabled { 1 } else { 0 },
                if sec.ips_inline_block { 1 } else { 0 },
                enc(&sec.gost_class),
                enc(&sec.gost_cipher),
                enc(&sec.security_zone),
            ));
        }
        for ev in &d.iot.access_log {
            out.push_str(&format!(
                "IOTLOG|{}|0|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}\n",
                d.id,
                ev.tick,
                opt(ev.actor_dev.map(|x| x.to_string())),
                enc(&ev.actor_name),
                opt(ev.actor_ip.map(|x| x.to_string())),
                enc(&ev.actor_mac),
                enc(&ev.action),
                enc(&ev.protocol),
                enc(&ev.crypto_used),
                if ev.allowed { 1 } else { 0 },
                enc(&ev.reason),
            ));
        }
        for ev in &d.server.iot.access_log {
            out.push_str(&format!(
                "IOTLOG|{}|1|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}\n",
                d.id,
                ev.tick,
                opt(ev.actor_dev.map(|x| x.to_string())),
                enc(&ev.actor_name),
                opt(ev.actor_ip.map(|x| x.to_string())),
                enc(&ev.actor_mac),
                enc(&ev.action),
                enc(&ev.protocol),
                enc(&ev.crypto_used),
                if ev.allowed { 1 } else { 0 },
                enc(&ev.reason),
            ));
        }
        if !d.program.is_empty() {
            out.push_str(&format!("PROG|{}|{}\n", d.id, enc(&d.program)));
        }
        if let Some(saved) = &d.saved_config {
            out.push_str(&format!("SAVED|{}|{}\n", d.id, enc(saved)));
        }
    }
    for ev in &topo.siem_events {
        out.push_str(&format!(
            "SIEM|{}|{}|{}|{}|{}|{}|{}|{}|{}\n",
            ev.id,
            ev.tick,
            enc(&ev.severity),
            enc(&ev.source_dev),
            enc(&ev.target_dev),
            enc(&ev.category),
            if ev.blocked { 1 } else { 0 },
            enc(&ev.blocker),
            enc(&ev.details),
        ));
    }
    for fl in &topo.flow_log {
        out.push_str(&format!(
            "FLOW|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}\n",
            fl.id,
            enc(&fl.src_name),
            enc(&fl.src_ip),
            enc(&fl.dst_name),
            enc(&fl.dst_ip),
            enc(&fl.proto),
            opt(fl.port.map(|p| p.to_string())),
            enc(&fl.action),
            fl.hops,
            fl.bytes,
        ));
    }
    for l in &topo.links {
        out.push_str(&format!(
            "L|{}|{}|{}|{}|{}|{}\n",
            l.id,
            l.a.dev,
            l.a.port,
            l.b.dev,
            l.b.port,
            l.cable.key()
        ));
    }
    out
}

pub fn load(text: &str) -> Result<Topology, String> {
    let mut lines = text.lines();
    match lines.next() {
        Some(l) if l.trim() == MAGIC => {}
        Some(l)
            if l.trim().len() == 9
                && l.trim().starts_with('E')
                && l.trim().ends_with("|1") => {}
        _ => return Err("Это не файл проекта Net Topology Simulator (NTS)".to_string()),
    }
    let mut topo = Topology::empty();
    let mut acl_rules: Vec<(DevId, String, AclRule)> = Vec::new();
    let mut seen_devices = false;

    for (lineno, raw) in lines.enumerate() {
        let line = raw.trim_end_matches('\r');
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let f: Vec<&str> = line.split('|').collect();
        let n = lineno + 2;
        let err = |msg: &str| format!("Строка {n}: {msg}");
        match f[0] {
            "T" => {
                if f.len() >= 4 {
                    topo.title = dec(f[1]);
                    topo.next_id = f[2].parse().unwrap_or(1);
                    topo.next_link_id = f[3].parse().unwrap_or(1);
                }
            }
            "D" => {
                if f.len() < 7 {
                    return Err(err("повреждена запись устройства"));
                }
                let id: DevId = f[1].parse().map_err(|_| err("неверный id"))?;
                let kind = DevKind::from_key(f[2]).ok_or_else(|| err("неизвестная модель"))?;
                let name = dec(f[3]);
                let x: f32 = f[4].parse().unwrap_or(0.0);
                let y: f32 = f[5].parse().unwrap_or(0.0);
                let gw = unopt(f[6]).and_then(|s| parse_ip(&s));
                let dns = unopt(f[7]).and_then(|s| parse_ip(&s));
                let mut dev = Device::new(kind, id, name, (x, y));
                dev.gateway = gw;
                dev.dns = dns;
                topo.devices.insert(id, dev);
                topo.next_id = topo.next_id.max(id + 1);
                seen_devices = true;
            }
            "P" => {
                if f.len() < 10 {
                    return Err(err("повреждена запись порта"));
                }
                let dev_id: DevId = f[1].parse().map_err(|_| err("неверный id устройства"))?;
                let Some(dev) = topo.devices.get_mut(&dev_id) else {
                    continue;
                };
                let idx: usize = f[2].parse().unwrap_or(0);
                while dev.ports.len() <= idx {
                    let nm = format!("port{}", dev.ports.len());
                    dev.ports.push(Port {
                        name: nm,
                        mac: make_mac(dev_id, dev.ports.len()),
                        media: PortMedia::Copper,
                        enabled: true,
                        desc: String::new(),
                        mode: PortMode::Routed,
                        ip: None,
                        acl_in: None,
                        acl_out: None,
                        ospf_area: None,
                        crypto_map: None,
                    });
                }
                let p = &mut dev.ports[idx];
                p.name = dec(f[3]);
                p.mac = f[4].to_string();
                p.media = media_from(f[5]);
                p.enabled = f[6] == "1";
                p.desc = dec(f[7]);
                p.mode = mode_from(f[8]);
                p.ip = unopt(f[9]).and_then(|s| Ipv4Net::parse(&s));
                if p.ip.is_none() {
                    if let Some(ip) = unopt(f[9]) {
                        if let Some(addr) = parse_ip(&ip) {
                            let prefix: u8 = f.get(14).and_then(|x| x.parse().ok()).unwrap_or(24);
                            p.ip = Some(Ipv4Net::new(addr, prefix));
                        }
                    }
                }
                p.acl_in = unopt(f[10]);
                p.acl_out = unopt(f[11]);
                p.ospf_area = unopt(f[12]).and_then(|s| s.parse().ok());
                p.crypto_map = unopt(f.get(13).copied().unwrap_or("-"));
            }
            "V" => {
                let dev_id: DevId = f[1].parse().unwrap_or(0);
                let vlan_id: u16 = f[2].parse().unwrap_or(1);
                let name = dec(f[3]);
                let ip = unopt(f[4]).and_then(|s| Ipv4Net::parse(&s));
                let enabled = f[5] == "1";
                if let Some(dev) = topo.devices.get_mut(&dev_id) {
                    let v = dev.ensure_vlan(vlan_id);
                    v.name = name;
                    v.ip = ip;
                    v.enabled = enabled;
                }
            }
            "RT" => {
                let dev_id: DevId = f[1].parse().unwrap_or(0);
                let dest = Ipv4Net::parse(f[2]).ok_or_else(|| err("неверная сеть маршрута"))?;
                let via = unopt(f[3]).and_then(|s| parse_ip(&s));
                let iface = unopt(f[4]);
                let metric: u32 = f[5].parse().unwrap_or(1);
                let proto = proto_from(f[6]);
                if let Some(dev) = topo.devices.get_mut(&dev_id) {
                    dev.routes.push(Route {
                        dest,
                        via,
                        iface,
                        metric,
                        proto,
                        admin: match proto {
                            RouteProto::Ospf => 110,
                            RouteProto::Rip => 120,
                            _ => 1,
                        },
                    });
                }
            }
            "ACL" => {
                let dev_id: DevId = f[1].parse().unwrap_or(0);
                let name = dec(f[2]);
                let kind = if f[3] == "standard" {
                    AclKind::Standard
                } else {
                    AclKind::Extended
                };
                if let Some(dev) = topo.devices.get_mut(&dev_id) {
                    if dev.acl(&name).is_none() {
                        dev.acls.push(Acl::new(name, kind));
                    }
                }
            }
            "AR" => {
                let dev_id: DevId = f[1].parse().unwrap_or(0);
                let acl = dec(f[2]);
                let action = if f[3] == "permit" {
                    AclAction::Permit
                } else {
                    AclAction::Deny
                };
                let rule = AclRule {
                    action,
                    proto: f[4].to_string(),
                    src: unopt(f[5]).and_then(|s| Ipv4Net::parse(&s)),
                    dst: unopt(f[6]).and_then(|s| Ipv4Net::parse(&s)),
                    dst_port: unopt(f[7]).and_then(|s| s.parse().ok()),
                };
                acl_rules.push((dev_id, acl, rule));
            }
            "TU" => {
                let dev_id: DevId = f[1].parse().unwrap_or(0);
                let id: u16 = f[2].parse().unwrap_or(1);
                let mode = if f[3] == "ipip" {
                    TunnelMode::Ipip
                } else {
                    TunnelMode::Gre
                };
                let source = unopt(f[4]).and_then(|s| parse_ip(&s));
                let dest = unopt(f[5]).and_then(|s| parse_ip(&s));
                let ip = unopt(f[6]).and_then(|s| Ipv4Net::parse(&s));
                let enabled = f[7] == "1";
                if let Some(dev) = topo.devices.get_mut(&dev_id) {
                    if dev.tunnel(id).is_none() {
                        dev.tunnels.push(Tunnel::new(id));
                    }
                    if let Some(t) = dev.tunnel_mut(id) {
                        t.mode = mode;
                        t.source = source;
                        t.dest = dest;
                        t.ip = ip;
                        t.enabled = enabled;
                    }
                }
            }
            "I" => {
                let dev_id: DevId = f[1].parse().unwrap_or(0);
                let policy = unopt(f[2]);
                let sets = unopt(f[3])
                    .map(|s| s.split(';').map(|x| x.to_string()).collect::<Vec<_>>())
                    .unwrap_or_default();
                if let Some(dev) = topo.devices.get_mut(&dev_id) {
                    dev.ipsec.isakmp_policy = policy;
                    dev.ipsec.transform_sets = sets;
                }
            }
            "CM" => {
                if f.len() < 9 {
                    return Err(err("повреждена запись crypto map"));
                }
                let dev_id: DevId = f[1].parse().unwrap_or(0);
                let name = dec(f[2]);
                let seq: u16 = f[3].parse().unwrap_or(10);
                let peer = parse_ip(f[4]).unwrap_or(Ipv4Addr::UNSPECIFIED);
                let transform = dec(f[5]);
                let acl = unopt(f[6]);
                let psk = dec(f[7]);
                let enabled = f[8] == "1";
                if let Some(dev) = topo.devices.get_mut(&dev_id) {
                    dev.ipsec.maps.push(CryptoMap {
                        name,
                        seq,
                        peer,
                        transform,
                        acl,
                        psk,
                        enabled,
                    });
                }
            }
            "SNMP" => {
                let dev_id: DevId = f[1].parse().unwrap_or(0);
                if let Some(dev) = topo.devices.get_mut(&dev_id) {
                    dev.snmp.enabled = f[2] == "1";
                    dev.snmp.community = dec(f[3]);
                    dev.snmp.access = f[4].to_string();
                    dev.snmp.location = dec(f[5]);
                    dev.snmp.contact = dec(f[6]);
                    dev.snmp.traps = f[7] == "1";
                    dev.snmp.host = unopt(f[8]).and_then(|s| parse_ip(&s));
                    dev.snmp.version = f[9].to_string();
                }
            }
            "SNMP_COMM" => {
                if f.len() >= 4 {
                    let dev_id: DevId = f[1].parse().unwrap_or(0);
                    if let Some(dev) = topo.devices.get_mut(&dev_id) {
                        let c = dec(f[2]);
                        let a = f[3].to_string();
                        if !dev.snmp.communities.iter().any(|(x, _)| x == &c) {
                            dev.snmp.communities.push((c, a));
                        }
                    }
                }
            }
            "SNMP_HOST" => {
                if f.len() >= 5 {
                    let dev_id: DevId = f[1].parse().unwrap_or(0);
                    if let (Some(dev), Some(ip)) = (topo.devices.get_mut(&dev_id), parse_ip(f[2])) {
                        let ver = dec(f[3]);
                        let comm = dec(f[4]);
                        if !dev.snmp.trap_hosts.iter().any(|(x, _, _)| *x == ip) {
                            dev.snmp.trap_hosts.push((ip, ver, comm));
                        }
                    }
                }
            }
            "SNMP_MGR" => {
                if f.len() >= 5 {
                    let dev_id: DevId = f[1].parse().unwrap_or(0);
                    if let Some(dev) = topo.devices.get_mut(&dev_id) {
                        dev.snmp_manager.enabled = f[2] == "1";
                        dev.snmp_manager.port = f[3].parse().unwrap_or(162);
                        dev.snmp_manager.community_filter = dec(f[4]);
                    }
                }
            }
            "RIP" => {
                let dev_id: DevId = f[1].parse().unwrap_or(0);
                if let Some(dev) = topo.devices.get_mut(&dev_id) {
                    dev.rip.enabled = f[2] == "1";
                    dev.rip.version = f[3].parse().unwrap_or(2);
                    dev.rip.auto_summary = f[4] == "1";
                    if let Some(list) = unopt(f[5]) {
                        for item in list.split(';') {
                            if let Some(net) = Ipv4Net::parse(item) {
                                dev.rip.networks.push(net);
                            }
                        }
                    }
                }
            }
            "NAT" => {
                let dev_id: DevId = f[1].parse().unwrap_or(0);
                if let Some(dev) = topo.devices.get_mut(&dev_id) {
                    dev.nat.enabled = f[2] == "1";
                    dev.nat.inside = dec2(f[3]);
                    dev.nat.outside = dec2(f[4]);
                }
            }
            "WIFI" => {
                let dev_id: DevId = f[1].parse().unwrap_or(0);
                if let Some(dev) = topo.devices.get_mut(&dev_id) {
                    dev.wireless.enabled = f[2] == "1";
                    dev.wireless.ssid = dec2(f[3]);
                    dev.wireless.security = dec2(f[4]);
                    dev.wireless.password = dec2(f[5]);
                    dev.wireless.channel = f[6].parse().unwrap_or(6);
                    dev.wireless.hidden = f.get(7).map(|v| *v == "1").unwrap_or(false);
                    dev.wireless.mode = f.get(8).map(|s| dec2(s)).filter(|s| !s.is_empty()).unwrap_or_else(|| "ap".to_string());
                }
            }
            "SRV" => {
                let dev_id: DevId = f[1].parse().unwrap_or(0);
                if let Some(dev) = topo.devices.get_mut(&dev_id) {
                    dev.server.dhcp.enabled = f[2] == "1";
                    if let (Ok(a), Ok(p)) = (f[3].parse::<Ipv4Addr>(), f[4].parse::<u8>()) {
                        dev.server.dhcp.network = Ipv4Net::new(a, p);
                    }
                    if let Ok(s) = f[5].parse::<Ipv4Addr>() {
                        dev.server.dhcp.start = s;
                    }
                    if let Ok(sz) = f[6].parse::<u16>() {
                        dev.server.dhcp.size = sz;
                    }
                    dev.server.dhcp.gateway = unopt(f[7]).and_then(|s| s.parse().ok());
                    dev.server.dhcp.dns = unopt(f[8]).and_then(|s| s.parse().ok());
                    dev.server.dhcp.leases = parse_pairs(f[9])
                        .into_iter()
                        .filter_map(|(m, ip)| Some((m, ip.parse::<Ipv4Addr>().ok()?)))
                        .collect();
                }
            }
            "DNS" => {
                let dev_id: DevId = f[1].parse().unwrap_or(0);
                if let Some(dev) = topo.devices.get_mut(&dev_id) {
                    dev.server.dns.enabled = f[2] == "1";
                    dev.server.dns.records = parse_pairs(f[3])
                        .into_iter()
                        .filter_map(|(n, ip)| Some((n, ip.parse::<Ipv4Addr>().ok()?)))
                        .collect();
                }
            }
            "WEB" => {
                let dev_id: DevId = f[1].parse().unwrap_or(0);
                if let Some(dev) = topo.devices.get_mut(&dev_id) {
                    dev.server.http.enabled = f[2] == "1";
                    dev.server.http.https = f[3] == "1";
                    let page = WebPage {
                        path: dec2(f[4]),
                        title: dec2(f[5]),
                        body: dec(f[6]),
                    };
                    if let Some(existing) =
                        dev.server.http.pages.iter_mut().find(|p| p.path == page.path)
                    {
                        *existing = page;
                    } else {
                        dev.server.http.pages.push(page);
                    }
                }
            }
            "TFTP" => {
                let dev_id: DevId = f[1].parse().unwrap_or(0);
                if let Some(dev) = topo.devices.get_mut(&dev_id) {
                    dev.server.tftp.enabled = f[2] == "1";
                    dev.server.tftp.files = parse_pairs(f[3]);
                }
            }
            "MAILCFG" => {
                let dev_id: DevId = f[1].parse().unwrap_or(0);
                if let Some(dev) = topo.devices.get_mut(&dev_id) {
                    dev.server.email.enabled = f[2] == "1";
                    dev.server.email.domain = dec(f[3]);
                    dev.server.email.users = if f[4] == "-" || f[4].is_empty() {
                        Vec::new()
                    } else {
                        f[4].split(';').map(dec2).collect()
                    };
                }
            }
            "MAILMSG" => {
                let dev_id: DevId = f[1].parse().unwrap_or(0);
                if let Some(dev) = topo.devices.get_mut(&dev_id) {
                    dev.server.email.messages.push(Mail {
                        id: f[2].parse().unwrap_or(1),
                        from: dec2(f[3]),
                        to: dec2(f[4]),
                        subject: dec2(f[5]),
                        body: dec(f[6]),
                    });
                }
            }
            "FTPCFG" => {
                let dev_id: DevId = f[1].parse().unwrap_or(0);
                if let Some(dev) = topo.devices.get_mut(&dev_id) {
                    dev.server.ftp.enabled = f[2] == "1";
                    dev.server.ftp.username = dec(f[3]);
                    dev.server.ftp.password = dec(f[4]);
                }
            }
            "FTPFILE" => {
                let dev_id: DevId = f[1].parse().unwrap_or(0);
                if let Some(dev) = topo.devices.get_mut(&dev_id) {
                    dev.server.ftp.files.push((dec2(f[2]), dec(f[3])));
                }
            }
            "NTP" => {
                let dev_id: DevId = f[1].parse().unwrap_or(0);
                if let Some(dev) = topo.devices.get_mut(&dev_id) {
                    dev.server.ntp.enabled = f[2] == "1";
                }
            }
            "AAA" => {
                let dev_id: DevId = f[1].parse().unwrap_or(0);
                if let Some(dev) = topo.devices.get_mut(&dev_id) {
                    dev.server.aaa.enabled = f[2] == "1";
                    dev.server.aaa.users = parse_pairs(f[3]);
                }
            }
            "IOTS" => {
                let dev_id: DevId = f[1].parse().unwrap_or(0);
                if let Some(dev) = topo.devices.get_mut(&dev_id) {
                    dev.server.iot.enabled = f[2] == "1";
                    dev.server.iot.remote_api = f[3] == "1";
                    if let Some(cm) = f.get(4) {
                        dev.server.iot.crypto_mode = IotCryptoMode::from_key(cm);
                    }
                }
            }
            "IOT" => {
                let dev_id: DevId = f[1].parse().unwrap_or(0);
                if let Some(dev) = topo.devices.get_mut(&dev_id) {
                    dev.iot.server = unopt(f[2]).and_then(|s| s.parse::<DevId>().ok());
                    dev.iot.registered = f[3] == "1";
                    dev.iot.remote_control = f[4] == "1";
                    dev.iot.state = dec(f[5]);
                    dev.iot.thing = dec(f[6]);
                    if let Some(cm) = f.get(7) {
                        dev.iot.crypto_mode = IotCryptoMode::from_key(cm);
                    }
                }
            }
            "PWR" => {
                let dev_id: DevId = f[1].parse().unwrap_or(0);
                if let Some(dev) = topo.devices.get_mut(&dev_id) {
                    dev.powered_on = f.get(2).map(|v| *v != "0").unwrap_or(true);
                }
            }
            "MOD" => {
                let dev_id: DevId = f[1].parse().unwrap_or(0);
                let slot_idx: usize = f.get(2).and_then(|s| s.parse().ok()).unwrap_or(0);
                let m = f.get(3).and_then(|k| HardwareModule::from_key(k));
                if let (Some(dev), Some(module)) = (topo.devices.get_mut(&dev_id), m) {
                    if let Some(slot) = dev.module_slots.get_mut(slot_idx) {
                        slot.module = Some(module);
                        let pnames = f.get(4).copied().unwrap_or("-");
                        if pnames != "-" && !pnames.is_empty() {
                            slot.port_names = pnames.split(';').map(dec2).collect();
                        }
                    }
                }
            }
            "SEC" => {
                let dev_id: DevId = f[1].parse().unwrap_or(0);
                if let Some(dev) = topo.devices.get_mut(&dev_id) {
                    if f.len() >= 11 {
                        dev.security.dhcp_snooping = f[2] == "1";
                        dev.security.dai_enabled = f[3] == "1";
                        dev.security.port_security = f[4] == "1";
                        dev.security.urpf_enabled = f[5] == "1";
                        dev.security.ips_enabled = f[6] == "1";
                        dev.security.ips_inline_block = f[7] == "1";
                        dev.security.gost_class = dec(f[8]);
                        dev.security.gost_cipher = dec(f[9]);
                        dev.security.security_zone = dec(f[10]);
                    }
                }
            }
            "IOTLOG" => {
                if f.len() >= 13 {
                    let dev_id: DevId = f[1].parse().unwrap_or(0);
                    let is_srv = f[2] == "1";
                    let tick: u64 = f[3].parse().unwrap_or(0);
                    let ev = IotAccessEvent {
                        tick,
                        actor_dev: unopt(f[4]).and_then(|s| s.parse::<DevId>().ok()),
                        actor_name: dec(f[5]),
                        actor_ip: unopt(f[6]).and_then(|s| parse_ip(&s)),
                        actor_mac: dec(f[7]),
                        action: dec(f[8]),
                        protocol: dec(f[9]),
                        crypto_used: dec(f[10]),
                        allowed: f[11] == "1",
                        reason: dec(f[12]),
                    };
                    topo.security_tick = topo.security_tick.max(tick);
                    if let Some(dev) = topo.devices.get_mut(&dev_id) {
                        if is_srv {
                            dev.server.iot.access_log.push(ev);
                        } else {
                            dev.iot.access_log.push(ev);
                        }
                    }
                }
            }
            "SIEM" => {
                if f.len() >= 10 {
                    let tick: u64 = f[2].parse().unwrap_or(0);
                    topo.security_tick = topo.security_tick.max(tick);
                    topo.siem_events.push(SiemEvent {
                        id: f[1].parse().unwrap_or(1),
                        tick,
                        severity: dec(f[3]),
                        source_dev: dec(f[4]),
                        target_dev: dec(f[5]),
                        category: dec(f[6]),
                        blocked: f[7] == "1",
                        blocker: dec(f[8]),
                        details: dec(f[9]),
                    });
                }
            }
            "FLOW" => {
                if f.len() >= 11 {
                    topo.flow_log.push(FlowRecord {
                        id: f[1].parse().unwrap_or(1),
                        src_name: dec(f[2]),
                        src_ip: dec(f[3]),
                        dst_name: dec(f[4]),
                        dst_ip: dec(f[5]),
                        proto: dec(f[6]),
                        port: unopt(f[7]).and_then(|s| s.parse::<u16>().ok()),
                        action: dec(f[8]),
                        hops: f[9].parse().unwrap_or(0),
                        bytes: f[10].parse().unwrap_or(0),
                    });
                }
            }
            "OSPF" => {
                let dev_id: DevId = f[1].parse().unwrap_or(0);
                if let Some(dev) = topo.devices.get_mut(&dev_id) {
                    dev.ospf.enabled = f[2] == "1";
                    dev.ospf.process = f[3].parse().unwrap_or(1);
                    dev.ospf.router_id = unopt(f[4]).and_then(|s| parse_ip(&s));
                    if let Some(list) = unopt(f[5]) {
                        for item in list.split(';') {
                            if let Some((net, area)) = item.split_once(',') {
                                if let Some(net) = Ipv4Net::parse(net) {
                                    dev.ospf.networks.push((net, area.parse().unwrap_or(0)));
                                }
                            }
                        }
                    }
                }
            }
            "STP" => {
                let dev_id: DevId = f[1].parse().unwrap_or(0);
                if let Some(dev) = topo.devices.get_mut(&dev_id) {
                    dev.stp.enabled = f[2] == "1";
                    dev.stp.priority = f[3].parse().unwrap_or(32768);
                    dev.stp.mode = dec(f[4]);
                }
            }
            "SAVED" => {
                let dev_id: DevId = f[1].parse().unwrap_or(0);
                if let Some(dev) = topo.devices.get_mut(&dev_id) {
                    dev.saved_config = Some(dec(f[2]));
                }
            }
            "VOIP" => {
                let dev_id: DevId = f[1].parse().unwrap_or(0);
                if let Some(dev) = topo.devices.get_mut(&dev_id) {
                    dev.voip.protocol = dec(f[2]);
                    dev.voip.number = dec(f[3]);
                    dev.voip.registrar = unopt(f[4]).and_then(|s| parse_ip(&s));
                    dev.voip.codec = dec(f[5]);
                    dev.voip.registered = f[6] == "1";
                }
            }
            "PBX" => {
                let dev_id: DevId = f[1].parse().unwrap_or(0);
                if let Some(dev) = topo.devices.get_mut(&dev_id) {
                    dev.pbx.domain = dec(f[2]);
                    if let Some(list) = unopt(f[3]) {
                        for item in list.split(';') {
                            if let Some((num, ip)) = item.split_once(',') {
                                if let Ok(ip) = ip.parse::<Ipv4Addr>() {
                                    dev.pbx.extensions.push((num.to_string(), ip));
                                }
                            }
                        }
                    }
                }
            }
            "PROG" => {
                let dev_id: DevId = f[1].parse().unwrap_or(0);
                if let Some(dev) = topo.devices.get_mut(&dev_id) {
                    dev.program = dec(f[2]);
                }
            }
            "L" => {
                if f.len() < 7 {
                    return Err(err("повреждена запись связи"));
                }
                let id: LinkId = f[1].parse().unwrap_or(0);
                let a_dev: DevId = f[2].parse().unwrap_or(0);
                let a_port: usize = f[3].parse().unwrap_or(0);
                let b_dev: DevId = f[4].parse().unwrap_or(0);
                let b_port: usize = f[5].parse().unwrap_or(0);
                if topo.devices.contains_key(&a_dev) && topo.devices.contains_key(&b_dev) {
                    topo.links.push(Link {
                        id,
                        a: Endpoint {
                            dev: a_dev,
                            port: a_port,
                        },
                        b: Endpoint {
                            dev: b_dev,
                            port: b_port,
                        },
                        cable: CableType::from_key(f[6]),
                    });
                    topo.next_link_id = topo.next_link_id.max(id + 1);
                }
            }
            other => {
                return Err(err(&format!("неизвестная запись «{other}»")));
            }
        }
    }
    if !seen_devices && topo.devices.is_empty() {
        // Пустая топология — допустимо.
    }
    // Досоздаём ACL-правила после чтения всех ACL.
    for (dev_id, acl_name, rule) in acl_rules {
        if let Some(dev) = topo.devices.get_mut(&dev_id) {
            if let Some(acl) = dev.acl_mut(&acl_name) {
                acl.rules.push(rule);
            }
        }
    }
    Ok(topo)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn services_roundtrip() {
        let mut t = Topology::empty();
        let srv = t.add_device(DevKind::Server, (0.0, 0.0));
        let cam = t.add_device(DevKind::IotCamera, (100.0, 0.0));
        if let Some(d) = t.device_mut(srv) {
            d.name = "srv".to_string();
            d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 1, 10), 24));
            d.server.dhcp.enabled = true;
            d.server.dhcp.start = Ipv4Addr::new(192, 168, 1, 100);
            d.server.dns.enabled = true;
            d.server.dns.records.push(("srv".to_string(), Ipv4Addr::new(192, 168, 1, 10)));
            d.server.http.pages[0].body = "Тестовая страница; с разделителями | и ;".to_string();
            d.server.tftp.enabled = true;
            d.server.tftp.files.push(("a.txt".to_string(), "hello".to_string()));
            d.server.email.enabled = true;
            d.server.email.messages.push(Mail {
                id: 1,
                from: "a@nts.local".to_string(),
                to: "b@nts.local".to_string(),
                subject: "Тема".to_string(),
                body: "Текст".to_string(),
            });
            d.server.iot.enabled = true;
            d.server.iot.remote_api = true;
        }
        if let Some(d) = t.device_mut(cam) {
            d.iot.server = Some(srv);
            d.iot.registered = true;
            d.iot.state = "on".to_string();
            d.iot.thing = "камера".to_string();
        }
        let text = save(&t);
        let back = load(&text).expect("load");
        let s = back.device(srv).unwrap();
        assert!(s.server.dhcp.enabled);
        assert_eq!(s.server.dhcp.start, Ipv4Addr::new(192, 168, 1, 100));
        assert!(s.server.dns.enabled);
        assert_eq!(s.server.dns.records.len(), 1);
        assert!(s.server.http.pages[0].body.contains("| и ;"));
        assert_eq!(s.server.tftp.files.len(), 1);
        assert_eq!(s.server.email.messages.len(), 1);
        assert!(s.server.iot.enabled && s.server.iot.remote_api);
        let c = back.device(cam).unwrap();
        assert_eq!(c.iot.server, Some(srv));
        assert!(c.iot.registered);
        assert_eq!(c.iot.thing, "камера");
    }

    #[test]
    fn legacy_header_still_loads() {
        let mut t = Topology::empty();
        t.title = "Legacy".to_string();
        let text = save(&t);
        let legacy = text.replacen("NTS|1", "EXXXXXX|1", 1);
        let back = load(&legacy).expect("старый заголовок должен читаться");
        assert_eq!(back.title, "Legacy");
    }

    #[test]
    fn roundtrip() {
        let mut t = Topology::empty();
        t.title = "Тест | топология".to_string();
        let r = t.add_device(DevKind::Esr100, (10.0, 20.0));
        let s = t.add_device(DevKind::Mes2408, (200.0, 20.0));
        t.connect(
            Endpoint { dev: r, port: 0 },
            Endpoint { dev: s, port: 0 },
            CableType::Straight,
        )
        .unwrap();
        {
            let d = t.device_mut(r).unwrap();
            d.name = "R-Edge".to_string();
            d.ports[0].ip = Some(Ipv4Net::parse("10.1.1.1/30").unwrap());
            d.ports[1].mode = PortMode::Access(10);
            d.ports[1].acl_in = Some("BLOCK".to_string());
            d.routes.push(Route::static_route(
                Ipv4Net::parse("0.0.0.0/0").unwrap(),
                Some(Ipv4Addr::new(10, 1, 1, 2)),
                None,
            ));
            let mut acl = Acl::new("BLOCK", AclKind::Extended);
            acl.rules.push(AclRule {
                action: AclAction::Deny,
                proto: "icmp".to_string(),
                src: None,
                dst: None,
                dst_port: None,
            });
            d.acls.push(acl);
            d.snmp.enabled = true;
            d.ospf.enabled = true;
            d.ospf.networks.push((Ipv4Net::parse("10.1.1.0/30").unwrap(), 0));
            d.tunnels.push(Tunnel::new(1));
            d.voip.protocol = "sccp".to_string();
            d.voip.number = "105".to_string();
            d.voip.registrar = Some(Ipv4Addr::new(192, 168, 20, 5));
            d.voip.codec = "g729".to_string();
            d.voip.registered = true;
            d.program = "print(\"hi\")\nping(\"1.1.1.1\")\n".to_string();
            d.pbx.domain = "test.local".to_string();
            d.pbx
                .extensions
                .push(("105".to_string(), Ipv4Addr::new(192, 168, 20, 15)));
        }
        let text = save(&t);
        let t2 = load(&text).expect("load");
        assert_eq!(t2.title, t.title);
        assert_eq!(t2.devices.len(), 2);
        assert_eq!(t2.links.len(), 1);
        let d2 = t2.device(r).unwrap();
        assert_eq!(d2.name, "R-Edge");
        assert_eq!(d2.ports[0].ip, Some(Ipv4Net::parse("10.1.1.1/30").unwrap()));
        assert_eq!(d2.ports[1].acl_in.as_deref(), Some("BLOCK"));
        assert_eq!(d2.acls[0].rules.len(), 1);
        assert!(d2.snmp.enabled);
        assert!(d2.ospf.enabled);
        assert_eq!(d2.tunnels.len(), 1);
        assert_eq!(d2.voip.number, "105");
        assert_eq!(d2.voip.protocol, "sccp");
        assert_eq!(d2.voip.codec, "g729");
        assert_eq!(d2.pbx.domain, "test.local");
        assert_eq!(d2.pbx.extensions.len(), 1);
        assert!(d2.program.contains("ping"));
    }

    #[test]
    fn rejects_foreign_file() {
        assert!(load("hello").is_err());
    }
}
