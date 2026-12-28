//! Сетевой движок: L2-домены (VLAN), маршрутизация, ACL, туннели,
//! IPsec и симуляция ping/traceroute.

use crate::model::*;
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::net::Ipv4Addr;

// ---------------------------------------------------------------------------
// L2-домены (широковещательные сегменты с учётом VLAN)
// ---------------------------------------------------------------------------

type Ep = (DevId, usize);

struct Dsu {
    parent: Vec<usize>,
}

impl Dsu {
    fn new(n: usize) -> Self {
        Self {
            parent: (0..n).collect(),
        }
    }
    fn find(&mut self, x: usize) -> usize {
        if self.parent[x] != x {
            let r = self.find(self.parent[x]);
            self.parent[x] = r;
        }
        self.parent[x]
    }
    fn union(&mut self, a: usize, b: usize) {
        let ra = self.find(a);
        let rb = self.find(b);
        if ra != rb {
            self.parent[rb] = ra;
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum WireTag {
    Untagged(u16),
    Tagged(u16),
}

/// VLAN, которые порт несёт на канальном уровне.
fn port_vlans(mode: &PortMode, global: &[u16]) -> Vec<u16> {
    match mode {
        PortMode::Routed => vec![0],
        PortMode::Access(v) => vec![*v],
        PortMode::Trunk { native, allowed } => {
            let mut v = vec![*native];
            if allowed.is_empty() {
                for g in global {
                    if !v.contains(g) {
                        v.push(*g);
                    }
                }
            } else {
                for a in allowed {
                    if !v.contains(a) {
                        v.push(*a);
                    }
                }
            }
            v
        }
    }
}

fn wire_tags(mode: &PortMode, global: &[u16]) -> Vec<WireTag> {
    match mode {
        PortMode::Routed => vec![WireTag::Untagged(0)],
        PortMode::Access(v) => vec![WireTag::Untagged(*v)],
        PortMode::Trunk { native, allowed } => {
            let mut v = vec![WireTag::Untagged(*native)];
            if allowed.is_empty() {
                for g in global {
                    if g != native {
                        v.push(WireTag::Tagged(*g));
                    }
                }
            } else {
                for a in allowed {
                    if a != native {
                        v.push(WireTag::Tagged(*a));
                    }
                }
            }
            v
        }
    }
}

/// Какие VLAN соединяет конкретная связь (с учётом тегов/нативных VLAN).
fn link_vlans(ma: &PortMode, mb: &PortMode, global: &[u16]) -> Vec<u16> {
    let ta = wire_tags(ma, global);
    let tb = wire_tags(mb, global);
    let mut out: Vec<u16> = Vec::new();
    for a in &ta {
        for b in &tb {
            let v = match (a, b) {
                (WireTag::Untagged(x), WireTag::Untagged(y)) => {
                    if *x == 0 && *y == 0 {
                        Some(0)
                    } else if *x == 0 {
                        Some(*y)
                    } else if *y == 0 {
                        Some(*x)
                    } else if x == y {
                        Some(*x)
                    } else {
                        None
                    }
                }
                (WireTag::Tagged(x), WireTag::Tagged(y)) => {
                    if x == y {
                        Some(*x)
                    } else {
                        None
                    }
                }
                _ => None,
            };
            if let Some(v) = v {
                if !out.contains(&v) {
                    out.push(v);
                }
            }
        }
    }
    out
}

fn port_carries_vlan(mode: &PortMode, v: u16) -> bool {
    match mode {
        PortMode::Access(x) => *x == v,
        PortMode::Trunk { native, allowed } => {
            *native == v || allowed.contains(&v) || allowed.is_empty()
        }
        PortMode::Routed => v == 0,
    }
}

/// Ключ узла: порт всегда в разрезе VLAN; routed-порт живёт в VLAN 0.
fn node_key(topo: &Topology, dev: DevId, idx: usize, v: u16) -> Option<(DevId, usize, u16)> {
    let d = topo.device(dev)?;
    let mode = d.eff_mode(idx);
    Some((dev, idx, if mode == PortMode::Routed { 0 } else { v }))
}

/// Карта L2-доменов: домен считается отдельно для каждого VLAN,
/// поэтому trunk не «склеивает» VLAN между собой.
#[derive(Clone, Debug, Default)]
pub struct L2Map {
    root: BTreeMap<(DevId, usize, u16), usize>,
    link_comps: BTreeMap<LinkId, Vec<usize>>,
    port_domains: BTreeMap<(DevId, usize), Vec<usize>>,
}

/// Стоимость порта STP (IEEE 802.1D): Fiber=4, Copper=19, Wireless=100.
pub fn stp_port_cost(media: PortMedia) -> u32 {
    match media {
        PortMedia::Fiber => 4,
        PortMedia::Copper => 19,
        PortMedia::Wireless => 100,
    }
}

/// Вычисляет избыточные межкоммутаторные связи, заблокированные протоколом STP:
/// учитывает совместимость VLAN (`link_vlans`) и стоимость портов (Dijkstra от Root Bridge
/// с минимальным `(priority, dev_id)`), блокируя петлевые связи вне остовного дерева.
pub fn stp_blocked_links(topo: &Topology) -> HashSet<LinkId> {
    let mut blocked: HashSet<LinkId> = HashSet::new();
    let stp_switches: Vec<DevId> = topo
        .devices
        .values()
        .filter(|d| d.kind.is_switch() && d.stp.enabled && d.powered_on)
        .map(|d| d.id)
        .collect();
    if stp_switches.len() < 2 {
        return blocked;
    }
    let mut global_vec: Vec<u16> = vec![1];
    for d in topo.devices.values() {
        for v in d.vlans.keys() {
            if !global_vec.contains(v) {
                global_vec.push(*v);
            }
        }
        for p in &d.ports {
            match &p.mode {
                PortMode::Access(v) => {
                    if !global_vec.contains(v) {
                        global_vec.push(*v);
                    }
                }
                PortMode::Trunk { native, allowed } => {
                    if !global_vec.contains(native) {
                        global_vec.push(*native);
                    }
                    for a in allowed {
                        if !global_vec.contains(a) {
                            global_vec.push(*a);
                        }
                    }
                }
                _ => {}
            }
        }
    }
    global_vec.sort_unstable();
    global_vec.dedup();

    let sw_set: HashSet<DevId> = stp_switches.iter().copied().collect();
    let mut sw_links: Vec<&Link> = topo
        .links
        .iter()
        .filter(|l| {
            if !sw_set.contains(&l.a.dev) || !sw_set.contains(&l.b.dev) {
                return false;
            }
            let (Some(da), Some(db)) = (topo.device(l.a.dev), topo.device(l.b.dev)) else {
                return false;
            };
            let (Some(pa), Some(pb)) = (da.ports.get(l.a.port), db.ports.get(l.b.port)) else {
                return false;
            };
            if !pa.enabled || !pb.enabled {
                return false;
            }
            !link_vlans(&da.eff_mode(l.a.port), &db.eff_mode(l.b.port), &global_vec).is_empty()
        })
        .collect();
    sw_links.sort_by_key(|l| l.id);

    let mut visited_global: HashSet<DevId> = HashSet::new();
    let mut sorted_sw = stp_switches;
    sorted_sw.sort_by_key(|id| {
        let prio = topo.device(*id).map(|d| d.stp.priority).unwrap_or(32768);
        (prio, *id)
    });

    for root in sorted_sw {
        if visited_global.contains(&root) {
            continue;
        }
        // Dijkstra от Root Bridge по стоимости портов: выбираем кратчайшее дерево (Spanning Tree).
        let mut dist: BTreeMap<DevId, u32> = BTreeMap::new();
        let mut parent_link: BTreeMap<DevId, LinkId> = BTreeMap::new();
        let mut comp_nodes: HashSet<DevId> = HashSet::new();
        let mut heap: std::collections::BinaryHeap<std::cmp::Reverse<(u32, u16, DevId, LinkId)>> =
            std::collections::BinaryHeap::new();

        dist.insert(root, 0);
        heap.push(std::cmp::Reverse((0, 0, root, 0)));

        while let Some(std::cmp::Reverse((cost, _, u, via_lid))) = heap.pop() {
            if !comp_nodes.insert(u) {
                continue;
            }
            visited_global.insert(u);
            if via_lid != 0 {
                parent_link.insert(u, via_lid);
            }
            for l in &sw_links {
                let (v, port_idx) = if l.a.dev == u {
                    (l.b.dev, l.a.port)
                } else if l.b.dev == u {
                    (l.a.dev, l.b.port)
                } else {
                    continue;
                };
                if comp_nodes.contains(&v) {
                    continue;
                }
                let step_cost = topo
                    .device(u)
                    .and_then(|d| d.ports.get(port_idx))
                    .map(|p| stp_port_cost(p.media))
                    .unwrap_or(19);
                let next_cost = cost.saturating_add(step_cost);
                let prio = topo.device(v).map(|d| d.stp.priority).unwrap_or(32768);
                if dist.get(&v).map(|&c| next_cost < c).unwrap_or(true) {
                    dist.insert(v, next_cost);
                    heap.push(std::cmp::Reverse((next_cost, prio, v, l.id)));
                }
            }
        }

        let tree_links: HashSet<LinkId> = parent_link.values().copied().collect();
        for l in &sw_links {
            if comp_nodes.contains(&l.a.dev)
                && comp_nodes.contains(&l.b.dev)
                && !tree_links.contains(&l.id)
            {
                blocked.insert(l.id);
            }
        }
    }

    blocked
}

impl L2Map {
    pub fn build(topo: &Topology) -> Self {
        let blocked_links = stp_blocked_links(topo);
        // Все VLAN, встречающиеся в топологии (для trunk allowed all).
        let mut global_vec: Vec<u16> = vec![1];
        for d in topo.devices.values() {
            for v in d.vlans.keys() {
                if !global_vec.contains(v) {
                    global_vec.push(*v);
                }
            }
            for p in &d.ports {
                match &p.mode {
                    PortMode::Access(v) => {
                        if !global_vec.contains(v) {
                            global_vec.push(*v);
                        }
                    }
                    PortMode::Trunk { native, allowed } => {
                        if !global_vec.contains(native) {
                            global_vec.push(*native);
                        }
                        for a in allowed {
                            if !global_vec.contains(a) {
                                global_vec.push(*a);
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        global_vec.sort_unstable();
        global_vec.dedup();

        // VLAN по каждой связи (с учётом заблокированных STP связей).
        let mut link_vs: BTreeMap<LinkId, Vec<u16>> = BTreeMap::new();
        for l in &topo.links {
            if blocked_links.contains(&l.id) {
                continue;
            }
            let (Some(da), Some(db)) = (topo.device(l.a.dev), topo.device(l.b.dev)) else {
                continue;
            };
            let (Some(pa), Some(pb)) = (da.ports.get(l.a.port), db.ports.get(l.b.port)) else {
                continue;
            };
            if !da.powered_on || !db.powered_on || !pa.enabled || !pb.enabled {
                continue;
            }
            let vs = link_vlans(&da.eff_mode(l.a.port), &db.eff_mode(l.b.port), &global_vec);
            if !vs.is_empty() {
                link_vs.insert(l.id, vs);
            }
        }

        // Узлы (порт, VLAN) + узлы, необходимые для связей.
        let mut keys: Vec<(DevId, usize, u16)> = Vec::new();
        let mut index: BTreeMap<(DevId, usize, u16), usize> = BTreeMap::new();
        for d in topo.devices.values() {
            for (i, p) in d.ports.iter().enumerate() {
                for v in port_vlans(&d.eff_mode(i), &global_vec) {
                    let k = (d.id, i, v);
                    if !index.contains_key(&k) {
                        index.insert(k, keys.len());
                        keys.push(k);
                    }
                }
            }
        }
        for l in &topo.links {
            let Some(vs) = link_vs.get(&l.id) else {
                continue;
            };
            for v in vs {
                for (dev, port) in [(l.a.dev, l.a.port), (l.b.dev, l.b.port)] {
                    if let Some(k) = node_key(topo, dev, port, *v) {
                        if !index.contains_key(&k) {
                            index.insert(k, keys.len());
                            keys.push(k);
                        }
                    }
                }
            }
        }
        if keys.is_empty() {
            return Self::default();
        }
        let mut dsu = Dsu::new(keys.len());

        // Связи: объединяем узлы только в пределах конкретного VLAN.
        for l in &topo.links {
            let Some(vs) = link_vs.get(&l.id) else {
                continue;
            };
            for v in vs {
                let ka = node_key(topo, l.a.dev, l.a.port, *v);
                let kb = node_key(topo, l.b.dev, l.b.port, *v);
                if let (Some(ka), Some(kb)) = (ka, kb) {
                    if let (Some(&ia), Some(&ib)) = (index.get(&ka), index.get(&kb)) {
                        dsu.union(ia, ib);
                    }
                }
            }
        }

        // Внутреннее мостовое соединение портов коммутатора в одном VLAN.
        for d in topo.devices.values() {
            if !d.powered_on {
                continue;
            }
            if !d.kind.is_switch()
                && d.kind != DevKind::Wep2ac
                && d.kind != DevKind::Wep3ax
                && d.kind != DevKind::Wep2acSmart
                && d.kind != DevKind::WifiRouter
                && d.kind != DevKind::IdsIps
                && !d.kind.is_iot_gateway()
            {
                continue;
            }
            let mut vlans: Vec<u16> = Vec::new();
            for (pi, _) in d.ports.iter().enumerate() {
                for v in port_vlans(&d.eff_mode(pi), &global_vec) {
                    if v != 0 && !vlans.contains(&v) {
                        vlans.push(v);
                    }
                }
            }
            for v in vlans {
                if d.vlans.get(&v).map(|vl| !vl.enabled).unwrap_or(false) {
                    continue;
                }
                let ports: Vec<usize> = d
                    .ports
                    .iter()
                    .enumerate()
                    .filter(|(i, p)| p.enabled && d.eff_mode(*i) != PortMode::Routed && port_carries_vlan(&d.eff_mode(*i), v))
                    .map(|(i, _)| i)
                    .collect();
                for w in ports.windows(2) {
                    let ka = (d.id, w[0], v);
                    let kb = (d.id, w[1], v);
                    if let (Some(&a), Some(&b)) = (index.get(&ka), index.get(&kb)) {
                        dsu.union(a, b);
                    }
                }
            }
        }

        // Беспроводные ассоциации: wlan0 клиента или Media Bridge объединяется
        // с wlan0 вышестоящей точки доступа по всем общим VLAN (включая tagged trunk VLAN).
        for client in topo.devices.values() {
            let Some(peer) = wireless_peer(topo, client.id) else {
                continue;
            };
            let Some(ap) = topo.device(peer.ap) else {
                continue;
            };
            let mc = client.eff_mode(peer.client_port);
            let ma = ap.eff_mode(peer.ap_port);
            for v in link_vlans(&mc, &ma, &global_vec) {
                let ka = node_key(topo, client.id, peer.client_port, v);
                let kb = node_key(topo, peer.ap, peer.ap_port, v);
                if let (Some(ka), Some(kb)) = (ka, kb) {
                    if let (Some(&ia), Some(&ib)) = (index.get(&ka), index.get(&kb)) {
                        dsu.union(ia, ib);
                    }
                }
            }
        }

        // Стабильные номера доменов.
        let mut root: BTreeMap<(DevId, usize, u16), usize> = BTreeMap::new();
        let mut roots: Vec<usize> = Vec::new();
        for (i, k) in keys.iter().enumerate() {
            let r = dsu.find(i);
            let id = roots.iter().position(|x| *x == r).unwrap_or_else(|| {
                roots.push(r);
                roots.len() - 1
            });
            root.insert(*k, id);
        }

        let mut port_domains: BTreeMap<(DevId, usize), Vec<usize>> = BTreeMap::new();
        for (k, id) in &root {
            let e = port_domains.entry((k.0, k.1)).or_default();
            if !e.contains(id) {
                e.push(*id);
            }
        }

        let mut link_comps: BTreeMap<LinkId, Vec<usize>> = BTreeMap::new();
        for l in &topo.links {
            let Some(vs) = link_vs.get(&l.id) else {
                continue;
            };
            let mut comps: Vec<usize> = Vec::new();
            for v in vs {
                if let Some(ka) = node_key(topo, l.a.dev, l.a.port, *v) {
                    if let Some(&id) = root.get(&ka) {
                        if !comps.contains(&id) {
                            comps.push(id);
                        }
                    }
                }
            }
            link_comps.insert(l.id, comps);
        }

        Self {
            root,
            link_comps,
            port_domains,
        }
    }

    pub fn domain(&self, dev: DevId, port: usize, vlan: u16) -> Option<usize> {
        self.root.get(&(dev, port, vlan)).copied()
    }

    pub fn port_domains(&self, dev: DevId, port: usize) -> &[usize] {
        self.port_domains
            .get(&(dev, port))
            .map(|v| v.as_slice())
            .unwrap_or(&[])
    }

    pub fn link_comps(&self, id: LinkId) -> &[usize] {
        self.link_comps.get(&id).map(|v| v.as_slice()).unwrap_or(&[])
    }
}

/// Проверяет, принадлежат ли устройства `a` и `b` к одному L2-домену
/// (с учётом VLAN-тегов, STP-блокировок и границ маршрутизаторов),
/// и при совпадении возвращает реальный L2-путь между ними.
pub fn l2_same_domain_path(topo: &Topology, a: DevId, b: DevId) -> Option<Vec<DevId>> {
    if a == b {
        return Some(vec![a]);
    }
    let l2 = L2Map::build(topo);
    let da = topo.device(a)?;
    let db = topo.device(b)?;
    for (pa_idx, pa) in da.ports.iter().enumerate() {
        if !pa.enabled {
            continue;
        }
        let Some(doms_a) = l2.port_domains.get(&(a, pa_idx)) else {
            continue;
        };
        for (pb_idx, pb) in db.ports.iter().enumerate() {
            if !pb.enabled {
                continue;
            }
            let Some(doms_b) = l2.port_domains.get(&(b, pb_idx)) else {
                continue;
            };
            if doms_a.iter().any(|d| doms_b.contains(d)) {
                if let Some(path) = l2_path(topo, &l2, a, b) {
                    if !path.is_empty() {
                        return Some(path);
                    }
                }
                return Some(vec![a, b]);
            }
        }
    }
    None
}

#[derive(Clone, Debug)]
pub struct WifiPeer {
    pub ap: DevId,
    pub ap_port: usize,
    pub client_port: usize,
    pub signal: u8,
}

pub fn wlan_port_index(dev: &Device) -> Option<usize> {
    dev.ports
        .iter()
        .position(|p| p.media == PortMedia::Wireless)
}

pub fn wireless_signal(a: (f32, f32), b: (f32, f32)) -> u8 {
    let dx = a.0 - b.0;
    let dy = a.1 - b.1;
    let dist = (dx * dx + dy * dy).sqrt();
    let s = 100.0 - dist * 100.0 / 550.0;
    s.clamp(0.0, 100.0) as u8
}

fn wireless_auth_ok(client: &Device, ap: &Device) -> bool {
    let cw = &client.wireless;
    let aw = &ap.wireless;
    if aw.mode == "client-bridge" {
        return false; // вышестоящая точка сама является бриджем
    }
    if !cw.enabled || !aw.enabled || cw.ssid.trim().is_empty() {
        return false;
    }
    if cw.ssid.trim() != aw.ssid.trim() {
        return false;
    }
    let asec = aw.security.to_lowercase();
    if asec == "open" {
        return true;
    }
    cw.security.to_lowercase() == asec && cw.password == aw.password && !aw.password.is_empty()
}

/// Точка доступа, с которой клиент сейчас ассоциирован (если аутентификация пройдена).
pub fn wireless_peer(topo: &Topology, client_id: DevId) -> Option<WifiPeer> {
    let client = topo.device(client_id)?;
    if !client.powered_on {
        return None;
    }
    if !client.kind.is_wireless_client()
        && !(client.kind.is_ap() && client.wireless.mode == "client-bridge")
    {
        return None;
    }
    let cport = wlan_port_index(client)?;
    if !client.ports.get(cport).map(|p| p.enabled).unwrap_or(false) {
        return None;
    }
    let mut best: Option<WifiPeer> = None;
    for ap in topo.devices.values() {
        if !ap.powered_on || !ap.kind.is_ap() || ap.id == client_id {
            continue;
        }
        let Some(aport) = wlan_port_index(ap) else { continue };
        if !ap.ports.get(aport).map(|p| p.enabled).unwrap_or(false) {
            continue;
        }
        if !wireless_auth_ok(client, ap) {
            continue;
        }
        let signal = wireless_signal(client.pos, ap.pos);
        if signal < 20 && !topo.sim_wireless_unlimited {
            continue;
        }
        let peer = WifiPeer {
            ap: ap.id,
            ap_port: aport,
            client_port: cport,
            signal,
        };
        if best.as_ref().map(|b| peer.signal > b.signal).unwrap_or(true) {
            best = Some(peer);
        }
    }
    best
}

/// Человекочитаемая причина, почему беспроводное подключение не установлено.
pub fn wireless_block_reason(topo: &Topology, client_id: DevId) -> Option<String> {
    let client = topo.device(client_id)?;
    if !client.kind.is_wireless_client()
        && !(client.kind.is_ap() && client.wireless.mode == "client-bridge")
    {
        return None;
    }
    let cw = &client.wireless;
    if !cw.enabled {
        return Some("Беспроводной адаптер выключен".to_string());
    }
    if cw.ssid.trim().is_empty() {
        return Some("Не задана целевая SSID".to_string());
    }
    let mut ssid_seen = false;
    let mut nearest: Option<i32> = None;
    for ap in topo.devices.values() {
        if !ap.kind.is_ap() {
            continue;
        }
        let aw = &ap.wireless;
        if aw.ssid.trim() != cw.ssid.trim() {
            continue;
        }
        ssid_seen = true;
        let sig = wireless_signal(client.pos, ap.pos) as i32;
        nearest = Some(match nearest {
            Some(n) => n.max(sig),
            None => sig,
        });
        if wireless_auth_ok(client, ap) {
            if sig >= 20 || topo.sim_wireless_unlimited {
                return None;
            }
            return Some(format!(
                "Слишком слабый сигнал ({sig}%). Придвиньте устройство ближе к точке доступа"
            ));
        }
    }
    if !ssid_seen {
        return Some(format!("Сеть «{}» не найдена", cw.ssid.trim()));
    }
    let _ = nearest;
    Some("Неверный пароль или несовпадающий режим безопасности (WPA2/WPA3)".to_string())
}

pub fn wireless_clients_of(topo: &Topology, ap_id: DevId) -> Vec<DevId> {
    topo.devices
        .values()
        .filter(|d| wireless_peer(topo, d.id).map(|p| p.ap == ap_id).unwrap_or(false))
        .map(|d| d.id)
        .collect()
}

/// Домен интерфейса: физический порт, SVI или туннель.
pub fn iface_domain(topo: &Topology, l2: &L2Map, dev: DevId, iface: &str) -> Option<usize> {
    let d = topo.device(dev)?;
    let n = normalize_ifname(iface);
    if let Some(rest) = n.strip_prefix("vlan") {
        let v: u16 = rest.parse().ok()?;
        let (idx, _) = d
            .ports
            .iter()
            .enumerate()
            .find(|(_, p)| p.enabled && p.mode != PortMode::Routed && p.carries(Some(v)))?;
        return l2.domain(dev, idx, v);
    }
    if n.starts_with("tunnel") {
        // У туннеля собственный виртуальный домен: связность проверяется
        // отдельно по паре source/destination.
        return Some(1_000_000 + dev as usize);
    }
    let idx = d.port_index(&n)?;
    let p = d.ports.get(idx)?;
    match &p.mode {
        PortMode::Routed => l2.domain(dev, idx, 0),
        PortMode::Access(v) => l2.domain(dev, idx, *v),
        PortMode::Trunk { native, .. } => l2.domain(dev, idx, *native),
    }
}

/// BFS по устройствам внутри одного L2-домена (через коммутаторы).
pub fn l2_path(topo: &Topology, l2: &L2Map, from: DevId, to: DevId) -> Option<Vec<DevId>> {
    if from == to {
        return Some(vec![from]);
    }
    let dev_from = topo.device(from)?;
    let mut start_domains: Vec<usize> = Vec::new();
    for (i, _) in dev_from.ports.iter().enumerate() {
        for d in l2.port_domains(from, i) {
            if !start_domains.contains(d) {
                start_domains.push(*d);
            }
        }
    }
    if start_domains.is_empty() {
        return None;
    }
    let mut queue: VecDeque<(DevId, usize, Vec<DevId>)> = VecDeque::new();
    let mut seen: HashSet<(DevId, usize)> = HashSet::new();
    for d in start_domains {
        queue.push_back((from, d, vec![from]));
        seen.insert((from, d));
    }
    while let Some((cur, dom, path)) = queue.pop_front() {
        if cur == to && path.len() > 1 {
            return Some(path);
        }
        for l in topo.links.iter().filter(|l| l.touches(cur)) {
            if !l2.link_comps(l.id).contains(&dom) {
                continue;
            }
            let remote = if l.a.dev == cur {
                Endpoint {
                    dev: l.b.dev,
                    port: l.b.port,
                }
            } else {
                Endpoint {
                    dev: l.a.dev,
                    port: l.a.port,
                }
            };
            if !l2.port_domains(remote.dev, remote.port).contains(&dom) {
                continue;
            }
            let key = (remote.dev, dom);
            if seen.insert(key) {
                let mut p = path.clone();
                if !p.contains(&remote.dev) {
                    p.push(remote.dev);
                }
                queue.push_back((remote.dev, dom, p));
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Маршрутизация: статика + динамические OSPF-маршруты
// ---------------------------------------------------------------------------

/// Стоимость интерфейса OSPF по типу среды (Fiber=1, Copper=10, Wireless=20).
fn ospf_port_cost(media: PortMedia) -> u32 {
    match media {
        PortMedia::Fiber => 1,
        PortMedia::Copper => 10,
        PortMedia::Wireless => 20,
    }
}

/// Находит всех L3-соседей маршрутизатора `dev` в общих L2-доменах (физические L3-порты
/// И SVI `vlan<id>`, включая через коммутаторы и мосты).
/// Возвращает `(local_iface_name, local_ospf_area, local_ip, neighbor_dev_id, neighbor_iface_name, neighbor_ospf_area, neighbor_ip, link_cost)`.
fn l2_router_neighbors(
    topo: &Topology,
    l2: &L2Map,
    dev: DevId,
) -> Vec<(String, Option<u32>, Ipv4Addr, DevId, String, Option<u32>, Ipv4Addr, u32)> {
    let Some(d) = topo.device(dev) else {
        return Vec::new();
    };
    let area_of = |x: &Device, ifname: &str, net: Ipv4Net| -> Option<u32> {
        if let Some(pi) = x.port_index(ifname) {
            if let Some(a) = x.ports[pi].ospf_area {
                return Some(a);
            }
        }
        x.ospf
            .networks
            .iter()
            .find(|(n, _)| n.contains(net.addr))
            .map(|(_, a)| *a)
    };
    let cost_of = |x: &Device, ifname: &str| -> u32 {
        x.port_index(ifname)
            .and_then(|pi| x.ports.get(pi))
            .map(|p| ospf_port_cost(p.media))
            .unwrap_or(10)
    };

    let mut out = Vec::new();
    for (ifa, net_a) in d.l3_ifaces() {
        if normalize_ifname(&ifa).starts_with("tunnel") {
            continue;
        }
        let Some(dom_a) = iface_domain(topo, l2, dev, &ifa) else { continue };
        let area_a = area_of(d, &ifa, net_a);
        let cost = cost_of(d, &ifa);
        for (&rid, r) in &topo.devices {
            if rid == dev || !(r.kind.supports_routing() || r.kind.is_switch()) {
                continue;
            }
            for (ifb, net_b) in r.l3_ifaces() {
                if normalize_ifname(&ifb).starts_with("tunnel") {
                    continue;
                }
                if !net_a.contains(net_b.addr) && !net_b.contains(net_a.addr) {
                    continue;
                }
                if iface_domain(topo, l2, rid, &ifb) == Some(dom_a) {
                    let area_b = area_of(r, &ifb, net_b);
                    out.push((
                        ifa.clone(),
                        area_a,
                        net_a.addr,
                        rid,
                        ifb,
                        area_b,
                        net_b.addr,
                        cost,
                    ));
                }
            }
        }
    }
    out
}

/// Маршруты, вычисленные протоколом OSPF (Dijkstra SPF по стоимости интерфейсов,
/// соседство работает напрямую, через L2-коммутаторы и через SVI с проверкой совпадения area).
pub fn ospf_routes(topo: &Topology, dev: DevId) -> Vec<Route> {
    let Some(d) = topo.device(dev) else {
        return Vec::new();
    };
    if !d.ospf.enabled {
        return Vec::new();
    }
    let l2 = L2Map::build(topo);
    let mut best: BTreeMap<(Ipv4Addr, u8), Route> = BTreeMap::new();
    let mut dist: BTreeMap<DevId, u32> = BTreeMap::new();
    dist.insert(dev, 0);
    let mut heap: std::collections::BinaryHeap<std::cmp::Reverse<(u32, DevId, Ipv4Addr)>> =
        std::collections::BinaryHeap::new();

    for (_, area_a, _, rid, _, area_b, nip, cost) in l2_router_neighbors(topo, &l2, dev) {
        let Some(r) = topo.device(rid) else { continue };
        if !r.ospf.enabled || area_a.is_none() || area_a != area_b {
            continue;
        }
        if dist.get(&rid).map(|&c| cost < c).unwrap_or(true) {
            dist.insert(rid, cost);
            heap.push(std::cmp::Reverse((cost, rid, nip)));
        }
    }

    while let Some(std::cmp::Reverse((metric, cur, first_hop))) = heap.pop() {
        if dist.get(&cur).copied().unwrap_or(u32::MAX) < metric {
            continue;
        }
        let Some(cd) = topo.device(cur) else { continue };
        let mut nets: Vec<Ipv4Net> = cd.connected_nets().iter().map(|(n, _)| *n).collect();
        for (n, _) in &cd.ospf.networks {
            nets.push(*n);
        }
        for net in nets {
            if d.local_route(net.addr).is_some() {
                continue;
            }
            let key = (net.network(), net.prefix);
            let iface = d.local_route(first_hop).map(|(_, i)| i);
            let route = Route {
                dest: Ipv4Net {
                    addr: net.network(),
                    prefix: net.prefix,
                },
                via: if first_hop.is_unspecified() {
                    None
                } else {
                    Some(first_hop)
                },
                iface,
                metric,
                proto: RouteProto::Ospf,
                admin: 110,
            };
            match best.get(&key) {
                Some(old) if old.metric <= metric => {}
                _ => {
                    best.insert(key, route);
                }
            }
        }
        for (_, area_a, _, nid, _, area_b, _, step_cost) in l2_router_neighbors(topo, &l2, cur) {
            let Some(nd) = topo.device(nid) else { continue };
            if !nd.ospf.enabled || area_a.is_none() || area_a != area_b {
                continue;
            }
            let next_cost = metric.saturating_add(step_cost);
            if dist.get(&nid).map(|&c| next_cost < c).unwrap_or(true) {
                dist.insert(nid, next_cost);
                heap.push(std::cmp::Reverse((next_cost, nid, first_hop)));
            }
        }
    }

    best.into_values().collect()
}

/// Маршруты RIPv2: сети, анонсируемые RIP-маршрутизаторами (через L2-коммутаторы и SVI).
pub fn rip_routes(topo: &Topology, dev: DevId) -> Vec<Route> {
    let Some(d) = topo.device(dev) else {
        return Vec::new();
    };
    if !d.rip.enabled {
        return Vec::new();
    }
    let l2 = L2Map::build(topo);
    let advertised = |r: &Device| -> Vec<Ipv4Net> {
        let mut nets: Vec<Ipv4Net> = r
            .connected_nets()
            .iter()
            .map(|(n, _)| Ipv4Net {
                addr: n.network(),
                prefix: n.prefix,
            })
            .collect();
        if !r.rip.networks.is_empty() {
            nets.retain(|n| {
                r.rip
                    .networks
                    .iter()
                    .any(|rn| rn.contains(n.addr) || rn.network() == n.network())
            });
        }
        nets
    };

    let mut best: BTreeMap<(Ipv4Addr, u8), Route> = BTreeMap::new();
    let mut seen: HashSet<DevId> = HashSet::new();
    seen.insert(dev);
    let mut queue: VecDeque<(DevId, Ipv4Addr, u32)> = VecDeque::new();

    for (ifa, _, pip, rid, ifb, _, nip, _) in l2_router_neighbors(topo, &l2, dev) {
        let Some(pb) = topo.device(rid) else { continue };
        if !pb.rip.enabled {
            continue;
        }
        let pname_a = normalize_ifname(&ifa);
        let pname_b = normalize_ifname(&ifb);
        if d.rip.passive.contains(&pname_a) || pb.rip.passive.contains(&pname_b) {
            continue;
        }
        if !d.rip.networks.is_empty() && !d.rip.networks.iter().any(|n| n.contains(pip)) {
            continue;
        }
        if !pb.rip.networks.is_empty() && !pb.rip.networks.iter().any(|n| n.contains(nip)) {
            continue;
        }
        if seen.insert(rid) {
            queue.push_back((rid, nip, 1));
        }
    }

    while let Some((cur, first_hop, metric)) = queue.pop_front() {
        if metric > 15 {
            continue;
        }
        let Some(cd) = topo.device(cur) else { continue };
        for net in advertised(cd) {
            if d.local_route(net.addr).is_some() {
                continue;
            }
            let key = (net.network(), net.prefix);
            let route = Route {
                dest: Ipv4Net {
                    addr: net.network(),
                    prefix: net.prefix,
                },
                via: Some(first_hop),
                iface: d.local_route(first_hop).map(|(_, i)| i),
                metric,
                proto: RouteProto::Rip,
                admin: 120,
            };
            match best.get(&key) {
                Some(old) if old.metric <= metric => {}
                _ => {
                    best.insert(key, route);
                }
            }
        }
        for (ifa, _, pip, nid, ifb, _, nip, _) in l2_router_neighbors(topo, &l2, cur) {
            let Some(nd) = topo.device(nid) else { continue };
            if !nd.rip.enabled {
                continue;
            }
            let pname_a = normalize_ifname(&ifa);
            let pname_b = normalize_ifname(&ifb);
            if cd.rip.passive.contains(&pname_a) || nd.rip.passive.contains(&pname_b) {
                continue;
            }
            if !cd.rip.networks.is_empty() && !cd.rip.networks.iter().any(|n| n.contains(pip)) {
                continue;
            }
            if !nd.rip.networks.is_empty() && !nd.rip.networks.iter().any(|n| n.contains(nip)) {
                continue;
            }
            if seen.insert(nid) {
                queue.push_back((nid, first_hop, metric + 1));
            }
        }
    }

    best.into_values().collect()
}

/// Полный поиск маршрута: подключённые сети, статика, OSPF, RIP.
pub fn route_lookup(topo: &Topology, dev: DevId, dst: Ipv4Addr) -> Option<Route> {
    let d = topo.device(dev)?;
    let mut candidates: Vec<Route> = Vec::new();
    if let Some(r) = d.route_lookup(dst) {
        candidates.push(r);
    }
    // ПК/сервер: шлюз по умолчанию (берём активный интерфейс с IP, включая wlan0).
    if d.kind.is_end_device() {
        if let Some(gw) = d.gateway {
            let iface = d
                .ports
                .iter()
                .find(|p| p.enabled && p.ip.is_some())
                .or_else(|| d.ports.first())
                .map(|p| p.name.clone());
            candidates.push(Route {
                dest: Ipv4Net::new(Ipv4Addr::UNSPECIFIED, 0),
                via: Some(gw),
                iface,
                metric: 10,
                proto: RouteProto::Static,
                admin: 1,
            });
        }
    }
    for r in ospf_routes(topo, dev) {
        if r.dest.contains(dst) {
            candidates.push(r);
        }
    }
    for r in rip_routes(topo, dev) {
        if r.dest.contains(dst) {
            candidates.push(r);
        }
    }
    candidates.sort_by(|a, b| {
        b.dest
            .prefix
            .cmp(&a.dest.prefix)
            .then(a.admin.cmp(&b.admin))
            .then(a.metric.cmp(&b.metric))
    });
    candidates.into_iter().next()
}

// ---------------------------------------------------------------------------
// IP-телефония: регистрация и звонки
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default)]
pub struct CallResult {
    pub success: bool,
    pub message: String,
    pub path: Vec<DevId>,
    pub protocol: String,
    pub codec: String,
    pub target: Option<DevId>,
}

fn phone_ip(d: &Device) -> Option<Ipv4Addr> {
    d.ports.iter().find_map(|p| p.ip.map(|n| n.addr))
}

fn pbx_ip(d: &Device) -> Option<Ipv4Addr> {
    d.connected_nets().first().map(|(n, _)| n.addr)
}

/// Звонок с IP-телефона на внутренний номер через АТС (SIP/SCCP).
pub fn simulate_call(topo: &Topology, src: DevId, number: &str) -> CallResult {
    let mut res = CallResult::default();
    let Some(phone) = topo.device(src) else {
        res.message = "Источник не найден".to_string();
        return res;
    };
    if !phone.kind.is_phone() {
        res.message = format!("{}: звонки доступны только с IP-телефона", phone.name);
        return res;
    }
    res.protocol = phone.voip.protocol.clone();
    res.codec = phone.voip.codec.clone();
    let Some(registrar) = phone.voip.registrar else {
        res.message = format!("{}: не задан SIP-сервер (АТС)", phone.name);
        return res;
    };
    if phone.voip.number.is_empty() {
        res.message = format!("{}: не задан внутренний номер", phone.name);
        return res;
    }
    let Some(pbx) = topo
        .devices
        .values()
        .find(|d| d.kind.is_pbx() && pbx_ip(d) == Some(registrar))
    else {
        res.message = format!("{}: АТС {registrar} не найдена", phone.name);
        return res;
    };
    if number == phone.voip.number {
        res.message = "Занято: вызов собственного номера".to_string();
        return res;
    }
    // Абонент: телефон, зарегистрированный на этой АТС, либо статическое
    // расширение в таблице АТС.
    let mut target_dev: Option<DevId> = None;
    let mut target_ip: Option<Ipv4Addr> = None;
    for d in topo.devices.values().filter(|d| d.kind.is_phone()) {
        if d.voip.number == number && d.voip.registrar == Some(registrar) {
            target_dev = Some(d.id);
            target_ip = phone_ip(d);
            break;
        }
    }
    if target_dev.is_none() {
        if let Some((_, ip)) = pbx.pbx.extensions.iter().find(|(n, _)| n == number) {
            target_ip = Some(*ip);
            target_dev = device_by_ip(topo, *ip);
        }
    }
    let Some(target_dev) = target_dev else {
        res.message = format!("Абонент {number} не зарегистрирован на АТС");
        return res;
    };
    let Some(target) = topo.device(target_dev) else {
        res.message = format!("Абонент {number} недоступен");
        return res;
    };
    if target.voip.protocol != phone.voip.protocol {
        res.message = format!(
            "Нет совместимости протоколов: {} ↔ {} (нужен транскодер)",
            phone.voip.protocol.to_uppercase(),
            target.voip.protocol.to_uppercase()
        );
        return res;
    }
    let _ = target_ip;
    let l2 = L2Map::build(topo);
    let to_pbx = l2_path(topo, &l2, src, pbx.id);
    let from_pbx = l2_path(topo, &l2, pbx.id, target_dev);
    let (Some(p1), Some(p2)) = (to_pbx, from_pbx) else {
        res.message = format!("Нет L2-связи между {} и АТС", phone.name);
        return res;
    };
    res.path = p1.clone();
    for id in p2.iter().skip(1) {
        res.path.push(*id);
    }
    res.success = true;
    res.target = Some(target_dev);
    res.message = format!(
        "Звонок {} → {number} установлен: {}, {}, RTP-поток 20 мс",
        phone.voip.number,
        phone.voip.protocol.to_uppercase(),
        phone.voip.codec.to_uppercase()
    );
    res
}

/// Таблица абонентов АТС: номер, IP, имя устройства.
pub fn phone_directory(topo: &Topology, pbx_addr: Ipv4Addr) -> Vec<(String, Ipv4Addr, String)> {
    let mut out = Vec::new();
    for d in topo.devices.values().filter(|d| d.kind.is_phone()) {
        if d.voip.registrar == Some(pbx_addr) && !d.voip.number.is_empty() {
            if let Some(ip) = phone_ip(d) {
                out.push((d.voip.number.clone(), ip, d.name.clone()));
            }
        }
    }
    if let Some(pbx) = topo
        .devices
        .values()
        .find(|d| d.kind.is_pbx() && pbx_ip(d) == Some(pbx_addr))
    {
        for (num, ip) in &pbx.pbx.extensions {
            if !out.iter().any(|(n, _, _)| n == num) {
                let name = device_by_ip(topo, *ip)
                    .and_then(|id| topo.device(id))
                    .map(|d| d.name.clone())
                    .unwrap_or_else(|| "статический".to_string());
                out.push((num.clone(), *ip, name));
            }
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

// ---------------------------------------------------------------------------
// Ping / traceroute
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct HopInfo {
    pub dev: DevId,
    pub name: String,
    pub ip: Option<Ipv4Addr>,
    pub note: String,
}

#[derive(Clone, Debug, Default)]
pub struct PingResult {
    pub success: bool,
    pub source: Option<Ipv4Addr>,
    pub target: Option<Ipv4Addr>,
    pub path: Vec<DevId>,
    pub hops: Vec<HopInfo>,
    pub message: String,
    pub rtt_ms: u32,
    pub encrypted: bool,
    pub tunnel: bool,
    pub nat: Vec<String>,
    /// Индекс в path устройства, на котором пакет отброшен (None при успехе).
    pub fail_hop: Option<usize>,
    pub fail_reason: String,
    /// Внешний IP источника после NAT-трансляции (если применялся NAT PAT).
    pub nat_outside_ip: Option<Ipv4Addr>,
    /// Идентификатор NAT-маршрутизатора, выполнившего трансляцию.
    pub nat_router: Option<DevId>,
}

impl PingResult {
    fn fail(msg: impl Into<String>) -> Self {
        Self {
            success: false,
            message: msg.into(),
            ..Default::default()
        }
    }

    fn fail_at(dev: DevId, msg: impl Into<String>) -> Self {
        Self {
            success: false,
            path: vec![dev],
            message: msg.into(),
            ..Default::default()
        }
    }
}

fn owner_of_ip(topo: &Topology, ip: Ipv4Addr) -> Option<(DevId, String)> {
    for d in topo.devices.values() {
        for (iface, net) in d.l3_ifaces() {
            if net.addr == ip {
                return Some((d.id, iface));
            }
        }
    }
    // ПК/серверы без явного L3-интерфейса в списке тоже имеют IP.
    None
}

fn find_acl_deny(
    topo: &Topology,
    dev: DevId,
    iface: &str,
    dir_in: bool,
    src: Ipv4Addr,
    dst: Ipv4Addr,
    proto: &str,
    dport: Option<u16>,
) -> Option<String> {
    let d = topo.device(dev)?;
    let idx = d.port_index(iface)?;
    let p = &d.ports[idx];
    let name = if dir_in { p.acl_in.as_ref() } else { p.acl_out.as_ref() }?;
    let acl = d.acl(name)?;
    if acl.permits(proto, src, dst, dport) {
        None
    } else {
        let port_str = dport.map(|pt| format!(":{pt}")).unwrap_or_default();
        Some(format!(
            "ACL {} отклонил {} {} -> {}{} ({})",
            acl.name, proto, src, dst, port_str, if dir_in { "in" } else { "out" }
        ))
    }
}

/// Проверка необходимости/наличия IPsec для трафика, уходящего с интерфейса.
fn ipsec_check(
    topo: &Topology,
    dev: DevId,
    iface: &str,
    src: Ipv4Addr,
    dst: Ipv4Addr,
) -> Result<bool, String> {
    let d = match topo.device(dev) {
        Some(d) => d,
        None => return Ok(false),
    };
    let idx = match d.port_index(iface) {
        Some(i) => i,
        None => {
            // Туннельный интерфейс: crypto map может стоять на физическом
            // порту — источнике туннеля (IPsec поверх GRE).
            let tid = iface
                .strip_prefix("tunnel")
                .and_then(|s| s.trim().parse::<u16>().ok());
            let src_ip = tid
                .and_then(|id| d.tunnels.iter().find(|x| x.id == id))
                .and_then(|x| x.source);
            match src_ip
                .and_then(|sip| {
                    d.ports
                        .iter()
                        .position(|p| p.ip.map(|n| n.addr) == Some(sip) && p.crypto_map.is_some())
                })
                .or_else(|| d.ports.iter().position(|p| p.crypto_map.is_some()))
            {
                Some(i) => i,
                None => return Ok(false),
            }
        }
    };
    let p = &d.ports[idx];
    let map_name = match &p.crypto_map {
        Some(m) => m.clone(),
        None => return Ok(false),
    };
    let maps: Vec<&CryptoMap> = d
        .ipsec
        .maps
        .iter()
        .filter(|m| m.name.eq_ignore_ascii_case(&map_name) && m.enabled)
        .collect();
    if maps.is_empty() {
        return Err(format!(
            "IPsec: crypto map {} не сконфигурирована на {}",
            map_name, d.name
        ));
    }
    for m in maps {
        let matches = match &m.acl {
            Some(name) => d
                .acl(name)
                .map(|a| a.permits("ip", src, dst, None))
                .unwrap_or(true),
            None => true,
        };
        if !matches {
            continue;
        }
        // Симметричная проверка парной конфигурации у пира:
        // включена crypto map, совпадают PSK и transform-set, peer указывает на нас,
        // crypto map применена к активному порту и крипто-ACL пира разрешает обратный трафик.
        let local_ips: Vec<Ipv4Addr> = d
            .l3_ifaces()
            .into_iter()
            .map(|(_, n)| n.addr)
            .chain(d.tunnels.iter().filter_map(|t| t.source))
            .collect();
        let peer_ok = owner_of_ip(topo, m.peer)
            .and_then(|(pid, _)| topo.device(pid))
            .map(|peer| {
                peer.ipsec.maps.iter().any(|pm| {
                    if !pm.enabled || pm.psk != m.psk {
                        return false;
                    }
                    if !pm.transform.eq_ignore_ascii_case(&m.transform) {
                        return false;
                    }
                    if !local_ips.is_empty() && !local_ips.contains(&pm.peer) {
                        return false;
                    }
                    let applied = peer.ports.iter().any(|pp| {
                        pp.enabled
                            && pp
                                .crypto_map
                                .as_deref()
                                .map(|n| n.eq_ignore_ascii_case(&pm.name))
                                .unwrap_or(false)
                    });
                    if !applied {
                        return false;
                    }
                    let rev_acl_ok = match &pm.acl {
                        Some(name) => peer
                            .acl(name)
                            .map(|a| a.permits("ip", dst, src, None))
                            .unwrap_or(true),
                        None => true,
                    };
                    rev_acl_ok
                })
            })
            .unwrap_or(false);
        if !peer_ok {
            return Err(format!(
                "IPsec: фаза 2 не поднята (несовпадение SA/PSK/transform/peer с {})",
                m.peer
            ));
        }
        return Ok(true);
    }
    Ok(false)
}

fn tunnel_up(
    topo: &Topology,
    dev: DevId,
    tunnel: &Tunnel,
    depth: u8,
) -> Result<(DevId, Vec<DevId>, bool), String> {
    if depth >= 2 {
        return Err(format!("tunnel{}: превышена глубина инкапсуляции", tunnel.id));
    }
    let (Some(src_ip), Some(dst_ip)) = (tunnel.source, tunnel.dest) else {
        return Err(format!("tunnel{}: не заданы source/destination", tunnel.id));
    };
    let (remote_id, _) = owner_of_ip(topo, dst_ip)
        .ok_or_else(|| format!("tunnel{}: адрес {} недостижим", tunnel.id, dst_ip))?;
    let remote = topo
        .device(remote_id)
        .ok_or_else(|| "tunnel: удалённое устройство не найдено".to_string())?;
    let back = remote
        .tunnels
        .iter()
        .find(|t| t.enabled && t.dest == Some(src_ip) && t.source == Some(dst_ip));
    if back.is_none() {
        return Err(format!(
            "tunnel{}: ответный туннель на {} не настроен",
            tunnel.id, remote.name
        ));
    }
    // Реальная маршрутизация underlay-пакета (tunnel.source -> tunnel.dest) через сеть!
    let underlay_proto = match tunnel.mode {
        TunnelMode::Gre => "gre",
        TunnelMode::Ipip => "ipip",
    };
    let underlay = simulate_transport_inner(
        topo,
        dev,
        dst_ip,
        None,
        underlay_proto,
        None,
        depth + 1,
        false,
    );
    if !underlay.success {
        return Err(format!(
            "tunnel{}: underlay {} -> {} недоступен ({})",
            tunnel.id, src_ip, dst_ip, underlay.message
        ));
    }
    Ok((remote_id, underlay.path, underlay.encrypted))
}

/// Симуляция ping. `src_iface` — предпочтительный интерфейс источника.
fn nat_inside_net(dev: &Device) -> Option<Ipv4Net> {
    if dev.nat.inside.is_empty() {
        return None;
    }
    dev.iface_ip(&dev.nat.inside)
}

fn nat_same_iface(a: &str, b: &str) -> bool {
    !a.is_empty() && normalize_ifname(a) == normalize_ifname(b)
}

/// PAT: если пакет идёт с inside на outside, возвращает (внешний IP, описание).
fn nat_translate(dev: &Device, flow_src: Ipv4Addr, dst: Ipv4Addr, egress: &str) -> Option<(Ipv4Addr, String)> {
    if !dev.nat.enabled || !nat_same_iface(egress, &dev.nat.outside) {
        return None;
    }
    let inside_net = nat_inside_net(dev)?;
    if !inside_net.contains(flow_src) {
        return None;
    }
    let outside_ip = dev.iface_ip(&dev.nat.outside)?.addr;
    let h = u32::from(flow_src) ^ u32::from(dst).rotate_left(7) ^ 0x9e37_79b9;
    let port = 40000 + (h % 20000) as u16;
    Some((
        outside_ip,
        format!(
            "NAT PAT {}:{} -> {}:{} ({} -> {})",
            flow_src, port, outside_ip, port, dev.nat.inside, dev.nat.outside
        ),
    ))
}

/// Входящий пакет снаружи без активной сессии PAT отбрасывается.
fn nat_inbound_drop(dev: &Device, flow_src: Ipv4Addr, dst: Ipv4Addr, egress: &str) -> bool {
    if !dev.nat.enabled || !nat_same_iface(egress, &dev.nat.inside) {
        return false;
    }
    match nat_inside_net(dev) {
        Some(net) => net.contains(dst) && !net.contains(flow_src),
        None => false,
    }
}

/// BFS-обход по физическим связям и беспроводным ассоциациям (L2-соседство).
fn l2_walk(topo: &Topology, from: DevId, to: DevId) -> Vec<DevId> {
    if from == to {
        return vec![from];
    }
    let mut prev: std::collections::HashMap<DevId, DevId> = std::collections::HashMap::new();
    let mut queue: std::collections::VecDeque<DevId> = std::collections::VecDeque::new();
    queue.push_back(from);
    prev.insert(from, from);
    let neighbors = |id: DevId, topo: &Topology| -> Vec<DevId> {
        let mut out: Vec<DevId> = Vec::new();
        for l in &topo.links {
            if l.a.dev == id && !out.contains(&l.b.dev) {
                out.push(l.b.dev);
            }
            if l.b.dev == id && !out.contains(&l.a.dev) {
                out.push(l.a.dev);
            }
        }
        if let Some(peer) = wireless_peer(topo, id) {
            if !out.contains(&peer.ap) {
                out.push(peer.ap);
            }
        }
        for d in topo.devices.values() {
            if wireless_peer(topo, d.id).map(|p| p.ap) == Some(id) && !out.contains(&d.id) {
                out.push(d.id);
            }
        }
        out
    };
    while let Some(cur) = queue.pop_front() {
        for nb in neighbors(cur, topo) {
            if !prev.contains_key(&nb) {
                prev.insert(nb, cur);
                if nb == to {
                    let mut path = vec![to];
                    let mut x = to;
                    while x != from {
                        x = prev[&x];
                        path.push(x);
                    }
                    path.reverse();
                    return path;
                }
                queue.push_back(nb);
            }
        }
    }
    vec![from]
}

/// Путь пакета для анимации и Event List: L3-путь PingResult разворачивается
/// в последовательность всех промежуточных L2-устройств (коммутаторы, AP, мост),
/// как это показывает Packet Tracer в режиме симуляции. Для ping внутри одной
/// подсети L3-путь состоит только из отправителя — без этого конверту негде идти.
pub fn display_path(topo: &Topology, res: &PingResult, dst_ip: Ipv4Addr) -> Vec<DevId> {
    let mut seq = res.path.clone();
    if seq.is_empty() {
        return seq;
    }
    if res.success {
        if let Some((oid, _)) = owner_of_ip(topo, dst_ip) {
            if seq.last() != Some(&oid) {
                seq.push(oid);
            }
        }
    }
    let mut out: Vec<DevId> = Vec::new();
    for w in seq.windows(2) {
        let walk = l2_walk(topo, w[0], w[1]);
        if out.is_empty() {
            out.extend(walk);
        } else {
            out.extend(walk.into_iter().skip(1));
        }
    }
    if out.is_empty() {
        out = seq;
    }
    out
}

pub fn simulate_ping(
    topo: &Topology,
    src: DevId,
    dst: Ipv4Addr,
    source_iface: Option<&str>,
) -> PingResult {
    simulate_transport_bidirectional(topo, src, dst, source_iface, "icmp", None)
}

/// Двусторонняя проверка сетевой связности (прямой запрос + обратный ответ,
/// с двухэтапной проверкой де-NAT: `dst -> nat_outside` и `nat_router -> src_ip`).
pub fn simulate_transport_bidirectional(
    topo: &Topology,
    src: DevId,
    dst: Ipv4Addr,
    source_iface: Option<&str>,
    proto: &str,
    dport: Option<u16>,
) -> PingResult {
    let mut fwd = simulate_transport(topo, src, dst, source_iface, proto, dport);
    if !fwd.success {
        return fwd;
    }
    let Some(src_ip) = fwd.source else {
        return fwd;
    };
    if src_ip == dst {
        return fwd;
    }
    let Some((dst_dev, _)) = owner_of_ip(topo, dst) else {
        return fwd;
    };
    if dst_dev == src {
        return fwd;
    }
    let reply_proto = if proto == "icmp" { "icmp-reply" } else { proto };
    if let (Some(nat_dev), Some(nat_out)) = (fwd.nat_router, fwd.nat_outside_ip) {
        // Этап 1: ответ от получателя до внешнего интерфейса NAT-роутера.
        let rev1 = simulate_transport_inner(topo, dst_dev, nat_out, None, reply_proto, None, 0, true);
        if !rev1.success {
            fwd.success = false;
            fwd.message = format!("Обратный маршрут до NAT ({nat_out}) недоступен: {}", rev1.message);
            fwd.fail_reason = fwd.message.clone();
            fwd.fail_hop = Some(fwd.path.len().saturating_sub(1));
            return fwd;
        }
        // Этап 2: де-NAT доставка от NAT-роутера до внутреннего узла src_ip (с проверкой LAN-маршрута и ACL).
        let rev2 = simulate_transport_inner(topo, nat_dev, src_ip, None, reply_proto, None, 0, true);
        if !rev2.success {
            fwd.success = false;
            fwd.message = format!("Обратный маршрут после де-NAT до {src_ip} недоступен: {}", rev2.message);
            fwd.fail_reason = fwd.message.clone();
            fwd.fail_hop = Some(fwd.path.len().saturating_sub(1));
            return fwd;
        }
        fwd.rtt_ms = fwd.rtt_ms.saturating_add(rev1.rtt_ms).saturating_add(rev2.rtt_ms);
        return fwd;
    }
    let rev = simulate_transport_inner(topo, dst_dev, src_ip, None, reply_proto, None, 0, true);
    if !rev.success {
        fwd.success = false;
        fwd.message = format!("Обратный маршрут (ответ) недоступен: {}", rev.message);
        fwd.fail_reason = fwd.message.clone();
        fwd.fail_hop = Some(fwd.path.len().saturating_sub(1));
        return fwd;
    }
    fwd.rtt_ms = fwd.rtt_ms.saturating_add(rev.rtt_ms);
    fwd
}

pub fn simulate_transport(
    topo: &Topology,
    src: DevId,
    dst: Ipv4Addr,
    source_iface: Option<&str>,
    proto: &str,
    dport: Option<u16>,
) -> PingResult {
    let mut r = simulate_transport_inner(topo, src, dst, source_iface, proto, dport, 0, false);
    if !r.success {
        r.fail_reason = r.message.clone();
        r.fail_hop = Some(r.path.len().saturating_sub(1));
    }
    r
}

fn simulate_transport_inner(
    topo: &Topology,
    src_dev: DevId,
    dst_ip: Ipv4Addr,
    src_iface: Option<&str>,
    proto: &str,
    dport: Option<u16>,
    depth: u8,
    is_reply: bool,
) -> PingResult {
    let l2 = L2Map::build(topo);
    let Some(src) = topo.device(src_dev) else {
        return PingResult::fail("Источник не найден");
    };
    if !src.powered_on {
        return PingResult::fail_at(src_dev, format!("{}: устройство выключено (PWR OFF)", src.name));
    }

    // Выбор исходящего интерфейса и адреса источника.
    let (sip, _siface) = match src_iface.and_then(|i| src.iface_ip(i).map(|n| (i.to_string(), n))) {
        Some((i, n)) => (n.addr, i),
        None => {
            if src.kind.is_end_device() {
                match src
                    .ports
                    .iter()
                    .find_map(|p| if p.enabled { p.ip.map(|n| (p.name.clone(), n)) } else { None })
                    .or_else(|| src.l3_ifaces().into_iter().next())
                {
                    Some((i, n)) => (n.addr, i),
                    None => return PingResult::fail_at(src_dev, format!("{}: IP-адрес не задан", src.name)),
                }
            } else {
                // Выбираем интерфейс, чья сеть содержит адрес назначения, иначе первый с IP.
                let mut pick: Option<(String, Ipv4Net)> = None;
                for (iface, net) in src.l3_ifaces() {
                    if net.contains(dst_ip) {
                        pick = Some((iface, net));
                        break;
                    }
                }
                if pick.is_none() {
                    pick = src.l3_ifaces().into_iter().next();
                }
                match pick {
                    Some((i, n)) => (n.addr, i),
                    None => return PingResult::fail_at(src_dev, format!("{}: нет IP на интерфейсах", src.name)),
                }
            }
        }
    };

    let mut result = PingResult {
        success: false,
        source: Some(sip),
        target: Some(dst_ip),
        path: vec![src_dev],
        hops: Vec::new(),
        message: String::new(),
        rtt_ms: 1,
        encrypted: false,
        tunnel: false,
        nat: Vec::new(),
        fail_hop: None,
        fail_reason: String::new(),
        nat_outside_ip: None,
        nat_router: None,
    };

    let mut flow_src = sip;

    if src.kind.is_end_device() && src.gateway.is_none() {
        let local = src.local_route(dst_ip).is_some();
        if !local {
            result.message = format!("{}: шлюз по умолчанию не задан", src.name);
            return result;
        }
    }

    // Пакет локально на устройстве?
    if src.iface_ip("lo").map(|n| n.addr) == Some(dst_ip) || dst_ip == sip {
        result.success = true;
        result.message = format!(
            "Ответ от {}: число байт=32 время<1 мс TTL=128",
            dst_ip
        );
        result.hops.push(HopInfo {
            dev: src_dev,
            name: src.name.clone(),
            ip: Some(sip),
            note: "источник".to_string(),
        });
        return result;
    }

    let mut current = src_dev;
    let mut visited = HashSet::new();
    let mut guard = 0;

    loop {
        guard += 1;
        if guard > 32 {
            result.message = "Превышено число переходов (TTL exceeded)".to_string();
            return result;
        }
        if !visited.insert(current) {
            result.message = format!(
                "Маршрутная петля на {}",
                topo.device(current).map(|d| d.name.as_str()).unwrap_or("?")
            );
            return result;
        }
        let dev = match topo.device(current) {
            Some(d) => d,
            None => {
                result.message = "Устройство не найдено".to_string();
                return result;
            }
        };
        if let Some((_, iface)) = dev
            .l3_ifaces()
            .into_iter()
            .find(|(_, n)| n.addr == dst_ip)
        {
            // Адрес принадлежит этому устройству.
            result.success = true;
            result.hops.push(HopInfo {
                dev: dev.id,
                name: dev.name.clone(),
                ip: Some(dst_ip),
                note: format!("получатель ({iface})"),
            });
            result.message = format!(
                "Ответ от {}: число байт=32 время={} мс TTL={}",
                dst_ip,
                result.rtt_ms,
                128u32.saturating_sub(result.hops.len() as u32)
            );
            return result;
        }

        // Транзитная маршрутизация (IP forwarding) разрешена только на маршрутизаторах.
        if current != src_dev && !dev.kind.supports_routing() {
            result.message = format!(
                "{}: маршрутизация транзитного трафика отключена (не маршрутизатор)",
                dev.name
            );
            return result;
        }

        // СКЗИ / ГОСТ VPN-шлюз автоматически защищает транзитный канал криптографически.
        if dev.kind == DevKind::CryptoGateway {
            result.encrypted = true;
        }
        // NGFW с активным IPS inline блокирует небезопасные открытые порты (например, Telnet/23).
        if dev.kind == DevKind::Ngfw && dev.security.ips_enabled && dev.security.ips_inline_block {
            if proto.eq_ignore_ascii_case("tcp") && dport == Some(23) {
                result.fail_hop = Some(result.path.len().saturating_sub(1));
                result.fail_reason =
                    format!("{}: IPS inline заблокировал небезопасный TCP/23 (Telnet)", dev.name);
                result.message = result.fail_reason.clone();
                return result;
            }
        }

        let route = match route_lookup(topo, current, dst_ip) {
            Some(r) => r,
            None => {
                result.message = format!("{}: сеть {} недоступна", dev.name, dst_ip);
                return result;
            }
        };

        if route.proto == RouteProto::Connected {
            // Доставка внутри подключённой сети.
            let iface = route.iface.clone().unwrap_or_default();
            let mut iter_nat_note = String::new();
            if !is_reply && nat_inbound_drop(dev, flow_src, dst_ip, &iface) {
                result.message = format!(
                    "NAT ({}): входящий пакет {} -> {} отброшен — нет активной сессии трансляции",
                    dev.name, flow_src, dst_ip
                );
                return result;
            }
            if let Some((outside_ip, desc)) = nat_translate(dev, flow_src, dst_ip, &iface) {
                if !result.nat.contains(&desc) {
                    result.nat.push(desc.clone());
                }
                iter_nat_note = desc;
                flow_src = outside_ip;
                result.nat_outside_ip = Some(outside_ip);
                result.nat_router = Some(dev.id);
            }
            if let Some(deny) =
                find_acl_deny(topo, dev.id, &iface, false, flow_src, dst_ip, proto, dport)
            {
                result.message = deny;
                return result;
            }
            match ipsec_check(topo, dev.id, &iface, flow_src, dst_ip) {
                Ok(enc) => {
                    if enc {
                        result.encrypted = true;
                    }
                }
                Err(e) => {
                    result.message = e;
                    return result;
                }
            }
            let owner = owner_of_ip(topo, dst_ip);
            let Some((oid, oiface)) = owner else {
                result.message = format!("{}: нет ARP-ответа от {}", dev.name, dst_ip);
                return result;
            };
            let dom_a = iface_domain(topo, &l2, dev.id, &iface);
            let dom_b = iface_domain(topo, &l2, oid, &oiface);
            let same = match (dom_a, dom_b) {
                (Some(a), Some(b)) => a == b,
                _ => false,
            };
            if !same {
                result.message = format!(
                    "{}: {} находится в другом VLAN/сегменте",
                    dev.name, dst_ip
                );
                return result;
            }
            if let Some(od) = topo.device(oid) {
                if let Some(deny) =
                    find_acl_deny(topo, oid, &oiface, true, flow_src, dst_ip, proto, dport)
                {
                    result.message = deny;
                    return result;
                }
                if let Some(path) = l2_path(topo, &l2, current, oid) {
                    for id in path.iter().skip(1) {
                        result.path.push(*id);
                    }
                }
                result.success = true;
                result.hops.push(HopInfo {
                    dev: od.id,
                    name: od.name.clone(),
                    ip: Some(dst_ip),
                    note: if iter_nat_note.is_empty() { format!("получатель ({oiface})") } else { format!("получатель ({oiface}) · {iter_nat_note}") },
                });
                result.rtt_ms += 1;
                result.message = format!(
                    "Ответ от {}: число байт=32 время={} мс TTL={}",
                    dst_ip,
                    result.rtt_ms,
                    128u32.saturating_sub(result.hops.len() as u32)
                );
                return result;
            }
            result.message = format!("{}: адрес {} не найден", dev.name, dst_ip);
            return result;
        }

        // Туннель?
        if let Some(iface) = &route.iface {
            if let Some(rest) = normalize_ifname(iface).strip_prefix("tunnel") {
                if let Ok(tid) = rest.parse::<u16>() {
                    let Some(tun) = dev.tunnel(tid) else {
                        result.message = format!("{}: tunnel{tid} не найден", dev.name);
                        return result;
                    };
                    result.tunnel = true;
                    // IPsec поверх GRE: crypto map может стоять на физическом
                    // порту — источнике туннеля (см. ipsec_check).
                    match ipsec_check(topo, dev.id, iface, flow_src, dst_ip) {
                        Ok(enc) => {
                            if enc {
                                result.encrypted = true;
                            }
                        }
                        Err(e) => {
                            result.message = e;
                            return result;
                        }
                    }
                    match tunnel_up(topo, dev.id, tun, depth) {
                        Ok((remote_id, underlay_path, underlay_enc)) => {
                            if underlay_enc {
                                result.encrypted = true;
                            }
                            if let Some(rd) = topo.device(remote_id) {
                                result.hops.push(HopInfo {
                                    dev: dev.id,
                                    name: dev.name.clone(),
                                    ip: Some(sip),
                                    note: format!("инкапсуляция GRE -> {}", tun.dest.unwrap_or(Ipv4Addr::UNSPECIFIED)),
                                });
                                for id in underlay_path.into_iter().skip(1) {
                                    if result.path.last() != Some(&id) {
                                        result.path.push(id);
                                    }
                                }
                                current = rd.id;
                                continue;
                            }
                        }
                        Err(e) => {
                            result.message = e;
                            return result;
                        }
                    }
                }
            }
        }

        // Маршрут через шлюз.
        let next_hop = match (route.via, route.dest.prefix) {
            (Some(v), _) => Some(v),
            (None, 0) => None,
            (None, _) => Some(dst_ip),
        };
        let Some(next_hop) = next_hop else {
            result.message = format!("{}: шлюз не задан для {}", dev.name, dst_ip);
            return result;
        };
        // Интерфейс выхода: из маршрута либо по connected-сети до next hop.
        let egress = route
            .iface
            .clone()
            .or_else(|| dev.local_route(next_hop).map(|(_, i)| i))
            .unwrap_or_default();
        let mut iter_nat_note = String::new();
        if !is_reply && nat_inbound_drop(dev, flow_src, dst_ip, &egress) {
            result.message = format!(
                "NAT ({}): входящий пакет {} -> {} отброшен — нет активной сессии трансляции",
                dev.name, flow_src, dst_ip
            );
            return result;
        }
        if let Some((outside_ip, desc)) = nat_translate(dev, flow_src, dst_ip, &egress) {
            if !result.nat.contains(&desc) {
                result.nat.push(desc.clone());
            }
            iter_nat_note = desc;
            flow_src = outside_ip;
            result.nat_outside_ip = Some(outside_ip);
        }
        if let Some(deny) = find_acl_deny(topo, dev.id, &egress, false, flow_src, dst_ip, proto, dport) {
            result.message = deny;
            return result;
        }
        match ipsec_check(topo, dev.id, &egress, flow_src, dst_ip) {
            Ok(enc) => {
                if enc {
                    result.encrypted = true;
                }
            }
            Err(e) => {
                result.message = e;
                return result;
            }
        }
        let Some((next_id, next_iface)) = owner_of_ip(topo, next_hop) else {
            result.message = format!(
                "{}: {} недостижим (нет ARP/маршрута)",
                dev.name, next_hop
            );
            return result;
        };
        if let Some(deny) = find_acl_deny(topo, next_id, &next_iface, true, flow_src, dst_ip, proto, dport) {
            result.message = deny;
            return result;
        }
        let dom_a = iface_domain(topo, &l2, dev.id, &egress);
        let dom_b = iface_domain(topo, &l2, next_id, &next_iface);
        let same = match (dom_a, dom_b) {
            (Some(a), Some(b)) => a == b,
            _ => false,
        };
        if !same {
            result.message = format!(
                "{}: шлюз {} вне локального сегмента",
                dev.name, next_hop
            );
            return result;
        }
        result.hops.push(HopInfo {
            dev: dev.id,
            name: dev.name.clone(),
            ip: Some(sip),
            note: if iter_nat_note.is_empty() { format!("-> {next_hop}") } else { format!("-> {next_hop} · {iter_nat_note}") },
        });
        if let Some(path) = l2_path(topo, &l2, current, next_id) {
            for id in path.iter().skip(1) {
                result.path.push(*id);
            }
        }
        result.rtt_ms += 1;
        current = next_id;
    }
}

#[derive(Clone, Debug)]
pub struct TraceHop {
    pub ttl: u32,
    pub name: String,
    pub ip: Option<Ipv4Addr>,
}

pub fn simulate_traceroute(
    topo: &Topology,
    src_dev: DevId,
    dst_ip: Ipv4Addr,
) -> (bool, Vec<TraceHop>, String) {
    let r = simulate_ping(topo, src_dev, dst_ip, None);
    let mut hops = Vec::new();
    let mut seen = HashSet::new();
    for h in &r.hops {
        if seen.insert(h.dev) {
            hops.push(TraceHop {
                ttl: hops.len() as u32 + 1,
                name: h.name.clone(),
                ip: h.ip,
            });
        }
    }
    // Промежуточные устройства (коммутаторы) в traceroute не отвечают, но
    // маршрутизаторы из path добавляем при отсутствии в hops.
    for id in &r.path {
        if let Some(d) = topo.device(*id) {
            if d.kind.is_router() && seen.insert(*id) {
                hops.push(TraceHop {
                    ttl: hops.len() as u32 + 1,
                    name: d.name.clone(),
                    ip: d.l3_ifaces().first().map(|(_, n)| n.addr),
                });
            }
        }
    }
    (r.success, hops, r.message)
}

// ---------------------------------------------------------------------------
// Вспомогательные функции для CLI/UI
// ---------------------------------------------------------------------------

pub fn cdp_neighbors(topo: &Topology, dev: DevId) -> Vec<(String, String, String, String)> {
    // (имя соседа, локальный порт, порт соседа, модель)
    let mut out = Vec::new();
    if let Some(d) = topo.device(dev) {
        for l in topo.links.iter().filter(|l| l.touches(dev)) {
            let (lp, rid, rp) = if l.a.dev == dev {
                (l.a.port, l.b.dev, l.b.port)
            } else {
                (l.b.port, l.a.dev, l.a.port)
            };
            if let Some(r) = topo.device(rid) {
                out.push((
                    r.name.clone(),
                    d.ports[lp].name.clone(),
                    r.ports[rp].name.clone(),
                    r.model().to_string(),
                ));
            }
        }
    }
    out
}

pub fn mac_table(topo: &Topology, dev: DevId) -> Vec<(String, u16, String, String)> {
    // (mac, vlan, порт, тип)
    let mut out = Vec::new();
    if let Some(d) = topo.device(dev) {
        if !d.kind.is_switch() {
            return out;
        }
        for l in topo.links.iter().filter(|l| l.touches(dev)) {
            let (lp, rid, rp) = if l.a.dev == dev {
                (l.a.port, l.b.dev, l.b.port)
            } else {
                (l.b.port, l.a.dev, l.a.port)
            };
            if let Some(r) = topo.device(rid) {
                let vlan = match &d.ports[lp].mode {
                    PortMode::Access(v) => *v,
                    PortMode::Trunk { native, .. } => *native,
                    PortMode::Routed => 0,
                };
                if vlan == 0 {
                    continue;
                }
                out.push((
                    r.ports[rp].mac.clone(),
                    vlan,
                    d.ports[lp].name.clone(),
                    "dynamic".to_string(),
                ));
            }
        }
    }
    out
}

/// Кто «отвечает» по SNMP: просто проверяем доступность агента.
pub fn snmp_reachable(topo: &Topology, dev: DevId) -> bool {
    topo.device(dev).map(|d| d.snmp.enabled).unwrap_or(false)
}

pub fn device_by_ip(topo: &Topology, ip: Ipv4Addr) -> Option<DevId> {
    owner_of_ip(topo, ip).map(|(id, _)| id)
}

pub fn interface_owner(topo: &Topology, dev: DevId, ip: Ipv4Addr) -> Option<String> {
    topo.device(dev)?
        .l3_ifaces()
        .into_iter()
        .find(|(_, n)| n.contains(ip))
        .map(|(i, _)| i)
}

// ---------------------------------------------------------------------------
// Сервисы сервера (DHCP, DNS, HTTP, IoT) и почта
// ---------------------------------------------------------------------------

/// IP сервера/шлюза (первый L3-интерфейс).
pub fn server_ip(dev: &Device) -> Option<Ipv4Addr> {
    dev.l3_ifaces().first().map(|(_, n)| n.addr)
}

pub fn is_service_server(dev: &Device) -> bool {
    dev.kind.is_server() || dev.kind.is_iot_gateway()
}

/// Разрешение имени через DNS-серверы топологии (или прямой IP).
pub fn dns_lookup(topo: &Topology, host: &str) -> Option<Ipv4Addr> {
    let host = host.trim().trim_end_matches('.');
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return Some(ip);
    }
    let h = host.to_ascii_lowercase();
    for d in topo.devices.values() {
        if !is_service_server(d) || !d.server.dns.enabled {
            continue;
        }
        for (name, ip) in &d.server.dns.records {
            if name.trim_end_matches('.').eq_ignore_ascii_case(&h) {
                return Some(*ip);
            }
        }
    }
    None
}

/// Разрешение имени от конкретного клиента с проверкой настроенного DNS и двусторонней связности UDP 53.
pub fn dns_lookup_from(topo: &Topology, client: DevId, host: &str) -> Result<Ipv4Addr, String> {
    let host = host.trim().trim_end_matches('.');
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return Ok(ip);
    }
    let h = host.to_ascii_lowercase();
    let Some(dns_ip) = topo.device(client).and_then(|d| d.dns) else {
        return Err(format!(
            "На клиенте не настроен DNS-сервер (не удалось разрешить «{host}»)"
        ));
    };
    let net = simulate_transport_bidirectional(topo, client, dns_ip, None, "udp", Some(53));
    if !net.success {
        return Err(format!("DNS-сервер {dns_ip} недоступен: {}", net.message));
    }
    if let Some(srv) = topo
        .devices
        .values()
        .find(|d| is_service_server(d) && d.server.dns.enabled && server_ip(d) == Some(dns_ip))
    {
        for (name, ip) in &srv.server.dns.records {
            if name.trim_end_matches('.').eq_ignore_ascii_case(&h) {
                return Ok(*ip);
            }
        }
    }
    Err(format!("DNS ({dns_ip}): запись «{host}» не найдена"))
}
/// Запись DNS для сервера (используется при регистрации IoT).
pub fn dns_record_for(topo: &Topology, server: DevId) -> Option<(String, Ipv4Addr)> {
    let d = topo.device(server)?;
    let ip = server_ip(d)?;
    for s in topo.devices.values() {
        if !s.server.dns.enabled {
            continue;
        }
        for (name, rip) in &s.server.dns.records {
            if *rip == ip {
                return Some((name.clone(), *rip));
            }
        }
    }
    None
}

/// DHCP: выдать клиенту адрес из пула сервера в том же L2-сегменте.
pub fn dhcp_assign(topo: &mut Topology, client: DevId) -> Result<String, String> {
    let mac = topo
        .device(client)
        .and_then(|c| c.ports.first().map(|p| p.mac.clone()))
        .unwrap_or_default();
    let l2 = L2Map::build(topo);
    let cdom: Vec<usize> = topo
        .device(client)
        .map(|c| {
            c.ports
                .iter()
                .enumerate()
                .flat_map(|(i, _)| l2.port_domains(client, i).iter().copied())
                .collect()
        })
        .unwrap_or_default();
    let mut chosen: Option<DevId> = None;
    for s in topo.devices.values() {
        if !is_service_server(s) || !s.server.dhcp.enabled {
            continue;
        }
        let doms: Vec<usize> = s
            .ports
            .iter()
            .enumerate()
            .flat_map(|(i, _)| l2.port_domains(s.id, i).iter().copied())
            .collect();
        if doms.iter().any(|d| cdom.contains(d)) {
            chosen = Some(s.id);
            break;
        }
    }
    let srv_id = chosen.ok_or("В этом сегменте нет DHCP-сервера")?;
    let (sip, pool) = {
        let srv = topo.device(srv_id).ok_or("сервер не найден")?;
        (
            server_ip(srv).ok_or("У DHCP-сервера нет IP-адреса")?,
            srv.server.dhcp.clone(),
        )
    };
    let base = u32::from(pool.network.network());
    let mask = u32::from(pool.network.mask());
    let bcast = base | !mask;

    let mut used: HashSet<u32> = HashSet::new();
    for d in topo.devices.values() {
        for (_, n) in d.l3_ifaces() {
            used.insert(u32::from(n.addr));
        }
        for (_, ip) in &d.server.dhcp.leases {
            used.insert(u32::from(*ip));
        }
    }
    if let Some(g) = pool.gateway {
        used.insert(u32::from(g));
    }
    if let Some(dn) = pool.dns {
        used.insert(u32::from(dn));
    }
    let start = u32::from(pool.start).max(base + 1);
    let mut ip = None;
    for off in 0..pool.size.max(1) as u32 {
        let cand = start.saturating_add(off);
        if cand >= bcast {
            break;
        }
        if !used.contains(&cand) {
            ip = Some(Ipv4Addr::from(cand));
            break;
        }
    }
    let ip = ip.ok_or("Пул DHCP исчерпан")?;

    let active_port_idx = topo
        .device(client)
        .map(|d| {
            if d.kind.is_wireless_client() && wireless_peer(topo, client).is_some() {
                if let Some(wi) = wlan_port_index(d) {
                    return wi;
                }
            }
            d.ports.iter().position(|p| p.enabled).unwrap_or(0)
        })
        .unwrap_or(0);
    if let Some(d) = topo.device_mut(client) {
        if let Some(p) = d.ports.get_mut(active_port_idx) {
            p.ip = Some(Ipv4Net::new(ip, pool.network.prefix));
            d.gateway = Some(pool.gateway.unwrap_or(sip));
            d.dns = Some(pool.dns.unwrap_or(sip));
        }
    }
    if let Some(s) = topo.device_mut(srv_id) {
        s.server.dhcp.leases.retain(|(m, _)| *m != mac);
        s.server.dhcp.leases.push((mac, ip));
    }
    let srv_name = topo
        .device(srv_id)
        .map(|d| d.name.clone())
        .unwrap_or_default();
    Ok(format!(
        "DHCP: получен {ip}/{} от {} ({})",
        pool.network.prefix, srv_name, sip
    ))
}

#[derive(Clone, Debug)]
pub struct HttpPage {
    pub title: String,
    pub body: String,
    pub iot: bool,
}

/// Список IoT-устройств, зарегистрированных на сервере/шлюзе.
pub fn iot_devices_of(topo: &Topology, server: DevId) -> Vec<DevId> {
    topo.devices
        .values()
        .filter(|d| d.iot.server == Some(server) && d.iot.registered)
        .map(|d| d.id)
        .collect()
}

/// Вычисляет фактический уровень криптозащиты IoT-устройства исходя из
/// подключённого СКЗИ (CryptoGateway), настроенного IPsec на оборудовании или Wi-Fi WPA2/WPA3.
pub fn effective_iot_crypto(topo: &Topology, dev: DevId) -> (crate::model::IotCryptoMode, String) {
    use crate::model::IotCryptoMode;
    let Some(d) = topo.device(dev) else {
        return (IotCryptoMode::None, "Устройство не найдено".into());
    };
    let mut path_devs: Vec<DevId> = Vec::new();
    // 1. Прямые физические соседи по активным линкам
    for l in &topo.links {
        let other = if l.a.dev == dev {
            Some(l.b.dev)
        } else if l.b.dev == dev {
            Some(l.a.dev)
        } else {
            None
        };
        if let Some(nb) = other {
            if !path_devs.contains(&nb) {
                path_devs.push(nb);
            }
        }
    }
    // 2. Маршрут до IoT-сервера (если задан или есть в топологии)
    let srv_id = d.iot.server.or_else(|| {
        topo.devices
            .values()
            .find(|x| is_service_server(x) && x.server.iot.enabled)
            .map(|x| x.id)
    });
    let mut ipsec_encrypted = false;
    if let Some(sid) = srv_id {
        if let Some(sip) = topo.device(sid).and_then(server_ip) {
            let ping = simulate_ping(topo, dev, sip, None);
            if ping.encrypted {
                ipsec_encrypted = true;
            }
            for id in display_path(topo, &ping, sip) {
                if id != dev && !path_devs.contains(&id) {
                    path_devs.push(id);
                }
            }
        }
    }

    // Приоритет 1: Подключённый СКЗИ / ГОСТ VPN-шлюз (CryptoGateway)
    for &id in &path_devs {
        if let Some(n) = topo.device(id) {
            if n.kind == DevKind::CryptoGateway {
                let mode = match n.security.gost_cipher.as_str() {
                    "Магма" => IotCryptoMode::GostMagma,
                    "ГОСТ TLS" => IotCryptoMode::GostTls,
                    _ => IotCryptoMode::GostKuznechik,
                };
                return (
                    mode,
                    format!(
                        "СКЗИ {} (класс {}, ГОСТ «{}»)",
                        n.name, n.security.gost_class, n.security.gost_cipher
                    ),
                );
            }
        }
    }

    // Приоритет 2: IPsec на маршрутизаторе по пути или на прямом шлюзе
    if ipsec_encrypted {
        return (
            IotCryptoMode::Tls13,
            "IPsec / ESP-туннель на маршрутизаторе".into(),
        );
    }
    for &id in &path_devs {
        if let Some(n) = topo.device(id) {
            if n.ipsec.maps.iter().any(|m| m.enabled) {
                return (
                    IotCryptoMode::Tls13,
                    format!("IPsec Crypto Map на {}", n.name),
                );
            }
        }
    }

    // Приоритет 3: Защищённый Wi-Fi (WPA3 / WPA2) на подключённой точке доступа / HomeGateway
    if let Some(peer) = wireless_peer(topo, dev) {
        if let Some(ap) = topo.device(peer.ap) {
            let sec = ap.wireless.security.to_ascii_lowercase();
            if sec == "wpa3" || sec == "wpa2" {
                return (
                    IotCryptoMode::Tls13,
                    format!("Wi-Fi {} ({})", sec.to_uppercase(), ap.name),
                );
            }
        }
    }
    // Если устройство само HomeGateway с включённым Wi-Fi WPA2/WPA3
    if d.kind.is_iot_gateway() && d.wireless.enabled {
        let sec = d.wireless.security.to_ascii_lowercase();
        if sec == "wpa3" || sec == "wpa2" {
            return (
                IotCryptoMode::Tls13,
                format!("Wi-Fi {} ({})", sec.to_uppercase(), d.name),
            );
        }
    }

    // Приоритет 4: Проверка наличия NGFW/IPS или L2-защиты (периметр есть, шифрования нет)
    let has_ngfw = path_devs.iter().any(|&id| {
        topo.device(id)
            .map(|n| matches!(n.kind, DevKind::Ngfw | DevKind::IdsIps) && n.security.ips_enabled)
            .unwrap_or(false)
    });
    if has_ngfw {
        return (
            IotCryptoMode::None,
            "Периметр защищён NGFW/IPS, но СКЗИ/шифрование канала не подключено".into(),
        );
    }

    (
        IotCryptoMode::None,
        "Открытый канал — подключите СКЗИ (ГОСТ-шлюз), настройте IPsec или Wi-Fi WPA2/WPA3".into(),
    )
}

/// Вычисляет фактическую криптозащиту IoT-сервера/шлюза исходя из подключённого СКЗИ и защиты оборудования.
pub fn effective_iot_server_crypto(topo: &Topology, srv: DevId) -> (crate::model::IotCryptoMode, String) {
    use crate::model::IotCryptoMode;
    let Some(s) = topo.device(srv) else {
        return (IotCryptoMode::None, "Сервер не найден".into());
    };
    // Проверяем прямое подключение к СКЗИ или маршрутизатору с IPsec
    for l in &topo.links {
        let nb = if l.a.dev == srv {
            Some(l.b.dev)
        } else if l.b.dev == srv {
            Some(l.a.dev)
        } else {
            None
        };
        if let Some(nb_id) = nb {
            if let Some(n) = topo.device(nb_id) {
                if n.kind == DevKind::CryptoGateway {
                    let mode = match n.security.gost_cipher.as_str() {
                        "Магма" => IotCryptoMode::GostMagma,
                        "ГОСТ TLS" => IotCryptoMode::GostTls,
                        _ => IotCryptoMode::GostKuznechik,
                    };
                    return (
                        mode,
                        format!(
                            "СКЗИ {} (класс {}, ГОСТ «{}»)",
                            n.name, n.security.gost_class, n.security.gost_cipher
                        ),
                    );
                }
                if n.ipsec.maps.iter().any(|m| m.enabled) {
                    return (
                        IotCryptoMode::Tls13,
                        format!("IPsec Crypto Map на {}", n.name),
                    );
                }
            }
        }
    }
    // Проверяем, защищён ли путь до любого зарегистрированного IoT-устройства через СКЗИ
    for iot_id in iot_devices_of(topo, srv) {
        let (cm, src) = effective_iot_crypto(topo, iot_id);
        if cm.is_encrypted() {
            return (cm, src);
        }
    }
    if s.kind.is_iot_gateway() && s.wireless.enabled {
        let sec = s.wireless.security.to_ascii_lowercase();
        if sec == "wpa3" || sec == "wpa2" {
            return (
                IotCryptoMode::Tls13,
                format!("Wi-Fi {} ({})", sec.to_uppercase(), s.name),
            );
        }
    }
    (
        IotCryptoMode::None,
        "Открытый канал — подключите СКЗИ (ГОСТ-шлюз), IPsec или Wi-Fi WPA2/WPA3".into(),
    )
}

/// Записывает событие аудита доступа к IoT на само устройство и на IoT-сервер.
pub fn log_iot_access(
    topo: &mut Topology,
    dev: DevId,
    server: Option<DevId>,
    actor: Option<DevId>,
    action: &str,
    crypto: crate::model::IotCryptoMode,
    allowed: bool,
    reason: impl Into<String>,
) {
    topo.security_tick = topo.security_tick.saturating_add(1);
    let tick = topo.security_tick;
    let (actor_name, actor_ip, actor_mac) = actor
        .and_then(|aid| topo.device(aid))
        .map(|a| {
            let ip = a.l3_ifaces().first().map(|(_, n)| n.addr);
            let mac = a.ports.first().map(|p| p.mac.clone()).unwrap_or_default();
            (a.name.clone(), ip, mac)
        })
        .unwrap_or_else(|| ("Локальный оператор".to_string(), None, "—".to_string()));
    let ev = crate::model::IotAccessEvent {
        tick,
        actor_dev: actor,
        actor_name,
        actor_ip,
        actor_mac,
        action: action.to_string(),
        protocol: crypto.protocol_label().to_string(),
        crypto_used: crypto.title_ru().to_string(),
        allowed,
        reason: reason.into(),
    };
    if let Some(d) = topo.device_mut(dev) {
        d.iot.access_log.push(ev.clone());
        if d.iot.access_log.len() > 200 {
            d.iot.access_log.remove(0);
        }
    }
    if let Some(sid) = server {
        if let Some(s) = topo.device_mut(sid) {
            s.server.iot.access_log.push(ev);
            if s.server.iot.access_log.len() > 300 {
                s.server.iot.access_log.remove(0);
            }
        }
    }
}

/// Регистрация IoT-устройства на сервере/шлюзе.
/// Требуется DNS-запись имени сервера и IP-связность; уровень СКЗИ вычисляется из подключённого оборудования.
pub fn iot_register(topo: &mut Topology, dev: DevId, server: DevId) -> Result<(), String> {
    let (is_iot, has_ip) = match topo.device(dev) {
        Some(d) => (d.kind.is_iot(), !d.l3_ifaces().is_empty()),
        None => return Err("устройство не найдено".to_string()),
    };
    if !is_iot {
        return Err("Регистрация доступна только IoT-устройствам".to_string());
    }
    let (srv_iot, sip, sname, is_srv) = match topo.device(server) {
        Some(s) => (
            s.server.iot.enabled,
            server_ip(s).ok_or("У сервера нет IP-адреса")?,
            s.name.clone(),
            is_service_server(s),
        ),
        None => return Err("сервер не найден".to_string()),
    };
    if !is_srv {
        return Err("Выберите сервер или Home Gateway".to_string());
    }
    if !srv_iot {
        return Err("На сервере не включён IoT-сервис".to_string());
    }
    let (eff_dev_crypto, eff_dev_src) = effective_iot_crypto(topo, dev);
    let (eff_srv_crypto, _) = effective_iot_server_crypto(topo, server);
    if eff_srv_crypto.is_gost() && !eff_dev_crypto.is_gost() {
        let msg = format!(
            "Отказ СКЗИ: IoT-сервер защищён ({}), но канал от устройства не проходит через СКЗИ ГОСТ",
            eff_srv_crypto.title_ru()
        );
        log_iot_access(topo, dev, Some(server), Some(dev), "Unauthorized", eff_dev_crypto, false, &msg);
        return Err(msg);
    }
    let dns_ok = dns_lookup_from(topo, dev, &sname).ok() == Some(sip)
        || dns_record_for(topo, server)
            .and_then(|(name, _)| dns_lookup_from(topo, dev, &name).ok())
            == Some(sip);
    if !dns_ok {
        return Err(format!(
            "DNS: настройте DNS-сервер на IoT-устройстве и добавьте запись «{sname} → {sip}»"
        ));
    }
    if !has_ip {
        return Err("Сначала настройте IP-адрес устройства (статически или по DHCP)".to_string());
    }
    let ping_res = simulate_ping(topo, dev, sip, None);
    if !ping_res.success {
        return Err("Нет связности с сервером — проверьте адресацию и VLAN".to_string());
    }
    crate::security::record_flow(
        topo,
        dev,
        server,
        eff_dev_crypto.protocol_label(),
        Some(if eff_dev_crypto.is_encrypted() { 8883 } else { 1883 }),
        if eff_dev_crypto.is_encrypted() { "Encrypt" } else { "Permit" },
        &ping_res.path,
        96,
    );
    if let Some(d) = topo.device_mut(dev) {
        d.iot.server = Some(server);
        d.iot.registered = true;
        d.iot.crypto_mode = eff_dev_crypto;
        if d.iot.thing.is_empty() {
            d.iot.thing = d.kind.title_ru().to_string();
        }
        if d.iot.state.is_empty() {
            d.iot.state = "off".to_string();
        }
    }
    if let Some(s) = topo.device_mut(server) {
        s.server.iot.crypto_mode = eff_srv_crypto;
    }
    log_iot_access(
        topo,
        dev,
        Some(server),
        Some(dev),
        "Register",
        eff_dev_crypto,
        true,
        format!("Успешная регистрация на {sname} ({eff_dev_src})"),
    );
    Ok(())
}

/// Управление IoT-устройством (Remote Control API) с фиксацией актора и авто-расчётом СКЗИ.
pub fn iot_toggle_by(topo: &mut Topology, dev: DevId, actor: Option<DevId>) -> Result<String, String> {
    let (server, remote_ok, old_state, name) = match topo.device(dev) {
        Some(d) => (
            d.iot.server,
            d.iot.remote_control,
            d.iot.state.clone(),
            d.name.clone(),
        ),
        None => return Err("устройство не найдено".to_string()),
    };
    let Some(server) = server else {
        return Err("Устройство не зарегистрировано".to_string());
    };
    let (iot_on, api_on) = match topo.device(server) {
        Some(s) => (s.server.iot.enabled, s.server.iot.remote_api),
        None => return Err("сервер не найден".to_string()),
    };
    if !iot_on {
        return Err("IoT-сервис на сервере выключен".to_string());
    }
    let (eff_dev_crypto, _) = effective_iot_crypto(topo, dev);
    let (eff_srv_crypto, _) = effective_iot_server_crypto(topo, server);
    if eff_srv_crypto.is_gost() && !eff_dev_crypto.is_gost() {
        let msg = format!(
            "Отказ СКЗИ: сервер защищён ({}), но канал к устройству не защищён СКЗИ ГОСТ",
            eff_srv_crypto.title_ru()
        );
        log_iot_access(topo, dev, Some(server), actor, "Unauthorized", eff_dev_crypto, false, &msg);
        return Err(msg);
    }
    if !api_on || !remote_ok {
        let msg = "Remote Control API ограничен: включите API на сервере и Remote Control у вещи";
        log_iot_access(topo, dev, Some(server), actor, "Unauthorized", eff_dev_crypto, false, msg);
        return Err(msg.to_string());
    }
    let new_state = if old_state == "on" { "off" } else { "on" };
    if let Some(d) = topo.device_mut(dev) {
        d.iot.state = new_state.to_string();
        d.iot.crypto_mode = eff_dev_crypto;
    }
    if let Some(aid) = actor {
        let path = topo
            .device(dev)
            .and_then(|d| d.l3_ifaces().first().map(|(_, n)| n.addr))
            .map(|ip| simulate_ping(topo, aid, ip, None).path)
            .filter(|p| !p.is_empty())
            .unwrap_or_else(|| vec![aid, dev]);
        crate::security::record_flow(
            topo,
            aid,
            dev,
            eff_dev_crypto.protocol_label(),
            Some(if eff_dev_crypto.is_encrypted() { 8883 } else { 1883 }),
            if eff_dev_crypto.is_encrypted() { "Encrypt" } else { "Permit" },
            &path,
            64,
        );
    }
    log_iot_access(
        topo,
        dev,
        Some(server),
        actor,
        "Toggle",
        eff_dev_crypto,
        true,
        format!("{name}: {old_state} → {new_state}"),
    );
    Ok(format!("{name} → {new_state}"))
}

/// Управление IoT-устройством (обёртка без явного актора).
pub fn iot_toggle(topo: &mut Topology, dev: DevId) -> Result<String, String> {
    iot_toggle_by(topo, dev, None)
}

/// Чтение состояния датчика с фиксацией актора и авто-расчётом СКЗИ в журнале аудита.
pub fn iot_read_by(topo: &mut Topology, dev: DevId, actor: Option<DevId>) -> Result<String, String> {
    let res = iot_read(topo, dev);
    let (eff_crypto, _) = effective_iot_crypto(topo, dev);
    if let Some(srv) = topo.device(dev).and_then(|d| d.iot.server) {
        if let Some(d) = topo.device_mut(dev) {
            d.iot.crypto_mode = eff_crypto;
        }
        match &res {
            Ok(val) => {
                if let Some(aid) = actor {
                    let path = topo
                        .device(dev)
                        .and_then(|d| d.l3_ifaces().first().map(|(_, n)| n.addr))
                        .map(|ip| simulate_ping(topo, aid, ip, None).path)
                        .filter(|p| !p.is_empty())
                        .unwrap_or_else(|| vec![aid, dev]);
                    crate::security::record_flow(
                        topo,
                        aid,
                        dev,
                        eff_crypto.protocol_label(),
                        Some(if eff_crypto.is_encrypted() { 8883 } else { 1883 }),
                        if eff_crypto.is_encrypted() { "Encrypt" } else { "Permit" },
                        &path,
                        48,
                    );
                }
                log_iot_access(topo, dev, Some(srv), actor, "Read", eff_crypto, true, val.clone());
            }
            Err(err) => {
                log_iot_access(topo, dev, Some(srv), actor, "Unauthorized", eff_crypto, false, err.clone());
            }
        }
    }
    res
}

/// Чтение состояния датчика (без Remote API).
/// Если IoT-устройство выключено (`off`), оно не откликается на опрос мониторинга.
pub fn iot_read(topo: &Topology, dev: DevId) -> Result<String, String> {
    let d = topo.device(dev).ok_or("устройство не найдено")?;
    if !d.iot.registered {
        return Err("Устройство не зарегистрировано на IoT-сервере".to_string());
    }
    if d.iot.state.eq_ignore_ascii_case("off") {
        return Err(format!("{}: устройство выключено (off) — нет отклика", d.name));
    }
    let v = match d.kind {
        DevKind::IotCamera => "поток: 1280x720, online",
        DevKind::IotSensor => "температура +23.4 °C, влажность 41%",
        DevKind::IotThermostat => "уставка 22 °C",
        DevKind::IotLight => "яркость 80%",
        _ => "нет данных",
    };
    Ok(format!("{}: {v} (состояние {})", d.name, d.iot.state))
}

/// HTTP-запрос из браузера клиента.
pub fn http_get(topo: &Topology, client: DevId, url: &str) -> Result<HttpPage, String> {
    let raw = url.trim();
    let no_scheme = raw
        .strip_prefix("https://")
        .or_else(|| raw.strip_prefix("http://"))
        .unwrap_or(raw);
    let no_scheme = no_scheme.split('#').next().unwrap_or("");
    let (host, path) = match no_scheme.split_once('/') {
        Some((h, p)) => (h, p),
        None => (no_scheme, ""),
    };
    let host = host.split(':').next().unwrap_or(host);
    if host.is_empty() {
        return Err("Введите адрес: http://<сервер>/".to_string());
    }
    let is_https = raw.starts_with("https://");
    let ip = dns_lookup_from(topo, client, host)?;
    let srv = topo
        .devices
        .values()
        .find(|d| is_service_server(d) && server_ip(d) == Some(ip))
        .ok_or_else(|| format!("Сервер {ip} не найден"))?;
    if !srv.server.http.enabled {
        return Err(format!("На {} выключен HTTP-сервис", srv.name));
    }
    let _c = topo.device(client).ok_or("клиент не найден")?;
    let port = if is_https { 443 } else { 80 };
    let net = simulate_transport_bidirectional(topo, client, ip, None, "tcp", Some(port));
    if !net.success {
        return Err(format!("HTTP {ip}:{port} недоступен: {}", net.message));
    }
    let path_norm = path.trim_start_matches('/');
    if (path_norm == "iot" || path_norm == "iot.html") && srv.server.iot.enabled {
        let mut body = String::new();
        let devices = iot_devices_of(topo, srv.id);
        body.push_str(&format!(
            "IoT Server: {}\nУстройств на сервере: {}\n\n",
            srv.name,
            devices.len()
        ));
        for id in devices {
            if let Some(d) = topo.device(id) {
                match iot_read(topo, id) {
                    Ok(v) => body.push_str(&format!("• {v}\n")),
                    Err(e) => body.push_str(&format!("• {}: {e}\n", d.name)),
                }
            }
        }
        body.push_str(
            "\nСтраница управления. Для изменения состояния включите\n\
             Remote Control API и Remote Control у устройства.",
        );
        return Ok(HttpPage {
            title: format!("{} — IoT", srv.name),
            body,
            iot: true,
        });
    }
    let page = srv
        .server
        .http
        .pages
        .iter()
        .find(|p| {
            let pp = p.path.trim_start_matches('/');
            path_norm.is_empty() && (pp == "index.html" || pp.is_empty())
                || pp == path_norm
        })
        .cloned();
    match page {
        Some(p) => Ok(HttpPage {
            title: format!("{} — {}", srv.name, p.title),
            body: p.body,
            iot: false,
        }),
        None => Err(format!("404: страница /{path_norm} не найдена")),
    }
}

/// Отправка письма через почтовый сервер.
pub fn send_email(
    topo: &mut Topology,
    from: DevId,
    to: &str,
    subject: &str,
    body: &str,
) -> Result<String, String> {
    let srv = topo
        .devices
        .values()
        .find(|d| d.server.email.enabled)
        .map(|d| d.id)
        .ok_or("В топологии нет сервера с включённым Email")?;
    let sip = topo
        .device(srv)
        .and_then(server_ip)
        .ok_or("У почтового сервера не настроен IP-адрес")?;
    let net = simulate_transport_bidirectional(topo, from, sip, None, "tcp", Some(25));
    crate::security::record_flow(
        topo,
        from,
        srv,
        "SMTP",
        Some(25),
        if !net.success {
            "Deny"
        } else if net.encrypted {
            "Encrypt"
        } else if !net.nat.is_empty() {
            "NAT"
        } else {
            "Permit"
        },
        &net.path,
        256,
    );
    if !net.success {
        return Err(format!("Почтовый сервер {sip}:25 недоступен: {}", net.message));
    }
    let srv_name = topo.device(srv).map(|d| d.name.clone()).unwrap_or_default();
    let domain = topo
        .device(srv)
        .map(|d| d.server.email.domain.clone())
        .unwrap_or_default();
    let from_addr = format!("{}@{}", topo.device(from).map(|d| d.name.clone()).unwrap_or_default(), domain);
    let to = to.trim();
    if !to.contains('@') {
        return Err("Адрес получателя: user@domain".to_string());
    }
    if let Some(s) = topo.device_mut(srv) {
        let id = s.server.email.messages.iter().map(|m| m.id).max().unwrap_or(0) + 1;
        s.server.email.messages.push(Mail {
            id,
            from: from_addr,
            to: to.to_string(),
            subject: subject.to_string(),
            body: body.to_string(),
        });
        let _ = srv_name;
        return Ok(format!("Письмо отправлено на {to}"));
    }
    Err("Не удалось отправить".to_string())
}

/// Входящие письма устройства.
pub fn device_mail(topo: &Topology, dev: DevId) -> Vec<Mail> {
    let Some(d) = topo.device(dev) else {
        return Vec::new();
    };
    let (domain, messages) = topo
        .devices
        .values()
        .find(|s| s.server.email.enabled)
        .map(|s| (s.server.email.domain.clone(), s.server.email.messages.clone()))
        .unwrap_or_default();
    let me = format!("{}@{}", d.name, domain).to_ascii_lowercase();
    messages
        .into_iter()
        .filter(|m| m.to.to_ascii_lowercase() == me || m.from.to_ascii_lowercase() == me)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lab() -> (Topology, DevId, DevId, DevId) {
        let mut t = Topology::empty();
        let r1 = t.add_device(DevKind::Esr10, (0.0, 0.0));
        let s1 = t.add_device(DevKind::Mes2408, (100.0, 0.0));
        let pc1 = t.add_device(DevKind::Pc, (200.0, 0.0));
        // R1 gi1/0/1 -> SW gi1/0/1
        t.connect(
            Endpoint { dev: r1, port: 0 },
            Endpoint { dev: s1, port: 0 },
            CableType::Straight,
        )
        .unwrap();
        // SW gi1/0/2 -> PC eth0
        t.connect(
            Endpoint { dev: s1, port: 1 },
            Endpoint { dev: pc1, port: 0 },
            CableType::Straight,
        )
        .unwrap();
        t.device_mut(r1).unwrap().ports[0].ip = Some(Ipv4Net::parse("192.168.1.1/24").unwrap());
        t.device_mut(s1).unwrap().ports[0].mode = PortMode::Access(1);
        t.device_mut(pc1).unwrap().ports[0].ip = Some(Ipv4Net::parse("192.168.1.10/24").unwrap());
        t.device_mut(pc1).unwrap().gateway = Some(Ipv4Addr::new(192, 168, 1, 1));
        (t, r1, s1, pc1)
    }

    /// Два ПК в разных access-VLAN на одном коммутаторе не должны
    /// «пинговаться» напрямую.
    #[test]
    fn rip_v2_routes_between_routers() {
        let mut t = Topology::empty();
        let r1 = t.add_device(DevKind::Esr10, (0.0, 0.0));
        let r2 = t.add_device(DevKind::Esr10, (250.0, 0.0));
        let p1 = t.add_device(DevKind::Pc, (-150.0, 150.0));
        let p2 = t.add_device(DevKind::Pc, (400.0, 150.0));
        t.connect(
            Endpoint { dev: r1, port: 0 },
            Endpoint { dev: p1, port: 0 },
            CableType::Straight,
        )
        .unwrap();
        t.connect(
            Endpoint { dev: r1, port: 1 },
            Endpoint { dev: r2, port: 0 },
            CableType::Crossover,
        )
        .unwrap();
        t.connect(
            Endpoint { dev: r2, port: 1 },
            Endpoint { dev: p2, port: 0 },
            CableType::Straight,
        )
        .unwrap();
        if let Some(d) = t.device_mut(r1) {
            d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 1, 1), 24));
            d.ports[1].ip = Some(Ipv4Net::new(Ipv4Addr::new(10, 0, 0, 1), 30));
            d.rip.enabled = true;
            d.rip.version = 2;
            d.rip.networks.push(Ipv4Net::new(Ipv4Addr::new(192, 168, 1, 0), 24));
            d.rip.networks.push(Ipv4Net::new(Ipv4Addr::new(10, 0, 0, 0), 30));
        }
        if let Some(d) = t.device_mut(r2) {
            d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(10, 0, 0, 2), 30));
            d.ports[1].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 2, 1), 24));
            d.rip.enabled = true;
            d.rip.version = 2;
            d.rip.networks.push(Ipv4Net::new(Ipv4Addr::new(192, 168, 2, 0), 24));
            d.rip.networks.push(Ipv4Net::new(Ipv4Addr::new(10, 0, 0, 0), 30));
        }
        if let Some(d) = t.device_mut(p1) {
            d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 1, 10), 24));
            d.gateway = Some(Ipv4Addr::new(192, 168, 1, 1));
        }
        if let Some(d) = t.device_mut(p2) {
            d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 2, 10), 24));
            d.gateway = Some(Ipv4Addr::new(192, 168, 2, 1));
        }
        let routes = rip_routes(&t, r1);
        assert!(
            routes.iter().any(|r| r.dest.contains(Ipv4Addr::new(192, 168, 2, 10))),
            "RIP должен выучить сеть за R2: {routes:?}"
        );
        let r = simulate_ping(&t, p1, Ipv4Addr::new(192, 168, 2, 10), None);
        assert!(r.success, "ping через RIP: {}", r.message);

        // без RIP маршрута нет
        if let Some(d) = t.device_mut(r2) {
            d.rip.enabled = false;
        }
        let bad = simulate_ping(&t, p1, Ipv4Addr::new(192, 168, 2, 10), None);
        assert!(!bad.success, "без RIP пакет не должен пройти");
    }

    fn service_lab() -> (Topology, DevId, DevId, DevId, DevId) {
        let mut t = Topology::empty();
        let srv = t.add_device(DevKind::Server, (0.0, 0.0));
        let sw = t.add_device(DevKind::Mes2408, (0.0, 150.0));
        let pc = t.add_device(DevKind::Pc, (-120.0, 300.0));
        let cam = t.add_device(DevKind::IotCamera, (120.0, 300.0));
        t.connect(
            Endpoint { dev: sw, port: 0 },
            Endpoint { dev: srv, port: 0 },
            CableType::Straight,
        )
        .unwrap();
        t.connect(
            Endpoint { dev: sw, port: 1 },
            Endpoint { dev: pc, port: 0 },
            CableType::Straight,
        )
        .unwrap();
        t.connect(
            Endpoint { dev: sw, port: 2 },
            Endpoint { dev: cam, port: 0 },
            CableType::Straight,
        )
        .unwrap();
        if let Some(d) = t.device_mut(srv) {
            d.name = "srv".to_string();
            d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 1, 10), 24));
            d.server.dhcp.enabled = true;
            d.server.dhcp.network = Ipv4Net::new(Ipv4Addr::new(192, 168, 1, 0), 24);
            d.server.dhcp.start = Ipv4Addr::new(192, 168, 1, 100);
            d.server.dhcp.size = 10;
            d.server.dhcp.gateway = Some(Ipv4Addr::new(192, 168, 1, 1));
            d.server.dhcp.dns = Some(Ipv4Addr::new(192, 168, 1, 10));
            d.server.dns.enabled = true;
            d.server.dns.records.push(("srv".to_string(), Ipv4Addr::new(192, 168, 1, 10)));
            d.server.http.enabled = true;
            d.server.iot.enabled = true;
            d.server.iot.remote_api = true;
            d.server.email.enabled = true;
            d.server.email.domain = "nts.local".to_string();
        }
        if let Some(d) = t.device_mut(cam) {
            d.name = "cam".to_string();
            d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 1, 50), 24));
            d.dns = Some(Ipv4Addr::new(192, 168, 1, 10));
        }
        (t, srv, sw, pc, cam)
    }

    #[test]
    fn server_services_dhcp_dns_http() {
        let (mut t, _srv, _sw, pc, _cam) = service_lab();
        let msg = dhcp_assign(&mut t, pc).expect("DHCP должен выдать адрес");
        assert!(msg.contains("192.168.1.100"), "{msg}");
        let d = t.device(pc).unwrap();
        assert_eq!(d.ports[0].ip.unwrap().addr, Ipv4Addr::new(192, 168, 1, 100));
        assert_eq!(d.gateway, Some(Ipv4Addr::new(192, 168, 1, 1)));
        assert_eq!(dns_lookup(&t, "srv"), Some(Ipv4Addr::new(192, 168, 1, 10)));
        assert!(dns_lookup(&t, "nope").is_none());
        let page = http_get(&t, pc, "http://srv/").expect("HTTP index");
        assert!(page.body.contains("NTS"), "{}", page.body);
        let iot = http_get(&t, pc, "http://srv/iot").expect("IoT page");
        assert!(iot.iot);
    }

    #[test]
    fn iot_registration_requires_dns_and_remote_api() {
        let (mut t, srv, _sw, _pc, cam) = service_lab();
        // без DNS-записи регистрация не проходит
        if let Some(d) = t.device_mut(srv) {
            d.server.dns.records.clear();
        }
        let err = iot_register(&mut t, cam, srv).unwrap_err();
        assert!(err.contains("DNS"), "{err}");
        // добавляем запись — регистрация успешна
        if let Some(d) = t.device_mut(srv) {
            d.server.dns.records.push(("srv".to_string(), Ipv4Addr::new(192, 168, 1, 10)));
        }
        iot_register(&mut t, cam, srv).expect("регистрация");
        assert!(t.device(cam).unwrap().iot.registered);
        assert_eq!(iot_devices_of(&t, srv), vec![cam]);
        let m = iot_toggle(&mut t, cam).expect("remote api включён");
        assert!(m.contains("on"));
        // выключаем Remote Control API — управление недоступно
        if let Some(d) = t.device_mut(srv) {
            d.server.iot.remote_api = false;
        }
        assert!(iot_toggle(&mut t, cam).is_err());
        assert!(iot_read(&t, cam).is_ok());
    }

    #[test]
    fn email_between_pc_and_iot() {
        let (mut t, _srv, _sw, pc, cam) = service_lab();
        dhcp_assign(&mut t, pc).expect("pc dhcp");
        send_email(&mut t, pc, "cam@nts.local", "Test", "Hello").expect("send");
        let inbox = device_mail(&t, cam);
        assert_eq!(inbox.len(), 1);
        assert_eq!(inbox[0].subject, "Test");
    }

    #[test]
    fn home_gateway_bridges_iot_devices() {
        let mut t = Topology::empty();
        let srv = t.add_device(DevKind::Server, (0.0, 0.0));
        let sw = t.add_device(DevKind::Mes2408, (0.0, 150.0));
        let gw = t.add_device(DevKind::HomeGateway, (250.0, 150.0));
        let sensor = t.add_device(DevKind::IotSensor, (400.0, 150.0));
        for (a, ap, b, bp) in [
            (srv, 0usize, sw, 0usize),
            (sw, 1, gw, 0),
            (gw, 1, sensor, 0),
        ] {
            t.connect(
                Endpoint { dev: a, port: ap },
                Endpoint { dev: b, port: bp },
                CableType::Straight,
            )
            .unwrap();
        }
        if let Some(d) = t.device_mut(srv) {
            d.name = "srv".to_string();
            d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 1, 10), 24));
            d.server.dns.enabled = true;
            d.server.dns.records.push(("gw".to_string(), Ipv4Addr::new(192, 168, 1, 1)));
            d.server.dns.records.push(("srv".to_string(), Ipv4Addr::new(192, 168, 1, 10)));
            d.server.iot.enabled = true;
            d.server.iot.remote_api = true;
        }
        if let Some(d) = t.device_mut(sw) {
            d.ports[0].mode = PortMode::Access(10);
            d.ports[1].mode = PortMode::Access(10);
        }
        if let Some(d) = t.device_mut(gw) {
            d.name = "gw".to_string();
            for p in &mut d.ports {
                p.mode = PortMode::Access(10);
            }
            d.ensure_vlan(10).ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 1, 1), 24));
            d.server.iot.enabled = true;
        }
        if let Some(d) = t.device_mut(sensor) {
            d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 1, 50), 24));
            d.dns = Some(Ipv4Addr::new(192, 168, 1, 10));
        }
        iot_register(&mut t, sensor, gw).expect("регистрация через Home Gateway");
        assert!(t.device(sensor).unwrap().iot.registered);
        iot_register(&mut t, sensor, srv).expect("регистрация на сервере через шлюз");
        assert_eq!(t.device(sensor).unwrap().iot.server, Some(srv));
    }

    #[test]
    fn same_vlan_without_trunk_via_cli() {
        use crate::cli::CliSession;
        let mut t = Topology::empty();
        let sw = t.add_device(DevKind::Mes2408, (0.0, 0.0));
        let pc1 = t.add_device(DevKind::Pc, (-100.0, 150.0));
        let pc2 = t.add_device(DevKind::Pc, (100.0, 150.0));
        t.connect(
            Endpoint { dev: sw, port: 0 },
            Endpoint { dev: pc1, port: 0 },
            CableType::Straight,
        )
        .unwrap();
        t.connect(
            Endpoint { dev: sw, port: 1 },
            Endpoint { dev: pc2, port: 0 },
            CableType::Straight,
        )
        .unwrap();

        let mut s = CliSession::new(&t, sw);
        s.execute(&mut t, "enable");
        s.execute(&mut t, "configure terminal");
        s.execute(&mut t, "vlan 100");
        s.execute(&mut t, "name OFFICE");
        s.execute(&mut t, "exit");
        for port in ["gi1/0/1", "gi1/0/2"] {
            s.execute(&mut t, &format!("interface {port}"));
            s.execute(&mut t, "switchport mode access");
            s.execute(&mut t, "switchport access vlan 100");
            s.execute(&mut t, "exit");
        }
        for (id, ip) in [
            (pc1, "192.168.100.10"),
            (pc2, "192.168.100.20"),
        ] {
            let mut sp = CliSession::new(&t, id);
            sp.execute(&mut t, "enable");
            sp.execute(&mut t, "configure terminal");
            sp.execute(&mut t, "interface eth0");
            sp.execute(&mut t, &format!("ip address {ip} 255.255.255.0"));
            sp.execute(&mut t, "exit");
        }
        assert_eq!(
            t.device(sw).unwrap().ports[0].mode,
            PortMode::Access(100)
        );
        let r = simulate_ping(&t, pc1, Ipv4Addr::new(192, 168, 100, 20), None);
        assert!(r.success, "один VLAN без trunk должен работать: {}", r.message);
    }

    #[test]
    fn trunk_extends_same_vlan_and_isolates_others() {
        let mut t = Topology::empty();
        let s1 = t.add_device(DevKind::Mes2408, (0.0, 0.0));
        let s2 = t.add_device(DevKind::Mes2408, (220.0, 0.0));
        let p1 = t.add_device(DevKind::Pc, (0.0, 120.0));
        let p2 = t.add_device(DevKind::Pc, (220.0, 120.0));
        let p3 = t.add_device(DevKind::Pc, (220.0, 240.0));
        for (dev, port) in [(p1, 0usize), (p2, 0), (p3, 0)] {
            let _ = dev;
            let _ = port;
        }
        t.connect(
            Endpoint { dev: s1, port: 0 },
            Endpoint { dev: p1, port: 0 },
            CableType::Straight,
        )
        .unwrap();
        t.connect(
            Endpoint { dev: s2, port: 0 },
            Endpoint { dev: p2, port: 0 },
            CableType::Straight,
        )
        .unwrap();
        t.connect(
            Endpoint { dev: s2, port: 2 },
            Endpoint { dev: p3, port: 0 },
            CableType::Straight,
        )
        .unwrap();
        t.connect(
            Endpoint { dev: s1, port: 1 },
            Endpoint { dev: s2, port: 1 },
            CableType::Crossover,
        )
        .unwrap();
        if let Some(d) = t.device_mut(s1) {
            d.ports[0].mode = PortMode::Access(10);
            d.ports[1].mode = PortMode::Trunk {
                native: 1,
                allowed: vec![10, 20],
            };
        }
        if let Some(d) = t.device_mut(s2) {
            d.ports[0].mode = PortMode::Access(10);
            d.ports[1].mode = PortMode::Trunk {
                native: 1,
                allowed: vec![10, 20],
            };
            d.ports[2].mode = PortMode::Access(20);
        }
        for (id, ip) in [
            (p1, Ipv4Addr::new(192, 168, 1, 10)),
            (p2, Ipv4Addr::new(192, 168, 1, 11)),
            (p3, Ipv4Addr::new(192, 168, 1, 12)),
        ] {
            if let Some(d) = t.device_mut(id) {
                d.ports[0].ip = Some(Ipv4Net::new(ip, 24));
            }
        }
        let same = simulate_ping(&t, p1, Ipv4Addr::new(192, 168, 1, 11), None);
        assert!(same.success, "VLAN10 через trunk должен работать: {}", same.message);
        let other = simulate_ping(&t, p1, Ipv4Addr::new(192, 168, 1, 12), None);
        assert!(!other.success, "VLAN20 не должен быть виден: {}", other.message);
    }

    /// Router-on-a-stick поверх trunk: несколько SVI на одном транке,
    /// маршрутизация между VLAN.
    #[test]
    fn router_on_a_stick_over_trunk() {
        let mut t = Topology::empty();
        let sw = t.add_device(DevKind::Mes2408, (0.0, 0.0));
        let r1 = t.add_device(DevKind::Esr100, (220.0, 0.0));
        let p1 = t.add_device(DevKind::Pc, (0.0, 150.0));
        let p2 = t.add_device(DevKind::Pc, (0.0, 260.0));
        t.connect(
            Endpoint { dev: sw, port: 0 },
            Endpoint { dev: p1, port: 0 },
            CableType::Straight,
        )
        .unwrap();
        t.connect(
            Endpoint { dev: sw, port: 1 },
            Endpoint { dev: p2, port: 0 },
            CableType::Straight,
        )
        .unwrap();
        t.connect(
            Endpoint { dev: sw, port: 2 },
            Endpoint { dev: r1, port: 0 },
            CableType::Crossover,
        )
        .unwrap();
        if let Some(d) = t.device_mut(sw) {
            d.ports[0].mode = PortMode::Access(10);
            d.ports[1].mode = PortMode::Access(20);
            d.ports[2].mode = PortMode::Trunk {
                native: 1,
                allowed: vec![10, 20],
            };
        }
        if let Some(d) = t.device_mut(r1) {
            d.ports[0].mode = PortMode::Trunk {
                native: 1,
                allowed: vec![10, 20],
            };
            d.ensure_vlan(10).ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 10, 1), 24));
            d.ensure_vlan(20).ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 20, 1), 24));
        }
        if let Some(d) = t.device_mut(p1) {
            d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 10, 10), 24));
            d.gateway = Some(Ipv4Addr::new(192, 168, 10, 1));
        }
        if let Some(d) = t.device_mut(p2) {
            d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 20, 10), 24));
            d.gateway = Some(Ipv4Addr::new(192, 168, 20, 1));
        }
        let r = simulate_ping(&t, p1, Ipv4Addr::new(192, 168, 20, 10), None);
        assert!(r.success, "маршрутизация между VLAN через SVI: {}", r.message);
        let gw = simulate_ping(&t, p1, Ipv4Addr::new(192, 168, 10, 1), None);
        assert!(gw.success, "шлюз своего VLAN: {}", gw.message);
    }

    #[test]
    fn pc_reaches_gateway_through_access_port() {
        let mut t = Topology::empty();
        let sw = t.add_device(DevKind::Mes2408, (100.0, 0.0));
        let r1 = t.add_device(DevKind::Esr100, (100.0, -150.0));
        let pc = t.add_device(DevKind::Pc, (100.0, 150.0));
        t.connect(
            Endpoint { dev: sw, port: 0 },
            Endpoint { dev: r1, port: 0 },
            CableType::Straight,
        )
        .unwrap();
        t.connect(
            Endpoint { dev: sw, port: 1 },
            Endpoint { dev: pc, port: 0 },
            CableType::Straight,
        )
        .unwrap();
        if let Some(d) = t.device_mut(sw) {
            d.ports[0].mode = PortMode::Access(10);
            d.ports[1].mode = PortMode::Access(10);
        }
        if let Some(d) = t.device_mut(r1) {
            d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 10, 1), 24));
        }
        if let Some(d) = t.device_mut(pc) {
            d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 10, 10), 24));
            d.gateway = Some(Ipv4Addr::new(192, 168, 10, 1));
        }
        let r = simulate_ping(&t, pc, Ipv4Addr::new(192, 168, 10, 1), None);
        assert!(r.success, "ПК должен видеть шлюз в своём VLAN: {}", r.message);
        let back = simulate_ping(&t, r1, Ipv4Addr::new(192, 168, 10, 10), None);
        assert!(back.success, "ответ от шлюза к ПК: {}", back.message);
    }

    #[test]
    fn vlan_isolation_on_one_switch() {
        let mut t = Topology::empty();
        let sw = t.add_device(DevKind::Mes2408, (100.0, 0.0));
        let p1 = t.add_device(DevKind::Pc, (0.0, 100.0));
        let p2 = t.add_device(DevKind::Pc, (200.0, 100.0));
        t.connect(
            Endpoint { dev: sw, port: 0 },
            Endpoint { dev: p1, port: 0 },
            CableType::Straight,
        )
        .unwrap();
        t.connect(
            Endpoint { dev: sw, port: 1 },
            Endpoint { dev: p2, port: 0 },
            CableType::Straight,
        )
        .unwrap();
        if let Some(d) = t.device_mut(sw) {
            d.ports[0].mode = PortMode::Access(10);
            d.ports[1].mode = PortMode::Access(20);
        }
        if let Some(d) = t.device_mut(p1) {
            d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 1, 10), 24));
        }
        if let Some(d) = t.device_mut(p2) {
            d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 1, 20), 24));
        }
        let r = simulate_ping(&t, p1, Ipv4Addr::new(192, 168, 1, 20), None);
        assert!(!r.success, "разные VLAN не должны видеть друг друга: {}", r.message);

        // В одном VLAN — должны.
        if let Some(d) = t.device_mut(sw) {
            d.ports[1].mode = PortMode::Access(10);
        }
        let ok = simulate_ping(&t, p1, Ipv4Addr::new(192, 168, 1, 20), None);
        assert!(ok.success, "в одном VLAN ping должен работать: {}", ok.message);
    }

    #[test]
    fn vlan_isolation_across_trunk() {
        let mut t = Topology::empty();
        let s1 = t.add_device(DevKind::Mes2408, (0.0, 0.0));
        let s2 = t.add_device(DevKind::Mes2408, (200.0, 0.0));
        let p1 = t.add_device(DevKind::Pc, (0.0, 120.0));
        let p2 = t.add_device(DevKind::Pc, (200.0, 120.0));
        t.connect(
            Endpoint { dev: s1, port: 0 },
            Endpoint { dev: p1, port: 0 },
            CableType::Straight,
        )
        .unwrap();
        t.connect(
            Endpoint { dev: s2, port: 0 },
            Endpoint { dev: p2, port: 0 },
            CableType::Straight,
        )
        .unwrap();
        t.connect(
            Endpoint { dev: s1, port: 1 },
            Endpoint { dev: s2, port: 1 },
            CableType::Crossover,
        )
        .unwrap();
        if let Some(d) = t.device_mut(s1) {
            d.ports[0].mode = PortMode::Access(10);
            d.ports[1].mode = PortMode::Trunk {
                native: 1,
                allowed: vec![10, 20],
            };
        }
        if let Some(d) = t.device_mut(s2) {
            d.ports[0].mode = PortMode::Access(20);
            d.ports[1].mode = PortMode::Trunk {
                native: 1,
                allowed: vec![10, 20],
            };
        }
        if let Some(d) = t.device_mut(p1) {
            d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 1, 10), 24));
        }
        if let Some(d) = t.device_mut(p2) {
            d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 1, 20), 24));
        }
        let r = simulate_ping(&t, p1, Ipv4Addr::new(192, 168, 1, 20), None);
        assert!(!r.success, "VLAN 10 и 20 через trunk не должны пересекаться: {}", r.message);
    }

    #[test]
    fn ping_in_same_lan() {        let (t, _r1, _s1, pc1) = lab();
        let r = simulate_ping(&t, pc1, Ipv4Addr::new(192, 168, 1, 1), None);
        assert!(r.success, "{}", r.message);
        assert!(r.path.len() >= 3);
    }

    #[test]
    fn ping_unknown_ip_fails() {
        let (t, _r1, _s1, pc1) = lab();
        let r = simulate_ping(&t, pc1, Ipv4Addr::new(10, 9, 9, 9), None);
        assert!(!r.success);
    }

    #[test]
    fn ospf_and_ipsec_path() {
        let mut t = Topology::empty();
        let r1 = t.add_device(DevKind::Esr100, (0.0, 0.0));
        let r2 = t.add_device(DevKind::Esr100, (300.0, 0.0));
        let pc = t.add_device(DevKind::Pc, (500.0, 0.0));
        t.connect(
            Endpoint { dev: r1, port: 1 },
            Endpoint { dev: r2, port: 0 },
            CableType::Crossover,
        )
        .unwrap();
        t.connect(
            Endpoint { dev: r2, port: 1 },
            Endpoint { dev: pc, port: 0 },
            CableType::Straight,
        )
        .unwrap();
        {
            let d = t.device_mut(r1).unwrap();
            d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 10, 1), 24));
            d.ports[1].ip = Some(Ipv4Net::new(Ipv4Addr::new(10, 0, 0, 1), 30));
            d.ports[1].ospf_area = Some(0);
            d.ospf.enabled = true;
            d.ipsec.maps.push(CryptoMap {
                name: "CM".into(),
                seq: 10,
                peer: Ipv4Addr::new(10, 0, 0, 2),
                transform: "TS".into(),
                acl: None,
                psk: "secret".into(),
                enabled: true,
            });
            d.ports[1].crypto_map = Some("CM".into());
        }
        {
            let d = t.device_mut(r2).unwrap();
            d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(10, 0, 0, 2), 30));
            d.ports[0].ospf_area = Some(0);
            d.ports[1].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 20, 1), 24));
            d.ospf.enabled = true;
            d.ipsec.maps.push(CryptoMap {
                name: "CM".into(),
                seq: 10,
                peer: Ipv4Addr::new(10, 0, 0, 1),
                transform: "TS".into(),
                acl: None,
                psk: "secret".into(),
                enabled: true,
            });
            d.ports[0].crypto_map = Some("CM".into());
        }
        {
            let d = t.device_mut(pc).unwrap();
            d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 20, 10), 24));
            d.gateway = Some(Ipv4Addr::new(192, 168, 20, 1));
        }
        let r = simulate_ping(&t, r1, Ipv4Addr::new(192, 168, 20, 10), None);
        assert!(r.success, "{}", r.message);
        assert!(r.encrypted, "трафик должен быть зашифрован IPsec");
        assert!(r.path.contains(&r2));
    }

    #[test]
    fn audit_p0_bidirectional_ping_shutdown_and_acl_implicit_deny() {
        // 1. Односторонний маршрут (без обратного маршрута на R2) -> ping ДОЛЖЕН падать на Echo Reply.
        let mut t = Topology::empty();
        let pc1 = t.add_device(DevKind::Pc, (0.0, 0.0));
        let r1 = t.add_device(DevKind::Esr100, (150.0, 0.0));
        let r2 = t.add_device(DevKind::Esr100, (300.0, 0.0));
        let pc2 = t.add_device(DevKind::Pc, (450.0, 0.0));
        let _ = t.connect(Endpoint { dev: pc1, port: 0 }, Endpoint { dev: r1, port: 0 }, CableType::Straight);
        let _ = t.connect(Endpoint { dev: r1, port: 1 }, Endpoint { dev: r2, port: 0 }, CableType::Crossover);
        let _ = t.connect(Endpoint { dev: r2, port: 1 }, Endpoint { dev: pc2, port: 0 }, CableType::Straight);
        t.device_mut(pc1).unwrap().ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 1, 10), 24));
        t.device_mut(pc1).unwrap().gateway = Some(Ipv4Addr::new(192, 168, 1, 1));
        t.device_mut(r1).unwrap().ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 1, 1), 24));
        t.device_mut(r1).unwrap().ports[1].ip = Some(Ipv4Net::new(Ipv4Addr::new(10, 0, 0, 1), 30));
        t.device_mut(r1).unwrap().routes.push(Route::static_route(
            Ipv4Net::new(Ipv4Addr::new(192, 168, 2, 0), 24),
            Some(Ipv4Addr::new(10, 0, 0, 2)),
            None,
        ));
        t.device_mut(r2).unwrap().ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(10, 0, 0, 2), 30));
        t.device_mut(r2).unwrap().ports[1].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 2, 1), 24));
        t.device_mut(pc2).unwrap().ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 2, 10), 24));
        t.device_mut(pc2).unwrap().gateway = Some(Ipv4Addr::new(192, 168, 2, 1));

        let asym = simulate_ping(&t, pc1, Ipv4Addr::new(192, 168, 2, 10), None);
        assert!(!asym.success, "без обратного маршрута на R2 ping должен падать");
        assert!(asym.message.contains("Обратный маршрут"), "{}", asym.message);

        // Добавляем обратный маршрут -> ping проходит!
        t.device_mut(r2).unwrap().routes.push(Route::static_route(
            Ipv4Net::new(Ipv4Addr::new(192, 168, 1, 0), 24),
            Some(Ipv4Addr::new(10, 0, 0, 1)),
            None,
        ));
        assert!(simulate_ping(&t, pc1, Ipv4Addr::new(192, 168, 2, 10), None).success);

        // 2. Shutdown-интерфейс не отвечает на ping.
        t.device_mut(r2).unwrap().ports[1].enabled = false;
        assert!(!simulate_ping(&t, pc1, Ipv4Addr::new(192, 168, 2, 1), None).success);
        t.device_mut(r2).unwrap().ports[1].enabled = true;

        // 3. ACL Implicit Deny & строгая проверка dst_port (eq 80 не должен срабатывать на dport=None).
        let mut acl = Acl::new("STRICT", AclKind::Extended);
        acl.rules.push(AclRule {
            action: AclAction::Permit,
            proto: "tcp".into(),
            src: None,
            dst: None,
            dst_port: Some(80),
        });
        assert!(acl.permits("tcp", Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(2, 2, 2, 2), Some(80)));
        assert!(!acl.permits("tcp", Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(2, 2, 2, 2), None));
        assert!(!acl.permits("icmp", Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(2, 2, 2, 2), None));
    }

    #[test]
    fn audit_p0_ospf_over_switch_area_check_and_stp_loop() {
        // 1. OSPF через L2-коммутатор работает при совпадении area и не работает при разных area.
        let mut t = Topology::empty();
        let r1 = t.add_device(DevKind::Esr100, (0.0, 0.0));
        let sw = t.add_device(DevKind::Mes2408, (150.0, 0.0));
        let r2 = t.add_device(DevKind::Esr100, (300.0, 0.0));
        let _ = t.connect(Endpoint { dev: r1, port: 0 }, Endpoint { dev: sw, port: 0 }, CableType::Straight);
        let _ = t.connect(Endpoint { dev: sw, port: 1 }, Endpoint { dev: r2, port: 0 }, CableType::Straight);
        {
            let d = t.device_mut(r1).unwrap();
            d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(10, 0, 0, 1), 24));
            d.ports[0].ospf_area = Some(0);
            d.ports[1].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 10, 1), 24));
            d.ospf.enabled = true;
        }
        {
            let d = t.device_mut(r2).unwrap();
            d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(10, 0, 0, 2), 24));
            d.ports[0].ospf_area = Some(1); // другая area!
            d.ports[1].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 20, 1), 24));
            d.ospf.enabled = true;
        }
        assert!(ospf_routes(&t, r1).is_empty(), "разные OSPF area не должны образовывать соседство");
        t.device_mut(r2).unwrap().ports[0].ospf_area = Some(0);
        let routes = ospf_routes(&t, r1);
        assert!(
            routes.iter().any(|r| r.dest == Ipv4Net::new(Ipv4Addr::new(192, 168, 20, 0), 24)),
            "OSPF через L2-коммутатор должен выучить сеть 192.168.20.0/24: {routes:?}"
        );

        // 2. STP: кольцо из 3 коммутаторов — одна избыточная связь должна быть заблокирована.
        let mut stp_t = Topology::empty();
        let s1 = stp_t.add_device(DevKind::Mes2408, (0.0, 0.0));
        let s2 = stp_t.add_device(DevKind::Mes2408, (200.0, 0.0));
        let s3 = stp_t.add_device(DevKind::Mes2408, (100.0, 150.0));
        stp_t.device_mut(s1).unwrap().stp.priority = 4096; // Root Bridge
        let _ = stp_t.connect(Endpoint { dev: s1, port: 0 }, Endpoint { dev: s2, port: 0 }, CableType::Straight);
        let _ = stp_t.connect(Endpoint { dev: s1, port: 1 }, Endpoint { dev: s3, port: 0 }, CableType::Straight);
        let _ = stp_t.connect(Endpoint { dev: s2, port: 1 }, Endpoint { dev: s3, port: 1 }, CableType::Straight);
        let blocked = stp_blocked_links(&stp_t);
        assert_eq!(blocked.len(), 1, "в треугольнике коммутаторов STP должен заблокировать ровно 1 петлевую связь");
    }

    #[test]
    fn gre_tunnel_carries_traffic() {
        let mut t = Topology::empty();
        let r1 = t.add_device(DevKind::Esr100, (0.0, 0.0));
        let r2 = t.add_device(DevKind::Esr100, (300.0, 0.0));
        let pc = t.add_device(DevKind::Pc, (500.0, 0.0));
        t.connect(
            Endpoint { dev: r1, port: 1 },
            Endpoint { dev: r2, port: 0 },
            CableType::Crossover,
        )
        .unwrap();
        t.connect(
            Endpoint { dev: r2, port: 1 },
            Endpoint { dev: pc, port: 0 },
            CableType::Straight,
        )
        .unwrap();
        {
            let d = t.device_mut(r1).unwrap();
            d.ports[1].ip = Some(Ipv4Net::new(Ipv4Addr::new(10, 0, 0, 1), 30));
            d.tunnels.push(Tunnel {
                id: 1,
                mode: TunnelMode::Gre,
                source: Some(Ipv4Addr::new(10, 0, 0, 1)),
                dest: Some(Ipv4Addr::new(10, 0, 0, 2)),
                ip: Some(Ipv4Net::new(Ipv4Addr::new(172, 16, 0, 1), 30)),
                enabled: true,
                keepalive: false,
            });
            d.routes.push(Route::static_route(
                Ipv4Net::new(Ipv4Addr::new(192, 168, 30, 0), 24),
                None,
                Some("tunnel1".to_string()),
            ));
        }
        {
            let d = t.device_mut(r2).unwrap();
            d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(10, 0, 0, 2), 30));
            d.ports[1].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 30, 1), 24));
            d.tunnels.push(Tunnel {
                id: 1,
                mode: TunnelMode::Gre,
                source: Some(Ipv4Addr::new(10, 0, 0, 2)),
                dest: Some(Ipv4Addr::new(10, 0, 0, 1)),
                ip: Some(Ipv4Net::new(Ipv4Addr::new(172, 16, 0, 2), 30)),
                enabled: true,
                keepalive: false,
            });
        }
        {
            let d = t.device_mut(pc).unwrap();
            d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 30, 10), 24));
            d.gateway = Some(Ipv4Addr::new(192, 168, 30, 1));
        }
        let r = simulate_ping(&t, r1, Ipv4Addr::new(192, 168, 30, 10), None);
        assert!(r.success, "{}", r.message);
        assert!(r.tunnel, "маршрут должен идти через GRE-туннель");
    }

    #[test]
    fn sip_call_between_phones() {
        use crate::model::{DevKind, VoipCfg};
        let mut t = Topology::empty();
        let sw = t.add_device(DevKind::Mes2408, (0.0, 0.0));
        let pbx = t.add_device(DevKind::Pbx, (200.0, 0.0));
        let p1 = t.add_device(DevKind::IpPhone, (0.0, 150.0));
        let p2 = t.add_device(DevKind::IpPhone, (0.0, 250.0));
        for (port, dev) in [(0usize, pbx), (1, p1), (2, p2)] {
            t.connect(
                Endpoint { dev: sw, port },
                Endpoint { dev, port: 0 },
                CableType::Straight,
            )
            .unwrap();
        }
        if let Some(d) = t.device_mut(pbx) {
            d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 20, 5), 24));
        }
        for (id, num, ip) in [
            (p1, "101", Ipv4Addr::new(192, 168, 20, 11)),
            (p2, "102", Ipv4Addr::new(192, 168, 20, 12)),
        ] {
            if let Some(d) = t.device_mut(id) {
                d.ports[0].ip = Some(Ipv4Net::new(ip, 24));
                d.voip = VoipCfg {
                    protocol: "sip".into(),
                    number: num.into(),
                    registrar: Some(Ipv4Addr::new(192, 168, 20, 5)),
                    codec: "g711".into(),
                    registered: true,
                    auto_answer: false,
                };
            }
        }
        let r = simulate_call(&t, p1, "102");
        assert!(r.success, "{}", r.message);
        assert_eq!(r.protocol, "sip");
        assert!(r.path.contains(&pbx));
        assert!(!simulate_call(&t, p1, "999").success);
    }

    #[test]
    fn acl_denies_icmp() {        let mut t = Topology::empty();
        let r1 = t.add_device(DevKind::Esr100, (0.0, 0.0));
        let r2 = t.add_device(DevKind::Esr100, (300.0, 0.0));
        t.connect(
            Endpoint { dev: r1, port: 1 },
            Endpoint { dev: r2, port: 0 },
            CableType::Crossover,
        )
        .unwrap();
        {
            let d = t.device_mut(r1).unwrap();
            d.ports[1].ip = Some(Ipv4Net::new(Ipv4Addr::new(10, 0, 0, 1), 30));
            d.routes.push(Route::static_route(
                Ipv4Net::new(Ipv4Addr::new(10, 9, 9, 0), 24),
                Some(Ipv4Addr::new(10, 0, 0, 2)),
                None,
            ));
            let mut acl = Acl::new("DENY_ICMP", AclKind::Extended);
            acl.rules.push(AclRule {
                action: AclAction::Deny,
                proto: "icmp".to_string(),
                src: None,
                dst: None,
                dst_port: None,
            });
            d.acls.push(acl);
            d.ports[1].acl_out = Some("DENY_ICMP".to_string());
        }
        {
            let d = t.device_mut(r2).unwrap();
            d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(10, 0, 0, 2), 30));
            d.ports[1].ip = Some(Ipv4Net::new(Ipv4Addr::new(10, 9, 9, 1), 30));
        }
        let r = simulate_ping(&t, r1, Ipv4Addr::new(10, 9, 9, 1), None);
        assert!(!r.success);
        assert!(r.message.contains("ACL"), "{}", r.message);
    }

    #[test]
    fn audit_p0_iteration2_nat_denat_bidirectional_stp_svi_and_strict_services() {
        use crate::model::{Acl, AclAction, AclKind, AclRule, DevKind, PortMedia, PortMode, Vlan};

        // 1. 2-этапный обратный путь NAT: если внутренний ACL на NAT-роутере блокирует
        //    de-NAT ответ в LAN, ping должен завершиться ошибкой.
        {
            let mut t = Topology::empty();
            let pc = t.add_device(DevKind::Pc, (0.0, 0.0));
            let nat = t.add_device(DevKind::Esr100, (200.0, 0.0));
            let srv = t.add_device(DevKind::Server, (400.0, 0.0));
            t.connect(Endpoint { dev: pc, port: 0 }, Endpoint { dev: nat, port: 0 }, CableType::Straight).unwrap();
            t.connect(Endpoint { dev: nat, port: 1 }, Endpoint { dev: srv, port: 0 }, CableType::Straight).unwrap();
            {
                let d = t.device_mut(pc).unwrap();
                d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 1, 10), 24));
                d.gateway = Some(Ipv4Addr::new(192, 168, 1, 1));
            }
            {
                let d = t.device_mut(nat).unwrap();
                d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 1, 1), 24));
                d.ports[1].ip = Some(Ipv4Net::new(Ipv4Addr::new(203, 0, 113, 2), 24));
                d.nat.enabled = true;
                d.nat.inside = d.ports[0].name.clone();
                d.nat.outside = d.ports[1].name.clone();
            }
            {
                let d = t.device_mut(srv).unwrap();
                d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(203, 0, 113, 10), 24));
                d.gateway = Some(Ipv4Addr::new(203, 0, 113, 2));
            }
            let ok = simulate_ping(&t, pc, Ipv4Addr::new(203, 0, 113, 10), None);
            assert!(ok.success, "NAT ping должен проходить без ACL: {}", ok.message);

            // Вешаем outbound ACL на внутренний LAN-порт NAT-роутера, блокирующий ICMP в LAN
            {
                let d = t.device_mut(nat).unwrap();
                let mut acl = Acl::new("BLOCK_LAN_ICMP", AclKind::Extended);
                acl.rules.push(AclRule {
                    action: AclAction::Deny,
                    proto: "icmp".into(),
                    src: None,
                    dst: None,
                    dst_port: None,
                });
                d.acls.push(acl);
                d.ports[0].acl_out = Some("BLOCK_LAN_ICMP".into());
            }
            let blocked = simulate_ping(&t, pc, Ipv4Addr::new(203, 0, 113, 10), None);
            assert!(
                !blocked.success,
                "de-NAT ответ должен блокироваться внутренним ACL: {}",
                blocked.message
            );
        }

        // 2. Двусторонний simulate_transport: HTTP GET должен падать, если у сервера нет обратного маршрута.
        {
            let mut t = Topology::empty();
            let pc = t.add_device(DevKind::Pc, (0.0, 0.0));
            let r1 = t.add_device(DevKind::Esr100, (200.0, 0.0));
            let srv = t.add_device(DevKind::Server, (400.0, 0.0));
            t.connect(Endpoint { dev: pc, port: 0 }, Endpoint { dev: r1, port: 0 }, CableType::Straight).unwrap();
            t.connect(Endpoint { dev: r1, port: 1 }, Endpoint { dev: srv, port: 0 }, CableType::Straight).unwrap();
            {
                let d = t.device_mut(pc).unwrap();
                d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(10, 1, 0, 10), 24));
                d.gateway = Some(Ipv4Addr::new(10, 1, 0, 1));
            }
            {
                let d = t.device_mut(r1).unwrap();
                d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(10, 1, 0, 1), 24));
                d.ports[1].ip = Some(Ipv4Net::new(Ipv4Addr::new(10, 2, 0, 1), 24));
            }
            {
                let d = t.device_mut(srv).unwrap();
                d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(10, 2, 0, 10), 24));
                d.gateway = None; // Нет обратного маршрута до 10.1.0.0/24
                d.server.http.enabled = true;
            }
            let res = http_get(&t, pc, "http://10.2.0.10/");
            assert!(res.is_err(), "HTTP должен падать без обратного маршрута с сервера");

            t.device_mut(srv).unwrap().gateway = Some(Ipv4Addr::new(10, 2, 0, 1));
            let res_ok = http_get(&t, pc, "http://10.2.0.10/");
            assert!(
                res_ok.is_ok(),
                "HTTP должен работать при наличии обратного маршрута: {:?}",
                res_ok
            );
        }

        // 3. STP: учёт стоимости портов (Fiber=4 < Copper=19), фильтрация несовместимых VLAN и show_stp BLK.
        {
            let mut t = Topology::empty();
            let sw1 = t.add_device(DevKind::Mes2408, (0.0, 0.0));
            let sw2 = t.add_device(DevKind::Mes2408, (200.0, 0.0));
            let sw3 = t.add_device(DevKind::Mes2408, (100.0, 150.0));
            t.device_mut(sw1).unwrap().stp.priority = 4096; // Root
            t.device_mut(sw2).unwrap().stp.priority = 32768;
            t.device_mut(sw3).unwrap().stp.priority = 32768;
            // sw1 --Fiber(cost 4)-- sw2, sw1 --Copper(cost 19)-- sw3, sw2 --Fiber(cost 4)-- sw3
            // Путь sw1->sw2->sw3 стоит 4+4=8 < 19, поэтому линк sw1--sw3 (медь) должен быть заблокирован!
            t.device_mut(sw1).unwrap().ports[0].media = PortMedia::Fiber;
            t.device_mut(sw2).unwrap().ports[0].media = PortMedia::Fiber;
            t.device_mut(sw2).unwrap().ports[1].media = PortMedia::Fiber;
            t.device_mut(sw3).unwrap().ports[1].media = PortMedia::Fiber;
            let l_fiber_12 = t.connect(Endpoint { dev: sw1, port: 0 }, Endpoint { dev: sw2, port: 0 }, CableType::Fiber).unwrap();
            let l_fiber_23 = t.connect(Endpoint { dev: sw2, port: 1 }, Endpoint { dev: sw3, port: 1 }, CableType::Fiber).unwrap();
            let l_copper_13 = t.connect(Endpoint { dev: sw1, port: 1 }, Endpoint { dev: sw3, port: 0 }, CableType::Crossover).unwrap();
            // Несовместимый линк Access(10) <-> Access(20) между sw1 и sw2 не должен попадать в STP-дерево
            t.device_mut(sw1).unwrap().ports[2].mode = PortMode::Access(10);
            t.device_mut(sw2).unwrap().ports[2].mode = PortMode::Access(20);
            let l_mismatch = t.connect(Endpoint { dev: sw1, port: 2 }, Endpoint { dev: sw2, port: 2 }, CableType::Crossover).unwrap();

            let blocked = stp_blocked_links(&t);
            assert!(blocked.contains(&l_copper_13), "Дорогой медный линк sw1-sw3 должен быть заблокирован");
            assert!(!blocked.contains(&l_fiber_12));
            assert!(!blocked.contains(&l_fiber_23));
            assert!(!blocked.contains(&l_mismatch), "Несовместимый по VLAN линк не должен участвовать в STP");

            let out = crate::cli::show_stp(&t, sw3);
            assert!(out.contains("BLK"), "show_stp должен отображать BLK: {out}");
            assert!(out.contains("4096"), "show_stp должен отображать приоритет Root Bridge: {out}");
        }

        // 4. OSPF через SVI (interface vlan 10) между L3-коммутатором и маршрутизатором.
        {
            let mut t = Topology::empty();
            let sw = t.add_device(DevKind::Mes2408, (0.0, 0.0));
            let r1 = t.add_device(DevKind::Esr100, (250.0, 0.0));
            t.connect(Endpoint { dev: sw, port: 0 }, Endpoint { dev: r1, port: 0 }, CableType::Straight).unwrap();
            {
                let d = t.device_mut(sw).unwrap();
                d.ports[0].mode = PortMode::Access(10);
                let mut v10 = Vlan::new(10);
                v10.ip = Some(Ipv4Net::new(Ipv4Addr::new(10, 10, 0, 1), 24));
                d.vlans.insert(10, v10);
                let mut v20 = Vlan::new(20);
                v20.ip = Some(Ipv4Net::new(Ipv4Addr::new(10, 20, 0, 1), 24));
                d.vlans.insert(20, v20);
                d.ospf.enabled = true;
                d.ospf.networks.push((Ipv4Net::new(Ipv4Addr::new(10, 10, 0, 0), 24), 0));
                d.ospf.networks.push((Ipv4Net::new(Ipv4Addr::new(10, 20, 0, 0), 24), 0));
            }
            {
                let d = t.device_mut(r1).unwrap();
                d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(10, 10, 0, 2), 24));
                d.ports[0].ospf_area = Some(0);
                d.ospf.enabled = true;
            }
            let routes = ospf_routes(&t, r1);
            assert!(
                routes.iter().any(|rt| rt.dest == Ipv4Net::new(Ipv4Addr::new(10, 20, 0, 0), 24)),
                "R1 должен выучить сеть 10.20.0.0/24 от L3-коммутатора по OSPF через SVI"
            );
        }

        // 5. Строгий DNS (отказ при d.dns == None) и строгий send_email (отказ без IP у почтового сервера).
        {
            let mut t = Topology::empty();
            let pc = t.add_device(DevKind::Pc, (0.0, 0.0));
            let srv = t.add_device(DevKind::Server, (200.0, 0.0));
            t.connect(Endpoint { dev: pc, port: 0 }, Endpoint { dev: srv, port: 0 }, CableType::Straight).unwrap();
            {
                let d = t.device_mut(pc).unwrap();
                d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 5, 10), 24));
                d.dns = None; // DNS не настроен!
            }
            {
                let d = t.device_mut(srv).unwrap();
                d.ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 5, 2), 24));
                d.server.dns.enabled = true;
                d.server.dns.records.push(("corp.local".into(), Ipv4Addr::new(192, 168, 5, 2)));
            }
            assert!(
                dns_lookup_from(&t, pc, "corp.local").is_err(),
                "DNS не должен резолвиться, если у клиента не задан DNS-сервер"
            );
            t.device_mut(pc).unwrap().dns = Some(Ipv4Addr::new(192, 168, 5, 2));
            assert_eq!(
                dns_lookup_from(&t, pc, "corp.local"),
                Ok(Ipv4Addr::new(192, 168, 5, 2))
            );

            // Почтовый сервер без IP
            let mail_srv = t.add_device(DevKind::Server, (400.0, 0.0));
            t.device_mut(mail_srv).unwrap().server.email.enabled = true;
            t.device_mut(mail_srv).unwrap().server.email.domain = "corp.local".into();
            let mail_res = send_email(&mut t, pc, "bob@corp.local", "Hi", "Body");
            assert!(mail_res.is_err(), "send_email должен возвращать ошибку, если у почтового сервера нет IP");
        }
    }

    #[test]
    fn extended_hardware_modules_install_and_serialize() {
        let mut t = Topology::empty();
        let r1 = t.add_device(DevKind::Esr100, (0.0, 0.0));
        let sw = t.add_device(DevKind::Mes2408, (200.0, 0.0));
        let pbx = t.add_device(DevKind::Pbx, (400.0, 0.0));

        // Выключаем питание перед установкой модулей
        t.device_mut(r1).unwrap().powered_on = false;
        t.device_mut(sw).unwrap().powered_on = false;
        t.device_mut(pbx).unwrap().powered_on = false;

        // Роутер: 10G SFP+, Wi-Fi 6 AP, IPS сенсор
        t.device_mut(r1).unwrap().install_module(0, HardwareModule::SfpPlus10G).unwrap();
        t.device_mut(r1).unwrap().install_module(1, HardwareModule::Wifi6Ap).unwrap();
        t.device_mut(r1).unwrap().install_module(2, HardwareModule::IdsSensor).unwrap();
        let r1d = t.device(r1).unwrap();
        assert!(r1d.has_wireless());
        assert_eq!(r1d.wireless.security, "wpa3");
        assert!(r1d.security.ips_enabled && r1d.security.ips_inline_block);
        assert!(r1d.ports.iter().any(|p| p.name.starts_with("te2/0/0")));

        // Коммутатор: 8-портовый NM-ES2-8 и 4-портовый PoE+
        let base_sw_ports = t.device(sw).unwrap().ports.len();
        t.device_mut(sw).unwrap().install_module(0, HardwareModule::Nm8Esw).unwrap();
        t.device_mut(sw).unwrap().install_module(1, HardwareModule::Hwic4Poe).unwrap();
        assert_eq!(t.device(sw).unwrap().ports.len(), base_sw_ports + 12);

        // АТС: VIC2-2FXS
        t.device_mut(pbx).unwrap().install_module(0, HardwareModule::Vic2Fxs).unwrap();
        assert!(t.device(pbx).unwrap().ports.iter().any(|p| p.name == "fxs0/0"));

        // Проверка сохранения и загрузки .ept для всех новых модулей
        let saved = crate::format::save(&t);
        let loaded = crate::format::load(&saved).expect("deserialize extended modules");
        assert_eq!(
            loaded.device(r1).unwrap().module_slots[0].module,
            Some(HardwareModule::SfpPlus10G)
        );
        assert_eq!(
            loaded.device(r1).unwrap().module_slots[1].module,
            Some(HardwareModule::Wifi6Ap)
        );
        assert_eq!(
            loaded.device(r1).unwrap().module_slots[2].module,
            Some(HardwareModule::IdsSensor)
        );
        assert_eq!(
            loaded.device(sw).unwrap().module_slots[0].module,
            Some(HardwareModule::Nm8Esw)
        );
        assert_eq!(
            loaded.device(sw).unwrap().module_slots[1].module,
            Some(HardwareModule::Hwic4Poe)
        );
        assert_eq!(
            loaded.device(pbx).unwrap().module_slots[0].module,
            Some(HardwareModule::Vic2Fxs)
        );
    }

    #[test]
    fn powered_off_device_blocks_ping_l2_bridging_and_cli() {
        let mut t = Topology::empty();
        let pc1 = t.add_device(DevKind::Pc, (0.0, 0.0));
        let sw = t.add_device(DevKind::Mes2408, (200.0, 0.0));
        let pc2 = t.add_device(DevKind::Pc, (400.0, 0.0));
        t.connect(Endpoint { dev: pc1, port: 0 }, Endpoint { dev: sw, port: 0 }, CableType::Straight).unwrap();
        t.connect(Endpoint { dev: sw, port: 1 }, Endpoint { dev: pc2, port: 0 }, CableType::Straight).unwrap();
        t.device_mut(pc1).unwrap().ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(10, 0, 0, 1), 24));
        t.device_mut(pc2).unwrap().ports[0].ip = Some(Ipv4Net::new(Ipv4Addr::new(10, 0, 0, 2), 24));

        // 1) При включённом питании ping проходит через коммутатор
        assert!(simulate_ping(&t, pc1, Ipv4Addr::new(10, 0, 0, 2), None).success);

        // 2) Выключаем коммутатор — L2-мост должен разорваться
        t.device_mut(sw).unwrap().powered_on = false;
        assert!(
            !simulate_ping(&t, pc1, Ipv4Addr::new(10, 0, 0, 2), None).success,
            "Выключенный коммутатор не должен передавать L2-трафик"
        );

        // 3) CLI на выключенном устройстве должен блокировать команды
        let mut ses = crate::cli::CliSession::new(&t, sw);
        ses.execute(&mut t, "enable");
        assert!(
            ses.output.iter().any(|l| l.text.contains("PWR OFF")),
            "CLI на выключенном устройстве должен сообщать о PWR OFF"
        );
        assert_eq!(ses.mode, crate::cli::Mode::User);

        // 4) Включаем коммутатор, выключаем PC1 — PC1 не может отправлять ping
        t.device_mut(sw).unwrap().powered_on = true;
        t.device_mut(pc1).unwrap().powered_on = false;
        let res = simulate_ping(&t, pc1, Ipv4Addr::new(10, 0, 0, 2), None);
        assert!(!res.success);
        assert!(res.message.contains("PWR OFF"));
    }
}

