//! Генератор PCAP-файлов для анализа трафика NTS в Wireshark.
//! Поддерживает Ethernet II, 802.1Q VLAN-теги, ARP, IPv4, ICMP Request/Reply,
//! TCP (SYN/ACK/FIN), UDP (DNS/DHCP/SNMP), GRE и IPsec ESP.

use std::io::{self, Write};
use std::net::Ipv4Addr;
use std::time::{SystemTime, UNIX_EPOCH};

pub struct Packet {
    pub src_mac: [u8; 6],
    pub dst_mac: [u8; 6],
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub ttl: u8,
    pub icmp_id: u16,
    pub icmp_seq: u16,
}

#[derive(Clone, Debug)]
pub enum FrameKind {
    IcmpEchoRequest { id: u16, seq: u16 },
    IcmpEchoReply { id: u16, seq: u16 },
    ArpRequest,
    Tcp { src_port: u16, dst_port: u16, flags: u8, seq: u32 },
    Udp { src_port: u16, dst_port: u16, payload: Vec<u8> },
    Esp { spi: u32, seq: u32 },
    Gre { inner_proto: u16 },
}

#[derive(Clone, Debug)]
pub struct RichPacket {
    pub src_mac: [u8; 6],
    pub dst_mac: [u8; 6],
    pub vlan_id: Option<u16>,
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub ttl: u8,
    pub kind: FrameKind,
}

fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn build_ipv4(src: Ipv4Addr, dst: Ipv4Addr, ttl: u8, proto: u8, payload: &[u8]) -> Vec<u8> {
    let total = 20u16.saturating_add(payload.len() as u16);
    let mut ip = vec![0u8; 20];
    ip[0] = 0x45;
    ip[1] = 0;
    ip[2..4].copy_from_slice(&total.to_be_bytes());
    ip[4..6].copy_from_slice(&1u16.to_be_bytes());
    ip[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    ip[8] = ttl;
    ip[9] = proto;
    ip[12..16].copy_from_slice(&src.octets());
    ip[16..20].copy_from_slice(&dst.octets());
    let c = checksum(&ip);
    ip[10..12].copy_from_slice(&c.to_be_bytes());
    ip.extend_from_slice(payload);
    ip
}

pub fn build_ethernet_frame(p: &RichPacket) -> Vec<u8> {
    let mut f = Vec::with_capacity(128);
    f.extend_from_slice(&p.dst_mac);
    f.extend_from_slice(&p.src_mac);
    if let Some(vid) = p.vlan_id {
        if vid > 0 && vid < 4095 {
            f.extend_from_slice(&[0x81, 0x00]); // 802.1Q TPID
            f.extend_from_slice(&(vid & 0x0FFF).to_be_bytes());
        }
    }

    match &p.kind {
        FrameKind::ArpRequest => {
            f.extend_from_slice(&[0x08, 0x06]); // ARP
            f.extend_from_slice(&1u16.to_be_bytes()); // HTYPE Ethernet
            f.extend_from_slice(&0x0800u16.to_be_bytes()); // PTYPE IPv4
            f.push(6); // HLEN
            f.push(4); // PLEN
            f.extend_from_slice(&1u16.to_be_bytes()); // Request
            f.extend_from_slice(&p.src_mac);
            f.extend_from_slice(&p.src_ip.octets());
            f.extend_from_slice(&[0u8; 6]);
            f.extend_from_slice(&p.dst_ip.octets());
        }
        FrameKind::IcmpEchoRequest { id, seq } | FrameKind::IcmpEchoReply { id, seq } => {
            f.extend_from_slice(&[0x08, 0x00]);
            let icmp_type = if matches!(p.kind, FrameKind::IcmpEchoReply { .. }) {
                0u8
            } else {
                8u8
            };
            let mut icmp = vec![icmp_type, 0, 0, 0];
            icmp.extend_from_slice(&id.to_be_bytes());
            icmp.extend_from_slice(&seq.to_be_bytes());
            icmp.extend_from_slice(b"NTS-PDU-PACKET");
            let c = checksum(&icmp);
            icmp[2..4].copy_from_slice(&c.to_be_bytes());
            f.extend_from_slice(&build_ipv4(p.src_ip, p.dst_ip, p.ttl, 1, &icmp));
        }
        FrameKind::Tcp {
            src_port,
            dst_port,
            flags,
            seq,
        } => {
            f.extend_from_slice(&[0x08, 0x00]);
            let mut tcp = vec![0u8; 20];
            tcp[0..2].copy_from_slice(&src_port.to_be_bytes());
            tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
            tcp[4..8].copy_from_slice(&seq.to_be_bytes());
            tcp[12] = 0x50; // Data offset = 5 (20 bytes)
            tcp[13] = *flags;
            tcp[14..16].copy_from_slice(&65535u16.to_be_bytes());
            f.extend_from_slice(&build_ipv4(p.src_ip, p.dst_ip, p.ttl, 6, &tcp));
        }
        FrameKind::Udp {
            src_port,
            dst_port,
            payload,
        } => {
            f.extend_from_slice(&[0x08, 0x00]);
            let ulen = (8 + payload.len()) as u16;
            let mut udp = Vec::with_capacity(ulen as usize);
            udp.extend_from_slice(&src_port.to_be_bytes());
            udp.extend_from_slice(&dst_port.to_be_bytes());
            udp.extend_from_slice(&ulen.to_be_bytes());
            udp.extend_from_slice(&0u16.to_be_bytes());
            udp.extend_from_slice(payload);
            f.extend_from_slice(&build_ipv4(p.src_ip, p.dst_ip, p.ttl, 17, &udp));
        }
        FrameKind::Esp { spi, seq } => {
            f.extend_from_slice(&[0x08, 0x00]);
            let mut esp = Vec::with_capacity(32);
            esp.extend_from_slice(&spi.to_be_bytes());
            esp.extend_from_slice(&seq.to_be_bytes());
            esp.extend_from_slice(b"NTS-ESP-ENCRYPTED-PAYLOAD!!");
            f.extend_from_slice(&build_ipv4(p.src_ip, p.dst_ip, p.ttl, 50, &esp));
        }
        FrameKind::Gre { inner_proto } => {
            f.extend_from_slice(&[0x08, 0x00]);
            let mut gre = Vec::with_capacity(28);
            gre.extend_from_slice(&0u16.to_be_bytes()); // Flags/Ver
            gre.extend_from_slice(&inner_proto.to_be_bytes());
            gre.extend_from_slice(b"NTS-GRE-ENCAP-FRAME");
            f.extend_from_slice(&build_ipv4(p.src_ip, p.dst_ip, p.ttl, 47, &gre));
        }
    }
    f
}

pub fn write_rich(path: &std::path::Path, packets: &[RichPacket]) -> io::Result<()> {
    let mut f = std::fs::File::create(path)?;
    f.write_all(&0xA1B2C3D4u32.to_le_bytes())?;
    f.write_all(&2u16.to_le_bytes())?;
    f.write_all(&4u16.to_le_bytes())?;
    f.write_all(&0i32.to_le_bytes())?;
    f.write_all(&0u32.to_le_bytes())?;
    f.write_all(&65535u32.to_le_bytes())?;
    f.write_all(&1u32.to_le_bytes())?; // LINKTYPE_ETHERNET

    let base = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    for (i, p) in packets.iter().enumerate() {
        let frame = build_ethernet_frame(p);
        let len = frame.len() as u32;
        f.write_all(&(base as u32 + i as u32).to_le_bytes())?;
        f.write_all(&(i as u32 * 1000).to_le_bytes())?;
        f.write_all(&len.to_le_bytes())?;
        f.write_all(&len.to_le_bytes())?;
        f.write_all(&frame)?;
    }
    Ok(())
}

pub fn write(path: &std::path::Path, packets: &[Packet]) -> io::Result<()> {
    let rich: Vec<RichPacket> = packets
        .iter()
        .map(|p| RichPacket {
            src_mac: p.src_mac,
            dst_mac: p.dst_mac,
            vlan_id: None,
            src_ip: p.src_ip,
            dst_ip: p.dst_ip,
            ttl: p.ttl,
            kind: FrameKind::IcmpEchoRequest {
                id: p.icmp_id,
                seq: p.icmp_seq,
            },
        })
        .collect();
    write_rich(path, &rich)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_valid_pcap_header_and_packet() {
        let p = Packet {
            src_mac: [2, 0, 0, 0, 1, 1],
            dst_mac: [2, 0, 0, 0, 1, 2],
            src_ip: Ipv4Addr::new(10, 0, 0, 1),
            dst_ip: Ipv4Addr::new(10, 0, 0, 2),
            ttl: 64,
            icmp_id: 1,
            icmp_seq: 1,
        };
        let path = std::env::current_dir()
            .unwrap()
            .join("target")
            .join("nts_test_pcap.pcap");
        write(&path, &[p]).unwrap();
        let data = std::fs::read(&path).unwrap();
        assert!(data.len() > 24);
        assert_eq!(&data[0..4], &0xA1B2C3D4u32.to_le_bytes());
        assert_eq!(&data[20..24], &1u32.to_le_bytes());
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn writes_rich_8021q_arp_tcp_udp_esp_pcap() {
        let pkts = vec![
            RichPacket {
                src_mac: [2, 0, 0, 0, 1, 1],
                dst_mac: [0xFF; 6],
                vlan_id: Some(10),
                src_ip: Ipv4Addr::new(10, 10, 0, 1),
                dst_ip: Ipv4Addr::new(10, 10, 0, 2),
                ttl: 64,
                kind: FrameKind::ArpRequest,
            },
            RichPacket {
                src_mac: [2, 0, 0, 0, 1, 1],
                dst_mac: [2, 0, 0, 0, 1, 2],
                vlan_id: Some(20),
                src_ip: Ipv4Addr::new(10, 10, 0, 1),
                dst_ip: Ipv4Addr::new(10, 20, 0, 10),
                ttl: 63,
                kind: FrameKind::Tcp {
                    src_port: 51234,
                    dst_port: 443,
                    flags: 0x02,
                    seq: 1001,
                },
            },
            RichPacket {
                src_mac: [2, 0, 0, 0, 1, 1],
                dst_mac: [2, 0, 0, 0, 1, 2],
                vlan_id: None,
                src_ip: Ipv4Addr::new(198, 51, 100, 1),
                dst_ip: Ipv4Addr::new(198, 51, 100, 2),
                ttl: 64,
                kind: FrameKind::Esp {
                    spi: 0x4E545301,
                    seq: 7,
                },
            },
        ];
        let f_arp = build_ethernet_frame(&pkts[0]);
        assert_eq!(&f_arp[12..14], &[0x81, 0x00]); // 802.1Q tag
        assert_eq!(&f_arp[16..18], &[0x08, 0x06]); // ARP
        let f_tcp = build_ethernet_frame(&pkts[1]);
        assert_eq!(f_tcp[18 + 9], 6); // TCP protocol
        let f_esp = build_ethernet_frame(&pkts[2]);
        assert_eq!(f_esp[14 + 9], 50); // ESP protocol

        let path = std::env::current_dir()
            .unwrap()
            .join("target")
            .join("nts_test_rich_pcap.pcap");
        write_rich(&path, &pkts).unwrap();
        let data = std::fs::read(&path).unwrap();
        assert!(data.len() > 100);
        let _ = std::fs::remove_file(path);
    }
}
