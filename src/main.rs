//! Net Topology Simulator (NTS) — симулятор сетей с открытым кодом.
//!
//! Полностью самостоятельная реализация: графический интерфейс, CLI,
//! модель оборудования и симуляция сети написаны с нуля на Rust.

// Copyright (C) 2026 Net Topology Simulator (NTS) contributors
// SPDX-License-Identifier: GPL-3.0-or-later
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod cli;
mod engine;
mod format;
mod model;
mod pcap;
mod prog;
mod security;
mod settings;
mod snmp;
mod ui;

use std::path::PathBuf;

fn main() -> eframe::Result {
    let mut shot: Option<PathBuf> = None;
    let mut save_demo: Option<PathBuf> = None;
    let mut save_wifi_demo: Option<PathBuf> = None;
    let mut save_nat_demo: Option<PathBuf> = None;
    let mut save_pcchain_demo: Option<PathBuf> = None;
    let mut save_vpn_demo: Option<PathBuf> = None;
    let mut save_snmp_demo: Option<PathBuf> = None;
    let mut save_mirror_vpn_demo: Option<PathBuf> = None;
    let mut save_bridge_demo: Option<PathBuf> = None;
    let mut open: Option<PathBuf> = None;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        if a == "--shot" {
            shot = args.next().map(PathBuf::from);
        } else if a == "--save-demo" {
            save_demo = args.next().map(PathBuf::from);
        } else if a == "--save-wifi-demo" {
            save_wifi_demo = args.next().map(PathBuf::from);
        } else if a == "--save-bridge-demo" {
            save_bridge_demo = args.next().map(PathBuf::from);
        } else if a == "--save-nat-demo" {
            save_nat_demo = args.next().map(PathBuf::from);
        } else if a == "--save-pcchain-demo" {
            save_pcchain_demo = args.next().map(PathBuf::from);
        } else if a == "--save-vpn-demo" {
            save_vpn_demo = args.next().map(PathBuf::from);
        } else if a == "--save-snmp-demo" {
            save_snmp_demo = args.next().map(PathBuf::from);
        } else if a == "--save-mirror-vpn-demo" {
            save_mirror_vpn_demo = args.next().map(PathBuf::from);
        } else if a == "--open" {
            open = args.next().map(PathBuf::from);
        } else if a.to_ascii_lowercase().ends_with(".ept") {
            open = Some(PathBuf::from(a));
        }
    }

    if let Some(path) = save_bridge_demo {
        let topo = ui::demo_bridge_topology();
        let text = format::save(&topo);
        if let Err(e) = std::fs::write(&path, text) {
            eprintln!("Не удалось сохранить Media Bridge демо: {e}");
            std::process::exit(1);
        }
        println!("Сохранено: {}", path.display());
        return Ok(());
    }
    if let Some(path) = save_mirror_vpn_demo {
        let topo = ui::demo_mirror_vpn_bridge_topology();
        let text = format::save(&topo);
        if let Err(e) = std::fs::write(&path, text) {
            eprintln!("Не удалось сохранить зеркальное VPN+Bridge демо: {e}");
            std::process::exit(1);
        }
        println!("Сохранено: {}", path.display());
        return Ok(());
    }
    if let Some(path) = save_snmp_demo {
        let topo = ui::demo_snmp_topology();
        let text = format::save(&topo);
        if let Err(e) = std::fs::write(&path, text) {
            eprintln!("Не удалось сохранить SNMP демо: {e}");
            std::process::exit(1);
        }
        println!("Сохранено: {}", path.display());
        return Ok(());
    }
    if let Some(path) = save_vpn_demo {
        let topo = ui::demo_vpn_topology();
        let text = format::save(&topo);
        if let Err(e) = std::fs::write(&path, text) {
            eprintln!("Не удалось сохранить VPN демо: {e}");
            std::process::exit(1);
        }
        println!("Сохранено: {}", path.display());
        return Ok(());
    }
    if let Some(path) = save_pcchain_demo {
        let topo = ui::demo_pc_chain_topology();
        let text = format::save(&topo);
        if let Err(e) = std::fs::write(&path, text) {
            eprintln!("Не удалось сохранить Media Bridge цепочку: {e}");
            std::process::exit(1);
        }
        println!("Сохранено: {}", path.display());
        return Ok(());
    }
    if let Some(path) = save_nat_demo {
        let topo = ui::demo_nat_topology();
        let text = format::save(&topo);
        if let Err(e) = std::fs::write(&path, text) {
            eprintln!("Не удалось сохранить NAT демо: {e}");
            std::process::exit(1);
        }
        println!("Сохранено: {}", path.display());
        return Ok(());
    }
    if let Some(path) = save_wifi_demo {
        let topo = ui::demo_wifi_topology();
        let text = format::save(&topo);
        if let Err(e) = std::fs::write(&path, text) {
            eprintln!("Не удалось сохранить Wi-Fi демо: {e}");
            std::process::exit(1);
        }
        println!("Сохранено: {}", path.display());
        return Ok(());
    }
    if let Some(path) = save_demo {
        let topo = ui::demo_topology();
        let text = format::save(&topo);
        match std::fs::write(&path, text) {
            Ok(()) => println!("Демо-топология сохранена: {}", path.display()),
            Err(e) => eprintln!("Не удалось сохранить {}: {e}", path.display()),
        }
        return Ok(());
    }

    let icon = image::load_from_memory(include_bytes!("../assets/icon.png"))
        .ok()
        .map(|img| {
            let rgba = img.to_rgba8();
            let (width, height) = rgba.dimensions();
            egui::IconData {
                rgba: rgba.into_raw(),
                width,
                height,
            }
        });
    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size([1440.0, 900.0])
        .with_min_inner_size([1024.0, 640.0])
        .with_title("Net Topology Simulator (NTS)");
    if let Some(icon) = icon {
        viewport = viewport.with_icon(icon);
    }
    let options = eframe::NativeOptions {
        viewport,
        vsync: true,
        ..Default::default()
    };
    eframe::run_native(
        "Net Topology Simulator (NTS)",
        options,
        Box::new(move |cc| Ok(Box::new(ui::App::new(cc, shot.clone(), open.clone())))),
    )
}
