//! Мини-язык программирования конечных устройств (аналог вкладки
//! Programming в Packet Tracer): print / ping / call / wait / led / set.
//!
//! Поддерживаются оба синтаксиса:
//!     print("Привет")
//!     ping 192.168.10.1
//!     call("102")

use crate::engine;
use crate::model::{DevId, Topology};
use std::net::Ipv4Addr;

#[derive(Clone, Debug)]
enum Cmd {
    Print(String),
    Ping(Ipv4Addr),
    Call(String),
    Wait(u32),
    Led(bool),
    Set(String, String),
    Unknown(String),
}

fn split_call(line: &str) -> (String, Vec<String>) {
    if let Some(open) = line.find('(') {
        if line.trim_end().ends_with(')') {
            let name = line[..open].trim().to_lowercase();
            let inner = &line[open + 1..line.trim_end().len() - 1];
            let args: Vec<String> = inner
                .split(',')
                .map(|a| a.trim().trim_matches('"').trim_matches('\'').to_string())
                .filter(|a| !a.is_empty())
                .collect();
            return (name, args);
        }
    }
    let mut it = line.splitn(2, char::is_whitespace);
    let name = it.next().unwrap_or("").to_lowercase();
    let rest = it.next().unwrap_or("").trim().to_string();
    let args = if rest.is_empty() {
        Vec::new()
    } else {
        vec![rest.trim_matches('"').trim_matches('\'').to_string()]
    };
    (name, args)
}

fn parse(line: &str) -> Cmd {
    let (name, args) = split_call(line);
    match name.as_str() {
        "print" | "echo" => Cmd::Print(args.join(" ")),
        "ping" => match args.first().and_then(|s| s.parse::<Ipv4Addr>().ok()) {
            Some(ip) => Cmd::Ping(ip),
            None => Cmd::Unknown(line.to_string()),
        },
        "call" | "dial" => match args.first() {
            Some(n) => Cmd::Call(n.clone()),
            None => Cmd::Unknown(line.to_string()),
        },
        "wait" | "sleep" => {
            let ms = args
                .first()
                .and_then(|s| s.trim_end_matches("ms").trim().parse::<u32>().ok())
                .unwrap_or(1000);
            Cmd::Wait(ms)
        }
        "led" | "light" => {
            let on = args
                .first()
                .map(|s| {
                    s.eq_ignore_ascii_case("on")
                        || s.eq_ignore_ascii_case("true")
                        || s == "1"
                })
                .unwrap_or(true);
            Cmd::Led(on)
        }
        "set" => {
            let (k, v) = match args.first() {
                Some(a) => match a.split_once('=') {
                    Some((k, v)) => (k.trim().to_string(), v.trim().to_string()),
                    None => (
                        a.clone(),
                        args.get(1).cloned().unwrap_or_default(),
                    ),
                },
                None => (String::new(), String::new()),
            };
            Cmd::Set(k, v)
        }
        _ => Cmd::Unknown(line.to_string()),
    }
}

/// Выполнить программу устройства. Возвращает строки вывода.
pub fn run(topo: &Topology, dev: DevId, code: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut steps = 0u32;
    let mut pings = 0u32;
    for (i, raw) in code.lines().enumerate() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        steps += 1;
        if steps > 200 {
            out.push("! превышено число команд (200)".to_string());
            break;
        }
        match parse(line) {
            Cmd::Print(s) => out.push(s),
            Cmd::Ping(ip) => {
                pings += 1;
                if pings > 20 {
                    out.push("! превышен лимит ping в одном скрипте (20)".to_string());
                    break;
                }
                let r = engine::simulate_ping(topo, dev, ip, None);
                if r.success {
                    out.push(format!("ping {ip}: ok, {} мс", r.rtt_ms.max(1)));
                } else {
                    out.push(format!("ping {ip}: {}", r.message));
                }
            }
            Cmd::Call(num) => {
                let r = engine::simulate_call(topo, dev, &num);
                out.push(if r.success {
                    format!("call {num}: {}", r.message)
                } else {
                    format!("call {num}: ошибка — {}", r.message)
                });
            }
            Cmd::Wait(ms) => out.push(format!("wait {ms} мс")),
            Cmd::Led(on) => out.push(format!("LED: {}", if on { "вкл" } else { "выкл" })),
            Cmd::Set(k, v) => out.push(format!("set {k} = {v}")),
            Cmd::Unknown(s) => {
                out.push(format!("! строка {}: неизвестная команда «{s}»", i + 1))
            }
        }
    }
    if out.is_empty() {
        out.push("Программа пуста.".to_string());
    }
    out
}

/// Пример программы для новой вставки.
pub fn template(kind: crate::model::DevKind) -> &'static str {
    if kind.is_phone() {
        "# Скрипт IP-телефона\nprint(\"IP-телефон готов\")\ncall(\"102\")\n"
    } else if kind.is_iot() {
        "# Скрипт IoT-устройства\nprint(\"датчик запущен\")\nled(on)\nwait 500\nping(\"192.168.10.1\")\n"
    } else {
        "# Скрипт устройства\nprint(\"Привет от NTS\")\nping(\"192.168.10.1\")\ncall(\"101\")\n"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_both_styles() {
        match parse("print(\"hi\")") {
            Cmd::Print(s) => assert_eq!(s, "hi"),
            _ => panic!(),
        }
        match parse("ping 10.1.1.1") {
            Cmd::Ping(ip) => assert_eq!(ip, Ipv4Addr::new(10, 1, 1, 1)),
            _ => panic!(),
        }
        match parse("call('102')") {
            Cmd::Call(n) => assert_eq!(n, "102"),
            _ => panic!(),
        }
    }

    #[test]
    fn runs_program() {
        let mut t = Topology::empty();
        let pc = t.add_device(crate::model::DevKind::Pc, (0.0, 0.0));
        let out = run(&t, pc, "print(\"ok\")\nwait 10\nled on\n");
        assert!(out.iter().any(|s| s == "ok"));
        assert!(out.iter().any(|s| s.contains("LED")));
    }
}
