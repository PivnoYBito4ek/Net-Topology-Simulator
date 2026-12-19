%global debug_package %{nil}

Name:           nts
Version:        1.5.0
Release:        1%{?dist}
Summary:        Net Topology Simulator (NTS) — симулятор сетей с открытым кодом

License:        GPL-3.0-or-later
URL:            https://github.com/PivnoYBito4ek/Net-Topology-Simulator
Source0:        %{name}-%{version}.tar.gz

BuildRequires:  cargo
BuildRequires:  rust
BuildRequires:  pkgconf
BuildRequires:  gtk3-devel
BuildRequires:  libxkbcommon-devel
BuildRequires:  mesa-libGL-devel
BuildRequires:  mesa-libEGL-devel
BuildRequires:  wayland-devel
BuildRequires:  libXcursor-devel
BuildRequires:  libXrandr-devel
BuildRequires:  libXi-devel

Requires:       gtk3
Requires:       mesa-libGL
Requires:       mesa-libEGL
Requires:       libxkbcommon
Requires:       libwayland-client
Requires:       libwayland-egl

%description
Net Topology Simulator (NTS) — симулятор сетей с открытым кодом: топология,
VLAN, маршрутизация (OSPF/RIP), ACL/IPsec/GRE, СЗИ (NGFW, СКЗИ ГОСТ, IDS/IPS,
SIEM, AAA), имитация атак, SNMP Manager / MIB Browser, телефония, IoT и Wi-Fi.

%prep
%autosetup -n nts-%{version}

%build
cargo build --release --locked

%install
install -Dm0755 target/release/NTS %{buildroot}%{_bindir}/nts
install -Dm0644 packaging/nts.desktop %{buildroot}%{_datadir}/applications/nts.desktop
install -Dm0644 assets/icon.png %{buildroot}%{_datadir}/icons/hicolor/512x512/apps/nts.png
install -dm0755 %{buildroot}%{_datadir}/nts/demos
for f in demo_*.ept; do
    [ -f "$f" ] && install -Dm0644 "$f" "%{buildroot}%{_datadir}/nts/demos/$(basename "$f")"
done

%files
%license LICENSE
%doc README.md
%{_bindir}/nts
%{_datadir}/applications/nts.desktop
%{_datadir}/icons/hicolor/512x512/apps/nts.png
%{_datadir}/nts/demos/

%changelog
* Fri Dec 18 2026 Net Topology Simulator (NTS) Contributors <contributors@nts.local> - 1.4.9-1
- Исправлены зависимости Fedora RPM (libwayland-client/libwayland-egl вместо wayland), отключены debuginfo/debugsource
- Единый дизайн и шрифты для Linux (Fedora KDE Plasma) и Windows, модуль ИБ (СЗИ/НПА РФ/атаки), IoT Монитор, оптимизация кэша
* Fri Dec 11 2026 Net Topology Simulator (NTS) Contributors <contributors@nts.local> - 1.4.8-1
- Зашифрованный трафик в Packet Info виден только снаружи (ESP); цепочка Media Bridge усилена IPsec/GRE/ACL

* Fri Dec 11 2026 Net Topology Simulator (NTS) Contributors <contributors@nts.local> - 1.4.7-1
- VPN-демо: GRE + IPsec + ACL в рабочем пути пакета между сайтами

* Fri Dec 11 2026 Net Topology Simulator (NTS) Contributors <contributors@nts.local> - 1.4.6-1
- Конверт и захваты симуляции видны на каждом L2-устройстве пути, включая цепочки в одной подсети

* Fri Dec 11 2026 Net Topology Simulator (NTS) Contributors <contributors@nts.local> - 1.4.5-1
- Цепочка ПК-коммутатор-роутер-Media Bridge-коммутатор-ПК; WAN-порт моста как LAN

* Fri Dec 11 2026 Net Topology Simulator (NTS) Contributors <contributors@nts.local> - 1.4.4-1
- В режиме симуляции беспроводная сеть работает как проводная (без порога сигнала)

* Fri Dec 11 2026 Net Topology Simulator (NTS) Contributors <contributors@nts.local> - 1.4.3-1
- Ping в симуляции ходит туда-обратно (Echo Request/Reply); CLI ping серией round-trip

* Fri Dec 11 2026 Net Topology Simulator (NTS) Contributors <contributors@nts.local> - 1.4.2-1
- Simple PDU, серии ping в CLI, ARP-прелюдия, Capture/Forward, вкладки OSI/Inbound/Outbound

* Fri Dec 11 2026 Net Topology Simulator (NTS) Contributors <contributors@nts.local> - 1.4.1-1
- Поочередная отправка пакетов в симуляции и автооткрытие панели симуляции

* Fri Dec 11 2026 Net Topology Simulator (NTS) Contributors <contributors@nts.local> - 1.4.0-1
- Режим симуляции: захват пакетов по хопам, фильтры протоколов, Packet Info

* Fri Dec 11 2026 Net Topology Simulator (NTS) Contributors <contributors@nts.local> - 1.3.1-1
- Исправлены подписи в выборе интерфейсов; ручная постановка устройств кликом

* Fri Dec 11 2026 Net Topology Simulator (NTS) Contributors <contributors@nts.local> - 1.3.0-1
- NAT PAT, Media Bridge на Wi-Fi Router, диалог выбора интерфейсов; удалён IPTV

* Fri Dec 11 2026 Net Topology Simulator (NTS) Contributors <contributors@nts.local> - 1.2.0-1
- Initial Fedora package template
