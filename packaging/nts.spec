%global debug_package %{nil}

Name:           nts
Version:        2.0.0
Release:        1%{?dist}
Summary:        Net Topology Simulator (NTS) — симулятор сетей с открытым кодом (New GUI)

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
Net Topology Simulator (NTS) — симулятор сетей с открытым кодом в новом
интерфейсе (New GUI): топология, аппаратные модули расширения, VLAN, STP,
OSPF/RIP, ACL/IPsec/GRE, СЗИ (NGFW, СКЗИ ГОСТ, IDS/IPS, SIEM, AAA),
имитация атак, SNMP Manager / MIB Browser, телефония, IoT и Wi-Fi.

%prep
%autosetup -n nts-%{version}

%build
cargo build --release --locked

%install
install -Dm0755 target/release/NTS %{buildroot}%{_bindir}/nts
install -Dm0644 packaging/nts.desktop %{buildroot}%{_datadir}/applications/nts.desktop
install -Dm0644 packaging/nts.xml %{buildroot}%{_datadir}/mime/packages/nts.xml
install -Dm0644 assets/icon.png %{buildroot}%{_datadir}/icons/hicolor/512x512/apps/nts.png
install -Dm0644 assets/icon.svg %{buildroot}%{_datadir}/icons/hicolor/scalable/apps/nts.svg
install -dm0755 %{buildroot}%{_datadir}/nts/demos
for f in demos/*.ept demo_*.ept; do
    [ -f "$f" ] && install -Dm0644 "$f" "%{buildroot}%{_datadir}/nts/demos/$(basename "$f")"
done

%files
%license LICENSE
%doc README.md
%{_bindir}/nts
%{_datadir}/applications/nts.desktop
%{_datadir}/mime/packages/nts.xml
%{_datadir}/icons/hicolor/512x512/apps/nts.png
%{_datadir}/icons/hicolor/scalable/apps/nts.svg
%{_datadir}/nts/demos/

%changelog
* Tue Dec 22 2026 Net Topology Simulator (NTS) Contributors <contributors@nts.local> - 1.5.0-2
- Новый интерфейс NTS New GUI, обновлённый логотип (PNG/SVG), 15 аппаратных модулей и блокировка при PWR OFF
- Поддержка Linux: .deb, .rpm (Fedora/RHEL), AppImage и AUR
