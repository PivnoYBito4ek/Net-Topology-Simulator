#!/usr/bin/env bash
set -euo pipefail

VERSION="${VERSION:-2.0.0}"
RELEASE="${RELEASE:-1}"

dnf install -y -q rpm-build

TOPDIR="$(mktemp -d)"
mkdir -p "${TOPDIR}"/{BUILD,RPMS,SOURCES,SPECS,SRPMS}

cat > "${TOPDIR}/SPECS/nts-bin.spec" <<EOF
%global debug_package %{nil}
%define _build_id_links none

Name:           nts
Version:        ${VERSION}
Release:        ${RELEASE}%{?dist}
Summary:        Net Topology Simulator (NTS) — симулятор сетей с открытым кодом (New GUI)
License:        GPL-3.0-or-later
URL:            https://github.com/PivnoYBito4ek/Net-Topology-Simulator

Requires:       gtk3
Requires:       mesa-libGL
Requires:       mesa-libEGL
Requires:       libxkbcommon
Requires:       libwayland-client
Requires:       libwayland-egl

%description
Net Topology Simulator (NTS) — симулятор сетей с открытым кодом в новом
интерфейсе (New GUI): аппаратные модули, VLAN/STP, OSPF/RIP, ACL/IPsec/GRE,
СЗИ (NGFW, СКЗИ ГОСТ, IDS/IPS, SIEM, AAA), имитация атак, SNMP Manager /
MIB Browser, телефония, IoT и Wi-Fi.

%install
install -Dm0755 /src/dist-linux/nts %{buildroot}%{_bindir}/nts
install -Dm0644 /src/packaging/nts.desktop %{buildroot}%{_datadir}/applications/nts.desktop
install -Dm0644 /src/packaging/nts.xml %{buildroot}%{_datadir}/mime/packages/nts.xml
install -Dm0644 /src/assets/icon.png %{buildroot}%{_datadir}/icons/hicolor/512x512/apps/nts.png
install -Dm0644 /src/assets/icon.svg %{buildroot}%{_datadir}/icons/hicolor/scalable/apps/nts.svg
install -dm0755 %{buildroot}%{_datadir}/nts/demos
for f in /src/demos/*.ept /src/demo_*.ept; do
    [ -f "\$f" ] && install -Dm0644 "\$f" "%{buildroot}%{_datadir}/nts/demos/\$(basename "\$f")"
done
install -Dm0644 /src/LICENSE %{buildroot}%{_licensedir}/nts/LICENSE
install -Dm0644 /src/README.md %{buildroot}%{_docdir}/nts/README.md

%files
%license LICENSE
%doc README.md
%{_bindir}/nts
%{_datadir}/applications/nts.desktop
%{_datadir}/mime/packages/nts.xml
%{_datadir}/icons/hicolor/512x512/apps/nts.png
%{_datadir}/icons/hicolor/scalable/apps/nts.svg
%{_datadir}/nts/demos/
EOF

rpmbuild --define "_topdir ${TOPDIR}" -bb "${TOPDIR}/SPECS/nts-bin.spec"
cp "${TOPDIR}/RPMS/x86_64/"*.rpm /src/dist-linux/
rm -rf "${TOPDIR}"
ls -lh /src/dist-linux/*.rpm
echo "FEDORA RPM BUILT OK"
