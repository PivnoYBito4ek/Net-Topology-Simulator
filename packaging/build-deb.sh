#!/usr/bin/env bash
# Сборка пакета .deb (Debian/Ubuntu). Использование:
#   bash packaging/build-deb.sh [путь_к_бинарнику] [выходной_файл]
set -euo pipefail

BIN="${1:-target/release/NTS}"
VERSION="${VERSION:-2.0.0}"
ARCH="${ARCH:-amd64}"
OUT="${2:-dist-linux/nts_${VERSION}_${ARCH}.deb}"

mkdir -p "$(dirname "$OUT")"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

mkdir -p "$STAGE/DEBIAN" \
         "$STAGE/usr/bin" \
         "$STAGE/usr/share/applications" \
         "$STAGE/usr/share/mime/packages" \
         "$STAGE/usr/share/icons/hicolor/512x512/apps" \
         "$STAGE/usr/share/icons/hicolor/scalable/apps" \
         "$STAGE/usr/share/nts/demos" \
         "$STAGE/usr/share/doc/nts"

install -m 0755 "$BIN" "$STAGE/usr/bin/nts"
install -m 0644 packaging/nts.desktop "$STAGE/usr/share/applications/nts.desktop"
install -m 0644 packaging/nts.xml "$STAGE/usr/share/mime/packages/nts.xml"
install -m 0644 assets/icon.png "$STAGE/usr/share/icons/hicolor/512x512/apps/nts.png"
install -m 0644 assets/icon.svg "$STAGE/usr/share/icons/hicolor/scalable/apps/nts.svg"
install -m 0644 README.md LICENSE "$STAGE/usr/share/doc/nts/"
for f in demos/*.ept demo_*.ept; do
  [ -f "$f" ] && install -m 0644 "$f" "$STAGE/usr/share/nts/demos/$(basename "$f")"
done

cat > "$STAGE/DEBIAN/control" <<EOF
Package: nts
Version: ${VERSION}
Section: net
Priority: optional
Architecture: ${ARCH}
Maintainer: Net Topology Simulator (NTS) Contributors <contributors@nts.local>
Depends: libgtk-3-0, libgl1, libegl1, libxkbcommon0, libwayland-client0, libx11-6
Description: Net Topology Simulator (NTS) — симулятор сетей с открытым кодом (New GUI)
 Симулятор сетей с новым интерфейсом, аппаратными модулями, VLAN/STP,
 маршрутизацией (OSPF/RIP), ACL/IPsec/GRE, СЗИ (NGFW, СКЗИ ГОСТ, IDS/IPS,
 SIEM, AAA), имитацией атак, SNMP Manager / MIB Browser, IoT и Wi-Fi.
Homepage: https://github.com/PivnoYBito4ek/Net-Topology-Simulator
EOF

dpkg-deb --build --root-owner-group "$STAGE" "$OUT"
echo "Built: $OUT"
