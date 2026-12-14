#!/usr/bin/env bash
# Сборка пакета .deb (Debian/Ubuntu). Использование:
#   bash packaging/build-deb.sh [путь_к_бинарнику]   # по умолчанию target/release/NTS
set -euo pipefail

BIN="${1:-target/release/NTS}"
VERSION="${VERSION:-1.4.9}"
ARCH="${ARCH:-amd64}"
OUT="nts_${VERSION}_${ARCH}.deb"

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

mkdir -p "$STAGE/DEBIAN" \
         "$STAGE/usr/bin" \
         "$STAGE/usr/share/applications" \
         "$STAGE/usr/share/icons/hicolor/512x512/apps" \
         "$STAGE/usr/share/doc/nts"

install -m 0755 "$BIN" "$STAGE/usr/bin/nts"
install -m 0644 packaging/nts.desktop "$STAGE/usr/share/applications/nts.desktop"
install -m 0644 assets/icon.png "$STAGE/usr/share/icons/hicolor/512x512/apps/nts.png"
install -m 0644 README.md LICENSE "$STAGE/usr/share/doc/nts/"

cat > "$STAGE/DEBIAN/control" <<EOF
Package: nts
Version: ${VERSION}
Section: net
Priority: optional
Architecture: ${ARCH}
Maintainer: Net Topology Simulator (NTS) Contributors <contributors@nts.local>
Depends: libgtk-3-0, libgl1, libegl1, libxkbcommon0, libwayland-client0, libx11-6
Description: Net Topology Simulator (NTS) — симулятор сетей с открытым кодом
 Альтернатива Cisco Packet Tracer: топология, VLAN, маршрутизация (OSPF/RIP),
 ACL/IPsec, телефония, IoT, Wi-Fi и Media Bridge. Проект развивается.
Homepage: https://github.com/PivnoYBito4ek/Net-Topology-Simulator
EOF

dpkg-deb --build --root-owner-group "$STAGE" "$OUT"
echo "Built: $OUT"
