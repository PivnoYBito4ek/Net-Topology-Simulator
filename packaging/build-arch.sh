#!/usr/bin/env bash
# Локальная сборка пакета Arch Linux / CachyOS / Manjaro (.pkg.tar.zst)
# Использование: bash packaging/build-arch.sh [путь_к_бинарнику]
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
BIN="${1:-${ROOT_DIR}/target/release/NTS}"
BIN="$(readlink -f "$BIN")"
VERSION="${VERSION:-2.0.0}"
RELEASE="${RELEASE:-1}"

if [ ! -x "$BIN" ]; then
  echo "Ошибка: бинарник не найден или не исполняемый: $BIN" >&2
  exit 1
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

cat > "${WORK}/PKGBUILD" <<EOF
pkgname=nts
pkgver=${VERSION}
pkgrel=${RELEASE}
pkgdesc="Net Topology Simulator (NTS) — симулятор сетей с открытым кодом (New GUI, модули, L2/L3, СЗИ, ИБ, IoT, SNMP)"
arch=('x86_64')
url="https://github.com/PivnoYBito4ek/Net-Topology-Simulator"
license=('GPL-3.0-or-later')
depends=('gtk3' 'libglvnd' 'libxkbcommon' 'wayland' 'libx11' 'libxcursor' 'libxrandr' 'libxi')
options=('!strip' '!debug')

package() {
  install -Dm755 "${BIN}" "\$pkgdir/usr/bin/nts"
  install -Dm644 "${ROOT_DIR}/packaging/nts.desktop" "\$pkgdir/usr/share/applications/nts.desktop"
  install -Dm644 "${ROOT_DIR}/packaging/nts.xml" "\$pkgdir/usr/share/mime/packages/nts.xml"
  install -Dm644 "${ROOT_DIR}/assets/icon.png" "\$pkgdir/usr/share/icons/hicolor/512x512/apps/nts.png"
  install -Dm644 "${ROOT_DIR}/assets/icon.svg" "\$pkgdir/usr/share/icons/hicolor/scalable/apps/nts.svg"
  install -Dm644 "${ROOT_DIR}/LICENSE" "\$pkgdir/usr/share/licenses/\$pkgname/LICENSE"
  install -Dm644 "${ROOT_DIR}/README.md" "\$pkgdir/usr/share/doc/\$pkgname/README.md"
  install -dm755 "\$pkgdir/usr/share/nts/demos"
  for f in "${ROOT_DIR}"/demos/*.ept "${ROOT_DIR}"/demo_*.ept; do
    if [ -f "\$f" ]; then
      install -Dm644 "\$f" "\$pkgdir/usr/share/nts/demos/\$(basename "\$f")"
    fi
  done
}
EOF

mkdir -p "${ROOT_DIR}/dist-linux"
(cd "${WORK}" && PKGDEST="${ROOT_DIR}/dist-linux" makepkg -f --nodeps)
ls -lh "${ROOT_DIR}/dist-linux/"*.pkg.tar.zst
