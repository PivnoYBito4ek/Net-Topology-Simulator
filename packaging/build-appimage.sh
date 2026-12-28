#!/usr/bin/env bash
# Сборка универсального AppImage из готового бинарника NTS.
# Использование: bash packaging/build-appimage.sh [путь_к_бинарнику] [выходной_файл]
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
BIN="${1:-${ROOT_DIR}/target/release/NTS}"
VERSION="${VERSION:-2.0.0}"
OUT="${2:-${ROOT_DIR}/dist-linux/NTS-${VERSION}-x86_64.AppImage}"

if [ ! -x "$BIN" ]; then
  echo "Ошибка: бинарник не найден или не исполняемый: $BIN" >&2
  exit 1
fi

mkdir -p "$(dirname "$OUT")"
APPBASE="$(mktemp -d)"
trap 'rm -rf "$APPBASE"' EXIT

APPDIR="${APPBASE}/NTS.AppDir"
mkdir -p "${APPDIR}/usr/bin" \
         "${APPDIR}/usr/share/applications" \
         "${APPDIR}/usr/share/mime/packages" \
         "${APPDIR}/usr/share/icons/hicolor/512x512/apps" \
         "${APPDIR}/usr/share/icons/hicolor/scalable/apps" \
         "${APPDIR}/usr/share/nts/demos"

install -m 0755 "$BIN" "${APPDIR}/usr/bin/nts"
install -m 0644 "${ROOT_DIR}/packaging/nts.desktop" "${APPDIR}/nts.desktop"
install -m 0644 "${ROOT_DIR}/packaging/nts.desktop" "${APPDIR}/usr/share/applications/nts.desktop"
install -m 0644 "${ROOT_DIR}/packaging/nts.xml" "${APPDIR}/usr/share/mime/packages/nts.xml"
install -m 0644 "${ROOT_DIR}/assets/icon.png" "${APPDIR}/nts.png"
install -m 0644 "${ROOT_DIR}/assets/icon.png" "${APPDIR}/.DirIcon"
install -m 0644 "${ROOT_DIR}/assets/icon.png" "${APPDIR}/usr/share/icons/hicolor/512x512/apps/nts.png"
install -m 0644 "${ROOT_DIR}/assets/icon.svg" "${APPDIR}/usr/share/icons/hicolor/scalable/apps/nts.svg"
for f in "${ROOT_DIR}"/demos/*.ept "${ROOT_DIR}"/demo_*.ept; do
  if [ -f "$f" ]; then
    install -m 0644 "$f" "${APPDIR}/usr/share/nts/demos/$(basename "$f")"
  fi
done

cat > "${APPDIR}/AppRun" <<'EOF'
#!/bin/sh
HERE="$(dirname "$(readlink -f "$0")")"
exec "$HERE/usr/bin/nts" "$@"
EOF
chmod +x "${APPDIR}/AppRun"

TOOL="${APPIMAGETOOL:-/tmp/appimagetool-x86_64.AppImage}"
if [ ! -x "$TOOL" ]; then
  curl -fsSL -o "$TOOL" "https://github.com/AppImage/appimagetool/releases/download/continuous/appimagetool-x86_64.AppImage"
  chmod +x "$TOOL"
fi

ARCH=x86_64 "$TOOL" --appimage-extract-and-run "${APPDIR}" "$OUT"
chmod +x "$OUT"
ls -lh "$OUT"
