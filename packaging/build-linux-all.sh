#!/usr/bin/env bash
set -euo pipefail
export PATH="/usr/local/cargo/bin:${PATH}"

VERSION="${VERSION:-2.0.0}"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/src/target-linux}"

apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
  pkg-config libgtk-3-dev libxkbcommon-dev libgl1-mesa-dev libegl1-mesa-dev \
  libwayland-dev libxcursor-dev libxrandr-dev libxi-dev dpkg-dev squashfs-tools file curl

cargo build --release --locked

mkdir -p dist-linux
cp "${CARGO_TARGET_DIR}/release/NTS" dist-linux/nts
chmod +x dist-linux/nts

# 1) Debian / Ubuntu .deb
bash packaging/build-deb.sh "${CARGO_TARGET_DIR}/release/NTS" "dist-linux/nts_${VERSION}_amd64.deb"

# 2) Portable Linux tar.gz
STAGE="$(mktemp -d)"
mkdir -p "${STAGE}/nts-${VERSION}-linux-x86_64/demos"
cp "${CARGO_TARGET_DIR}/release/NTS" "${STAGE}/nts-${VERSION}-linux-x86_64/nts"
cp assets/icon.png assets/icon.svg packaging/nts.desktop packaging/nts.xml LICENSE README.md "${STAGE}/nts-${VERSION}-linux-x86_64/"
for f in demos/*.ept demo_*.ept; do
  [ -f "$f" ] && cp "$f" "${STAGE}/nts-${VERSION}-linux-x86_64/demos/"
done
tar -czf "dist-linux/nts-${VERSION}-linux-x86_64.tar.gz" -C "${STAGE}" "nts-${VERSION}-linux-x86_64"
rm -rf "${STAGE}"

# 3) Universal AppImage
APPBASE="$(mktemp -d)"
APPDIR="${APPBASE}/NTS.AppDir"
mkdir -p "${APPDIR}/usr/bin" \
         "${APPDIR}/usr/share/applications" \
         "${APPDIR}/usr/share/mime/packages" \
         "${APPDIR}/usr/share/icons/hicolor/512x512/apps" \
         "${APPDIR}/usr/share/icons/hicolor/scalable/apps" \
         "${APPDIR}/usr/share/nts/demos"
cp "${CARGO_TARGET_DIR}/release/NTS" "${APPDIR}/usr/bin/nts"
chmod +x "${APPDIR}/usr/bin/nts"
cp packaging/nts.desktop "${APPDIR}/nts.desktop"
cp packaging/nts.desktop "${APPDIR}/usr/share/applications/nts.desktop"
cp packaging/nts.xml "${APPDIR}/usr/share/mime/packages/nts.xml"
cp assets/icon.png "${APPDIR}/nts.png"
cp assets/icon.png "${APPDIR}/.DirIcon"
cp assets/icon.png "${APPDIR}/usr/share/icons/hicolor/512x512/apps/nts.png"
cp assets/icon.svg "${APPDIR}/usr/share/icons/hicolor/scalable/apps/nts.svg"
for f in demos/*.ept demo_*.ept; do
  [ -f "$f" ] && cp "$f" "${APPDIR}/usr/share/nts/demos/"
done
cat > "${APPDIR}/AppRun" <<'EOF'
#!/bin/sh
HERE="$(dirname "$(readlink -f "$0")")"
exec "$HERE/usr/bin/nts" "$@"
EOF
chmod +x "${APPDIR}/AppRun"

if curl -fsSL -o /tmp/appimagetool https://github.com/AppImage/appimagetool/releases/download/continuous/appimagetool-x86_64.AppImage; then
  chmod +x /tmp/appimagetool
  ARCH=x86_64 /tmp/appimagetool --appimage-extract-and-run "${APPDIR}" "dist-linux/NTS-${VERSION}-x86_64.AppImage"
  chmod +x "dist-linux/NTS-${VERSION}-x86_64.AppImage"
fi
rm -rf "${APPBASE}"

# 4) AUR package bundle (PKGBUILD + .SRCINFO)
cp packaging/PKGBUILD dist-linux/PKGBUILD
cp packaging/.SRCINFO dist-linux/.SRCINFO

ls -lh dist-linux/
echo "LINUX BUILD COMPLETE"
