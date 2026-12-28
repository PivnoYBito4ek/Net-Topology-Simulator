#!/usr/bin/env bash
# Кросс-компиляция NTS.exe под Windows x64 с Linux (через cargo-xwin + MSVC SDK)
# и сборка установщика NTS-Setup.exe (через Inno Setup / Wine, если установлен).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"
export PATH="$HOME/.cargo/bin:$PATH"
VERSION="${VERSION:-2.0.0}"

if ! command -v cargo-xwin >/dev/null 2>&1; then
  echo "Устанавливаю cargo-xwin в ~/.cargo/bin..."
  URL="$(curl -fsSL https://api.github.com/repos/rust-cross/cargo-xwin/releases/latest \
    | python3 -c "import sys,json; r=json.load(sys.stdin); print([a['browser_download_url'] for a in r['assets'] if 'x86_64-unknown-linux-musl.tar.gz' in a['name']][0])")"
  curl -fsSL "$URL" | tar -xz -C "$HOME/.cargo/bin" cargo-xwin
  chmod +x "$HOME/.cargo/bin/cargo-xwin"
fi

rustup target add x86_64-pc-windows-msvc >/dev/null 2>&1 || true

echo "=== Сборка NTS.exe (x86_64-pc-windows-msvc, +crt-static) ==="
RUSTFLAGS="-C target-feature=+crt-static" \
  cargo xwin build --release --locked --target x86_64-pc-windows-msvc

mkdir -p dist-win target/release
cp target/x86_64-pc-windows-msvc/release/NTS.exe target/release/NTS.exe
cp target/x86_64-pc-windows-msvc/release/NTS.exe dist-win/NTS.exe
cp target/x86_64-pc-windows-msvc/release/NTS.exe NTS.exe
ls -lh dist-win/NTS.exe

echo "=== Сборка установщика NTS-Setup.exe (Inno Setup) ==="
if command -v iscc >/dev/null 2>&1; then
  iscc "/DMyAppVersion=${VERSION}" packaging/nts-setup.iss
  cp dist-win/NTS-Setup.exe NTS-Setup.exe
  ls -lh dist-win/NTS-Setup.exe
elif command -v wine >/dev/null 2>&1; then
  ISCC_WIN="${ISCC_EXE:-$HOME/.wine/drive_c/Program Files (x86)/Inno Setup 6/ISCC.exe}"
  if [ -f "$ISCC_WIN" ]; then
    wine "$ISCC_WIN" "/DMyAppVersion=${VERSION}" packaging/nts-setup.iss
    cp dist-win/NTS-Setup.exe NTS-Setup.exe
    ls -lh dist-win/NTS-Setup.exe
  else
    echo "Wine найден, но Inno Setup 6 не установлен в $ISCC_WIN."
    echo "Установите Inno Setup 6 в Wine или запустите сборку через Docker / GitHub Actions."
  fi
else
  echo "NTS.exe готов (dist-win/NTS.exe)."
  echo "Для сборки NTS-Setup.exe на Linux установите Wine + Inno Setup 6 (sudo pacman -S wine) либо запустите GitHub Actions."
fi
