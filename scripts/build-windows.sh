#!/bin/bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
VERSION="$(sed -n 's/^const DaemonVersion = "\(.*\)"/\1/p' "$ROOT_DIR/internal/daemon/server.go" | head -n 1)"
if [[ -z "$VERSION" ]]; then
  echo "Error: failed to read DaemonVersion from internal/daemon/server.go" >&2
  exit 1
fi

SINGBOX_VERSION="${SINGBOX_VERSION:-1.13.19}"
WINTUN_VERSION="${WINTUN_VERSION:-0.14.1}"
CACHE_DIR="$ROOT_DIR/.cache/sing-box-windows-$SINGBOX_VERSION"
WINTUN_CACHE_DIR="$ROOT_DIR/.cache/wintun-$WINTUN_VERSION"
STAGE_ROOT="$(mktemp -d /tmp/myhomeip-win-stage.XXXXXX)"
PNG_TMP="$(mktemp -d /tmp/myhomeip-win-icons.XXXXXX)"
ICON_GEN_BIN="$(mktemp /tmp/myhomeip-genicon-win.XXXXXX)"
PAYLOAD_ZIP="$ROOT_DIR/cmd/myhomeip-setup/payload/MyHomeIP-windows-payload.zip"
WIN_SYSO_TRAY="$ROOT_DIR/cmd/myhomeip-win/rsrc_windows_amd64.syso"
WIN_SYSO_DAEMON="$ROOT_DIR/cmd/myhomeipd/rsrc_windows_amd64.syso"
WIN_SYSO_SETUP="$ROOT_DIR/cmd/myhomeip-setup/rsrc_windows_amd64.syso"

cleanup() {
  rm -rf "$STAGE_ROOT" "$PNG_TMP" "$ICON_GEN_BIN"
  rm -f "$PAYLOAD_ZIP" "$WIN_SYSO_TRAY" "$WIN_SYSO_DAEMON" "$WIN_SYSO_SETUP"
}
trap cleanup EXIT

mkdir -p "$ROOT_DIR/dist" "$CACHE_DIR" "$WINTUN_CACHE_DIR" "$STAGE_ROOT/MyHomeIP"

if [[ "${SKIP_WEB_BUILD:-0}" != "1" ]]; then
  echo "[1/6] Building Shadcn UI frontend..."
  (
    export PATH="/usr/local/bin:/opt/homebrew/bin:$HOME/.nvm/versions/node/v24.13.0/bin:$PATH"
    cd "$ROOT_DIR/web"
    env -u HTTP_PROXY -u HTTPS_PROXY -u http_proxy -u https_proxy npm run build
  )
  touch "$ROOT_DIR/internal/daemon/ui_dist/.gitkeep"
else
  echo "[1/6] Skipping frontend build (SKIP_WEB_BUILD=1)..."
fi

echo "[2/6] Generating Windows AppIcon.ico & High-DPI PE resources (.syso)..."
clang -O2 -fobjc-arc -framework Cocoa "$ROOT_DIR/scripts/gen-icon.m" -o "$ICON_GEN_BIN"
"$ICON_GEN_BIN" --png-dir "$PNG_TMP"
python3 "$ROOT_DIR/scripts/gen-win-syso.py" \
  --png-dir "$PNG_TMP" \
  --ico "$STAGE_ROOT/MyHomeIP/AppIcon.ico" \
  --version "$VERSION" \
  --tray-syso "$WIN_SYSO_TRAY" \
  --daemon-syso "$WIN_SYSO_DAEMON" \
  --setup-syso "$WIN_SYSO_SETUP"

echo "[3/6] Preparing traffic-box.exe, official sing-box v${SINGBOX_VERSION}, and signed wintun.dll v${WINTUN_VERSION}..."
TRAFFICBOX_WIN_SRC="${TRAFFIC_BOX_WIN_BIN:-}"
if [[ -z "$TRAFFICBOX_WIN_SRC" ]]; then
  for candidate in \
    "$ROOT_DIR/../traffic-box/target/x86_64-pc-windows-gnu/release/traffic-box.exe" \
    "$ROOT_DIR/../traffic-box/target/x86_64-pc-windows-msvc/release/traffic-box.exe" \
    "$ROOT_DIR/.cache/traffic-box-windows/traffic-box.exe"; do
    if [[ -f "$candidate" ]]; then
      TRAFFICBOX_WIN_SRC="$candidate"
      break
    fi
  done
fi
if [[ -z "$TRAFFICBOX_WIN_SRC" || ! -f "$TRAFFICBOX_WIN_SRC" ]]; then
  echo "Error: traffic-box.exe not found (set TRAFFIC_BOX_WIN_BIN or build ../traffic-box for x86_64-pc-windows-gnu)" >&2
  exit 1
fi
cp "$TRAFFICBOX_WIN_SRC" "$STAGE_ROOT/MyHomeIP/traffic-box.exe"

if [[ ! -f "$WINTUN_CACHE_DIR/wintun.dll" ]]; then
  WT_ARCHIVE="$WINTUN_CACHE_DIR/wintun-${WINTUN_VERSION}.zip"
  rm -f "$WT_ARCHIVE"
  curl -fL "https://www.wintun.net/builds/wintun-${WINTUN_VERSION}.zip" -o "$WT_ARCHIVE"
  unzip -q -j "$WT_ARCHIVE" "wintun/bin/amd64/wintun.dll" -d "$WINTUN_CACHE_DIR"
  rm -f "$WT_ARCHIVE"
fi
cp "$WINTUN_CACHE_DIR/wintun.dll" "$STAGE_ROOT/MyHomeIP/wintun.dll"

if [[ ! -f "$CACHE_DIR/sing-box.exe" ]]; then
  SB_ARCHIVE="$CACHE_DIR/sing-box-${SINGBOX_VERSION}-windows-amd64.zip"
  rm -f "$SB_ARCHIVE"
  if command -v gh >/dev/null 2>&1; then
    gh release download "v${SINGBOX_VERSION}" -R SagerNet/sing-box \
      -p "sing-box-${SINGBOX_VERSION}-windows-amd64.zip" \
      -D "$CACHE_DIR"
  else
    curl -fL "https://github.com/SagerNet/sing-box/releases/download/v${SINGBOX_VERSION}/sing-box-${SINGBOX_VERSION}-windows-amd64.zip" \
      -o "$SB_ARCHIVE"
  fi
  unzip -q -j "$SB_ARCHIVE" "*/sing-box.exe" -d "$CACHE_DIR"
  rm -f "$SB_ARCHIVE"
fi
cp "$CACHE_DIR/sing-box.exe" "$STAGE_ROOT/MyHomeIP/sing-box.exe"

echo "[4/6] Cross-compiling Windows daemon (myhomeipd.exe) & System Tray UI (MyHomeIP.exe)..."
cd "$ROOT_DIR"
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 \
  go build -trimpath -ldflags "-w -H=windowsgui" \
  -o "$STAGE_ROOT/MyHomeIP/myhomeipd.exe" ./cmd/myhomeipd

CGO_ENABLED=0 GOOS=windows GOARCH=amd64 \
  go build -trimpath -ldflags "-w -H=windowsgui -X main.appVersion=${VERSION}" \
  -o "$STAGE_ROOT/MyHomeIP/MyHomeIP.exe" ./cmd/myhomeip-win

PORTABLE_ZIP="$ROOT_DIR/dist/MyHomeIP-v${VERSION}-windows-amd64.zip"
rm -f "$PORTABLE_ZIP"
echo "[5/6] Packaging portable archive: $(basename "$PORTABLE_ZIP")..."
(
  cd "$STAGE_ROOT"
  zip -9 -q -r "$PORTABLE_ZIP" MyHomeIP
)

SETUP_EXE="$ROOT_DIR/dist/MyHomeIP-v${VERSION}-windows-amd64-setup.exe"
rm -f "$SETUP_EXE"
echo "[6/6] Compiling self-contained Windows one-click installer: $(basename "$SETUP_EXE")..."
cp "$PORTABLE_ZIP" "$PAYLOAD_ZIP"
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 \
  go build -trimpath -ldflags "-w -H=windowsgui -X main.setupVersion=${VERSION}" \
  -o "$SETUP_EXE" ./cmd/myhomeip-setup

echo "Windows build complete:"
ls -lh "$PORTABLE_ZIP" "$SETUP_EXE"
