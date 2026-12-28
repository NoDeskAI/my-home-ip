#!/bin/bash
set -euo pipefail

export MACOSX_DEPLOYMENT_TARGET="14.0"
MIN_MACOS_FLAG="-mmacosx-version-min=14.0"

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
DIST_APP="$ROOT_DIR/dist/MyHomeIP.app"
MACOS_DIR="$DIST_APP/Contents/MacOS"
RES_DIR="$DIST_APP/Contents/Resources"

echo "[1/5] Building Shadcn UI frontend..."
(
  export PATH="/usr/local/bin:/opt/homebrew/bin:$HOME/.nvm/versions/node/v24.13.0/bin:$PATH"
  cd "$ROOT_DIR/web"
  env -u HTTP_PROXY -u HTTPS_PROXY -u http_proxy -u https_proxy npm run build
)
touch "$ROOT_DIR/internal/daemon/ui_dist/.gitkeep"

echo "[2/5] Preparing bundle directories & macOS AppIcon..."
rm -rf "$DIST_APP"
mkdir -p "$MACOS_DIR" "$RES_DIR"
cp "$ROOT_DIR/macos-ui/Info.plist" "$DIST_APP/Contents/Info.plist"
cp "$ROOT_DIR/scripts/privilege-ctl.sh" "$RES_DIR/privilege-ctl.sh"
chmod +x "$RES_DIR/privilege-ctl.sh"
ICON_GEN_BIN="$(mktemp /tmp/myhomeip-genicon.XXXXXX)"
clang -O2 -fobjc-arc -framework Cocoa "$ROOT_DIR/scripts/gen-icon.m" -o "$ICON_GEN_BIN"
"$ICON_GEN_BIN" "$RES_DIR/AppIcon.icns"
rm -f "$ICON_GEN_BIN"

echo "[3/5] Compiling Go daemon (myhomeipd, darwin/arm64)..."
cd "$ROOT_DIR"
GOOS=darwin \
  GOARCH=arm64 \
  CGO_ENABLED=1 \
  CC="clang -arch arm64" \
  CGO_CFLAGS="-arch arm64 $MIN_MACOS_FLAG" \
  CGO_LDFLAGS="-arch arm64 $MIN_MACOS_FLAG" \
  go build -trimpath -o "$MACOS_DIR/myhomeipd" ./cmd/myhomeipd

echo "[4/5] Compiling native macOS Menubar UI (MyHomeIP, darwin/arm64)..."
clang -arch arm64 -O2 -fobjc-arc "$MIN_MACOS_FLAG" -Werror=unguarded-availability-new \
  -framework Cocoa -framework WebKit \
  "$ROOT_DIR/macos-ui/MyHomeIPApp.m" \
  -o "$MACOS_DIR/MyHomeIP"

echo "[5/5] Bundling traffic-box & sing-box kernels + ad-hoc signing..."
TRAFFICBOX_SRC="${TRAFFIC_BOX_BIN:-}"
if [[ -z "$TRAFFICBOX_SRC" ]]; then
  for candidate in \
    "$ROOT_DIR/../traffic-box/target/release/traffic-box" \
    "/Applications/MyHomeIP.app/Contents/MacOS/traffic-box" \
    "/opt/homebrew/bin/traffic-box" \
    "/usr/local/bin/traffic-box"; do
    if [[ -x "$candidate" ]]; then
      TRAFFICBOX_SRC="$candidate"
      break
    fi
  done
fi

if [[ -n "$TRAFFICBOX_SRC" && -x "$TRAFFICBOX_SRC" ]]; then
  cp "$TRAFFICBOX_SRC" "$MACOS_DIR/traffic-box"
  chmod +x "$MACOS_DIR/traffic-box"
  if command -v xcrun >/dev/null 2>&1; then
    xcrun vtool -set-build-version macos 14.0 15.0 -replace -output "$MACOS_DIR/traffic-box" "$MACOS_DIR/traffic-box" 2>/dev/null || true
  fi
else
  echo "Error: traffic-box binary not found on build host (set TRAFFIC_BOX_BIN or build ../traffic-box)" >&2
  exit 1
fi

SINGBOX_SRC=""
for candidate in "/opt/homebrew/bin/sing-box" "/usr/local/bin/sing-box" "/Applications/MyHomeIP.app/Contents/MacOS/sing-box"; do
  if [[ -x "$candidate" ]]; then
    SINGBOX_SRC="$candidate"
    break
  fi
done

if [[ -n "$SINGBOX_SRC" ]]; then
  cp "$SINGBOX_SRC" "$MACOS_DIR/sing-box"
  chmod +x "$MACOS_DIR/sing-box"
  if command -v xcrun >/dev/null 2>&1; then
    xcrun vtool -set-build-version macos 14.0 15.0 -replace -output "$MACOS_DIR/sing-box" "$MACOS_DIR/sing-box" 2>/dev/null || true
  fi
else
  echo "Warning: sing-box binary not found on build host; please place sing-box in $MACOS_DIR/sing-box" >&2
fi

codesign --force --sign - "$MACOS_DIR/myhomeipd"
if [[ -f "$MACOS_DIR/traffic-box" ]]; then
  codesign --force --sign - "$MACOS_DIR/traffic-box"
fi
if [[ -f "$MACOS_DIR/sing-box" ]]; then
  codesign --force --sign - "$MACOS_DIR/sing-box"
fi
codesign --force --deep --sign - "$DIST_APP"

for bin in "$MACOS_DIR/MyHomeIP" "$MACOS_DIR/myhomeipd"; do
  if ! otool -l "$bin" | grep -A 4 "LC_BUILD_VERSION" | grep -q "minos 14.0"; then
    echo "Error: $bin does not carry minos 14.0 deployment target" >&2
    exit 1
  fi
  if ! lipo -archs "$bin" | grep -qw "arm64"; then
    echo "Error: $bin does not target arm64 (got: $(lipo -archs "$bin"))" >&2
    exit 1
  fi
done

echo "Build complete (macOS 14.0+ compatible): $DIST_APP"
