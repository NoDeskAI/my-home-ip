#!/bin/bash
set -euo pipefail

ACTION="${1:-}"
APP_BUNDLE="${2:-/Applications/MyHomeIP.app}"
CONSOLE_USER="${3:-}"
CONSOLE_UID="${4:-}"
CONSOLE_GID="${5:-20}"

PLIST_PATH="/Library/LaunchDaemons/com.myhomeip.daemon.plist"
PF_ANCHOR="com.apple/250.MyHomeIP"

if [[ -z "$CONSOLE_USER" ]]; then
  CONSOLE_USER="$(stat -f '%Su' /dev/console)"
fi
if [[ -z "$CONSOLE_UID" ]]; then
  CONSOLE_UID="$(id -u "$CONSOLE_USER")"
fi

USER_HOME="$(dscl . -read "/Users/$CONSOLE_USER" NFSHomeDirectory | awk '{print $2}')"
CONFIG_DIR="$USER_HOME/Library/Application Support/MyHomeIP"
MYHOMEIPD_BIN="$APP_BUNDLE/Contents/MacOS/myhomeipd"
SINGBOX_BIN="$APP_BUNDLE/Contents/MacOS/sing-box"
LOG_OUT="/var/log/myhomeip-daemon.log"

case "$ACTION" in
  install)
    mkdir -p "$CONFIG_DIR"
    chown -R "$CONSOLE_UID:$CONSOLE_GID" "$CONFIG_DIR"
    chmod 700 "$CONFIG_DIR"

    launchctl bootout system "$PLIST_PATH" >/dev/null 2>&1 || true

    cat > "$PLIST_PATH" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>com.myhomeip.daemon</string>
	<key>ProgramArguments</key>
	<array>
		<string>$MYHOMEIPD_BIN</string>
		<string>--config-dir</string>
		<string>$CONFIG_DIR</string>
		<string>--user-home</string>
		<string>$USER_HOME</string>
		<string>--singbox-bin</string>
		<string>$SINGBOX_BIN</string>
		<string>--owner-uid</string>
		<string>$CONSOLE_UID</string>
		<string>--owner-gid</string>
		<string>$CONSOLE_GID</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
	<key>StandardOutPath</key>
	<string>$LOG_OUT</string>
	<key>StandardErrorPath</key>
	<string>$LOG_OUT</string>
</dict>
</plist>
EOF
    chown root:wheel "$PLIST_PATH"
    chmod 644 "$PLIST_PATH"
    launchctl bootstrap system "$PLIST_PATH"
    launchctl kickstart -k system/com.myhomeip.daemon
    ;;

  uninstall)
    launchctl bootout system "$PLIST_PATH" >/dev/null 2>&1 || true
    rm -f "$PLIST_PATH"
    /sbin/pfctl -a "$PF_ANCHOR" -F all >/dev/null 2>&1 || true
    while IFS= read -r svc; do
      [[ -z "$svc" || "$svc" == \** || "$svc" == An\ asterisk* ]] && continue
      web_info="$(/usr/sbin/networksetup -getwebproxy "$svc" 2>/dev/null || true)"
      if echo "$web_info" | grep -q "Enabled: Yes" && echo "$web_info" | grep -q "Server: 127.0.0.1" && echo "$web_info" | grep -Eq "Port: 2190[0-2]"; then
        /usr/sbin/networksetup -setwebproxystate "$svc" off >/dev/null 2>&1 || true
        /usr/sbin/networksetup -setsecurewebproxystate "$svc" off >/dev/null 2>&1 || true
        /usr/sbin/networksetup -setsocksfirewallproxystate "$svc" off >/dev/null 2>&1 || true
      fi
    done < <(/usr/sbin/networksetup -listallnetworkservices 2>/dev/null || true)
    chown -R "$CONSOLE_UID:$CONSOLE_GID" "$CONFIG_DIR" >/dev/null 2>&1 || true
    ;;

  *)
    echo "Usage: $0 {install|uninstall} [app_bundle_path] [user] [uid] [gid]" >&2
    exit 2
    ;;
esac
