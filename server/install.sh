#!/bin/bash
# Phone NAS — install the server on this Mac so it starts at login, restarts if it crashes,
# and keeps the Mac awake while it's plugged in.
#
#   bash server/install.sh            install / update (asks for the group password the first time)
#   bash server/install.sh uninstall  stop it and remove the auto-start (your files stay)
set -euo pipefail

LABEL="com.phonenas.server"
APP_DIR="$HOME/.phone-nas"
ROOT="${PHONE_NAS_ROOT:-$HOME/PhoneNAS}"
PLIST="$HOME/Library/LaunchAgents/$LABEL.plist"
PORT="${PHONE_NAS_PORT:-8787}"
PY="/usr/bin/python3"
HERE="$(cd "$(dirname "$0")" && pwd)"

if [[ "${1:-}" == "uninstall" ]]; then
  launchctl bootout "gui/$(id -u)/$LABEL" 2>/dev/null || true
  rm -f "$PLIST"
  echo "Stopped and removed auto-start. Your files are still in $ROOT"
  exit 0
fi

[[ -x "$PY" ]] || { echo "Python 3 not found. Run:  xcode-select --install   then try again."; exit 1; }
"$PY" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)' || { echo "Python 3.8+ needed."; exit 1; }

mkdir -p "$APP_DIR" "$ROOT/.nas" "$HOME/Library/LaunchAgents"
cp "$HERE/nas_server.py" "$APP_DIR/nas_server.py"

if [[ ! -f "$ROOT/.nas/config.json" ]] || ! grep -q token_hash "$ROOT/.nas/config.json"; then
  echo "First-time setup."
  read -r -p "Your GitHub Pages address (e.g. https://yourname.github.io): " ORIGIN
  read -r -p "Name for this NAS shown in the app [$(scutil --get ComputerName 2>/dev/null || echo 'Phone NAS')]: " NAME
  NAME="${NAME:-$(scutil --get ComputerName 2>/dev/null || echo 'Phone NAS')}"
  "$PY" "$APP_DIR/nas_server.py" --root "$ROOT" setup --origin "${ORIGIN%/}" --name "$NAME"
fi

cat > "$PLIST" <<PL
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>$LABEL</string>
  <key>ProgramArguments</key>
  <array>
    <!-- caffeinate keeps the Mac from sleeping while the server runs (-s: while on power) -->
    <string>/usr/bin/caffeinate</string><string>-ims</string>
    <string>$PY</string><string>$APP_DIR/nas_server.py</string>
    <string>--root</string><string>$ROOT</string>
    <string>serve</string><string>--port</string><string>$PORT</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ThrottleInterval</key><integer>10</integer>
  <key>StandardOutPath</key><string>$ROOT/.nas/server.log</string>
  <key>StandardErrorPath</key><string>$ROOT/.nas/server.log</string>
</dict>
</plist>
PL

launchctl bootout "gui/$(id -u)/$LABEL" 2>/dev/null || true
launchctl bootstrap "gui/$(id -u)" "$PLIST"
sleep 1
if curl -fsS "http://127.0.0.1:$PORT/" >/dev/null; then
  echo "✓ Phone NAS server is running on port $PORT and will start automatically at login."
else
  echo "⚠️  The server didn't answer yet. Check the log: $ROOT/.nas/server.log"
fi
echo "  Files folder: $ROOT"
echo "  Admin code:   $(sed -n 's/.*"admin_code": *"\([^"]*\)".*/\1/p' "$ROOT/.nas/config.json")"

TS=""
command -v tailscale >/dev/null && TS="tailscale"
[[ -z "$TS" && -x /Applications/Tailscale.app/Contents/MacOS/Tailscale ]] && TS="/Applications/Tailscale.app/Contents/MacOS/Tailscale"
echo
if [[ -n "$TS" ]]; then
  echo "Next: put it on the internet with Tailscale Funnel (once):"
  echo "  \"$TS\" funnel --bg $PORT"
  echo "Then copy the https://….ts.net address it prints into NAS_URL in config.js and push."
else
  echo "Next: install Tailscale (https://tailscale.com/download/mac), sign in, then run:"
  echo "  tailscale funnel --bg $PORT"
  echo "and copy the https://….ts.net address it prints into NAS_URL in config.js."
fi
