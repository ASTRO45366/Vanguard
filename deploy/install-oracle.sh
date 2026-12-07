#!/usr/bin/env bash
# One-shot Vanguard server install for an Oracle Cloud (or any) Ubuntu VM.
#
#   1. Upload your whole vanguard folder (including your private .env) to the VM.
#   2. On the VM:   sudo bash ~/vanguard/deploy/install-oracle.sh
#
# Safe to run again (for example after uploading a newer server.py). It reads
# VANGUARD_BUILD_SECRET and CF_TOKEN from the uploaded .env, or asks for them,
# stores them in /etc/vanguard.env (root only), then deletes the uploaded .env copy.
set -euo pipefail

[ "$(id -u)" -eq 0 ] || { echo "Run it with sudo:  sudo bash $0"; exit 1; }
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP=/opt/vanguard
ENVF=/etc/vanguard.env
PORT=5000

for f in server.py gunicorn.conf.py requirements.txt deploy/vanguard.service; do
    [ -f "$SRC/$f" ] || { echo "[-] $f is missing from $SRC - upload the whole vanguard folder."; exit 1; }
done

# KEY=value from a file; strips Windows line endings and surrounding quotes
read_key() {
    [ -f "$2" ] || return 0
    sed -n "s/^[[:space:]]*$1[[:space:]]*=[[:space:]]*//p" "$2" | tail -n 1 | tr -d '\r' \
        | sed -e "s/^[\"']//" -e "s/[\"']\$//"
}

SECRET="$(read_key VANGUARD_BUILD_SECRET "$SRC/.env")"
[ -n "$SECRET" ] || SECRET="$(read_key VANGUARD_BUILD_SECRET "$ENVF")"
TOKEN="$(read_key CF_TOKEN "$SRC/.env")"
URL="$(read_key VANGUARD_PUBLIC_URL "$SRC/.env")"
URL="${URL:-https://mhurvanguard.online}"

if [ "${#SECRET}" -lt 32 ]; then
    read -rsp "Paste VANGUARD_BUILD_SECRET (the same one your MHUR_Scanner.exe was built with): " SECRET; echo
fi
[ "${#SECRET}" -ge 32 ] || { echo "[-] The secret must be at least 32 characters."; exit 1; }
case "$SECRET" in *[!A-Za-z0-9_.~+/=-]*) echo "[-] The secret contains spaces or unusual characters - use the one from your .env."; exit 1;; esac

echo "[1/4] Installing Python and the Vanguard server..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq python3-venv curl >/dev/null
id vanguard >/dev/null 2>&1 || useradd --system --user-group --home-dir "$APP" --shell /usr/sbin/nologin vanguard
mkdir -p "$APP/deploy"
install -m 644 "$SRC/server.py" "$SRC/gunicorn.conf.py" "$SRC/requirements.txt" "$APP/"
install -m 644 "$SRC/deploy/vanguard.service" "$APP/deploy/"
if [ -d "$SRC/assets" ]; then                                   # screenshots shown on the home page
    mkdir -p "$APP/assets"
    install -m 644 "$SRC"/assets/*.webp "$APP/assets/" 2>/dev/null || true
fi
if [ -f "$SRC/dist/MHUR_Scanner.exe" ]; then
    install -m 644 "$SRC/dist/MHUR_Scanner.exe" "$APP/MHUR_Scanner.exe"   # served by the site's Download button
    echo "    the site's Download button will serve your MHUR_Scanner.exe"
fi
[ -x "$APP/.venv/bin/python" ] || python3 -m venv "$APP/.venv"
"$APP/.venv/bin/python" -m pip install -q --disable-pip-version-check -r "$APP/requirements.txt"
chown -R root:vanguard "$APP"
chmod -R g+rX,o-rwx "$APP"

echo "[2/4] Saving settings to $ENVF (readable by root only)..."
( umask 077
  cat > "$ENVF" <<EOF
VANGUARD_BUILD_SECRET=$SECRET
VANGUARD_PUBLIC_URL=$URL
VANGUARD_TRUST_CLOUDFLARE=1
VANGUARD_MAX_LOBBIES=3
VANGUARD_MAX_LOBBY_PLAYERS=24
PORT=$PORT
EOF
)
chmod 600 "$ENVF"

echo "[3/4] Starting the Vanguard service..."
install -m 644 "$APP/deploy/vanguard.service" /etc/systemd/system/vanguard.service
systemctl daemon-reload
systemctl enable vanguard >/dev/null 2>&1
systemctl restart vanguard
ok=0
for _ in $(seq 1 15); do
    if curl -fsS -o /dev/null "http://127.0.0.1:$PORT/"; then ok=1; break; fi
    sleep 1
done
if [ "$ok" -ne 1 ]; then
    echo "[-] The server did not start. Last log lines:"
    journalctl -u vanguard -n 40 --no-pager
    exit 1
fi
echo "    server is answering on 127.0.0.1:$PORT"

echo "[4/4] Cloudflare tunnel..."
if [ -z "$TOKEN" ]; then
    read -rsp "Paste your Cloudflare tunnel token (or press Enter to skip): " TOKEN; echo
fi
if [ -n "$TOKEN" ]; then
    if ! command -v cloudflared >/dev/null 2>&1; then
        mkdir -p --mode=0755 /usr/share/keyrings
        curl -fsSL https://pkg.cloudflare.com/cloudflare-main.gpg -o /usr/share/keyrings/cloudflare-main.gpg
        echo "deb [signed-by=/usr/share/keyrings/cloudflare-main.gpg] https://pkg.cloudflare.com/cloudflared any main" \
            > /etc/apt/sources.list.d/cloudflared.list
        apt-get update -qq
        apt-get install -y -qq cloudflared >/dev/null
    fi
    if [ -f /etc/systemd/system/cloudflared.service ]; then
        cloudflared service uninstall >/dev/null 2>&1 || true   # re-run: replace the old connector
    fi
    cloudflared service install "$TOKEN"
    systemctl enable --now cloudflared >/dev/null 2>&1 || true
    sleep 3
    systemctl is-active --quiet cloudflared && echo "    tunnel connector is running" \
        || { echo "[-] cloudflared is not running:"; journalctl -u cloudflared -n 30 --no-pager; exit 1; }
else
    echo "    skipped (no token) - the server only answers inside this VM until a tunnel is set up"
fi

if [ -f "$SRC/.env" ]; then
    shred -u "$SRC/.env" 2>/dev/null || rm -f "$SRC/.env"
    echo "    deleted the uploaded .env copy (the settings now live in $ENVF)"
fi

cat <<EOF

[+] Done. Vanguard restarts automatically after a reboot or a crash.
    Site:         $URL
    Status:       sudo systemctl status vanguard cloudflared
    Server logs:  sudo journalctl -u vanguard -f
    Restart:      sudo systemctl restart vanguard   (ends all open lobbies)

    IMPORTANT: stop the server and cloudflared.exe on your Windows PC for good.
    If both run, Cloudflare splits players between the two and lobbies "lose" people.
    You can now delete the uploaded folder:  rm -rf "$SRC"
EOF
