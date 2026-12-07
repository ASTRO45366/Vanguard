#!/usr/bin/env bash
# Release update for the existing Vanguard VM: new server.py, home-page images and the scanner
# offered by the site's Download button. Rolls back automatically if the checks fail.
#
#   1. Upload these to the VM, in one folder (for example ~/vanguard-release):
#        server.py   assets/scanner.webp   assets/dashboard.webp
#        MHUR_Scanner.exe  ONLY when you release a new scanner. Without it, the scanner the site
#        already offers stays exactly as it is (same file, same SHA-256, same SmartScreen history).
#        secret.next + rotate_secret.py (+ secret.grace)  with a new scanner built with a new
#        release secret: the server switches to it, and the previous scanner keeps working for
#        secret.grace seconds (default 3 days; 0 = stop it now). secret.next is deleted afterwards.
#      (Do NOT upload .env. The VM keeps its settings in /etc/vanguard.env.)
#   2. On the VM:   sudo bash ~/vanguard-release/release-update.sh ~/vanguard-release
set -euo pipefail

src=${1:-}
app=/opt/vanguard
origin=http://127.0.0.1:5000

[[ $EUID -eq 0 ]] || { echo "Run it with sudo."; exit 1; }
[[ -n $src && -d $src ]] || { echo "Usage: sudo bash release-update.sh <folder with server.py [and MHUR_Scanner.exe]>"; exit 1; }
[[ -f $src/server.py ]] || { echo "Missing $src/server.py"; exit 1; }
new_exe=0
if [[ -f $src/MHUR_Scanner.exe ]]; then
    [[ $(head -c 2 "$src/MHUR_Scanner.exe") == MZ ]] || { echo "MHUR_Scanner.exe is not a Windows program."; exit 1; }
    new_exe=1
fi
[[ ! -e $src/.env ]] || { echo "Remove .env from the upload folder first. It must not sit on the VM."; exit 1; }
envf=/etc/vanguard.env
new_secret=0
forget_secret() { [[ -f $src/secret.next ]] && { shred -u "$src/secret.next" 2>/dev/null || rm -f "$src/secret.next"; }; return 0; }
trap forget_secret EXIT          # the uploaded secret never stays on the VM, whatever happens
if [[ -f $src/secret.next ]]; then
    [[ $new_exe == 1 ]] || { forget_secret; echo "secret.next was uploaded without a new MHUR_Scanner.exe."; exit 1; }
    [[ -f $src/rotate_secret.py ]] || { forget_secret; echo "Missing $src/rotate_secret.py"; exit 1; }
    [[ -f $envf ]] || { forget_secret; echo "Missing $envf"; exit 1; }
    grace=259200
    [[ -f $src/secret.grace ]] && grace=$(tr -dc '0-9' < "$src/secret.grace")
    grace=${grace:-259200}
    new_secret=1
fi
python3 -c 'import sys; compile(open(sys.argv[1], encoding="utf-8").read(), sys.argv[1], "exec")' "$src/server.py"   # syntax check, writes nothing
systemctl is-active --quiet vanguard.service || { echo "vanguard.service is not running; fix that first."; exit 1; }

page=$(curl -fsS --max-time 5 "$origin/")
if ! grep -qE '([0-9]+) of \1 lobbies available' <<< "$page"; then
    forget_secret
    echo "Lobbies are open right now. Deploy when every lobby has ended (restarting ends them)." >&2
    exit 1
fi

install -d -m 0700 -o root -g root /var/lib/vanguard-private
backup=$(mktemp -d /var/lib/vanguard-private/release-backup.XXXXXXXX)
install -m 0600 "$app/server.py" "$backup/server.py"
[[ -f $app/MHUR_Scanner.exe ]] && install -m 0600 "$app/MHUR_Scanner.exe" "$backup/MHUR_Scanner.exe"
[[ -d $app/assets ]] && cp -a "$app/assets" "$backup/assets"
[[ -f $envf ]] && install -m 0600 "$envf" "$backup/vanguard.env"

rollback() {
    trap - EXIT
    set +e
    install -o root -g vanguard -m 0640 "$backup/server.py" "$app/server.py"
    if [[ $new_exe == 1 ]]; then
        if [[ -f $backup/MHUR_Scanner.exe ]]; then
            install -o root -g vanguard -m 0640 "$backup/MHUR_Scanner.exe" "$app/MHUR_Scanner.exe"
        else
            rm -f "$app/MHUR_Scanner.exe"
        fi
    fi
    if [[ -d $backup/assets ]]; then rm -rf "$app/assets"; cp -a "$backup/assets" "$app/assets"; fi
    [[ $new_secret == 1 && -f $backup/vanguard.env ]] && install -o root -g root -m 0600 "$backup/vanguard.env" "$envf"
    forget_secret
    systemctl restart vanguard.service
    echo "The update did not pass the checks. The previous version is running again (backup: $backup)." >&2
}
trap rollback EXIT

install -o root -g vanguard -m 0640 "$src/server.py" "$app/server.py.next" && mv -T "$app/server.py.next" "$app/server.py"
if [[ $new_exe == 1 ]]; then
    install -o root -g vanguard -m 0640 "$src/MHUR_Scanner.exe" "$app/MHUR_Scanner.exe.next" && mv -T "$app/MHUR_Scanner.exe.next" "$app/MHUR_Scanner.exe"
    rm -f "$app/downloads-paused"        # a fresh scanner means the download is back on
fi
if [[ $new_secret == 1 ]]; then
    python3 "$src/rotate_secret.py" "$envf" "$src/secret.next" "$grace"
    forget_secret
fi
if compgen -G "$src/assets/*.webp" > /dev/null; then
    install -d -o root -g vanguard -m 0750 "$app/assets"
    install -o root -g vanguard -m 0640 "$src"/assets/*.webp "$app/assets/"
fi
systemctl restart vanguard.service

want_download=""
[[ -f $app/MHUR_Scanner.exe ]] && want_download="200 $(stat -c %s "$app/MHUR_Scanner.exe")"
for attempt in {1..15}; do
    if systemctl is-active --quiet vanguard.service &&
        curl -fsS --max-time 3 -o /dev/null "$origin/" &&
        curl -fsS --max-time 3 -o /dev/null "$origin/robots.txt" &&
        { [[ -z $want_download ]] ||
          [[ $(curl -sS --max-time 10 -o /dev/null -w '%{http_code} %{size_download}' "$origin/download") == "$want_download" ]]; }; then
        trap - EXIT
        echo
        if [[ $new_exe == 1 ]]; then
            echo "[+] Release is live, with a NEW scanner. The Download button now serves:"
        else
            echo "[+] Website updated. The scanner was not changed; the Download button still serves:"
        fi
        [[ -f $app/MHUR_Scanner.exe ]] && sha256sum "$app/MHUR_Scanner.exe"
        echo "    Backup of the previous version: $backup"
        exit 0
    fi
    sleep 1
done
exit 1
