#!/bin/bash
# Installs or updates the web interface. Expects config.json next to this script.
set -Eeuo pipefail
src="$(cd "$(dirname "$0")" && pwd)"
app=/opt/backupweb
etc=/etc/backupweb

# The Photon image is minimal: check everything first and add openssl if needed.
command -v openssl >/dev/null 2>&1 || tdnf install -y openssl || true
missing=()
for tool in python3 openssl systemctl journalctl install mountpoint sed grep cut id; do
    command -v "$tool" >/dev/null 2>&1 || missing+=("$tool")
done
if [ "${#missing[@]}" -gt 0 ]; then
    echo "Missing programs on the appliance: ${missing[*]}"
    exit 1
fi
python3 -c 'import email.message, hashlib, http.client, http.server, json, shutil, smtplib, ssl, tarfile, tempfile, uuid, zipfile, zlib, xml.etree.ElementTree as E, xml.sax.saxutils; E.fromstring("<a/>"); hashlib.pbkdf2_hmac' || {
    echo "Python on the appliance is missing modules; see the message above."
    exit 1
}

# An update keeps the settings of the appliance. Only a new web password (if one was
# entered) and the place of the VM in vCenter are taken over.
python3 - "$src/config.json" "$etc/config.json" <<'PY'
import json, os, sys
new = json.load(open(sys.argv[1]))
if new.pop("keep", False) and os.path.exists(sys.argv[2]):
    kept = json.load(open(sys.argv[2]))
    if new.get("passwordHash"):
        kept["passwordHash"] = new["passwordHash"]
    place = dict(kept.get("deployment", {}))
    place.update({k: v for k, v in new.get("deployment", {}).items() if v})
    kept["deployment"] = place
    new = kept
if not (new.get("hostName") and new.get("sftpUser") and new.get("passwordHash")):
    sys.exit("This appliance has no web interface settings yet: run the update again and fill in all fields.")
json.dump(new, open(sys.argv[1], "w"))
PY

get() { python3 -c 'import json,sys; v=json.load(open(sys.argv[1]))[sys.argv[2]]; print(" ".join(v) if isinstance(v,list) else v)' "$src/config.json" "$1"; }
user="$(get sftpUser)"
host="$(get hostName)"
ip="$(get ipAddress)"
id "$user" >/dev/null
# Group that lets retention remove files even in a full (blocked) folder.
getent group bkretention >/dev/null || groupadd -r bkretention
group="$(id -gn "$user")"
mountpoint -q /backup || {
    echo "The backup disk is not mounted on /backup; nothing was installed."
    echo "Check on the VM console: mount /backup  and  journalctl -k | grep EXT4"
    exit 1
}


# Test the removal rules first; on an error nothing is installed.
python3 "$src/backupweb.py" --selftest
python3 "$src/backupmgmt.py" --selftest
python3 "$src/backupproto.py" --selftest
python3 "$src/selfupdate.py" --selftest

install -d -m 755 "$app"
install -m 644 "$src"/backupweb.py "$src"/appversion.py "$src"/backupadmin.py "$src"/opsinstall.py "$src"/sso.py "$src"/vcplugin.py "$src"/audit.py "$src"/notify.py "$src"/webextra.py "$src"/graphsetup.py "$src"/selfupdate.py "$src"/index.html "$src"/app.js "$src"/qr.js "$src"/tour.js "$src"/style.css "$src"/plugin.json "$src"/openapi.json "$src"/icon.png "$src"/icon.svg "$app"/
install -d -m 750 -o root -g "$group" "$etc"
install -m 640 -o root -g "$group" "$src/config.json" "$etc/config.json"

if [ ! -s "$etc/tls.crt" ]; then
    openssl req -x509 -newkey rsa:3072 -sha256 -nodes -days 825 \
        -keyout "$etc/tls.key" -out "$etc/tls.crt" -subj "/CN=$host" \
        -addext "subjectAltName=DNS:$host,IP:$ip" -addext "extendedKeyUsage=serverAuth"
    chown root:"$group" "$etc/tls.key" "$etc/tls.crt"
    chmod 640 "$etc/tls.key" "$etc/tls.crt"
fi

# The service runs as the SFTP user: it can only remove what that user owns.
cat > /etc/systemd/system/backupweb.service <<EOF
[Unit]
Description=Backup Depot webinterface
After=network-online.target
Wants=network-online.target
RequiresMountsFor=/backup

[Service]
User=$user
Group=$group
SupplementaryGroups=bkretention
ExecStart=/usr/bin/python3 $app/backupweb.py
Restart=on-failure
StateDirectory=backupweb
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=/backup

[Install]
WantedBy=multi-user.target
EOF

rules=/etc/systemd/scripts/ip4save
if [ -f "$rules" ] && ! grep -q -- '--dport 443 ' "$rules"; then
    sed -i '/^COMMIT/i -A INPUT -p tcp -m tcp --dport 443 -j ACCEPT' "$rules"
    systemctl restart iptables
fi

# --- SFTP users and folders -------------------------------------------
for tool in useradd userdel chpasswd chage groupadd mount umount sshd; do
    command -v "$tool" >/dev/null 2>&1 || { echo "Missing program: $tool"; exit 1; }
done
getent group bkusers >/dev/null || groupadd bkusers
conf=/etc/ssh/sshd_config
if ! grep -q '^Match Group bkusers' "$conf"; then
    cp "$conf" "$conf.before-bkusers"
    cat >> "$conf" <<'EOF'

Match Group bkusers
    ChrootDirectory /srv/sftp/%u
    ForceCommand internal-sftp
    PasswordAuthentication yes
    AllowTcpForwarding no
    X11Forwarding no
    PermitTunnel no
EOF
    # An error in sshd_config must not make SFTP unreachable.
    sshd -t || { cp "$conf.before-bkusers" "$conf"; echo "sshd configuration rejected and restored."; exit 1; }
    systemctl reload sshd || systemctl restart sshd
fi

# --- SSH keys for backup users -------------------------------------------
install -d -m 755 /etc/ssh/backupkeys
if ! grep -q '/etc/ssh/backupkeys/' "$conf"; then
    cp "$conf" "$conf.before-keys"
    sed -i -e "/^Match User $user\$/a\\    AuthorizedKeysFile /etc/ssh/backupkeys/%u" \
           -e '/^Match Group bkusers$/a\    AuthorizedKeysFile /etc/ssh/backupkeys/%u' "$conf"
    sshd -t || { cp "$conf.before-keys" "$conf"; echo "sshd configuration rejected and restored."; exit 1; }
    systemctl try-reload-or-restart sshd
fi

cat > /etc/systemd/system/backupadmin.service <<EOF
[Unit]
Description=Backup Depot: SFTP-gebruikers en mappen
RequiresMountsFor=/backup
StartLimitIntervalSec=0

[Service]
Type=oneshot
ExecStart=/usr/bin/python3 $app/backupadmin.py

[Install]
WantedBy=multi-user.target
EOF
cat > /etc/systemd/system/backupadmin.path <<'EOF'
[Unit]
Description=Wacht op beheerverzoeken van de webinterface

[Path]
PathExists=/var/lib/backupweb/request.json

[Install]
WantedBy=multi-user.target
EOF


# --- Update from the web interface (as root, signed releases only) ----------
# Its own copy: a running update keeps working while the programs are replaced.
upd=/opt/backupupdate
install -d -m 755 "$upd" /var/lib/backupupdate
install -m 644 "$src"/selfupdate.py "$src"/appversion.py "$upd"/
cat > /etc/systemd/system/backupupdate.service <<EOF
[Unit]
Description=Backup Depot: update to a signed release

[Service]
Type=oneshot
ExecStart=/usr/bin/python3 $upd/selfupdate.py
EOF
cat > /etc/systemd/system/backupupdate.path <<'EOF'
[Unit]
Description=Backup Depot: waits for an update request from the web interface

[Path]
PathExists=/var/lib/backupweb/update-request

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable backupupdate.path
# Not restarted when already running: the update itself runs through this unit.
systemctl start backupupdate.path
systemctl enable backupadmin.service backupadmin.path
# Merges previously added folders with config.json again and restores mounts.
systemctl start backupadmin.service
systemctl restart backupadmin.path
systemctl enable backupweb
systemctl restart backupweb
sleep 3
systemctl is-active --quiet backupweb || { journalctl -u backupweb -n 30 --no-pager; exit 1; }
# --- Management page (port 5480, as root) ----------------------------------
mgmt=/opt/backupmgmt
install -d -m 755 "$mgmt"
install -m 644 "$src"/backupmgmt.py "$src"/appversion.py "$src"/mgmt.html "$src"/mgmt.js "$src"/mgmt.css "$src"/mgmtextra.py "$src"/mgmtextra.js "$src"/backupadmin.py "$src"/mgmtproto.py "$src"/backupproto.py "$src"/audit.py "$src"/notify.py "$src"/sso.py "$src"/opsinstall.py "$src"/webextra.py "$src"/qr.js "$src"/tour.js "$src"/icon.svg "$mgmt"/
cat > /etc/systemd/system/backupmgmt.service <<EOF
[Unit]
Description=Backup Depot beheerpagina
After=systemd-networkd.service iptables.service

[Service]
ExecStart=/usr/bin/python3 $mgmt/backupmgmt.py
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
if [ -f "$rules" ] && ! grep -q -- '--dport 5480 ' "$rules"; then
    sed -i '/^COMMIT/i -A INPUT -p tcp -m tcp --dport 5480 -j ACCEPT' "$rules"
    systemctl restart iptables
fi
cat > /etc/systemd/system/backupproto.service <<EOF
[Unit]
Description=Backup Depot: FTP, FTPS, HTTP en HTTPS
After=network-online.target
Wants=network-online.target
RequiresMountsFor=/backup

[Service]
ExecStart=/usr/bin/python3 $mgmt/backupproto.py
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
# Restart already enabled protocols with the new version.
if systemctl is-enabled --quiet backupproto; then systemctl restart backupproto; fi
systemctl enable backupmgmt
systemctl restart backupmgmt
sleep 3
systemctl is-active --quiet backupmgmt || { journalctl -u backupmgmt -n 30 --no-pager; exit 1; }
echo "Management page active: https://$host:5480/ (log in with the root password)"

echo "Web interface active: https://$host/"
echo "Certificate SHA-256: $(openssl x509 -in "$etc/tls.crt" -noout -fingerprint -sha256 | cut -d= -f2)"
