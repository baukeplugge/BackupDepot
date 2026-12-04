#!/bin/bash
# Run once by cloud-init at the first boot of the appliance.
set -Eeuo pipefail
exec > >(tee -a /var/log/appliance-setup.log) 2>&1

SFTP_USER='__SFTPUSER__'
FOLDERS='__FOLDERS__'
NTP_SERVERS='__NTPSERVERS__'
ROOT_SSH='__ROOTSSH__'
LABEL='BACKUPDATA'
MOUNT='/backup'

report() { vmware-rpctool "info-set guestinfo.appliance.$1 $2" || true; }
# On an error the end of the log and the disk overview go back to the deploy script.
on_error() {
    trap - ERR
    set +e
    sleep 1
    diag="$( { tail -n 40 /var/log/appliance-setup.log
               echo '--- lsblk'; lsblk
               echo '--- blkid'; blkid
               echo '--- /sys/block'; ls /sys/block; } 2>&1 | base64 | tr -d '\n')"
    report log "$diag"
    report status "FAILED-line-$1"
    exit 1
}
trap 'on_error $LINENO' ERR
report status RUNNING

# --- Network check ------------------------------------------------------
check_network() {
    local attempt
    for attempt in $(seq 1 30); do
        if ip -4 -o addr show | grep -qF " __IPADDRESS__/"; then return 0; fi
        sleep 2
    done
    echo "IP address __IPADDRESS__ is not assigned to a network adapter."
    ip -br addr
    cat /etc/systemd/network/*.network
    return 1
}
check_network
# Only a notice: not every gateway answers ping.
if ping -c 3 -W 2 '__GATEWAY__' >/dev/null 2>&1; then
    report gateway ok
else
    report gateway onbereikbaar
fi

# --- Accounts -------------------------------------------------------------
echo 'root:__ROOTHASH__' | chpasswd -e
chage -d "$(date +%F)" -M 99999 root
hostnamectl set-hostname '__HOSTNAME_VALUE__'

id "$SFTP_USER" >/dev/null 2>&1 || useradd -M -d / -s /bin/false "$SFTP_USER"
echo "$SFTP_USER:"'__SFTPHASH__' | chpasswd -e
chage -d "$(date +%F)" -M 99999 "$SFTP_USER"

# --- Second disk ----------------------------------------------------------
# A disk is empty when it has no partitions, no holders (LVM etc.) and no
# recognisable content. This is read directly from /sys.
find_empty_disks() {
    local sys name
    for sys in /sys/block/sd* /sys/block/nvme*n* /sys/block/vd*; do
        [ -e "$sys" ] || continue
        name="${sys##*/}"
        if compgen -G "$sys/$name*" >/dev/null; then continue; fi
        if compgen -G "$sys/holders/*" >/dev/null; then continue; fi
        if [ -n "$(blkid "/dev/$name" 2>/dev/null || true)" ]; then continue; fi
        echo "/dev/$name"
    done
}

if ! blkid -L "$LABEL" >/dev/null 2>&1; then
    # The second disk may appear a little later than cloud-init starts.
    for attempt in $(seq 1 12); do
        for host in /sys/class/scsi_host/host*/scan; do
            if [ -w "$host" ]; then echo '- - -' > "$host" || true; fi
        done
        udevadm settle || true
        mapfile -t candidates < <(find_empty_disks)
        [ "${#candidates[@]}" -eq 0 ] || break
        sleep 5
    done
    if [ "${#candidates[@]}" -ne 1 ]; then
        echo "Expected exactly 1 empty disk, found: ${candidates[*]:-none}"
        false
    fi
    echo "Backupdisk: ${candidates[0]}"
    mkfs.ext4 -F -L "$LABEL" -m 1 "${candidates[0]}"
fi

mkdir -p "$MOUNT"
grep -q "^LABEL=$LABEL " /etc/fstab || echo "LABEL=$LABEL $MOUNT ext4 defaults,nodev,nosuid,noexec 0 2" >> /etc/fstab
mountpoint -q "$MOUNT" || mount "$MOUNT"

# --- Folder structure ------------------------------------------------------
# The chroot folder must belong to root and must not be writable by others.
chown root:root "$MOUNT"
chmod 755 "$MOUNT"
group="$(id -gn "$SFTP_USER")"
for folder in $FOLDERS; do
    path="$MOUNT"
    IFS='/' read -ra parts <<< "$folder"
    for part in "${parts[@]}"; do
        path="$path/$part"
        mkdir -p "$path"
        chown "$SFTP_USER:$group" "$path"
        chmod 750 "$path"
    done
done

# --- SSH / SFTP -----------------------------------------------------------
ssh-keygen -A
conf=/etc/ssh/sshd_config
cp -n "$conf" "$conf.orig"
# sshd uses the first value it finds, so put it at the top.
sed -i '/^[[:space:]]*PermitRootLogin/d' "$conf"
sed -i "1i PermitRootLogin $ROOT_SSH" "$conf"
cat >> "$conf" <<EOF

Match User $SFTP_USER
    ChrootDirectory $MOUNT
    ForceCommand internal-sftp
    PasswordAuthentication yes
    AllowTcpForwarding no
    X11Forwarding no
    PermitTunnel no
EOF
sshd -t
systemctl enable sshd
systemctl restart sshd

# start sshd only when the backup disk is mounted
mkdir -p /etc/systemd/system/sshd.service.d
printf '[Unit]\nRequiresMountsFor=%s\n' "$MOUNT" > /etc/systemd/system/sshd.service.d/backup-mount.conf
systemctl daemon-reload

# --- Time and firewall -----------------------------------------------------
if [ -n "$NTP_SERVERS" ]; then
    printf '[Time]\nNTP=%s\n' "$NTP_SERVERS" > /etc/systemd/timesyncd.conf
    systemctl enable systemd-timesyncd
    systemctl restart systemd-timesyncd
fi

# By default Photon only allows SSH in; also allow ping.
rules=/etc/systemd/scripts/ip4save
if [ -f "$rules" ] && ! grep -q 'icmp-type 8' "$rules"; then
    sed -i '/^COMMIT/i -A INPUT -p icmp -m icmp --icmp-type 8 -j ACCEPT' "$rules"
    systemctl restart iptables
fi

# --- Finish -------------------------------------------------------------
# Prevent cloud-init from overwriting the network configuration later.
touch /etc/cloud/cloud-init.disabled

report ecdsa "$(ssh-keygen -lf /etc/ssh/ssh_host_ecdsa_key.pub | awk '{print $2}')"
report rsa "$(ssh-keygen -lf /etc/ssh/ssh_host_rsa_key.pub | awk '{print $2}')"
report status OK
rm -f /root/appliance-setup.sh
