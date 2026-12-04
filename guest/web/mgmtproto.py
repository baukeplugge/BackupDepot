"""Management of the extra protocols (including NFS), sessions, the backup disk and monitored folder limits."""
import grp
import ipaddress
import os
import re
import signal
import subprocess
import tempfile
import threading
import time

import backupadmin

STATE_DIR = "/var/lib/backupmgmt"
EXPORTS = "/etc/exports.d/backupappliance.exports"
NFS_CONF = "/etc/nfs.conf"
ROOT = backupadmin.ROOT
TOGGLES = ("ftp", "ftps", "http", "https")
NFS_PORTS = ("111", "2049", "20048", "32803")


# Runs a command without raising on a failed exit code.
def run(*command, **options):
    options.setdefault("timeout", 600)
    return subprocess.run(command, capture_output=True, text=True, **options)


# Like run(), but raises an error when the command fails.
def must(*command):
    result = run(*command)
    if result.returncode:
        raise ValueError("%s failed: %s" % (command[0], (result.stderr or result.stdout).strip()[-300:]))
    return result


# Reads a settings file from the state folder.
def load(name, default):
    return backupadmin.read_json(os.path.join(STATE_DIR, name), default)


# Saves a settings file, readable by root only.
def save(name, data):
    backupadmin.write_json(os.path.join(STATE_DIR, name), data, 0o600)


# The configured backup folders.
def folders():
    return backupadmin.read_json(backupadmin.CONFIG_FILE, {"folders": []})["folders"]


# --------------------------------------------------------------- protocols
def check_protocols(data, known):
    result = {}
    for key in TOGGLES:
        if type(data.get(key)) is not bool:
            raise ValueError("Missing protocol setting.")
        result[key] = data[key]
    nfs = data.get("nfs") or {}
    clients, exported = nfs.get("clients") or [], nfs.get("folders") or []
    try:
        clients = [str(ipaddress.IPv4Network(str(c), strict=False)) for c in clients]
    except ValueError:
        raise ValueError("NFS clients must be IPv4 addresses or networks.")
    if any(f not in known for f in exported):
        raise ValueError("Unknown folder.")
    # Top-level folders only: /backup belongs to root, so a backup user cannot replace one with a
    # link to somewhere else. A subfolder can be replaced.
    if any("/" in f for f in exported):
        raise ValueError("NFS can only share top-level folders, not a folder inside another folder.")
    if exported and not clients:
        raise ValueError("NFS has no passwords: list the clients that may connect.")
    if any(c.endswith("/0") for c in clients):
        raise ValueError("NFS may not be open to every address.")
    result["nfs"] = {"clients": clients if exported else [], "folders": exported}
    return result


# Contents of /etc/exports for the shared NFS folders.
def exports_text(nfs, uid, gid):
    options = "rw,sync,no_subtree_check,all_squash,anonuid=%d,anongid=%d" % (uid, gid)
    return "".join("%s/%s %s\n" % (ROOT, folder, " ".join("%s(%s)" % (c, options) for c in nfs["clients"]))
                   for folder in nfs["folders"] if "/" not in folder)


def drop_nested_exports():
    """Remove a previously shared subfolder from NFS at startup."""
    config = load("protocols.json", {})
    nfs = config.get("nfs") or {}
    kept = [f for f in nfs.get("folders", []) if "/" not in f]
    if kept == nfs.get("folders", []):
        return
    print("nfs: subfolders are no longer shared: %s" % ", ".join(f for f in nfs["folders"] if f not in kept), flush=True)
    config["nfs"] = {"clients": nfs.get("clients", []) if kept else [], "folders": kept}
    apply_nfs(config["nfs"])
    save("protocols.json", config)


def firewall_ports(config):
    """Ports that must be open: [(protocol, port, sources or None for everyone)]."""
    ports = []
    if config.get("ftp") or config.get("ftps"):
        ports += [("21", None), ("30000:30100", None)]
    if config.get("http"):
        ports.append(("80", None))
    if config.get("https"):
        ports.append(("8443", None))
    clients = config.get("nfs", {}).get("clients")
    if clients:
        ports += [(p, clients) for p in NFS_PORTS]
    return ports


# Switches the NFS shares on, updates or switches them off.
def apply_nfs(nfs):
    if not nfs["folders"]:
        if os.path.exists(EXPORTS):
            os.remove(EXPORTS)
            run("exportfs", "-ra")
            run("systemctl", "disable", "--now", "nfs-server")
        return
    if run("sh", "-c", "command -v exportfs").returncode:
        must("tdnf", "install", "-y", "nfs-utils")
    account = backupadmin.System(backupadmin.read_json(backupadmin.CONFIG_FILE, {})["sftpUser"])
    # Fixed ports, so the firewall can open them.
    text = open(NFS_CONF, encoding="utf-8").read() if os.path.exists(NFS_CONF) else ""
    if "# backupappliance" not in text:
        with open(NFS_CONF, "a", encoding="utf-8") as handle:
            handle.write("\n# backupappliance\n[mountd]\nport=20048\n[lockd]\nport=32803\n")
    os.makedirs(os.path.dirname(EXPORTS), exist_ok=True)
    with open(EXPORTS, "w", encoding="utf-8") as handle:
        handle.write(exports_text(nfs, account.uid, account.gid))
    must("systemctl", "enable", "--now", "rpcbind")
    must("systemctl", "enable", "nfs-server")
    must("systemctl", "restart", "nfs-server")
    must("exportfs", "-ra")


# Checks and saves the protocol choice and starts the services.
def set_protocols(data):
    config = check_protocols(data, folders())
    apply_nfs(config["nfs"])
    save("protocols.json", config)
    if any(config[k] for k in TOGGLES):
        must("systemctl", "enable", "backupproto")
        must("systemctl", "restart", "backupproto")
    else:
        run("systemctl", "disable", "--now", "backupproto")


# Current protocol settings for the management page.
def protocol_state():
    config = load("protocols.json", {})
    return dict({k: bool(config.get(k)) for k in TOGGLES}, nfs=config.get("nfs", {"clients": [], "folders": []}),
                folders=folders(), running=run("systemctl", "is-active", "backupproto").stdout.strip() == "active")


# ------------------------------------------------------------------- sessions
# Web and management run as one process for all connections; NFS is in the kernel.
CLOSABLE = (22, 21, 80, 8443)
PORT_NAMES = {22: "SSH / SFTP", 21: "FTP / FTPS", 80: "HTTP backups", 8443: "HTTPS backups",
              443: "Web interface", 5480: "Management", 2049: "NFS"}


# Reads a file from /proc of a process.
def read_proc(pid, name):
    try:
        with open("/proc/%s/%s" % (pid, name), "rb") as handle:
            return handle.read(4096).replace(b"\0", b" ").decode("utf-8", "replace").strip()
    except OSError:
        return ""


def ssh_login(title):
    """From the sshd process title: (user, kind) or None."""
    match = re.match(r"sshd(?:-session)?: ([A-Za-z0-9._-]+)(?: \[priv\]|@(\S+))?", title)
    if not match or match.group(1) == "/usr/sbin/sshd":
        return None
    terminal = match.group(2) or ""
    kind = "Shell" if terminal.startswith("pts") else "SFTP or command" if terminal else ""
    return match.group(1), kind


def parse_connections(text, title):
    """Output of "ss -Htnp state established"; title(pid) returns the process title."""
    rows = []
    for line in text.splitlines():
        words = line.split(None, 4)
        if len(words) < 4:
            continue
        try:
            port = int(words[2].rsplit(":", 1)[1])
        except (IndexError, ValueError):
            continue
        if port not in PORT_NAMES:
            continue
        user, kind = "", ""
        pids = [int(n) for n in re.findall(r"pid=(\d+)", words[4] if len(words) > 4 else "")]
        for pid in map(str, pids):
            login = ssh_login(title(pid)) if port == 22 else None
            if login:
                user, kind = login[0], login[1] or kind
        address = words[3].rsplit(":", 1)[0].strip("[]").replace("::ffff:", "")
        rows.append({"service": PORT_NAMES[port], "client": address, "user": user, "kind": kind,
                     "id": "%d %s" % (port, words[3]), "port": port, "pids": pids,
                     "closable": port in CLOSABLE and bool(pids)})
    return sorted(rows, key=lambda r: (r["service"], r["client"]))


def owns_connection(port, title):
    """Only the connection's own process, never a listening service."""
    if port == 22:
        return title.startswith("sshd") and "[listener]" not in title and "/usr/sbin/sshd" not in title
    return "backupproto.py" in title


def disconnect(identifier):
    # The processes are looked up again; only the connection comes from the browser.
    for row in session_state()["connections"]:
        if row["id"] == identifier and row["closable"]:
            targets = [n for n in row["pids"] if n > 1 and n != os.getpid()
                       and owns_connection(row["port"], read_proc(n, "cmdline"))]
            if not targets:
                break
            for pid in targets:
                try:
                    os.kill(pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
            return
    raise ValueError("That session cannot be disconnected or has already ended.")


def disk_users():
    """Processes with an open folder or file on the backup disk; they block unmounting."""
    found = []
    places = (ROOT, backupadmin.CHROOTS)
    for pid in os.listdir("/proc"):
        if not pid.isdigit() or int(pid) == os.getpid():
            continue
        base = "/proc/" + pid
        links = [base + "/cwd", base + "/root"]
        try:
            links += [base + "/fd/" + n for n in os.listdir(base + "/fd")]
        except OSError:
            pass
        for link in links:
            try:
                target = os.readlink(link)
            except OSError:
                continue
            if any(target == p or target.startswith(p + "/") for p in places):
                found.append({"pid": int(pid), "process": read_proc(pid, "comm"), "path": target})
                break
    return found


# Open connections and processes using the backup disk.
def session_state():
    text = run("ss", "-Htnp", "state", "established").stdout
    return {"connections": parse_connections(text, lambda pid: read_proc(pid, "cmdline")), "disk": disk_users()}


# --------------------------------------------------------------------- quota
# The Photon kernel has no quota support. So the appliance measures every folder with a limit and
# blocks new files when a folder is full: its folders become owned by root, so backup users can no
# longer create anything in them. The bkretention group keeps write access, so retention can clean up.
RETENTION_GROUP = "bkretention"
WARN_PERCENT = 80
CHECK_SECONDS = 60
quota_lock = threading.RLock()


# Device and mount options of the backup disk.
def mount_entry():
    with open("/proc/mounts", encoding="utf-8") as handle:
        for line in handle:
            device, point, _, options = line.split()[:4]
            if point == ROOT:
                return device, options.split(",")
    raise ValueError("The backup disk is not mounted.")


def walk_folder(root, folder, skip, visit):
    """Walks the folder without following links; skip are subfolders with their own limit."""
    descriptor = backupadmin.open_folder(root, folder)
    try:
        for path, directories, files, current in os.fwalk(".", dir_fd=descriptor):
            relative = os.path.normpath(os.path.join(folder, path))
            directories[:] = [d for d in directories if os.path.join(relative, d) not in skip]
            visit(current, files)
    finally:
        os.close(descriptor)


# Total size of a folder, without following symlinks.
def folder_size(root, folder, skip):
    total = [0]

    # Adds up the files of a subfolder.
    def add(current, files):
        for name in files:
            try:
                total[0] += os.stat(name, dir_fd=current, follow_symlinks=False).st_size
            except FileNotFoundError:
                pass
    walk_folder(root, folder, skip, add)
    return total[0]


def set_blocked(root, folder, skip, blocked, owner, retention):
    """owner = (uid, gid) of the backup users; retention = gid that may keep removing."""
    # Adjusts owner and permissions of a subfolder (blocked or not).
    def apply(current, files):
        if blocked:
            os.fchown(current, 0, retention)
            os.fchmod(current, 0o2775)
        else:
            os.fchown(current, *owner)
            os.fchmod(current, 0o750)
    walk_folder(root, folder, skip, apply)


def check_quotas():
    """Measures all folders with a limit and switches the block on or off."""
    with quota_lock:
        mount_entry()                                  # do nothing when the disk is not there
        limits = load("quota.json", {})
        if not limits:
            return
        account = backupadmin.System(backupadmin.read_json(backupadmin.CONFIG_FILE, {})["sftpUser"])
        retention = grp.getgrnam(RETENTION_GROUP).gr_gid
        for folder, entry in list(limits.items()):
            skip = {f for f, e in limits.items() if f != folder and e.get("gb")}
            try:
                used = folder_size(ROOT, folder, skip)
                blocked = bool(entry.get("gb")) and used >= entry["gb"] * 1024 ** 3
                if blocked or entry.get("blocked"):
                    set_blocked(ROOT, folder, skip, blocked, (account.uid, account.gid), retention)
            except (OSError, ValueError) as error:
                print("quota: %s: %s" % (folder, error), flush=True)
                continue
            if blocked != bool(entry.get("blocked")):
                print("quota: /%s %s (%.1f of %d GB)" % (folder, "blocked" if blocked else "released",
                                                          used / 1024 ** 3, entry.get("gb", 0)), flush=True)
            entry.update(used=used, blocked=blocked)
            if not entry.get("gb") and not blocked:
                del limits[folder]
        save("quota.json", limits)


# Sets the limit of a folder in GB; 0 means no limit.
def set_quota(folder, gigabytes):
    if folder not in folders():
        raise ValueError("Unknown folder.")
    if type(gigabytes) is not int or not 0 <= gigabytes <= 1000000:
        raise ValueError("Enter a whole number of GB; 0 means no limit.")
    with quota_lock:
        limits = load("quota.json", {})
        limits[folder] = dict(limits.get(folder, {}), gb=gigabytes)
        save("quota.json", limits)
        check_quotas()


# Status of a folder relative to its limit.
def quota_status(entry):
    if not entry.get("gb"):
        return "No limit"
    if entry.get("blocked"):
        return "Blocked"
    if entry.get("used", 0) * 100 >= entry["gb"] * 1024 ** 3 * WARN_PERCENT:
        return "Warning"
    return "OK"


# All folders with limit, usage and status.
def quota_state():
    limits = load("quota.json", {})
    rows = []
    for folder in folders():
        entry = limits.get(folder, {})
        rows.append({"folder": folder, "gb": entry.get("gb", 0), "used": entry.get("used") if entry else None,
                     "status": quota_status(entry)})
    return {"seconds": CHECK_SECONDS, "folders": rows}


# Background task that keeps checking the limits.
def quota_monitor():
    while True:
        try:
            check_quotas()
        except Exception as error:                   # monitoring must never stop
            print("quota: %r" % error, flush=True)
        time.sleep(CHECK_SECONDS)


# Starts monitoring in its own thread.
def start_monitor():
    threading.Thread(target=quota_monitor, daemon=True).start()


# Self-test of the limits; the permission part only as root.
def quota_selftest():
    assert quota_status({}) == "No limit" and quota_status({"gb": 1, "used": 0}) == "OK"
    assert quota_status({"gb": 1, "used": 900 * 1024 ** 2}) == "Warning"
    assert quota_status({"gb": 1, "used": 2 ** 30, "blocked": True}) == "Blocked"
    if getattr(os, "geteuid", lambda: 1)() != 0:
        return
    with tempfile.TemporaryDirectory() as temp:
        os.makedirs(os.path.join(temp, "vc", "a"))
        os.makedirs(os.path.join(temp, "vc", "own"))
        for name, size in (("vc/a/f", 10), ("vc/own/f", 100)):
            with open(os.path.join(temp, name), "wb") as handle:
                handle.write(b"x" * size)
        os.symlink("/etc", os.path.join(temp, "vc", "link"))
        etc = os.stat("/etc")
        assert folder_size(temp, "vc", {"vc/own"}) == 10
        set_blocked(temp, "vc", {"vc/own"}, True, (65534, 65534), 4242)
        info = os.stat(os.path.join(temp, "vc", "a"))
        assert (info.st_uid, info.st_gid, info.st_mode & 0o7777) == (0, 4242, 0o2775)
        assert os.stat(os.path.join(temp, "vc", "own")).st_gid != 4242 and os.stat("/etc").st_gid == etc.st_gid
        set_blocked(temp, "vc", {"vc/own"}, False, (65534, 65534), 4242)
        info = os.stat(os.path.join(temp, "vc", "a"))
        assert (info.st_uid, info.st_gid, info.st_mode & 0o7777) == (65534, 65534, 0o750)

# ---------------------------------------------------------------------- disk
def disk_size():
    info = os.statvfs(ROOT)
    return info.f_blocks * info.f_frsize


def expand_disk():
    """After enlarging the VMDK: rescan the disk and grow ext4 online."""
    device = os.path.realpath(mount_entry()[0])      # whole disk, without partition or LVM
    before = disk_size()
    with open("/sys/class/block/%s/device/rescan" % os.path.basename(device), "w") as handle:
        handle.write("1")
    must("resize2fs", device)
    return {"before": before, "after": disk_size()}


# ------------------------------------------------------------------ self-test
def selftest():
    good = {"ftp": False, "ftps": True, "http": False, "https": True,
            "nfs": {"clients": ["10.0.0.5"], "folders": ["vc"]}}
    config = check_protocols(good, ["vc"])
    assert exports_text(config["nfs"], 1000, 100).startswith("/backup/vc 10.0.0.5/32(rw,")
    assert ("8443", None) in firewall_ports(config) and ("2049", ["10.0.0.5/32"]) in firewall_ports(config)
    for nfs in ({"clients": [], "folders": ["vc"]}, {"clients": ["0.0.0.0/0"], "folders": ["vc"]},
                {"clients": ["10.0.0.5"], "folders": ["../x"]}, {"clients": ["10.0.0.5"], "folders": ["vc/sub"]}, {"clients": ["a b"], "folders": ["vc"]}):
        try:
            check_protocols(dict(good, nfs=nfs), ["vc", "vc/sub"])
            raise AssertionError("NFS setting accepted: %r" % nfs)
        except ValueError:
            pass
    titles = {"1": "sshd: root@pts/0", "2": "sshd: backup [priv]", "3": "sshd: backup@internal-sftp"}
    found = parse_connections("0 0 10.0.0.2:22 10.0.0.9:5000 users:((\"sshd\",pid=1,fd=4))\n"
                              "0 0 [::ffff:10.0.0.2]:22 [::ffff:10.0.0.8]:5001 users:((\"sshd\",pid=2,fd=4),(\"sshd\",pid=3,fd=4))\n"
                              "0 0 10.0.0.2:5555 10.0.0.7:5002\n", titles.get)
    assert [(r["client"], r["user"], r["kind"]) for r in found] == [
        ("10.0.0.8", "backup", "SFTP or command"), ("10.0.0.9", "root", "Shell")], found
    assert found[0]["pids"] == [2, 3] and found[0]["closable"] and found[1]["id"] == "22 10.0.0.9:5000"
    assert owns_connection(22, "sshd: root@pts/0") and not owns_connection(22, "sshd: /usr/sbin/sshd -D [listener]")
    assert not owns_connection(21, "/usr/bin/python3 /opt/backupweb/backupweb.py")
    quota_selftest()
    print("protocol management and quota self-test passed")
