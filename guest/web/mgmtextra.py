"""Management page: monitor, access, firewall, updates, password, syslog and configuration backup."""
import base64
import hashlib
import hmac
import secrets
import string
import collections
import ipaddress
import json
import os
import re
import shutil
import ssl
import socket
import subprocess
import tempfile
import threading
import time

import audit
import backupadmin
import mgmtproto
import notify
import webextra
import sso

STATE_DIR = "/var/lib/backupmgmt"
WEB_STATE_DIR = "/var/lib/backupweb"
PORTS = {"22": "SSH / SFTP", "443": "Web interface and plug-ins", "5480": "Appliance management",
         "21": "FTP / FTPS", "80": "HTTP backups", "8443": "HTTPS backups"}
CHAIN = "BACKUPMGMT"
UPDATE_UNIT = "backupmgmt-update"
LOG_UNITS = ("system", "sshd", "backupweb", "backupadmin", "backupmgmt", "audit", UPDATE_UNIT)
TLS_DIR = "/etc/backupweb"
HOSTNAME = re.compile(r"^(?=.{1,253}\Z)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*\Z")
NAME = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?\Z")
samples = collections.deque(maxlen=24 * 60)


# Runs a command without raising on a failed exit code.
def run(*command, **options):
    options.setdefault("timeout", 120)
    return subprocess.run(command, capture_output=True, text=True, **options)


# Reads a settings file from the own state folder.
def load(name, default):
    return backupadmin.read_json(os.path.join(STATE_DIR, name), default)


# Saves a settings file, readable by root only.
def save(name, data):
    backupadmin.write_json(os.path.join(STATE_DIR, name), data, 0o600)


# ------------------------------------------------------------------ monitor
def counters():
    with open("/proc/stat", encoding="ascii") as handle:
        cpu = [int(v) for v in handle.readline().split()[1:9]]
    memory = {}
    with open("/proc/meminfo", encoding="ascii") as handle:
        for line in handle:
            memory[line.split(":")[0]] = int(line.split()[1])
    received = sent = 0
    with open("/proc/net/dev", encoding="ascii") as handle:
        for line in handle.readlines()[2:]:
            name, values = line.split(":")
            if name.strip() != "lo":
                values = values.split()
                received, sent = received + int(values[0]), sent + int(values[8])
    return (sum(cpu), cpu[3] + cpu[4], 100 * (1 - memory["MemAvailable"] / memory["MemTotal"]),
            received, sent, time.monotonic())


# Background task: measures the load every minute for the Monitor page.
def sampler():
    previous = counters()
    while True:
        time.sleep(60)
        try:
            current = counters()
            total, idle = current[0] - previous[0], current[1] - previous[1]
            seconds = current[5] - previous[5]
            samples.append({"time": int(time.time()), "cpu": round(100 * (1 - idle / max(total, 1)), 1),
                            "memory": round(current[2], 1),
                            "rx": round((current[3] - previous[3]) / seconds / 1024, 1),
                            "tx": round((current[4] - previous[4]) / seconds / 1024, 1)})
            previous = current
        except Exception as error:
            print("measurement failed: %r" % error, flush=True)


# Journal lines; full=True is for the download.
def logs(unit, full=False):
    if unit not in LOG_UNITS:
        raise ValueError("Unknown log.")
    if unit == "audit":
        return audit_text(2000 if full else 300)
    command = ["journalctl", "-n", "50000" if full else "300", "--no-pager", "-o", "short-iso"]
    if unit != "system":
        command += ["-u", unit]
    return run(*command).stdout[-(8000000 if full else 60000):]


def audit_text(count):
    """Web interface and management page together, newest last."""
    entries = audit.read(os.path.join(WEB_STATE_DIR, "audit.log"), count) + audit.read(count=count)
    entries.sort(key=lambda e: e.get("time", 0))
    return "".join("%s  %-24s %-15s %s %s [%s]\n" % (
        time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(e.get("time", 0))), e.get("user", ""), e.get("from", ""),
        e.get("action", ""), e.get("detail", ""), e.get("result", "")) for e in entries[-count:])


# ---------------------------------------------------- certificate and host name
def certificate_info():
    result = run("openssl", "x509", "-in", os.path.join(TLS_DIR, "tls.crt"), "-noout", "-subject", "-issuer",
                 "-enddate", "-fingerprint", "-sha256", "-ext", "subjectAltName", check=True)
    pending = backupadmin.read_json(os.path.join(TLS_DIR, "csr.json"), {})
    return {"text": result.stdout, "csr": pending.get("csr", ""), "names": pending.get("names", [])}


SUBJECT = (("C", "country"), ("ST", "state"), ("L", "city"), ("O", "organisation"), ("OU", "unit"))


def check_csr(data):
    """Returns (subject, subject alternative names, key size) for a certificate request."""
    name = check_hostname(data.get("commonName", ""))
    if len(name) > 64:
        raise ValueError("The common name may be at most 64 characters.")
    subject = ""
    for short, field in SUBJECT:
        value = str(data.get(field, "")).strip()
        if not value:
            continue
        # / \ + and = have a meaning in the subject argument of openssl.
        if len(value) > 64 or not value.isprintable() or set(value) & set("/\\+="):
            raise ValueError("Invalid %s: at most 64 characters, without / \\ + =" % field)
        if short == "C":
            value = value.upper()
            if not re.match(r"^[A-Z]{2}\Z", value):
                raise ValueError("Country: two letters, for example NL.")
        subject += "/%s=%s" % (short, value)
    subject += "/CN=" + name
    extra = data.get("names", [])
    if not isinstance(extra, list) or len(extra) > 20:
        raise ValueError("Enter at most 20 extra names or IP addresses.")
    names = ["DNS:" + name]
    for item in extra:
        try:
            entry = "IP:%s" % ipaddress.IPv4Address(str(item).strip())
        except ValueError:
            entry = "DNS:" + check_hostname(item)
        if entry not in names:
            names.append(entry)
    bits = data.get("bits", 3072)
    if type(bits) is not int or bits not in (2048, 3072, 4096):
        raise ValueError("Key size: 2048, 3072 or 4096.")
    return subject, names, bits


def create_csr(data):
    """New private key and request. The key stays on the appliance until the signed certificate arrives."""
    subject, names, bits = check_csr(data)
    with tempfile.TemporaryDirectory() as temp:
        key, request = os.path.join(temp, "key"), os.path.join(temp, "csr")
        run("openssl", "req", "-new", "-newkey", "rsa:%d" % bits, "-sha256", "-nodes", "-utf8",
            "-keyout", key, "-out", request, "-subj", subject,
            "-addext", "subjectAltName=" + ",".join(names),
            "-addext", "keyUsage=digitalSignature,keyEncipherment",
            "-addext", "extendedKeyUsage=serverAuth", check=True)
        with open(key, encoding="utf-8") as first, open(request, encoding="utf-8") as second:
            pending = {"key": first.read(), "csr": second.read(), "names": names}
    backupadmin.write_json(os.path.join(TLS_DIR, "csr.json"), pending, 0o600)     # root only
    return {"csr": pending["csr"], "names": names}


def install_certificate(certificate, key=""):
    """Without a key: the certificate signed for the pending request."""
    path = os.path.join(TLS_DIR, "csr.json")
    if not key:
        key = backupadmin.read_json(path, {}).get("key", "")
        if not key:
            raise ValueError("Choose the private key, or create a certificate request first.")
        try:
            check_pair(certificate, key)
        except ValueError:
            raise ValueError("This is not a PEM (Base-64) certificate for the pending request.")
    install_pair(certificate, key)
    if os.path.exists(path):
        os.remove(path)


def check_pair(certificate, key):
    """The certificate (with chain) and key in PEM format must belong together."""
    if "BEGIN CERTIFICATE" not in certificate or "PRIVATE KEY" not in key:
        raise ValueError("Choose a PEM certificate and a PEM private key.")
    with tempfile.TemporaryDirectory() as temp:                  # mode 0700
        paths = os.path.join(temp, "crt"), os.path.join(temp, "key")
        for path, text in zip(paths, (certificate, key)):
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(text.replace("\r\n", "\n"))
        try:
            # The password callback avoids a prompt on the console for an encrypted key.
            ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(*paths, password=lambda: "")
        except (ssl.SSLError, ValueError, OSError):
            raise ValueError("The certificate and key do not match, are damaged, or the key has a passphrase.")


def install_pair(certificate, key):
    check_pair(certificate, key)
    group = os.stat(os.path.join(TLS_DIR, "tls.crt")).st_gid
    pending = []
    for name, text in (("tls.key", key), ("tls.crt", certificate)):
        path = os.path.join(TLS_DIR, name)
        shutil.copy2(path, path + ".previous")
        handle = os.open(path + ".new", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o640)
        with os.fdopen(handle, "w", encoding="utf-8") as stream:
            stream.write(text.replace("\r\n", "\n").rstrip("\n") + "\n")
            os.fchown(stream.fileno(), 0, group)
            os.fchmod(stream.fileno(), 0o640)
        pending.append(path)
    for path in pending:
        os.replace(path + ".new", path)
    run("systemctl", "restart", "backupweb")
    run("systemctl", "try-restart", "backupproto")


def self_signed(host, address):
    with tempfile.TemporaryDirectory() as temp:
        certificate, key = os.path.join(temp, "crt"), os.path.join(temp, "key")
        run("openssl", "req", "-x509", "-newkey", "rsa:3072", "-sha256", "-nodes", "-days", "825",
            "-keyout", key, "-out", certificate, "-subj", "/CN=" + host[:64],
            "-addext", "subjectAltName=DNS:%s,IP:%s" % (host, address),
            "-addext", "extendedKeyUsage=serverAuth", check=True)
        with open(certificate, encoding="utf-8") as first, open(key, encoding="utf-8") as second:
            install_pair(first.read(), second.read())


def check_hostname(name):
    name = str(name).strip().lower().rstrip(".")
    if not HOSTNAME.match(name):
        raise ValueError("Enter a host name such as backup01.example.com")
    return name


def hosts_text(text, old, new):
    return re.sub(r"(?<![A-Za-z0-9.-])%s(?![A-Za-z0-9.-])" % re.escape(old), new, text) if old else text


def set_hostname(name):
    """Changes the host name; the override keeps it when the web interface is reinstalled."""
    name = check_hostname(name)
    with backupadmin.locked():
        config = backupadmin.read_json(backupadmin.CONFIG_FILE, {})
        old = config.get("hostName", "")
        run("hostnamectl", "set-hostname", name, check=True)
        if os.path.exists("/etc/hosts"):
            with open("/etc/hosts", encoding="utf-8") as handle:
                text = handle.read()
            with open("/etc/hosts", "w", encoding="utf-8") as handle:
                handle.write(hosts_text(text, old, name))
        os.makedirs(backupadmin.STATE_DIR, exist_ok=True)
        overrides = os.path.join(backupadmin.STATE_DIR, "overrides.json")
        backupadmin.write_json(overrides, {"hostName": name}, 0o644)
        config["hostName"] = name
        backupadmin.write_json(backupadmin.CONFIG_FILE, config, 0o640, os.stat(backupadmin.CONFIG_FILE).st_gid)
    run("systemctl", "restart", "backupweb")
    return name


# ------------------------------------------------------------------ access
def root_ssh_text(text, enabled):
    line = "PermitRootLogin " + ("yes" if enabled else "no")
    changed, count = re.subn(r"(?m)^PermitRootLogin[ \t].*$", line, text, count=1)
    return changed if count else line + "\n" + text


# May root log in over SSH?
def root_ssh():
    result = run("sshd", "-T", "-C", "user=root,host=localhost,addr=127.0.0.1")
    return "permitrootlogin yes" in result.stdout


# Switches root login over SSH on or off.
def set_root_ssh(enabled):
    if type(enabled) is not bool:
        raise ValueError("enabled must be true or false.")
    path = backupadmin.SSHD_CONFIG
    with open(path, encoding="utf-8") as handle:
        text = handle.read()
    temp = path + ".new"
    with open(temp, "w", encoding="utf-8") as handle:
        handle.write(root_ssh_text(text, enabled))
    os.chmod(temp, 0o600)
    try:
        if run("sshd", "-t", "-f", temp).returncode:
            raise ValueError("sshd rejects the new configuration; nothing changed.")
        os.replace(temp, path)
    finally:
        if os.path.exists(temp):
            os.remove(temp)
    run("systemctl", "try-reload-or-restart", "sshd")


# Current state of SSH, root SSH and console.
def access_state():
    return {"ssh": run("systemctl", "is-active", "sshd").stdout.strip() == "active", "rootSsh": root_ssh(),
            "console": run("systemctl", "is-enabled", "getty@tty1.service").stdout.strip() != "masked"}


def check_access(state, setting, enabled):
    """Besides this web page there must always remain a way to get in as root."""
    if setting not in ("ssh", "rootSsh", "console") or type(enabled) is not bool:
        raise ValueError("Unknown access setting.")
    after = dict(state, **{setting: enabled})
    if not after["console"] and not (after["ssh"] and after["rootSsh"]):
        raise ValueError("Keep either the VM console or SSH login for root activated.")


# Changes an access setting, after checking you do not lock yourself out.
def set_access(setting, enabled):
    check_access(access_state(), setting, enabled)
    if setting == "rootSsh":
        set_root_ssh(enabled)
    elif setting == "ssh":
        run("systemctl", "enable" if enabled else "disable", "--now", "sshd", check=True)
    else:
        # otherwise autovt@ still starts a login on another virtual console.
        units = ("getty@tty1.service", "autovt@.service")
        if enabled:
            run("systemctl", "unmask", *units, check=True)
            run("systemctl", "start", units[0], check=True)
        else:
            run("systemctl", "mask", "--now", *units, check=True)


# ----------------------------------------------------------------- firewall
def check_rules(rules, client):
    """Per port a list of allowed networks; empty = everyone."""
    if not isinstance(rules, dict) or set(rules) - set(PORTS):
        raise ValueError("Unknown port.")
    result = {}
    for port, sources in rules.items():
        if not isinstance(sources, list) or len(sources) > 20:
            raise ValueError("Use at most 20 networks per port.")
        try:
            result[port] = [str(ipaddress.IPv4Network(str(s), strict=False)) for s in sources]
        except ValueError:
            raise ValueError("Enter IPv4 addresses or networks, for example 10.0.5.0/24.")
    allowed = result.get("5480")
    if allowed and not any(ipaddress.IPv4Address(client) in ipaddress.IPv4Network(n) for n in allowed):
        raise ValueError("Your own address %s is not in the list for port 5480; you would lock yourself out." % client)
    return result


# Translates the firewall rules into iptables arguments.
def rule_commands(rules):
    commands = []
    for port, sources in sorted(rules.items()):
        if sources:
            commands += [["-A", CHAIN, "-p", "tcp", "--dport", port, "-s", s, "-j", "ACCEPT"] for s in sources]
            commands.append(["-A", CHAIN, "-p", "tcp", "--dport", port, "-j", "DROP"])
    return commands


def protocol_commands(rules, opened):
    """Opens the ports of enabled protocols, with the restriction from the firewall rules."""
    commands = []
    for port, sources in opened:
        limit = sources or rules.get("21" if port.startswith("30000") else port) or [None]
        for source in limit:
            commands.append(["-A", CHAIN, "-p", "tcp", "--dport", port] + (["-s", source] if source else []) + ["-j", "ACCEPT"])
        if limit != [None]:
            commands.append(["-A", CHAIN, "-p", "tcp", "--dport", port, "-j", "DROP"])
    return commands


# Applies the saved firewall rules.
def apply_firewall():
    rules = load("firewall.json", {})
    opened = mgmtproto.firewall_ports(load("protocols.json", {}))
    handled = {port for port, _ in opened}
    for tool in ("iptables", "ip6tables"):
        run(tool, "-N", CHAIN)                      # if the chain exists already this does nothing
        run(tool, "-F", CHAIN, check=True)
        remaining = {p: s for p, s in rules.items() if p not in handled}
        for command in protocol_commands(rules, opened) + rule_commands(remaining):
            if tool == "iptables":
                run(tool, *command, check=True)
            elif command[-1] == "DROP":             # restricted ports are closed over IPv6
                run(tool, *command)
        if run(tool, "-C", "INPUT", "-j", CHAIN).returncode:
            run(tool, "-I", "INPUT", "1", "-j", CHAIN, check=True)


def keep_firewall():
    """A restart of iptables.service removes the link: put it back."""
    wanted = any(load("firewall.json", {}).values()) or mgmtproto.firewall_ports(load("protocols.json", {}))
    if wanted and run("iptables", "-C", "INPUT", "-j", CHAIN).returncode:
        apply_firewall()


# ------------------------------------------------------------------ updates
def updates_running():
    return run("systemctl", "is-active", UPDATE_UNIT).stdout.strip() in ("active", "activating")


# Which package updates are there?
def check_updates():
    result = run("tdnf", "check-update", timeout=180)
    if result.returncode not in (0, 100):
        raise ValueError("tdnf failed: %s" % (result.stderr or result.stdout).strip()[-300:])
    packages = [line.split() for line in result.stdout.splitlines()]
    return [{"name": p[0], "version": p[1]} for p in packages if len(p) == 3 and "." in p[0]]


# Starts installing updates as a separate systemd unit.
def install_updates():
    if updates_running():
        raise ValueError("An update is already running.")
    # Own unit: the update continues when this service restarts.
    run("systemctl", "reset-failed", UPDATE_UNIT)
    run("systemd-run", "--unit=" + UPDATE_UNIT, "tdnf", "-y", "update", check=True)


# --------------------------------------------------------------- password
def check_password(password):
    classes = sum(bool(re.search(p, password)) for p in ("[a-z]", "[A-Z]", "[0-9]", "[^A-Za-z0-9]"))
    if not 12 <= len(password) <= 128 or classes < 3 or "\n" in password or "\r" in password:
        raise ValueError("Password needs at least 12 characters and 3 character types.")
    return password


# Changes the root password.
def set_root_password(password):
    hashed = run("openssl", "passwd", "-6", "-stdin", input=check_password(password) + "\n", check=True).stdout.strip()
    run("chpasswd", "-e", input="root:%s\n" % hashed, check=True)
    run("chage", "-d", time.strftime("%Y-%m-%d"), "root", check=True)


# When does the root password expire?
def password_expires():
    with open("/etc/shadow", encoding="utf-8") as handle:
        for line in handle:
            fields = line.split(":")
            if fields[0] == "root":
                days = int(fields[4] or 99999)
                return None if days >= 99999 else days
    return None


# Sets how long the root password is valid.
def set_expiry(days):
    if days is not None and (type(days) is not int or not 1 <= days <= 3650):
        raise ValueError("Enter 1 to 3650 days, or leave empty for no expiry.")
    run("chage", "-M", str(days or 99999), "root", check=True)


# ------------------------------------------------------------------- syslog
def check_syslog(data):
    host = str(data.get("host", "")).strip()
    if not host:
        return {"host": "", "port": 514, "protocol": "udp"}
    port, protocol = data.get("port"), data.get("protocol")
    if not NAME.match(host) or type(port) is not int or not 1 <= port <= 65535 or protocol not in ("udp", "tcp"):
        raise ValueError("Enter a server name, a port and udp or tcp.")
    return {"host": host, "port": port, "protocol": protocol}


# Turns a journal line into a syslog message.
def syslog_line(entry, host):
    message = entry.get("MESSAGE", "")
    if isinstance(message, list):                   # journalctl returns binary text as bytes
        message = bytes(message).decode("utf-8", "replace")
    priority = 3 * 8 + int(entry.get("PRIORITY", 6))
    stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(entry.get("__REALTIME_TIMESTAMP", 0)) / 1e6))
    app = re.sub(r"[^!-~]", "", str(entry.get("SYSLOG_IDENTIFIER", "-")))[:48] or "-"
    return "<%d>1 %s %s %s - - - %s" % (priority, stamp, host, app, str(message).replace("\n", " ")[:2000])


class Forwarder:
    """Follows the journal and sends every line to the syslog server."""

    # Initial state: nothing is forwarded yet.
    def __init__(self):
        self.generation, self.process, self.error = 0, None, ""

    # Stops forwarding and starts again with the current settings.
    def restart(self):
        self.generation += 1
        if self.process:
            self.process.kill()
        config = load("syslog.json", {})
        self.error = ""
        if config.get("host"):
            threading.Thread(target=self.follow, args=(config, self.generation), daemon=True).start()

    # Follows the journal and sends every line to the syslog server.
    def follow(self, config, generation):
        while generation == self.generation:
            try:
                tcp = config["protocol"] == "tcp"
                target = (config["host"], config["port"])
                if tcp:
                    link = socket.create_connection(target, timeout=10)
                else:
                    link = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    link.connect(target)
                with link, subprocess.Popen(["journalctl", "-f", "-n", "0", "-o", "json"],
                                            stdout=subprocess.PIPE, text=True) as process:
                    self.process, self.error = process, ""
                    try:
                        for line in process.stdout:
                            if generation != self.generation:
                                break
                            data = syslog_line(json.loads(line), socket.gethostname()).encode()
                            link.sendall(data + b"\n" if tcp else data)
                    finally:
                        process.kill()
            except (OSError, ValueError) as error:
                self.error = str(error)             # do not log: that would forward itself
            time.sleep(10)


forwarder = Forwarder()


# ------------------------------------------------------ configuration backup
def read_web(name, default):
    """Reads from the web service folder without following a link."""
    try:
        handle = os.open(os.path.join(WEB_STATE_DIR, name), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except FileNotFoundError:
        return default
    with os.fdopen(handle, encoding="utf-8") as stream:
        return json.load(stream)


# Safely writes a file owned by the web user.
def write_web(name, data, uid, gid):
    handle, temp = tempfile.mkstemp(dir=WEB_STATE_DIR)       # O_EXCL: no existing link
    with os.fdopen(handle, "w", encoding="utf-8") as stream:
        json.dump(data, stream, indent=2)
        os.fchown(stream.fileno(), uid, gid)
    os.replace(temp, os.path.join(WEB_STATE_DIR, name))


# ------------------------------------------------------------------ the appliance itself
SSH_DIR = "/etc/ssh"
SSH_KEY = re.compile(r"^ssh_host_(rsa|ecdsa|ed25519)_key(\.pub)?\Z")
TOTP_NAME = "totp.json"                      # two-step verification of root (see backupmgmt)
network = dict                               # set by backupmgmt: returns the active network settings


def read_file(path):
    try:
        with open(path, encoding="utf-8") as handle:
            return handle.read()
    except FileNotFoundError:
        return ""


def hardware():
    """CPUs, memory and size of the backup disk, to size a replacement VM the same."""
    result = {"cpu": os.cpu_count() or 0, "memoryGB": 0, "dataDiskGB": 0}
    found = re.search(r"^MemTotal:\s+([0-9]+) kB", read_file("/proc/meminfo"), re.M)
    if found:
        result["memoryGB"] = -(-int(found.group(1)) // 1048576)      # round up
    try:
        device = run("findmnt", "-no", "SOURCE", "/backup").stdout.strip()
        if device:
            result["dataDiskGB"] = round(int(run("blockdev", "--getsize64", device).stdout) / 1024 ** 3)
    except (OSError, ValueError):
        pass
    return result


def system_info():
    """What a deployment needs to build the same appliance again. Nothing secret."""
    config = backupadmin.read_json(backupadmin.CONFIG_FILE, {})
    current = network()
    schedule = load("autoexport.json", {})
    result = {k: current.get(k) for k in ("address", "prefix", "gateway", "dns", "domain")}
    result.update(hostName=config.get("hostName", ""), sftpUser=config.get("sftpUser", ""),
                  deployment=config.get("deployment", {}), access=access_state(),
                  schedule={"every": schedule.get("every", "off"), "keep": schedule.get("keep", 14)})
    result.update(hardware())
    return result


def system_secrets():
    """Only ever leaves the appliance inside an encrypted export."""
    primary = backupadmin.read_json(backupadmin.CONFIG_FILE, {}).get("sftpUser", "")
    hashes = dict(line.split(":")[:2] for line in read_file("/etc/shadow").splitlines() if ":" in line)
    names = os.listdir(SSH_DIR) if os.path.isdir(SSH_DIR) else []
    schedule = load("autoexport.json", {})
    return {"sftpHash": hashes.get(primary, ""),
            "tls": {"certificate": read_file(os.path.join(TLS_DIR, "tls.crt")),
                    "key": read_file(os.path.join(TLS_DIR, "tls.key"))},
            "sshHostKeys": {n: read_file(os.path.join(SSH_DIR, n)) for n in sorted(names) if SSH_KEY.match(n)},
            "totp": load(TOTP_NAME, {}),
            "schedule": schedule if "key" in schedule else {}}


def check_system(data):
    """Checks the parts about the appliance itself, which older exports do not have."""
    system, hidden = data.get("system", {}), data.get("secrets", {})
    if not isinstance(system, dict) or not isinstance(hidden, dict):
        raise ValueError("Invalid appliance settings.")
    if system.get("hostName"):
        check_hostname(system["hostName"])
    if not all(type(v) is bool for v in system.get("access", {}).values()):
        raise ValueError("Invalid access settings.")
    if hidden.get("sftpHash", "").startswith("$6$") and not backupadmin.HASH.match(hidden["sftpHash"]):
        raise ValueError("Invalid password hash of the first SFTP user.")
    for name, text in hidden.get("sshHostKeys", {}).items():
        if not SSH_KEY.match(name) or not isinstance(text, str) or len(text) > 20000:
            raise ValueError("Invalid SSH host key.")
    if not all(isinstance(hidden.get(k, {}), dict) for k in ("tls", "totp", "schedule")):
        raise ValueError("Invalid appliance secrets.")


def restore_host_keys(keys):
    """Puts the SSH host keys back, so that VCF products still know this appliance."""
    for name, text in keys.items():
        path = os.path.join(SSH_DIR, name)
        mode = 0o644 if name.endswith(".pub") else 0o600
        handle = os.open(path + ".new", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
        with os.fdopen(handle, "w", encoding="utf-8") as stream:
            os.fchmod(stream.fileno(), mode)
            stream.write(text)
        if not name.endswith(".pub") and run("ssh-keygen", "-y", "-P", "", "-f", path + ".new").returncode:
            os.remove(path + ".new")
            raise ValueError("%s is damaged." % name)
        os.replace(path + ".new", path)
    run("systemctl", "try-restart", "sshd", check=True)


def restore_system(data, attempt, warnings):
    """Settings of the appliance itself. Host name and network are set by the deployment, not here."""
    system, hidden = data.get("system", {}), data.get("secrets", {})
    if not system:
        return
    config = backupadmin.read_json(backupadmin.CONFIG_FILE, {})
    wanted = system.get("access", {})
    # First switch on, then off, so that there always remains a way in.
    for setting, enabled in sorted(wanted.items(), key=lambda item: not item[1]):
        attempt("Access setting %s" % setting, lambda: set_access(setting, enabled))
    if backupadmin.HASH.match(hidden.get("sftpHash", "")):
        if system.get("sftpUser") == config.get("sftpUser"):
            attempt("Password of the first SFTP user",
                    lambda: backupadmin.System(config["sftpUser"]).set_password(config["sftpUser"], hidden["sftpHash"]))
        else:
            warnings.append("The first SFTP user has another name here (%s); its password is not restored." % config.get("sftpUser"))
    if hidden.get("totp", {}).get("active"):
        attempt("Two-step verification of root", lambda: save(TOTP_NAME, {"active": hidden["totp"]["active"]}))
    schedule = hidden.get("schedule") or system.get("schedule")
    if schedule:
        if schedule.get("every") != "off" and "key" not in schedule and not hidden:
            warnings.append("Set the scheduled export again; its passphrase is not in an export without secrets.")
        else:
            attempt("Scheduled export", lambda: save("autoexport.json", schedule))
    if not (hidden.get("sshHostKeys") or hidden.get("tls")):
        return
    if str(system.get("hostName", "")).lower() != str(config.get("hostName", "")).lower():
        warnings.append("SSH host keys and certificate not restored: they belong to %s." % system.get("hostName"))
        return
    if hidden.get("sshHostKeys"):
        attempt("SSH host keys", lambda: restore_host_keys(hidden["sshHostKeys"]))
    if hidden.get("tls", {}).get("key"):
        attempt("TLS certificate", lambda: install_pair(hidden["tls"]["certificate"], hidden["tls"]["key"]))
        warnings.append("The certificate of the export is installed. Restart the appliance if the browser still shows another one.")


# Collects the configuration into an export file.
def export_config(ntp):
    admin = backupadmin.export_users()
    web = read_web("users.json", {"users": {}})
    retention = read_web("retention.json", {})
    return {"type": "backup-appliance-configuration", "version": 1, "created": int(time.time()),
            "system": system_info(), "secrets": system_secrets(),
            "folders": admin["folders"], "backupUsers": admin["users"], "primaryFolders": admin["primaryFolders"],
            "webUsers": web["users"], "policies": retention.get("policies", {}),
            "origins": retention.get("origins", []), "ntp": ntp, "syslog": load("syslog.json", {}),
            "primaryKeys": admin["primaryKeys"], "sources": admin["sources"], "exempt": admin["exempt"], "protocols": load("protocols.json", {}),
            "limits": {f: e["gb"] for f, e in load("quota.json", {}).items() if e.get("gb")},
            "firewall": load("firewall.json", {}), "sso": read_web("sso.json", {}),
            "notifications": read_web("notify.json", {}),
            "timeouts": {"web": read_web("session.json", {}), "management": load("session.json", {})},
            "vsphere": {k: retention[k] for k in ("vcenter", "vcenterSignin", "operations") if k in retention}}


# Without a passphrase an export holds no secrets; with one the whole file is encrypted.
ENCRYPTED = "backup-appliance-configuration-encrypted"
KDF_ROUNDS = 600000
MIN_PASSPHRASE = 12


def strip_secrets(data):
    """A copy without password hashes, two-step keys, client secrets, mail passwords and the webhook address."""
    data = json.loads(json.dumps(data))
    data["secretsIncluded"] = False
    data.pop("secrets", None)
    for user in data["backupUsers"].values():
        user.pop("hash", None)
    for user in data["webUsers"].values():
        for key in ("hash", "totp", "totpPending"):
            user.pop(key, None)
    if data.get("sso"):
        data["sso"].pop("clientSecret", None)
    for key in ("smtpPassword", "graphSecret", "webhook"):
        if data.get("notifications"):
            data["notifications"].pop(key, None)
    return data


def fill_secrets(data, current):
    """Completes an export without secrets with those of this appliance. Returns (data, warnings).

    A secret is only reused for the same user or the same server and account.
    """
    data = json.loads(json.dumps(data))
    warnings, locked = [], []
    for name, user in data["backupUsers"].items():
        old = current["backupUsers"].get(name)
        if old:
            user["hash"] = old["hash"]
        else:                           # a well formed hash that no password matches
            user["hash"] = "$6$locked$" + "".join(secrets.choice(string.ascii_letters) for _ in range(86))
            locked.append(name)
    web = data["webUsers"]
    for name, user in web.items():
        old = current["webUsers"].get(name)
        if old:
            user.update({k: old[k] for k in ("hash", "totp") if k in old})
        else:
            user["hash"] = "pbkdf2$1$AAAA$AAAA"
            locked.append("%s (web)" % name)
    for name, old in current["webUsers"].items():
        web.setdefault(name, old)       # nobody who can log in now disappears
    if not any(u.get("role") == "admin" and n in current["webUsers"] for n, u in web.items()):
        raise ValueError("This export has no passwords and would leave no web administrator who can log in.")

    def same(a, b, *keys):
        return all(a.get(k) == b.get(k) for k in keys)

    wanted, old = data.get("sso"), current.get("sso") or {}
    if wanted:
        if old.get("clientSecret") and same(wanted, old, "issuer", "clientId"):
            wanted["clientSecret"] = old["clientSecret"]
        else:
            data["sso"] = {}
            warnings.append("Single sign-on not restored: enter it again with its client secret.")
    wanted, old = data.get("notifications"), current.get("notifications") or {}
    if wanted:
        if same(wanted, old, "smtpHost", "smtpUser"):
            wanted["smtpPassword"] = old.get("smtpPassword", "")
        elif wanted.get("smtpUser"):
            warnings.append("Enter the mail password again under Settings > Notifications.")
        if old.get("graphSecret") and same(wanted, old, "graphTenant", "graphClientId"):
            wanted["graphSecret"] = old["graphSecret"]
        wanted["webhook"] = old.get("webhook", "")
        if wanted.get("mailMethod") == "graph" and not wanted.get("graphSecret"):
            data["notifications"] = {}
            warnings.append("Notifications not restored: enter them again with the Microsoft 365 client secret.")
    if locked:
        warnings.append("Set a password for: %s." % ", ".join(locked))
    return data, warnings


def derive(passphrase, salt, rounds):
    """Two independent keys from the passphrase: one to encrypt, one to detect changes."""
    key = hashlib.pbkdf2_hmac("sha256", passphrase.encode(), salt, rounds, 64)
    return key[:32].hex(), key[32:]


def cipher(data, key, decrypt=False):
    # The key goes through the environment: arguments are visible in the process list.
    command = ["openssl", "enc", "-aes-256-cbc", "-md", "sha256", "-pbkdf2", "-iter", "1", "-pass", "env:BK"]
    result = subprocess.run(command + (["-d"] if decrypt else []), input=data, capture_output=True,
                            env=dict(os.environ, BK=key), timeout=60)
    if result.returncode:
        raise ValueError("Encrypting or decrypting the configuration failed.")
    return result.stdout


def seal(data, passphrase):
    if not isinstance(passphrase, str) or not MIN_PASSPHRASE <= len(passphrase) <= 200:
        raise ValueError("The passphrase needs %d to 200 characters." % MIN_PASSPHRASE)
    salt = secrets.token_bytes(16)
    return seal_with(data, salt, *derive(passphrase, salt, KDF_ROUNDS))


def seal_with(data, salt, key, mac_key):
    encrypted = cipher(json.dumps(data).encode(), key)
    return {"type": ENCRYPTED, "version": 1, "created": data.get("created"), "rounds": KDF_ROUNDS,
            "salt": base64.b64encode(salt).decode(), "data": base64.b64encode(encrypted).decode(),
            "mac": hmac.new(mac_key, salt + encrypted, "sha256").hexdigest()}


def open_backup(data, passphrase):
    """Returns the configuration of an export, decrypting it first when needed."""
    if not isinstance(data, dict) or data.get("type") != ENCRYPTED:
        return data
    if not passphrase:
        raise ValueError("This configuration is encrypted: enter its passphrase.")
    try:
        salt = base64.b64decode(data["salt"], validate=True)
        encrypted = base64.b64decode(data["data"], validate=True)
        rounds, mac = int(data["rounds"]), str(data["mac"]).encode()
        if data["version"] != 1 or not 100000 <= rounds <= 2000000:
            raise ValueError
    except (KeyError, TypeError, ValueError):
        raise ValueError("The configuration backup is incomplete or damaged.")
    key, mac_key = derive(str(passphrase), salt, rounds)
    # Check before decrypting.
    if not hmac.compare_digest(hmac.new(mac_key, salt + encrypted, "sha256").hexdigest().encode(), mac):
        raise ValueError("Wrong passphrase, or the file was changed.")
    return json.loads(cipher(encrypted, key, decrypt=True))


# ------------------------------------------------------------------ scheduled export
EXPORT_DIR = "/backup/.config-exports"          # root only; users see no content
EXPORT_NAME = re.compile(r"^config-[0-9]{8}-[0-9]{6}(-encrypted)?\.json\Z")
INTERVALS = {"daily": 86400, "weekly": 7 * 86400}
export_error = {"text": ""}


def check_schedule(data, current):
    """Keys derived from the passphrase are stored, the passphrase itself is not."""
    every, keep = data.get("every"), data.get("keep")
    if every not in ("off", "daily", "weekly") or type(keep) is not int or not 1 <= keep <= 100:
        raise ValueError("Choose off, daily or weekly, and keep 1 to 100 files.")
    result = {"every": every, "keep": keep}
    if data.get("encrypted") is True:
        passphrase = data.get("passphrase")
        if passphrase:
            if not isinstance(passphrase, str) or not MIN_PASSPHRASE <= len(passphrase) <= 200:
                raise ValueError("The passphrase needs %d to 200 characters." % MIN_PASSPHRASE)
            salt = secrets.token_bytes(16)
            key, mac_key = derive(passphrase, salt, KDF_ROUNDS)
            result.update(salt=salt.hex(), key=key, mac=mac_key.hex())
        elif "key" in current:
            result.update({k: current[k] for k in ("salt", "key", "mac")})
        else:
            raise ValueError("Enter a passphrase for the encrypted export.")
    return result


def export_files():
    try:
        names = sorted((n for n in os.listdir(EXPORT_DIR) if EXPORT_NAME.match(n)), reverse=True)
    except FileNotFoundError:
        return []
    found = []
    for name in names:
        info = os.stat(os.path.join(EXPORT_DIR, name))
        found.append({"name": name, "size": info.st_size, "time": int(info.st_mtime)})
    return found


def write_export(config, schedule, now):
    if "key" in schedule:
        data = seal_with(config, bytes.fromhex(schedule["salt"]), schedule["key"], bytes.fromhex(schedule["mac"]))
        suffix = "-encrypted"
    else:
        data, suffix = strip_secrets(config), ""
    os.makedirs(EXPORT_DIR, mode=0o700, exist_ok=True)
    os.chmod(EXPORT_DIR, 0o700)
    name = "config-%s%s.json" % (time.strftime("%Y%m%d-%H%M%S", time.gmtime(now)), suffix)
    backupadmin.write_json(os.path.join(EXPORT_DIR, name), data, 0o600)
    for old in export_files()[schedule["keep"]:]:
        os.remove(os.path.join(EXPORT_DIR, old["name"]))
    return name


def export_state():
    schedule = load("autoexport.json", {})
    return {"every": schedule.get("every", "off"), "keep": schedule.get("keep", 14), "encrypted": "key" in schedule,
            "files": export_files(), "error": export_error["text"]}


def read_export(name):
    if not isinstance(name, str) or not EXPORT_NAME.match(name):
        raise ValueError("Unknown file.")
    data = backupadmin.read_json(os.path.join(EXPORT_DIR, name), None)
    if data is None:
        raise ValueError("Unknown file.")
    return data


def export_scheduler(ntp_servers):
    while True:
        time.sleep(300)
        try:
            schedule = load("autoexport.json", {})
            files = export_files()
            wait = INTERVALS.get(schedule.get("every"))
            if wait and (not files or time.time() - files[0]["time"] >= wait):
                write_export(export_config(ntp_servers()), schedule, time.time())
                export_error["text"] = ""
        except Exception as error:                  # try again in five minutes
            export_error["text"] = str(error)[:200]
            print("scheduled configuration export failed: %r" % error, flush=True)


# ------------------------------------------------------------------ recovery document
def recovery_document(config, facts, now):
    """What somebody needs to rebuild the appliance. Takes no secrets."""
    config = strip_secrets(config)
    lines = ["# Backup Depot recovery document", "",
             "Made %s. Print it or keep it somewhere other than this appliance." % time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(now)),
             "It holds no passwords or secrets.", "", "## This appliance", ""]
    lines += ["- %s: %s" % pair for pair in facts]
    system = config.get("system", {})
    if system:
        place = system.get("deployment", {})
        lines += ["- Network: %s/%s, gateway %s, DNS %s" % (system.get("address"), system.get("prefix"),
                  system.get("gateway"), ", ".join(system.get("dns") or [])),
                  "- Machine: %s vCPU, %s GB memory, %s GB backup disk" % (system.get("cpu"), system.get("memoryGB"),
                  system.get("dataDiskGB"))]
        if place:
            lines.append("- vCenter placement: VM %s, %s, datastore %s, network %s, folder %s" % tuple(
                place.get(k, "") for k in ("vmName", "cluster", "datastore", "network", "folder")))
    lines += ["", "## Folders and retention", ""]
    for folder in config["folders"]:
        policy = config.get("policies", {}).get(folder, {})
        lines.append("- /%s: %s" % (folder, "keep %s days, at least %s" % (policy.get("maxAgeDays"), policy.get("keep"))
                                    if policy.get("enabled") else "no retention"))
    lines += ["", "## Backup users", ""]
    lines += ["- %s: %s" % (n, ", ".join("/" + f for f in u["folders"])) for n, u in sorted(config["backupUsers"].items())] or ["- none besides the first user"]
    lines += ["", "## Web users", ""]
    lines += ["- %s (%s)" % (n, u.get("role")) for n, u in sorted(config["webUsers"].items())]
    lines += ["", "## Rebuild", "",
              "1. Run BackupDepotSetup.exe, connect to vCenter and choose the latest configuration export on the Restore step.",
              "2. Check the filled in values, enter a root password and deploy: the export is restored at the end.",
              "3. Set passwords for users the log lists.",
              "4. Copy the backup files back if you have a second copy: the configuration export does not contain them.",
              "5. Check retention with Preview before switching it on again.",
              "6. An encrypted export brings back the SSH host keys and TLS certificate. Without them, update the fingerprint in each VCF product that backs up here and put your certificate back.",
              "7. Install the vCenter and VCF Operations plug-ins again.",
              "8. Restore VCF components from these backups as their product documentation describes.",
              "", "## Fill in by hand", "",
              "- Where the configuration exports are copied: ", "- Where the export passphrase is kept: ",
              "- Where the encryption passwords of the VCF backups are kept: ", ""]
    return "\n".join(lines)


def check_import(data):
    """Checks everything before anything is changed."""
    if not isinstance(data, dict) or data.get("type") != "backup-appliance-configuration" or data.get("version") != 1:
        raise ValueError("This is not a configuration backup of this appliance.")
    folders = [backupadmin.check_folder(f) for f in data["folders"]]
    for name, user in data["backupUsers"].items():
        backupadmin.check_username(name)
        backupadmin.check_grants(user["folders"], folders)
        if not backupadmin.HASH.match(str(user["hash"])):
            raise ValueError("Invalid password hash for %s." % name)
    if data["primaryFolders"] is not None:
        backupadmin.check_grants(data["primaryFolders"], folders)
    web = data["webUsers"]
    for name, user in web.items():
        if (not re.match(r"^[a-z][a-z0-9._-]{1,31}\Z", name) or user.get("role") not in ("admin", "viewer")
                or not str(user.get("hash", "")).startswith("pbkdf2$")):
            raise ValueError("Invalid web user %s." % name)
    if not any(u["role"] == "admin" for u in web.values()):
        raise ValueError("The backup has no web administrator.")
    for folder, policy in data["policies"].items():
        backupadmin.check_folder(folder)
        if type(policy.get("enabled")) is not bool or not all(
                type(policy.get(k)) is int and policy[k] >= 1 for k in ("maxAgeDays", "keep", "depth")):
            raise ValueError("Invalid retention policy for %s." % folder)
    origins = data["origins"]
    if not all(re.match(r"^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?\Z", str(o)) for o in origins):
        raise ValueError("Invalid embed address.")
    check_syslog(data.get("syslog") or {})
    # Parts added later; an older backup simply does not have them.
    for user in data["backupUsers"].values():
        backupadmin.check_keys("\n".join(user.get("keys", [])))
    backupadmin.check_keys("\n".join(data.get("primaryKeys", [])))
    for networks in data.get("sources", {}).values():
        backupadmin.check_networks(networks)
    backupadmin.check_networks(data.get("exempt", []))
    if data.get("protocols"):
        mgmtproto.check_protocols(data["protocols"], folders)
    for folder, size in data.get("limits", {}).items():
        if folder not in folders or type(size) is not int or not 1 <= size <= 1000000:
            raise ValueError("Invalid folder limit for %s." % folder)
    for stored in data.get("timeouts", {}).values():
        if stored:
            webextra.check_timeouts(stored)
    if data.get("sso"):
        sso.check_settings(data["sso"], {})
    if data.get("notifications"):
        notify.check_settings(data["notifications"], {})
    if not all(isinstance(v, dict) for v in data.get("vsphere", {}).values()):
        raise ValueError("Invalid plug-in settings.")
    check_system(data)
    return data


# Restores a previously exported configuration, after checking it.
def import_config(data, client):
    """Returns warnings for parts that could not be applied. Takes a decrypted export."""
    notes = []
    try:
        if isinstance(data, dict) and data.get("secretsIncluded") is False:
            data, notes = fill_secrets(data, export_config([]))
        data = check_import(data)
    except (KeyError, TypeError, AttributeError):
        raise ValueError("The configuration backup is incomplete or damaged.")
    uid, gid = backupadmin.import_users(data["folders"], data["backupUsers"], data["primaryFolders"],
                                        data.get("primaryKeys"), data.get("sources"), data.get("exempt"))
    # Retention comes back switched off: check first, only then let it remove again.
    retention = read_web("retention.json", {"history": []})
    retention.setdefault("history", [])
    retention["policies"] = {f: dict(p, enabled=False) for f, p in data["policies"].items()}
    retention["origins"] = data["origins"]
    retention.update({k: v for k, v in data.get("vsphere", {}).items()
                      if k in ("vcenter", "vcenterSignin", "operations")})
    write_web("retention.json", retention, uid, gid)
    for name, key in (("sso.json", "sso"), ("notify.json", "notifications")):
        if data.get(key):
            write_web(name, data[key], uid, gid)
    if data.get("timeouts", {}).get("web"):
        write_web("session.json", data["timeouts"]["web"], uid, gid)
    if data.get("timeouts", {}).get("management"):
        save("session.json", data["timeouts"]["management"])
    current = read_web("users.json", {"seed": None})
    write_web("users.json", {"seed": current.get("seed"), "users": data["webUsers"]}, uid, gid)
    save("syslog.json", check_syslog(data.get("syslog") or {}))
    forwarder.restart()
    warnings = notes

    def attempt(what, action):
        try:
            action()
        except Exception as error:          # the rest must still be restored
            warnings.append("%s not restored: %s" % (what, error))

    def firewall():
        save("firewall.json", check_rules(data["firewall"], client))
        apply_firewall()

    def protocols():
        mgmtproto.set_protocols(data["protocols"])
        apply_firewall()

    if "firewall" in data:
        attempt("Firewall", firewall)
    if data.get("protocols"):
        attempt("Protocols", protocols)
    for folder, size in data.get("limits", {}).items():
        attempt("Limit of /%s" % folder, lambda: mgmtproto.set_quota(folder, size))
    restore_system(data, attempt, warnings)
    return warnings


# --------------------------------------------------------------------- start
def start(ntp_servers):
    threading.Thread(target=export_scheduler, args=(ntp_servers,), daemon=True).start()
    try:
        apply_firewall()
    except Exception as error:
        print("applying the firewall failed: %r" % error, flush=True)
    forwarder.restart()
    threading.Thread(target=sampler, daemon=True).start()


# ----------------------------------------------------------------- self-test
def selftest_csr():
    global TLS_DIR
    wanted = {"commonName": "bk.lab.local", "country": "nl", "organisation": "Lab, B.V.",
              "names": ["bk", "10.0.0.5", "bk.lab.local"]}
    assert check_csr(wanted) == ("/C=NL/O=Lab, B.V./CN=bk.lab.local",
                                 ["DNS:bk.lab.local", "DNS:bk", "IP:10.0.0.5"], 3072)
    for change in ({"organisation": "a/CN=evil"}, {"country": "NLD"}, {"names": ["a,DNS:b"]},
                   {"bits": 1024}, {"commonName": ""}):
        try:
            check_csr(dict(wanted, **change))
            raise AssertionError("request accepted: %r" % change)
        except ValueError:
            pass
    saved = TLS_DIR
    with tempfile.TemporaryDirectory() as temp:
        TLS_DIR = temp
        try:
            created = create_csr(dict(wanted, bits=2048))
            assert "BEGIN CERTIFICATE REQUEST" in created["csr"]
            text = run("openssl", "req", "-noout", "-text", input=created["csr"], check=True).stdout
            assert "IP Address:10.0.0.5" in text and "DNS:bk" in text
        finally:
            TLS_DIR = saved


def selftest():
    selftest_csr()
    assert root_ssh_text("PermitRootLogin yes\nX 1\n", False) == "PermitRootLogin no\nX 1\n"
    assert root_ssh_text("X 1\n", True) == "PermitRootLogin yes\nX 1\n"
    rules = check_rules({"22": ["10.0.0.5"], "5480": ["10.0.0.0/24"], "443": []}, "10.0.0.9")
    commands = rule_commands(rules)
    assert commands[0][-3:] == ["10.0.0.5/32", "-j", "ACCEPT"] and commands[-1][-1] == "DROP" and len(commands) == 4
    for bad in ({"5480": ["10.1.0.0/24"]}, {"25": []}, {"22": ["x"]}):
        try:
            check_rules(bad, "10.0.0.9")
            raise AssertionError("rule accepted: %r" % bad)
        except ValueError:
            pass
    both = {"ssh": True, "rootSsh": True, "console": True}
    check_access(both, "console", False)
    for state, setting in ((dict(both, rootSsh=False), "console"), (dict(both, console=False), "ssh"),
                           (dict(both, console=False), "rootSsh")):
        try:
            check_access(state, setting, False)
            raise AssertionError("all access off accepted")
        except ValueError:
            pass
    opened = protocol_commands({"21": ["10.0.0.1/32"]}, [("21", None), ("30000:30100", None), ("80", None)])
    assert len(opened) == 5 and opened[-1][-1] == "ACCEPT" and "10.0.0.1/32" in opened[2]
    line = syslog_line({"MESSAGE": "a\nb", "PRIORITY": "4", "SYSLOG_IDENTIFIER": "sshd"}, "host")
    assert line == "<28>1 1970-01-01T00:00:00Z host sshd - - - a b", line
    assert check_hostname(" Backup01.Lab.Local. ") == "backup01.lab.local"
    for bad in ("a b", "-a", "a..b", "x\ny", ""):
        try:
            check_hostname(bad)
            raise AssertionError("host name accepted: %r" % bad)
        except ValueError:
            pass
    assert hosts_text("1.2.3.4 a.b a\n1.2.3.5 xa.b", "a.b", "c.d") == "1.2.3.4 c.d a\n1.2.3.5 xa.b"
    with tempfile.TemporaryDirectory() as temp:
        crt, key, other = (os.path.join(temp, n) for n in ("crt", "key", "other"))
        run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=t",
            "-keyout", key, "-out", crt, check=True)
        run("openssl", "genrsa", "-out", other, "2048", check=True)
        pem = {n: open(p, encoding="utf-8").read() for n, p in (("crt", crt), ("key", key), ("other", other))}
        check_pair(pem["crt"], pem["key"])
        for pair in ((pem["crt"], pem["other"]), (pem["key"], pem["crt"])):
            try:
                check_pair(*pair)
                raise AssertionError("wrong certificate pair accepted")
            except ValueError:
                pass
    good = {"type": "backup-appliance-configuration", "version": 1, "folders": ["vc"], "primaryFolders": None,
            "backupUsers": {"u1": {"folders": ["vc"], "hash": "$6$abcdefgh$" + "a" * 86}},
            "webUsers": {"admin": {"role": "admin", "hash": "pbkdf2$1$a$b"}}, "policies": {}, "origins": []}
    check_import(good)
    check_import(dict(good, limits={"vc": 5}, protocols={}, sso={}, notifications={}, vsphere={}, primaryKeys=[]))
    for change in ({"folders": ["../x"]}, {"webUsers": {}}, {"origins": ["https://a; x"]}, {"type": "other"},
                   {"limits": {"nope": 1}}, {"primaryKeys": ["x"]}):
        try:
            check_import(dict(good, **change))
            raise AssertionError("backup accepted: %r" % change)
        except ValueError:
            pass
    secret = "S3cret-value"
    full = dict(good, backupUsers={"u1": {"folders": ["vc"], "hash": "$6$abcdefgh$" + "a" * 86}},
                webUsers={"admin": {"role": "admin", "hash": "pbkdf2$1$a$b", "totp": {"secret": secret}}},
                sso={"issuer": "i", "clientId": "c", "clientSecret": secret},
                notifications={"smtpHost": "m", "smtpUser": "u", "smtpPassword": secret, "webhook": secret})
    full.update(system={"hostName": "bk.lab.local", "access": {"ssh": True}, "sftpUser": "backup"},
                secrets={"sftpHash": "$6$abcdefgh$" + "a" * 86, "tls": {"key": secret}, "totp": {"active": {"secret": secret}},
                         "sshHostKeys": {"ssh_host_rsa_key": secret}, "schedule": {"key": secret}})
    check_system(full)
    for change in ({"secrets": {"sshHostKeys": {"../x": "y"}}}, {"system": {"access": {"ssh": "no"}}},
                   {"secrets": {"sftpHash": "$6$bad"}}, {"system": {"hostName": "a b"}}):
        try:
            check_system(dict(full, **change))
            raise AssertionError("appliance settings accepted: %r" % change)
        except ValueError:
            pass
    bare = strip_secrets(full)
    assert "secrets" not in bare and bare["system"] == full["system"]
    assert not any(word in json.dumps(bare) for word in (secret, "$6$", "pbkdf2$"))
    back, notes = fill_secrets(bare, full)
    assert back["webUsers"] == full["webUsers"] and back["sso"] == full["sso"] and not notes
    assert back["notifications"]["smtpPassword"] == secret
    new, notes = fill_secrets(bare, dict(full, backupUsers={}, sso={}, notifications={"smtpHost": "other"}))
    assert backupadmin.HASH.match(new["backupUsers"]["u1"]["hash"]) and new["sso"] == {}
    assert "smtpPassword" not in new["notifications"] and len(notes) == 3, notes
    try:
        fill_secrets(bare, dict(full, webUsers={}))
        raise AssertionError("restore without a usable administrator accepted")
    except ValueError:
        pass
    sealed = seal(full, "correct horse battery")
    assert secret not in json.dumps(sealed) and open_backup(sealed, "correct horse battery") == full
    for broken, passphrase in ((sealed, "wrong horse battery"), (sealed, ""), (dict(sealed, mac="0"), "correct horse battery")):
        try:
            open_backup(broken, passphrase)
            raise AssertionError("encrypted export accepted")
        except ValueError:
            pass
    global EXPORT_DIR
    saved_dir = EXPORT_DIR
    schedule = check_schedule({"every": "daily", "keep": 2, "encrypted": True, "passphrase": "correct horse battery"}, {})
    assert "passphrase" not in schedule and check_schedule({"every": "weekly", "keep": 1, "encrypted": True}, schedule)["key"] == schedule["key"]
    for bad in ({"every": "hourly", "keep": 1}, {"every": "daily", "keep": 0}, {"every": "daily", "keep": 1, "encrypted": True}):
        try:
            check_schedule(bad, {})
            raise AssertionError("schedule accepted: %r" % bad)
        except ValueError:
            pass
    with tempfile.TemporaryDirectory() as temp:
        EXPORT_DIR = os.path.join(temp, "exports")
        try:
            for moment in (1000, 2000, 3000):
                name = write_export(full, schedule, moment)
            assert len(export_files()) == 2 and open_backup(read_export(name), "correct horse battery") == full
            assert secret not in json.dumps(read_export(write_export(full, {"keep": 5}, 4000)))
            try:
                read_export("../x")
                raise AssertionError("path accepted")
            except ValueError:
                pass
        finally:
            EXPORT_DIR = saved_dir
    document = recovery_document(full, [("Host name", "bk.lab.local")], 0)
    assert "bk.lab.local" in document and secret not in document and "$6$" not in document
    print("management components self-test passed")
