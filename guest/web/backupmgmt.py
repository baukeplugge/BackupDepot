#!/usr/bin/env python3
"""Management page of the appliance on port 5480: status, NTP, network and power actions.

Runs as root, separate from the web interface, with a root login. A network change is rolled
back when it is not confirmed on the new address within CONFIRM_SECONDS.
"""
import hmac
import ipaddress
import json
import os
import re
import secrets
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import audit
import backupadmin
import mgmtextra
import mgmtproto
import webextra
from appversion import ABOUT, VERSION

PORT = 5480
APP_DIR = os.path.dirname(os.path.abspath(__file__))
# 05- takes precedence over the cloud-init file; that one is left alone.
NETWORK_FILE = "/etc/systemd/network/05-backupmgmt.network"
NTP_FILE = "/etc/systemd/timesyncd.conf"
PENDING_FILE = "/var/lib/backupmgmt/pending.json"
TOTP_FILE = "/var/lib/backupmgmt/totp.json"      # two-step verification of root, readable by root only
CONFIRM_SECONDS = 180
SESSION_DEFAULT = {"idle": 15, "max": 480}       # minutes; adjustable under Administration
LOCK_SECONDS = 15 * 60
LOCK_FAILURES = 10            # failed logins from one address before it is locked out
SERVICES = ("sshd", "backupweb", "backupadmin.path", "systemd-timesyncd", "iptables")
NAME = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?\Z")
STATIC = {
    "/": ("mgmt.html", "text/html; charset=utf-8"),
    "/mgmt.js": ("mgmt.js", "text/javascript; charset=utf-8"),
    "/mgmtextra.js": ("mgmtextra.js", "text/javascript; charset=utf-8"),
    "/qr.js": ("qr.js", "text/javascript; charset=utf-8"),
    "/icon.svg": ("icon.svg", "image/svg+xml"),
    "/tour.js": ("tour.js", "text/javascript; charset=utf-8"),
    "/mgmt.css": ("mgmt.css", "text/css; charset=utf-8"),
}

lock = threading.RLock()
sessions = {}              # token -> time the session ends at the latest
last_seen = {}             # token -> time of the last request
failures = []
code_failures = []            # times of wrong two-step codes, from any address


# ----------------------------------------------------------------- checks
def check_network(data):
    try:
        address = ipaddress.IPv4Address(str(data.get("address", "")))
        prefix = data.get("prefix")
        if type(prefix) is not int or not 8 <= prefix <= 30:
            raise ValueError("Prefix must be a number from 8 to 30.")
        gateway = ipaddress.IPv4Address(str(data.get("gateway", "")))
        dns = data.get("dns")
        if not isinstance(dns, list) or not 1 <= len(dns) <= 3:
            raise ValueError("Enter 1 to 3 DNS servers.")
        dns = [str(ipaddress.IPv4Address(str(d))) for d in dns]
    except ipaddress.AddressValueError as error:
        raise ValueError("Not a valid IPv4 address: %s" % error)
    network = ipaddress.IPv4Network("%s/%d" % (address, prefix), strict=False)
    reserved = (network.network_address, network.broadcast_address)
    if address in reserved or address.is_loopback or address.is_multicast:
        raise ValueError("This IP address cannot be used.")
    if gateway not in network or gateway in reserved or gateway == address:
        raise ValueError("The gateway must be another address in the same subnet.")
    domain = str(data.get("domain", "")).strip()
    if domain and not NAME.match(domain):
        raise ValueError("Invalid search domain.")
    return {"address": str(address), "prefix": prefix, "gateway": str(gateway), "dns": dns, "domain": domain}


# Builds the systemd-networkd file for a static network configuration.
def network_file(interface, config):
    lines = ["[Match]", "Name=" + interface, "", "[Network]", "DHCP=no",
             "Address=%s/%d" % (config["address"], config["prefix"]), "Gateway=" + config["gateway"]]
    lines += ["DNS=" + d for d in config["dns"]]
    if config["domain"]:
        lines.append("Domains=" + config["domain"])
    return "\n".join(lines) + "\n"


# Checks the list of NTP servers from a request.
def check_ntp(servers):
    if not isinstance(servers, list) or not 1 <= len(servers) <= 5 or not all(
            isinstance(s, str) and NAME.match(s) for s in servers):
        raise ValueError("Enter 1 to 5 NTP server names or addresses.")
    return servers


# ------------------------------------------------------------------ system
def read_text(path):
    try:
        with open(path, encoding="utf-8") as handle:
            return handle.read()
    except FileNotFoundError:
        return None


# Writes a file in one go (temporary file, then replace).
def write_text(path, text, mode=0o644):
    temp = path + ".tmp"
    with open(temp, "w", encoding="utf-8") as handle:
        handle.write(text)
    os.chmod(temp, mode)
    os.replace(temp, path)


# Runs a command and returns its output as text.
def output(*command):
    return subprocess.run(command, capture_output=True, text=True, timeout=30).stdout.strip()


# Restarts the network services so new settings apply.
def restart_network():
    subprocess.run(["systemctl", "restart", "systemd-networkd"], check=True, timeout=60)
    subprocess.run(["systemctl", "try-restart", "systemd-resolved"], timeout=60)


# Reads the network settings that are active now.
def current_network():
    route = json.loads(output("ip", "-j", "-4", "route", "show", "default") or "[]")
    interface = route[0]["dev"] if route else "eth0"
    result = {"interface": interface, "address": "", "prefix": 24,
              "gateway": route[0].get("gateway", "") if route else "", "dns": [], "domain": "",
              # "ip -4" leaves out the link address, so read it from sysfs.
              "mac": (read_text("/sys/class/net/%s/address" % interface) or "").strip()}
    for link in json.loads(output("ip", "-j", "-4", "addr", "show", "dev", interface) or "[]"):
        for info in link.get("addr_info", []):
            if info.get("scope") == "global" and not result["address"]:
                result["address"], result["prefix"] = info["local"], info["prefixlen"]
    resolv = read_text("/run/systemd/resolve/resolv.conf") or read_text("/etc/resolv.conf") or ""
    for line in resolv.splitlines():
        words = line.split()
        if len(words) > 1 and words[0] == "nameserver" and ":" not in words[1]:
            result["dns"].append(words[1])
        elif len(words) > 1 and words[0] == "search" and words[1] != ".":
            result["domain"] = words[1]
    return result


# The configured NTP servers.
def ntp_servers():
    match = re.search(r"^NTP=(.*)$", read_text(NTP_FILE) or "", re.M)
    return match.group(1).split() if match else []


# Saves the NTP servers and restarts time synchronisation.
def set_ntp(servers):
    write_text(NTP_FILE, "[Time]\nNTP=%s\n" % " ".join(check_ntp(servers)))
    subprocess.run(["systemctl", "enable", "systemd-timesyncd"], check=True, timeout=60)
    subprocess.run(["systemctl", "restart", "systemd-timesyncd"], check=True, timeout=60)


NTP_EPOCH = 2208988800      # seconds between 1900 and 1970


def ntp_reply(data, sent, started, ended):
    """Offset of the server clock in seconds, from one SNTP answer."""
    if len(data) < 48 or data[0] & 7 != 4 or not 1 <= data[1] <= 15 or data[24:32] != sent:
        raise ValueError("no usable time in the answer")
    stamp = lambda at: struct.unpack(">I", data[at:at + 4])[0] - NTP_EPOCH + struct.unpack(">I", data[at + 4:at + 8])[0] / 2 ** 32
    return ((stamp(32) - started) + (stamp(40) - ended)) / 2


def query_ntp(server):
    family, kind, protocol, _, address = socket.getaddrinfo(server, 123, type=socket.SOCK_DGRAM)[0]
    with socket.socket(family, kind, protocol) as link:
        link.settimeout(3)
        link.connect(address)
        sent = secrets.token_bytes(8)                  # the server must send this back
        started = time.time()
        link.send(b"\x23" + bytes(39) + sent)
        data = link.recv(512)
        ended = time.time()
    return {"offset": round(ntp_reply(data, sent, started, ended), 3), "delay": round((ended - started) * 1000)}


def test_ntp(servers):
    results = []
    for server in check_ntp(servers):
        try:
            results.append(dict(query_ntp(server), server=server, error=""))
        except (OSError, ValueError) as error:
            results.append({"server": server, "error": str(error) or "no answer"})
    return results


def synchronise_time():
    """Restarts time synchronisation and reports how far the clock still is from the servers."""
    servers = ntp_servers()
    if not servers:
        raise ValueError("Save a time server first.")
    subprocess.run(["systemctl", "enable", "systemd-timesyncd"], check=True, timeout=60)
    subprocess.run(["systemctl", "restart", "systemd-timesyncd"], check=True, timeout=60)
    for _ in range(10):
        time.sleep(1)
        synchronised = output("timedatectl", "show", "-p", "NTPSynchronized", "--value") == "yes"
        if synchronised:
            break
    return {"synchronised": synchronised, "results": test_ntp(servers[:5])}


def health():
    """Percentages for the overview: load per CPU, memory and swap."""
    memory = {line.split(":")[0]: int(line.split()[1]) for line in read_text("/proc/meminfo").splitlines()}
    swap = memory.get("SwapTotal", 0)
    return {"cpu": round(100 * os.getloadavg()[1] / (os.cpu_count() or 1)),
            "memory": round(100 * (1 - memory["MemAvailable"] / memory["MemTotal"])),
            "swap": round(100 * (1 - memory.get("SwapFree", 0) / swap)) if swap else 0}


# All data for the Summary page.
def status():
    disks = []
    for path in ("/backup", "/"):
        usage = shutil.disk_usage(path)
        disks.append({"path": path, "total": usage.total, "used": usage.used, "free": usage.free})
    release = (read_text("/etc/photon-release") or "").splitlines()
    return {"hostName": socket.gethostname(), "release": release[0] if release else "Photon OS",
            "uptime": int(float(read_text("/proc/uptime").split()[0])), "time": int(time.time()),
            "disks": disks, "health": health(), "timezone": output("timedatectl", "show", "-p", "Timezone", "--value"),
            "services": [{"name": s, "state": output("systemctl", "is-active", s),
                          "startup": output("systemctl", "is-enabled", s)} for s in SERVICES],
            "network": current_network(), "ntp": ntp_servers(),
            "synchronised": output("timedatectl", "show", "-p", "NTPSynchronized", "--value") == "yes",
            "pending": pending_info()}


# ------------------------------------------------------- network with rollback
def load_pending():
    text = read_text(PENDING_FILE)
    return json.loads(text) if text else None


# A network change still waiting for confirmation, or None.
def pending_info():
    pending = load_pending()
    if not pending:
        return None
    return {"address": pending["address"], "seconds": max(0, int(pending["deadline"] - time.monotonic()))}


def begin_change(interface, config):
    """Saves the old state first, so it can be rolled back even after a crash."""
    with lock:
        if load_pending():
            raise ValueError("A network change is already waiting for confirmation.")
        write_text(PENDING_FILE, json.dumps({"previous": read_text(NETWORK_FILE), "address": config["address"],
                                             "deadline": time.monotonic() + CONFIRM_SECONDS}), 0o600)


# Applies the new network configuration.
def activate(interface, config, restart=restart_network):
    with lock:
        if not load_pending():
            return
        try:
            write_text(NETWORK_FILE, network_file(interface, config))
            restart()
        except Exception as error:
            print("network change failed: %r" % error, file=sys.stderr, flush=True)
            rollback(restart)


# Restores the previous network configuration.
def rollback(restart=restart_network):
    with lock:
        pending = load_pending()
        if not pending:
            return
        if pending["previous"] is None:
            if os.path.exists(NETWORK_FILE):
                os.remove(NETWORK_FILE)
        else:
            write_text(NETWORK_FILE, pending["previous"])
        restart()
        os.remove(PENDING_FILE)      # only after the network restarted successfully
        print("network change rolled back", flush=True)


# Makes a network change permanent once the administrator reaches the new address.
def confirm_change(local_address):
    with lock:
        pending = load_pending()
        if not pending:
            raise ValueError("There is no change to confirm; it may already have been rolled back.")
        if local_address != pending["address"]:
            raise ValueError("Confirm from https://%s:%d/ so the new address is proven to work."
                             % (pending["address"], PORT))
        os.remove(PENDING_FILE)


# Background task: rolls back an unconfirmed network change after the deadline.
def watchdog():
    while True:
        time.sleep(5)
        try:
            pending = load_pending()
            if pending and time.monotonic() >= pending["deadline"]:
                rollback()
            mgmtextra.keep_firewall()
        except Exception as error:      # keep trying
            print("rollback failed: %r" % error, file=sys.stderr, flush=True)


# ------------------------------------------------------------------ access
def verify_hash(password, stored):
    if not stored.startswith("$"):
        return False                    # locked or empty account
    try:
        import warnings
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            import crypt
        return hmac.compare_digest(crypt.crypt(password, stored), stored)
    except ImportError:
        parts = stored.split("$")
        if parts[1] not in ("5", "6") or "\n" in password:
            return False
        actual = subprocess.run(["openssl", "passwd", "-" + parts[1], "-salt", "$".join(parts[2:-1]), "-stdin"],
                                input=password + "\n", capture_output=True, text=True).stdout.strip()
        return hmac.compare_digest(actual, stored)


# Checks the root password against /etc/shadow.
def verify_root(password):
    for line in read_text("/etc/shadow").splitlines():
        fields = line.split(":")
        if fields[0] == "root":
            return verify_hash(password, fields[1])
    return False


def load_totp():
    return backupadmin.read_json(TOTP_FILE, {})


def two_step(data, check_password):
    """Switch two-step verification of the root login on or off."""
    action = data.get("action")
    with lock:
        stored = load_totp()
        if action in ("start", "disable") and not check_password(str(data.get("current", ""))[:128]):
            raise ValueError("Current password is not correct.")
        if action == "start":
            secret = webextra.new_secret()
            stored["pending"] = secret
            backupadmin.write_json(TOTP_FILE, stored, 0o600)
            return {"secret": secret, "uri": webextra.otpauth(secret, "root", socket.gethostname())}
        if action == "enable":
            secret = stored.get("pending")
            counter = webextra.check_code(secret, data.get("code", ""), time.time(), 0) if secret else None
            if counter is None:
                raise ValueError("Wrong code. Check the key and the clock of your phone and of the appliance.")
            codes = webextra.new_recovery_codes()
            active = {"secret": secret, "used": counter, "recovery": [webextra.code_hash(c) for c in codes]}
            backupadmin.write_json(TOTP_FILE, {"active": active}, 0o600)
            return {"recovery": codes}
        if action == "disable":
            backupadmin.write_json(TOTP_FILE, {}, 0o600)
            return {}
        raise ValueError("Unknown action.")


def later(function, *args):
    """Send the response first, only then do something that breaks the connection."""
    threading.Timer(1.5, function, args).start()


def restart_self():
    subprocess.run(["systemctl", "restart", "--no-block", "backupmgmt"], timeout=30)


# --------------------------------------------------------------------- http
def service_command(name, action):
    """Only the listed services and these three actions reach systemctl."""
    if name not in SERVICES or action not in ("start", "stop", "restart"):
        raise ValueError("Unknown service or action.")
    return ["systemctl", action, name]


def control_service(name, action):
    result = subprocess.run(service_command(name, action), capture_output=True, text=True, timeout=90)
    if result.returncode:
        raise ValueError("Could not %s %s: %s" % (action, name, result.stderr.strip()[:200]))
    if name == "iptables" and action != "stop":
        mgmtextra.apply_firewall()              # the rules of the Firewall page and the protocols


def recovery_facts():
    network, now = current_network(), status()
    facts = [("Host name", now["hostName"]), ("Address", "%s/%s" % (network["address"], network["prefix"])),
             ("Gateway", network["gateway"]), ("DNS servers", ", ".join(network["dns"])),
             ("Time servers", ", ".join(ntp_servers()) or "default"), ("Operating system", now["release"])]
    facts += [("Disk %s" % d["path"], "%.0f GB" % (d["total"] / 1024 ** 3)) for d in now["disks"]]
    for kind in ("ecdsa", "rsa", "ed25519"):
        line = output("ssh-keygen", "-lf", "/etc/ssh/ssh_host_%s_key.pub" % kind) if os.path.exists("/etc/ssh/ssh_host_%s_key.pub" % kind) else ""
        if line:
            facts.append(("SSH fingerprint %s" % kind.upper(), line.split()[1]))
    return facts


def session_timeouts():
    return webextra.timeouts(mgmtextra.load("session.json", {}), SESSION_DEFAULT)


class Handler(BaseHTTPRequestHandler):
    server_version = "backupmgmt"
    sys_version = ""
    timeout = 30
    check_password = staticmethod(verify_root)
    event = None                   # (action, detail) of a change, for the audit log

    # Sends a response with the security headers.
    def reply(self, code, body, content_type="application/json"):
        if self.event:
            action, detail = self.event
            self.event = None
            audit.record("root", self.client_address[0], action, detail,
                         "ok" if code < 400 else str(body.get("error", code)))
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Strict-Transport-Security", "max-age=31536000")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    # Is the session token in the header still valid?
    def authorised(self):
        token = self.headers.get("X-Mgmt-Token", "")
        now = time.time()
        if sessions.get(token, 0) <= now or now - last_seen.get(token, now) > session_timeouts()["idle"] * 60:
            sessions.pop(token, None)
            last_seen.pop(token, None)
            return False
        last_seen[token] = now
        return True

    # All GET requests: static files and the read API.
    def do_GET(self):
        path = urlsplit(self.path).path
        try:
            if path in STATIC:
                name, content_type = STATIC[path]
                with open(os.path.join(APP_DIR, name), "rb") as handle:
                    return self.reply(200, handle.read(), content_type)
            if path.startswith("/api/extra/"):
                if not self.authorised():
                    return self.reply(401, {"error": "Not logged in."})
                query = {k: v[0] for k, v in parse_qs(urlsplit(self.path).query).items()}
                if path == "/api/extra/release":
                    return self.reply(200, webextra.release_info(VERSION, time.time(), query.get("force") == "1"))
                try:
                    return self.reply(200, self.extra_get(path[len("/api/extra/"):], query))
                except ValueError as error:
                    return self.reply(400, {"error": str(error)})
            if path != "/api/status":
                return self.reply(404, {"error": "Not found."})
            if not self.authorised():
                return self.reply(401, {"error": "Not logged in."})
            return self.reply(200, dict(status(), session=session_timeouts(), version=VERSION, about=ABOUT,
                                        certificateDays=webextra.certificate_days("/etc/backupweb/tls.crt", time.time())))
        except Exception as error:
            print("error: %r" % error, file=sys.stderr, flush=True)
            return self.reply(500, {"error": "Reading the status failed."})

    # All POST requests: login and changes.
    def do_POST(self):
        path = urlsplit(self.path).path
        try:
            length = int(self.headers.get("Content-Length", "0"))
            large = {"/api/extra/restore": 400000, "/api/extra/tls": 100000}
            if not 0 <= length <= (large.get(path, 5000) if self.authorised() else 5000):
                raise ValueError("Request too large.")
            data = json.loads(self.rfile.read(length) or b"{}")
            if not isinstance(data, dict):
                raise ValueError("Invalid request.")
            if path == "/api/login":
                self.event = ("management sign-in", "")
                return self.login(data)
            if not self.authorised():
                return self.reply(401, {"error": "Not logged in."})
            if path not in ("/api/logout", "/api/extra/update/check", "/api/extra/time/test"):
                self.event = ("management " + path[len("/api/"):], audit.summarise(data))
            if path.startswith("/api/extra/"):
                return self.reply(200, self.extra_post(path[len("/api/extra/"):], data))
            if path == "/api/logout":
                sessions.pop(self.headers["X-Mgmt-Token"], None)
            elif path == "/api/ntp":
                set_ntp(data.get("servers"))
            elif path == "/api/hostname":
                name = mgmtextra.set_hostname(data.get("hostName"))
                if data.get("certificate") is True:
                    mgmtextra.self_signed(name, current_network()["address"])
                    later(restart_self)
                return self.reply(200, {"hostName": name})
            elif path == "/api/network":
                config = check_network(data)
                interface = current_network()["interface"]
                begin_change(interface, config)
                later(activate, interface, config)
                return self.reply(200, {"seconds": CONFIRM_SECONDS, "address": config["address"]})
            elif path == "/api/network/confirm":
                confirm_change(self.connection.getsockname()[0])
            elif path == "/api/network/revert":
                later(rollback)
            elif path in ("/api/reboot", "/api/shutdown"):
                if load_pending():
                    raise ValueError("Confirm or revert the network change first.")
                action = "reboot" if path == "/api/reboot" else "poweroff"
                print("systemctl %s requested by %s" % (action, self.client_address[0]), flush=True)
                later(subprocess.run, ["systemctl", action])
            else:
                return self.reply(404, {"error": "Not found."})
            return self.reply(200, {})
        except (ValueError, TypeError) as error:
            return self.reply(400, {"error": str(error)})
        except Exception as error:
            print("error: %r" % error, file=sys.stderr, flush=True)
            return self.reply(500, {"error": "The action failed; see journalctl -u backupmgmt."})

    # Read parts of the extra pages (logs, sessions, firewall, ...).
    def extra_get(self, name, query):
        if name == "ping":
            return {}                       # keeps an active session alive
        if name == "sessions":
            return mgmtproto.session_state()
        if name == "logs/download":
            return {"text": mgmtextra.logs(query.get("unit", "system"), full=True)}
        if name == "protocols":
            return mgmtproto.protocol_state()
        if name == "quota":
            return mgmtproto.quota_state()
        if name == "monitor":
            return {"samples": list(mgmtextra.samples)}
        if name == "logs":
            return {"text": mgmtextra.logs(query.get("unit", "system"))}
        if name == "access":
            return mgmtextra.access_state()
        if name == "firewall":
            return {"ports": mgmtextra.PORTS, "rules": mgmtextra.load("firewall.json", {}),
                    "client": self.client_address[0]}
        if name == "update":
            return {"running": mgmtextra.updates_running(), "log": mgmtextra.logs(mgmtextra.UPDATE_UNIT)}
        if name == "administration":
            return {"expires": mgmtextra.password_expires()}
        if name == "syslog":
            return dict(mgmtextra.load("syslog.json", {}), error=mgmtextra.forwarder.error)
        if name == "exports":
            return mgmtextra.export_state()
        if name == "tls":
            return mgmtextra.certificate_info()
        if name == "totp":
            return {"enabled": "active" in load_totp()}
        raise ValueError("Unknown page.")

    # Changes from the extra pages; every action is logged.
    def extra_post(self, name, data):
        who = self.client_address[0]
        if name == "backup":
            passphrase = data.get("passphrase")
            config = mgmtextra.export_config(ntp_servers())
            result = mgmtextra.seal(config, passphrase) if passphrase else mgmtextra.strip_secrets(config)
            print("admin action configuration download (%s) by %s" % ("encrypted" if passphrase else "without secrets", who), flush=True)
            return result
        if name == "service":
            control_service(data.get("name"), data.get("action"))
            print("admin action %s %s by %s" % (data.get("action"), data.get("name"), who), flush=True)
            return {}
        if name == "exports":
            mgmtextra.save("autoexport.json", mgmtextra.check_schedule(data, mgmtextra.load("autoexport.json", {})))
            return {}
        if name == "exports/run":
            schedule = mgmtextra.load("autoexport.json", {})
            schedule.setdefault("keep", 14)
            return {"name": mgmtextra.write_export(mgmtextra.export_config(ntp_servers()), schedule, time.time())}
        if name == "exports/download":
            return mgmtextra.read_export(data.get("name"))
        if name == "recovery":
            return {"text": mgmtextra.recovery_document(mgmtextra.export_config(ntp_servers()), recovery_facts(), time.time())}
        if name == "disk/expand":
            result = mgmtproto.expand_disk()
            print("admin action %s by %s" % (name, who), flush=True)
            return result
        if name == "sessions/disconnect":
            mgmtproto.disconnect(str(data.get("id", ""))[:100])
        elif name == "protocols":
            mgmtproto.set_protocols(data)
            mgmtextra.apply_firewall()
        elif name == "quota":
            mgmtproto.set_quota(data.get("folder"), data.get("gb"))
        elif name == "session":
            mgmtextra.save("session.json", webextra.check_timeouts(data))
        elif name == "access":
            mgmtextra.set_access(data.get("setting"), data.get("enabled"))
        elif name == "firewall":
            mgmtextra.save("firewall.json", mgmtextra.check_rules(data.get("rules"), who))
            mgmtextra.apply_firewall()
        elif name == "update/check":
            return {"packages": mgmtextra.check_updates()}
        elif name == "update/install":
            mgmtextra.install_updates()
        elif name == "password":
            if not self.check_password(str(data.get("current", ""))[:128]):
                raise ValueError("Current password is not correct.")
            mgmtextra.set_root_password(str(data.get("new", "")))
            keep = self.headers["X-Mgmt-Token"]
            for token in [t for t in sessions if t != keep]:
                sessions.pop(token, None)
        elif name == "expiry":
            mgmtextra.set_expiry(data.get("days"))
        elif name == "syslog":
            mgmtextra.save("syslog.json", mgmtextra.check_syslog(data))
            mgmtextra.forwarder.restart()
        elif name == "totp":
            result = two_step(data, self.check_password)
            if data.get("action") in ("enable", "disable"):
                keep = self.headers["X-Mgmt-Token"]
                for token in [t for t in sessions if t != keep]:
                    sessions.pop(token, None)
            print("admin action two-step %s by %s" % (data.get("action"), who), flush=True)
            return result
        elif name == "time/test":
            return {"results": test_ntp(data.get("servers") or ntp_servers())}
        elif name == "time/sync":
            print("admin action %s by %s" % (name, who), flush=True)
            return synchronise_time()
        elif name == "restore":
            backup = mgmtextra.open_backup(data.get("backup"), data.get("passphrase"))
            warnings = mgmtextra.import_config(backup, who)
            if backup.get("ntp"):
                set_ntp(backup["ntp"])
            return {"warnings": warnings}
        elif name == "csr":
            return mgmtextra.create_csr(data)
        elif name == "tls":
            if data.get("selfSigned") is True:
                name = backupadmin.read_json(backupadmin.CONFIG_FILE, {}).get("hostName") or socket.gethostname()
                mgmtextra.self_signed(name, current_network()["address"])
            else:
                mgmtextra.install_certificate(str(data.get("certificate", "")), str(data.get("key", "")))
            later(restart_self)             # this page uses the same certificate
        else:
            raise ValueError("Unknown page.")
        print("admin action %s by %s" % (name, who), flush=True)
        return {}

    # Login with the root password, with a limit on failed attempts.
    def login(self, data):
        client, now = self.client_address[0], time.time()
        with lock:
            failures[:] = [f for f in failures if now - f[1] < LOCK_SECONDS]
            if sum(f[0] == client for f in failures) >= LOCK_FAILURES:
                return self.reply(429, {"error": "Too many failed logins from this address. Wait 15 minutes, "
                                                 "or use the VM console."})
            recent = [f for f in failures if now - f[1] < 60]
            if len(recent) >= 20 or sum(f[0] == client for f in recent) >= 5:
                return self.reply(429, {"error": "Too many attempts. Wait a minute."})
        valid = self.check_password(str(data.get("password", ""))[:128])
        if not valid or data.get("username", "root") != "root":
            with lock:
                failures.append((client, now))
            print("failed login from %s" % client, flush=True)
            return self.reply(401, {"error": "Wrong user name or password. Only root can log in."})
        if "active" in load_totp():
            code = str(data.get("code", ""))[:20]
            if not code:
                self.event = None
                return self.reply(401, {"error": "Enter the code from your authenticator app.", "totp": True})
            with lock:
                code_failures[:] = [t for t in code_failures if now - t < LOCK_SECONDS]
                if len(code_failures) >= LOCK_FAILURES:
                    return self.reply(429, {"error": "Too many wrong codes. Wait 15 minutes.", "totp": True})
                stored = load_totp()
                if not webextra.second_factor(stored["active"], code, now):
                    failures.append((client, now))
                    code_failures.append(now)
                    return self.reply(401, {"error": "Wrong code.", "totp": True})
                backupadmin.write_json(TOTP_FILE, stored, 0o600)       # a code works once
        with lock:
            failures[:] = [f for f in failures if f[0] != client]
        token = secrets.token_urlsafe(32)
        sessions[token] = now + session_timeouts()["max"] * 60
        last_seen[token] = now
        print("logged in from %s" % client, flush=True)
        return self.reply(200, {"token": token})


# ------------------------------------------------------------------ self-test
def selftest():
    assert service_command("sshd", "restart") == ["systemctl", "restart", "sshd"]
    for bad in (("backupmgmt", "stop"), ("sshd", "disable"), (None, None), ("sshd; reboot", "start")):
        try:
            service_command(*bad)
            raise AssertionError("service command accepted: %r" % (bad,))
        except ValueError:
            pass
    assert webextra.check_timeouts(SESSION_DEFAULT) == SESSION_DEFAULT
    assert all(len(row) == 2 for row in ABOUT["languages"]) and all(len(row) == 3 for row in ABOUT["software"])
    global NETWORK_FILE, PENDING_FILE, TOTP_FILE
    saved_totp = TOTP_FILE
    with tempfile.TemporaryDirectory() as temp:
        TOTP_FILE = os.path.join(temp, "totp.json")
        try:
            right = "Proef-123456".__eq__
            for bad in ({"action": "start", "current": "x"}, {"action": "enable", "code": "000000"}, {"action": "x"}):
                try:
                    two_step(bad, right)
                    raise AssertionError("two-step request accepted: %r" % bad)
                except ValueError:
                    pass
            secret = two_step({"action": "start", "current": "Proef-123456"}, right)["secret"]
            assert "active" not in load_totp()
            code = webextra.totp(secret, int(time.time() // 30))
            assert len(two_step({"action": "enable", "code": code}, right)["recovery"]) == 8
            assert not webextra.second_factor(load_totp()["active"], code, time.time())     # used already
            two_step({"action": "disable", "current": "Proef-123456"}, right)
            assert load_totp() == {}
        finally:
            TOTP_FILE = saved_totp
    good = {"address": "10.1.2.10", "prefix": 24, "gateway": "10.1.2.1", "dns": ["10.1.2.2"], "domain": "lab.local"}
    config = check_network(good)
    assert "Address=10.1.2.10/24" in network_file("eth0", config)
    for change in ({"address": "10.1.2.255"}, {"gateway": "10.1.3.1"}, {"gateway": "10.1.2.10"}, {"prefix": 31},
                   {"dns": []}, {"dns": ["x"]}, {"domain": "a\nGateway=1.1.1.1"}, {"address": "10.1.2.10\n"}):
        try:
            check_network(dict(good, **change))
            raise AssertionError("invalid network accepted: %r" % change)
        except ValueError:
            pass
    sent, at = b"12345678", struct.pack(">II", NTP_EPOCH + 1010, 0)
    answer = bytes([0x24, 2]) + bytes(22) + sent + at + at
    assert ntp_reply(answer, sent, 1000.0, 1000.0) == 10
    for bad in (answer[:40], bytes([0x24, 0]) + answer[2:]):
        try:
            ntp_reply(bad, sent, 0, 0)
            raise AssertionError("bad time answer accepted")
        except ValueError:
            pass
    for bad in ([], ["a b"], ["x\n[Time]"], "pool.ntp.org"):
        try:
            check_ntp(bad)
            raise AssertionError("invalid NTP accepted: %r" % bad)
        except ValueError:
            pass

    saved = NETWORK_FILE, PENDING_FILE
    restarts = []
    with tempfile.TemporaryDirectory() as temp:
        NETWORK_FILE, PENDING_FILE = os.path.join(temp, "net"), os.path.join(temp, "pending")
        try:
            for previous in (None, "oud\n"):
                if previous:
                    write_text(NETWORK_FILE, previous)
                begin_change("eth0", config)
                activate("eth0", config, lambda: restarts.append(1))
                assert "10.1.2.10" in read_text(NETWORK_FILE)
                rollback(lambda: restarts.append(1))
                assert read_text(NETWORK_FILE) == previous and not load_pending()
            begin_change("eth0", config)
            activate("eth0", config, lambda: None)
            try:
                confirm_change("10.9.9.9")
                raise AssertionError("confirmation on the old address accepted")
            except ValueError:
                pass
            confirm_change("10.1.2.10")
            assert not load_pending() and "10.1.2.10" in read_text(NETWORK_FILE)
        finally:
            NETWORK_FILE, PENDING_FILE = saved

    hashed = subprocess.run(["openssl", "passwd", "-6", "-salt", "zoutzout", "-stdin"], input="Proef-123456\n",
                            capture_output=True, text=True, check=True).stdout.strip()
    assert verify_hash("Proef-123456", hashed) and not verify_hash("fout", hashed)
    assert not verify_hash("", "!") and not verify_hash("x", "*")
    print("management page self-test passed")


def restore_file(path, client):
    """Restores a configuration export; used by the setup program. The passphrase comes on standard input."""
    audit.PATH = os.path.join(mgmtextra.STATE_DIR, "audit.log")
    passphrase = sys.stdin.buffer.readline().decode("utf-8").rstrip("\r\n")
    try:
        with open(path, encoding="utf-8-sig") as handle:
            backup = mgmtextra.open_backup(json.load(handle), passphrase)
        warnings = mgmtextra.import_config(backup, client)
        if backup.get("ntp"):
            set_ntp(backup["ntp"])
    except ValueError as error:
        sys.exit("Restore failed: %s" % error)
    for warning in warnings:
        print("WARNING: %s" % warning)
    print("Configuration restored. Retention is switched off: check it before switching it on.")


mgmtextra.network = current_network          # the export records the active network

# Starts the management page on port 5480, or runs the self-tests.
def main():
    if "--selftest" in sys.argv:
        mgmtextra.selftest()
        mgmtproto.selftest()
        return selftest()
    if len(sys.argv) == 4 and sys.argv[1] == "--restore":
        return restore_file(sys.argv[2], sys.argv[3])
    os.makedirs(os.path.dirname(PENDING_FILE), mode=0o700, exist_ok=True)
    audit.PATH = os.path.join(mgmtextra.STATE_DIR, "audit.log")
    # A change still open at a restart was not confirmed: roll it back.
    rollback()
    try:
        mgmtproto.drop_nested_exports()
    except Exception as error:      # the management page must always start
        print("nfs cleanup failed: %r" % error, flush=True)
    mgmtextra.start(ntp_servers)
    mgmtproto.start_monitor()
    backupadmin.quiet_tls_errors()
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain("/etc/backupweb/tls.crt", "/etc/backupweb/tls.key")
    server.socket = context.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
    threading.Thread(target=watchdog, daemon=True).start()
    server.serve_forever()


if __name__ == "__main__":
    main()
