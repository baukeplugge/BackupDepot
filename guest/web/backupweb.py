#!/usr/bin/env python3
"""Web interface and retention for the SFTP backup appliance. Standard library only."""
import base64
import hashlib
import hmac
import http.client
import json
import os
import re
import secrets
import shutil
import ssl
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import audit
import backupadmin
import graphsetup
import notify
import opsinstall
import selfupdate
import sso
import vcplugin
import webextra
from appversion import ABOUT, VERSION
CONFIG_FILE = "/etc/backupweb/config.json"
STATE_FILE = "/var/lib/backupweb/retention.json"
USERS_FILE = "/var/lib/backupweb/users.json"
SSO_FILE = "/var/lib/backupweb/sso.json"
NOTIFY_FILE = "/var/lib/backupweb/notify.json"
NOTIFY_STATE_FILE = "/var/lib/backupweb/notify-state.json"
NOTIFY_SECONDS = 15 * 60
USAGE_FILE = "/var/lib/backupweb/usage.json"
SESSION_FILE = "/var/lib/backupweb/session.json"
TLS_CERT = "/etc/backupweb/tls.crt"
REPORT_STATE_FILE = "/var/lib/backupweb/report-state.json"
CODE_FAILURES, CODE_SECONDS = 10, 15 * 60     # wrong two-step codes per user
ROLES = ("admin", "viewer")
USERNAME = re.compile(r"^[a-z][a-z0-9._-]{1,31}$")
ORIGIN = re.compile(r"^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?$")
ROUNDS = 210000
WEB_DIR = os.path.dirname(os.path.abspath(__file__))
STATIC = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/qr.js": ("qr.js", "text/javascript; charset=utf-8"),
    "/tour.js": ("tour.js", "text/javascript; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
    "/plugin.json": ("plugin.json", "application/json"),
    "/openapi.json": ("openapi.json", "application/json"),
    "/icon.png": ("icon.png", "image/png"),
    "/icon.svg": ("icon.svg", "image/svg+xml"),
}
DEFAULT_POLICY = {"enabled": False, "maxAgeDays": 30, "keep": 3, "depth": 1}
QUIET_SECONDS = 24 * 3600      # never remove recently changed backups
SESSION_DEFAULT = {"idle": 480, "max": 480}     # minutes; adjustable under Settings
# External rights are only read at sign-in, so such sessions are shorter.
VSPHERE_SECONDS = 15 * 60      # the page signs in again by itself afterwards
SSO_SECONDS = 3600
RUN_HOUR = 2

lock = threading.RLock()       # one retention run or change at a time
sessions = {}
last_seen = {}                 # session token -> time of the last request
graph_pending = {}             # id -> Microsoft 365 setup waiting for the administrator's sign-in
sso_roles = {}                 # session token -> role, for sign-ins with VCF SSO
sso_pending = {}               # state -> secrets of a sign-in in progress
sso_tickets = {}               # one-time code with which the page collects the session
sso_last = {}                  # last sign-in, to help set up roles
vc_roles = {}                  # session token -> role, for sign-ins through the vSphere Client
failures = {}
config = {}


# ------------------------------------------------------------------ storage
def folder_path(root, folder):
    """Path of a configured folder; refuses when there is a symlink anywhere."""
    path = os.path.join(root, *folder.split("/"))
    if os.path.realpath(path) != os.path.join(os.path.realpath(root), *folder.split("/")):
        raise ValueError("The folder contains a symbolic link.")
    return path


def measure(path, issues=None):
    """(size, number of files, newest change) without following symlinks.

    issues: a list that receives signs of an incomplete backup.
    """
    info = os.lstat(path)
    if issues is not None and not stat.S_ISDIR(info.st_mode):
        issues.extend(filter(None, [webextra.file_issue(os.path.basename(path), info.st_size)]))
    if not stat.S_ISDIR(info.st_mode):
        return info.st_size, 1, info.st_mtime
    size, files, newest = 0, 0, 0.0
    stack = [path]
    while stack:
        with os.scandir(stack.pop()) as entries:
            for entry in entries:
                if entry.is_dir(follow_symlinks=False):
                    stack.append(entry.path)
                    continue
                item = entry.stat(follow_symlinks=False)
                size += item.st_size
                if issues is not None and not issues:
                    issues.extend(filter(None, [webextra.file_issue(entry.name, item.st_size)]))
                files += 1
                newest = max(newest, item.st_mtime)
    return size, files, newest or info.st_mtime


def is_vcenter_backup(path):
    """vCenter writes .../sn_<vcenter>/<backup>/: that last folder is one backup as a whole."""
    return (os.path.basename(os.path.dirname(path)).startswith("sn_")
            or os.path.isfile(os.path.join(path, "backup-metadata.json")))


def holds_vcenter_backups(path, levels=3):
    """Is there an sn_ folder inside? Then this is an in-between folder, never a backup itself."""
    if os.path.basename(path).startswith("sn_"):
        return True
    if levels == 0:
        return False
    try:
        with os.scandir(path) as entries:
            return any(e.is_dir(follow_symlinks=False) and holds_vcenter_backups(e.path, levels - 1) for e in entries)
    except OSError:
        return False


def list_backups(root, folder, depth, folders):
    """A backup is a file or folder 'depth' levels below the folder.

    A vCenter backup folder always counts as one backup, whatever the 'depth'.
    """
    base = folder_path(root, folder)
    result = []

    # Walks the folders down to the level at which something counts as a backup.
    def walk(path, relative, level):
        if not os.path.isdir(path):
            return
        with os.scandir(path) as entries:
            for entry in entries:
                name = relative + [entry.name]
                if entry.is_symlink() or entry.name == "lost+found":
                    continue
                full = "/".join([folder] + name)
                # Another configured folder has its own policy: skip it.
                if full in folders:
                    continue
                directory = entry.is_dir(follow_symlinks=False)
                vcenter = directory and is_vcenter_backup(entry.path)
                if not vcenter:
                    if directory and holds_vcenter_backups(entry.path):
                        walk(entry.path, name, level + 1)
                        continue
                    if level < depth:
                        if directory:
                            walk(entry.path, name, level + 1)
                        continue
                    # Loose files next to vCenter backups are not a backup.
                    if level > depth or os.path.basename(path).startswith("sn_"):
                        continue
                # The parent of a configured folder is never a backup.
                if any(f.startswith(full + "/") for f in folders):
                    continue
                issues = []
                if (vcenter and os.path.basename(path).startswith("sn_")
                        and not os.path.isfile(os.path.join(entry.path, "backup-metadata.json"))):
                    issues.append("backup-metadata.json is missing")
                try:
                    size, files, newest = measure(entry.path, issues)
                except OSError:
                    continue
                result.append({
                    "path": "/".join(name), "group": "/".join(relative),
                    "type": "directory" if entry.is_dir(follow_symlinks=False) else "file",
                    "size": size, "files": files, "modified": int(newest), "issue": issues[0] if issues else "",
                })

    walk(base, [], 1)
    webextra.judge(result, time.time())
    result.sort(key=lambda b: b["modified"], reverse=True)
    return result


def expired(backups, policy, now):
    """Expired = older than maxAgeDays and not among the newest 'keep' of its group."""
    seen, out = {}, []
    for item in sorted(backups, key=lambda b: b["modified"], reverse=True):
        rank = seen.get(item["group"], 0)
        seen[item["group"]] = rank + 1
        age = now - item["modified"]
        if rank >= policy["keep"] and age > policy["maxAgeDays"] * 86400 and age > QUIET_SECONDS:
            out.append(item)
    return out


# Checks a retention policy from a request.
def check_policy(data):
    limits = {"maxAgeDays": (1, 3650), "keep": (1, 1000), "depth": (1, 4)}
    policy = {}
    for key, (low, high) in limits.items():
        value = data.get(key)
        if type(value) is not int or not low <= value <= high:
            raise ValueError("%s must be a whole number from %d to %d." % (key, low, high))
        policy[key] = value
    if type(data.get("enabled")) is not bool:
        raise ValueError("enabled must be true or false.")
    policy["enabled"] = data["enabled"]
    return policy


# Retention policy, history and integration settings.
def load_state():
    try:
        with open(STATE_FILE, encoding="utf-8") as handle:
            return json.load(handle)
    except FileNotFoundError:
        return {"policies": {}, "history": []}


# Saves the state in one go.
def save_state(state):
    temp = STATE_FILE + ".tmp"
    with open(temp, "w", encoding="utf-8") as handle:
        json.dump(state, handle, indent=2)
    os.replace(temp, STATE_FILE)


# Policy of a folder, completed with the defaults.
def policy_for(state, folder):
    return dict(DEFAULT_POLICY, **state["policies"].get(folder, {}))


# Runs retention for a folder and records the result.
def run_retention(folder, trigger):
    with lock:
        state = load_state()
        policy = policy_for(state, folder)
        if not policy["enabled"]:
            raise ValueError("Retention is off for this folder.")
        root = config["root"]
        backups = list_backups(root, folder, policy["depth"], config["folders"])
        removed, freed, errors = [], 0, []
        for item in expired(backups, policy, time.time()):
            try:
                target = folder_path(root, folder + "/" + item["path"])
                if item["type"] == "directory":
                    shutil.rmtree(target)
                else:
                    os.remove(target)
                removed.append(item["path"])
                freed += item["size"]
                print("retention: removed %s/%s" % (folder, item["path"]), flush=True)
            except (OSError, ValueError) as error:
                errors.append("%s: %s" % (item["path"], error))
        record = {"time": int(time.time()), "folder": folder, "trigger": trigger,
                  "removed": removed, "freed": freed, "errors": errors}
        state["history"] = ([record] + state["history"])[:100]
        save_state(state)
        if removed or errors:
            audit.record("retention (%s)" % trigger, "-", "backups removed",
                         "folder=%s removed=%d: %s" % (folder, len(removed), ", ".join(removed)),
                         "ok" if not errors else "%d errors" % len(errors))
        return record


# Background task: daily retention at RUN_HOUR.
def scheduler():
    last_day = None
    while True:
        now = time.localtime()
        if now.tm_hour == RUN_HOUR and now.tm_yday != last_day:
            last_day = now.tm_yday
            refresh_folders()
            for folder in config["folders"]:
                try:
                    if policy_for(load_state(), folder)["enabled"]:
                        run_retention(folder, "scheduled")
                except Exception as error:   # one broken folder must not stop the rest
                    print("retention %s failed: %s" % (folder, error), file=sys.stderr, flush=True)
        time.sleep(300)


# ------------------------------------------------------------- notifications
def notify_settings():
    return notify.with_defaults(backupadmin.read_json(NOTIFY_FILE, {}))


def disk_forecast():
    """Days until the backup disk is full, or None."""
    return webextra.days_until_full(backupadmin.read_json(USAGE_FILE, []), shutil.disk_usage(config["root"]).free)


def record_usage(now):
    samples = backupadmin.read_json(USAGE_FILE, [])
    write_json(USAGE_FILE, webextra.add_sample(samples, shutil.disk_usage(config["root"]).used, now))


def current_problems(now):
    """{key: description} of everything somebody should know about."""
    settings, state, problems = notify_settings(), load_state(), {}
    for folder in config["folders"]:
        try:
            hours = settings["expect"].get(folder, 0)
            backups = []
            if hours or settings["checkContent"]:
                backups = list_backups(config["root"], folder, policy_for(state, folder)["depth"], config["folders"])
            if settings["checkContent"]:
                found = webextra.newest_issues(backups, now)
                if found:
                    problems["incomplete:" + folder] = "Check the backup in /%s: %s." % (folder, "; ".join(found[:3]))
            if hours:
                latest = backups[0]["modified"] if backups else None
                if notify.overdue(latest, hours, now):
                    seen = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(latest)) if latest else "none"
                    problems["overdue:" + folder] = "No backup in /%s for more than %d hours (newest: %s)." % (folder, hours, seen)
            info = os.stat(folder_path(config["root"], folder))
            # A folder over its limit is taken over by root (see the folder limits).
            if info.st_uid == 0 and info.st_mode & stat.S_ISGID:
                problems["blocked:" + folder] = "Folder /%s reached its limit and accepts no new files." % folder
        except (OSError, ValueError) as error:
            problems["error:" + folder] = "Folder /%s cannot be checked: %s" % (folder, error)
        record = next((h for h in state["history"] if h["folder"] == folder), None)
        if record and record["errors"]:
            problems["retention:" + folder] = "Retention in /%s reported errors." % folder
    if settings["diskPercent"]:
        usage = shutil.disk_usage(config["root"])
        percent = round(100 * usage.used / usage.total)
        if percent >= settings["diskPercent"]:
            problems["disk"] = "The backup disk is %d%% full." % percent
    days = webextra.certificate_days(TLS_CERT, now)
    if days is not None and days <= webextra.CERTIFICATE_WARN_DAYS:
        problems["certificate"] = ("The TLS certificate has expired." if days < 0 else
                                   "The TLS certificate expires in %d days." % days)
    if settings["mailMethod"] == "graph" and settings["graphExpires"] and settings["graphExpires"] - now < 30 * 86400:
        problems["graph-secret"] = "The Microsoft 365 client secret expires on %s." % time.strftime(
            "%Y-%m-%d", time.gmtime(settings["graphExpires"]))
    if settings["forecastDays"]:
        days = disk_forecast()
        if days is not None and days <= settings["forecastDays"]:
            problems["forecast"] = "At the current growth the backup disk is full in about %d days." % days
    return problems


def report_text(now):
    """The status overview that is sent weekly."""
    state, usage = load_state(), shutil.disk_usage(config["root"])
    days = disk_forecast()
    lines = ["Backup disk: %d%% full, %.1f GB free." % (round(100 * usage.used / usage.total), usage.free / 1024 ** 3),
             "Full in about %d days at the current growth." % days if days is not None else
             "No forecast (not growing, or less than three days measured).", "", "Folders:"]
    for folder in config["folders"]:
        try:
            backups = list_backups(config["root"], folder, policy_for(state, folder)["depth"], config["folders"])
        except (OSError, ValueError) as error:
            lines.append("  /%s: cannot be read: %s" % (folder, error))
            continue
        newest = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(backups[0]["modified"])) if backups else "none"
        lines.append("  /%s: %d backups, %.1f GB, newest: %s" % (
            folder, len(backups), sum(b["size"] for b in backups) / 1024 ** 3, newest))
    recent = [h for h in state["history"] if now - h["time"] < 7 * 86400]
    lines += ["", "Retention in the last 7 days: %d backups removed, %d errors." % (
        sum(len(h["removed"]) for h in recent), sum(len(h["errors"]) for h in recent)), ""]
    problems = current_problems(now)
    lines += ["Open problems:"] + ["  " + text for text in problems.values()] if problems else ["No open problems."]
    return "\n".join(lines)


def send_report(now):
    count, errors = notify.deliver(notify_settings(), "Backup Depot %s: status report" % config.get("hostName", ""),
                                   report_text(now))
    for error in errors:
        print("report: %s" % error, file=sys.stderr, flush=True)
    return count, errors


def check_report(now):
    settings = notify_settings()
    if not notify.configured(settings):
        return
    last = backupadmin.read_json(REPORT_STATE_FILE, {}).get("week", "")
    week = notify.report_due(settings, last, time.localtime(now))
    if week and send_report(now)[0]:
        write_json(REPORT_STATE_FILE, {"week": week})


def check_notifications(now):
    settings = notify_settings()
    if not notify.configured(settings):
        return
    sent = backupadmin.read_json(NOTIFY_STATE_FILE, {})
    lines, record = notify.due(current_problems(now), sent, now)
    if lines:
        count, errors = notify.deliver(settings, "Backup Depot %s" % config.get("hostName", ""), "\n".join(lines))
        for error in errors:
            print("notify: %s" % error, file=sys.stderr, flush=True)
        if not count:
            return                  # nothing arrived: try again next round
        print("notify: sent %d message line(s)" % len(lines), flush=True)
    write_json(NOTIFY_STATE_FILE, record)


def notifier():
    while True:
        time.sleep(60)
        try:
            refresh_folders()
            record_usage(time.time())
            check_notifications(time.time())
            check_report(time.time())
        except Exception as error:      # watching must never stop
            print("notify: %r" % error, file=sys.stderr, flush=True)
        time.sleep(NOTIFY_SECONDS - 60)


def follow_folder_change(data):
    """Retention rules and expected backup times move or disappear with their folder."""
    old = str(data.get("folder", ""))
    new = None
    if data.get("action") == "folder-rename":
        head = old.rpartition("/")[0]
        new = (head + "/" if head else "") + str(data.get("newName", ""))

    def move(table):
        for key in [k for k in table if k == old or k.startswith(old + "/")]:
            value = table.pop(key)
            if new:
                table[new + key[len(old):]] = value

    with lock:
        state = load_state()
        move(state["policies"])
        save_state(state)
        settings = backupadmin.read_json(NOTIFY_FILE, None)
        if settings:
            move(settings.get("expect", {}))
            write_json(NOTIFY_FILE, settings)


# ------------------------------------------------------- folders and SFTP users
admin_lock = threading.Lock()


def refresh_folders():
    """The root service can add folders to config.json; pick them up without a restart."""
    if not config.get("live"):
        return
    with open(CONFIG_FILE, encoding="utf-8") as handle:
        config["folders"] = json.load(handle)["folders"]


# Folders and SFTP users for the Users page.
def storage_overview():
    state = backupadmin.read_json(os.path.join(backupadmin.STATE_DIR, "state.json"), {"users": {}})
    sources = state.get("sources", {})
    return {"primary": config.get("sftpUser", ""), "folders": config["folders"],
            "primarySources": sources.get(config.get("sftpUser", ""), []),
            "primaryFolders": state.get("primaryFolders"),
            "primaryKeys": backupadmin.read_keys(config.get("sftpUser", "-")),
            "users": [{"username": n, "folders": u["folders"], "keys": backupadmin.read_keys(n),
                       "sources": sources.get(n, [])}
                      for n, u in sorted(state["users"].items())]}


# Password hash in /etc/shadow format for an SFTP user.
def hash_system_password(password):
    check_password(password)
    if "\n" in password or "\r" in password:
        raise ValueError("Password may not contain line breaks.")
    return subprocess.run(["openssl", "passwd", "-6", "-stdin"], input=password + "\n",
                          capture_output=True, text=True, check=True).stdout.strip()


def admin_request(data):
    """Prepares a request for the root service and waits for the answer."""
    request = {key: data[key] for key in ("action", "username", "folder", "folders", "newName", "keys",
                                        "sources", "exempt") if key in data}
    if data.get("password"):
        request["hash"] = hash_system_password(str(data["password"]))
    request["id"] = secrets.token_hex(16)
    result_file = os.path.join(backupadmin.STATE_DIR, "result.json")
    with admin_lock:
        write_json(backupadmin.REQUEST_FILE, request)
        for _ in range(150):
            time.sleep(0.2)
            result = backupadmin.read_json(result_file, {})
            if result.get("id") == request["id"]:
                if result["error"]:
                    raise ValueError(result["error"])
                refresh_folders()
                if data.get("action") in ("folder-rename", "folder-delete"):
                    follow_folder_change(data)
                return
    raise ValueError("The administration service did not answer; check journalctl -u backupadmin.")


# ------------------------------------------------------------------- access
def verify_password(password, stored):
    try:
        scheme, rounds, salt, digest = stored.split("$")
        if scheme != "pbkdf2":
            return False
        actual = hashlib.pbkdf2_hmac("sha256", password.encode(), base64.b64decode(salt), int(rounds))
        return hmac.compare_digest(actual, base64.b64decode(digest))
    except (ValueError, TypeError):
        return False


# ---------------------------------------------------------------- users
class Forbidden(Exception):
    pass


# PBKDF2 hash for a web interface account.
def hash_password(password):
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, ROUNDS)
    return "pbkdf2$%d$%s$%s" % (ROUNDS, base64.b64encode(salt).decode(), base64.b64encode(digest).decode())


# Enforces the password requirements.
def check_password(password):
    classes = sum(bool(re.search(p, password)) for p in ("[a-z]", "[A-Z]", "[0-9]", "[^A-Za-z0-9]"))
    if not 12 <= len(password) <= 128 or classes < 3:
        raise ValueError("Password needs at least 12 characters and 3 character types.")
    return password


# Writes JSON in one go, readable by the service only.
def write_json(path, data):
    temp = path + ".tmp"
    handle = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(handle, "w", encoding="utf-8") as stream:
        json.dump(data, stream, indent=2)
    os.replace(temp, path)


def load_users():
    """Read users. A new installation password restores the admin account."""
    with lock:
        try:
            with open(USERS_FILE, encoding="utf-8") as handle:
                data = json.load(handle)
        except FileNotFoundError:
            data = {"seed": None, "users": {}}
        if data["seed"] != config["passwordHash"]:
            data["seed"] = config["passwordHash"]
            data["users"]["admin"] = {"role": "admin", "hash": config["passwordHash"]}
            write_json(USERS_FILE, data)
        return data


def session_timeouts():
    try:
        with open(SESSION_FILE, encoding="utf-8") as handle:
            stored = json.load(handle)
    except (OSError, ValueError):
        stored = None
    return webextra.timeouts(stored, SESSION_DEFAULT)


# Signs out all other sessions of a user.
def end_sessions(username, keep=None):
    for token, (name, _) in list(sessions.items()):
        if name == username and token != keep:
            sessions.pop(token, None)


def change_user(actor, request, token=None):
    """Create, change or delete. At least one administrator always remains."""
    action, name = request.get("action"), str(request.get("username", ""))
    role, password = request.get("role"), request.get("password")
    with lock:
        data = load_users()
        users = data["users"]
        if action == "create":
            if not USERNAME.match(name):
                raise ValueError("Username: 2-32 characters, lower case letters, digits, . _ -")
            if name in users:
                raise ValueError("User already exists.")
            if role not in ROLES:
                raise ValueError("Unknown role.")
            users[name] = {"role": role, "hash": hash_password(check_password(str(password or "")))}
        elif action in ("update", "delete"):
            if name not in users:
                raise ValueError("Unknown user.")
            if action == "delete" and name == actor:
                raise ValueError("You cannot delete your own account.")
            if action == "delete":
                del users[name]
            else:
                if role is not None:
                    if role not in ROLES:
                        raise ValueError("Unknown role.")
                    users[name]["role"] = role
                if password:
                    users[name]["hash"] = hash_password(check_password(str(password)))
                if request.get("totp") is False:
                    users[name].pop("totp", None)
        else:
            raise ValueError("Unknown action.")
        if not any(u["role"] == "admin" for u in users.values()):
            raise ValueError("At least one administrator is required.")
        write_json(USERS_FILE, data)
        if action != "create":
            end_sessions(name, keep=token if name == actor else None)


# ----------------------------------------------------------------------- ssh
def ssh_fingerprints(directory="/etc/ssh"):
    """SHA256 fingerprints of the SSH host keys, as ssh-keygen -lf shows them."""
    found = []
    for kind, label in (("ecdsa", "ECDSA"), ("rsa", "RSA"), ("ed25519", "ED25519")):
        try:
            with open(os.path.join(directory, "ssh_host_%s_key.pub" % kind), encoding="ascii") as handle:
                blob = base64.b64decode(handle.read().split()[1])
        except (OSError, ValueError, IndexError):
            continue
        digest = base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
        found.append({"type": label, "fingerprint": "SHA256:" + digest})
    return found


def ssh_status():
    """What the SSH server offers, compared with what VCF asks for."""
    try:
        offer = webextra.probe_ssh()
    except (OSError, ValueError, struct.error) as error:
        return {"error": "SSH does not answer: %s" % error, "checks": [], "exempt": []}
    try:
        with open("/etc/ssh/ssh_host_rsa_key.pub", encoding="ascii") as handle:
            bits = webextra.rsa_bits(base64.b64decode(handle.read().split()[1]))
    except (OSError, ValueError, IndexError, struct.error):
        bits = 0
    version = webextra.openssh_version(offer["banner"])
    state = backupadmin.read_json(os.path.join(backupadmin.STATE_DIR, "state.json"), {})
    return {"checks": webextra.ssh_checks(offer, bits), "banner": offer["banner"][8:80],
            "penalties": bool(version and version >= (9, 8)), "exempt": state.get("exempt", [])}


# ------------------------------------------------------------------- vcf sso
def sso_settings():
    return backupadmin.read_json(SSO_FILE, {})


# Redirect URI that must be registered at the identity broker.
def redirect_uri():
    return "https://%s/sso/callback" % config.get("hostName", "")


# Connects to the identity broker and fetches its configuration.
def sso_connect(settings):
    send = sso.https_transport(settings["issuer"], settings["fingerprint"])
    return send, sso.discover(send, settings["issuer"])


# Removes expired sign-in attempts.
def prune(store, now):
    for key in [k for k, v in store.items() if v["expires"] < now]:
        store.pop(key, None)


# Sites that may show this page in an iframe.
def frame_ancestors():
    return list(dict.fromkeys(config.get("frameAncestors", []) + load_state().get("origins", [])))


# ----------------------------------------------------------- vsphere client
def vsphere_signin(state=None):
    """Settings for automatic sign-in; not available without a registered vCenter."""
    state = state or load_state()
    vcenter, settings = state.get("vcenter", {}), state.get("vcenterSignin", {})
    if not (vcenter.get("fingerprint") and vcenter.get("instanceUuid")):
        return {"available": False, "enabled": False, "viewers": settings.get("viewers", [])}
    return {"available": True, "enabled": settings.get("enabled", True), "viewers": settings.get("viewers", []),
            "host": vcenter["host"], "fingerprint": vcenter["fingerprint"], "instanceUuid": vcenter["instanceUuid"]}


def vsphere_role(name, admin, viewers):
    if admin:
        return "admin"
    return "viewer" if name.casefold() in {v.casefold() for v in viewers} else None


def end_vsphere_sessions(keep=""):
    for token in [t for t in vc_roles if t != keep]:
        vc_roles.pop(token, None)
        sessions.pop(token, None)


# ---------------------------------------------------------------------- http
class Handler(BaseHTTPRequestHandler):
    server_version = "backupweb"
    sys_version = ""
    timeout = 30
    event = None                   # [user, action, detail] of a change, for the audit log

    # Sends a response with the security headers.
    def reply(self, status, body, content_type="application/json"):
        if self.event:
            user, action, detail = self.event
            self.event = None
            result = "ok" if status < 400 else str(body.get("error", status))
            audit.record(user, self.client_address[0], action, detail, result)
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(status)
        ancestors = " ".join(["'self'"] + frame_ancestors())
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors " + ancestors)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Strict-Transport-Security", "max-age=31536000")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def authorised(self):
        """Returns (user, role) or None. The role is read again on every request."""
        # Own header instead of a cookie: also works in an iframe and behind a
        # proxy, and cannot be sent along by another site.
        token = self.headers.get("X-Backup-Token", "")
        name, expiry = sessions.get(token, (None, 0))
        now = time.time()
        if expiry <= now:
            return None
        # vSphere sessions are short and renew themselves; vCenter decides about idle users there.
        if token not in vc_roles:
            if now - last_seen.get(token, now) > session_timeouts()["idle"] * 60:
                sessions.pop(token, None)
                sso_roles.pop(token, None)
                last_seen.pop(token, None)
                return None
            last_seen[token] = now
        if token in sso_roles:
            return (name, sso_roles[token]) if sso_settings().get("enabled") else None
        if token in vc_roles:
            return (name, vc_roles[token]) if vsphere_signin()["enabled"] else None
        user = load_users()["users"].get(name)
        return (name, user["role"]) if user else None

    # Redirect, optionally with the state cookie.
    def redirect(self, location, cookie=None):
        self.send_response(302)
        self.send_header("Location", location)
        if cookie is not None:
            self.send_header("Set-Cookie", "sso_state=%s; Path=/; Max-Age=600; Secure; HttpOnly; SameSite=Lax" % cookie)
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()

    # Reads the state cookie of an SSO sign-in in progress.
    def state_cookie(self):
        for item in self.headers.get("Cookie", "").split(";"):
            name, _, value = item.strip().partition("=")
            if name == "sso_state":
                return value
        return ""

    # SSO step 1: send the browser to the identity broker.
    def sso_login(self):
        settings = sso_settings()
        if not settings.get("enabled"):
            return self.redirect("/#ssoerror=disabled")
        # The cookie must belong to the same address as the redirect URI.
        asked = self.headers.get("Host", "").split(":")[0].lower()
        if asked != config.get("hostName", "").lower():
            return self.redirect("https://%s/sso/login" % config["hostName"])
        try:
            send, document = sso_connect(settings)
            url, pending = sso.begin(document, settings["clientId"], redirect_uri())
        except (sso.SsoError, OSError, http.client.HTTPException) as error:
            print("sso: %s" % error, file=sys.stderr, flush=True)
            return self.redirect("/#ssoerror=unreachable")
        with lock:
            prune(sso_pending, time.time())
            if len(sso_pending) >= 200:
                return self.redirect("/#ssoerror=busy")
            sso_pending[pending["state"]] = dict(pending, expires=time.time() + 600)
        return self.redirect(url, cookie=pending["state"])

    # SSO step 2: exchange the code and determine the role.
    def sso_callback(self, query):
        state = query.get("state", "")
        with lock:
            prune(sso_pending, time.time())
            # Only the browser that started the sign-in may complete it.
            pending = sso_pending.pop(state, None) if state and hmac.compare_digest(state.encode(), self.state_cookie().encode()) else None
        settings = sso_settings()
        if not pending or not settings.get("enabled") or not query.get("code"):
            print("sso: sign-in aborted: %s" % query.get("error", "unknown or expired state")[:200], flush=True)
            return self.redirect("/#ssoerror=failed")
        try:
            send, document = sso_connect(settings)
            claims = sso.finish(send, document, settings, redirect_uri(), query["code"], pending)
        except (sso.SsoError, OSError, http.client.HTTPException) as error:
            print("sso: %s" % error, file=sys.stderr, flush=True)
            sso_last.update(time=int(time.time()), result=str(error), claims=[], users=[], groups=[])
            return self.redirect("/#ssoerror=failed")
        name, role = sso.identity(claims), sso.role_for(claims, settings)
        sso_last.update(time=int(time.time()), result=role or "denied", claims=sorted(claims),
                        users=sso.values(claims, sso.USER_CLAIMS), groups=sso.values(claims, sso.GROUP_CLAIMS)[:100])
        print("sso: %s -> %s" % (name, role or "refused"), flush=True)
        audit.record("sso:" + name, self.client_address[0], "sign-in", "VCF SSO",
                     "ok" if role else "refused")
        if not role:
            return self.redirect("/#ssoerror=denied")
        ticket = secrets.token_urlsafe(32)
        with lock:
            prune(sso_tickets, time.time())
            sso_tickets[ticket] = {"name": "sso:" + name, "role": role, "state": state, "expires": time.time() + 60}
        return self.redirect("/#sso=" + ticket)

    # SSO step 3: trade the one-time code for a session.
    def sso_session(self, data):
        with lock:
            prune(sso_tickets, time.time())
            entry = sso_tickets.pop(str(data.get("ticket", "")), None)
        if not entry or not hmac.compare_digest(entry["state"].encode(), self.state_cookie().encode()):
            return self.reply(401, {"error": "The sign-in expired. Try again."})
        token = secrets.token_urlsafe(32)
        sso_roles[token] = entry["role"]
        sessions[token] = (entry["name"], time.time() + min(SSO_SECONDS, session_timeouts()["max"] * 60))
        last_seen[token] = time.time()
        return self.reply(200, {"token": token})

    # Save the SSO settings or fetch the certificate.
    def sso_config(self, action, data):
        if action == "certificate":
            return self.reply(200, {"fingerprint": sso.server_fingerprint(str(data.get("issuer", "")).strip())})
        current = sso_settings()
        settings = sso.check_settings(data, current)
        if settings["enabled"]:
            sso_connect(settings)                 # first check that the broker answers
        write_json(SSO_FILE, settings)
        # New rules apply immediately: other SSO sessions must sign in again.
        keep = self.headers.get("X-Backup-Token", "")
        for token in [t for t in sso_roles if t != keep or not settings["enabled"]]:
            sso_roles.pop(token, None)
            sessions.pop(token, None)
        return self.reply(200, {})

    def vsphere_session(self, data):
        """Sign in with the vSphere Client session; vCenter decides who it is."""
        settings = vsphere_signin()
        if not settings["enabled"]:
            return self.reply(401, {"error": "Automatic sign-in is switched off."})
        now = time.time()
        count, since = failures.get("vsphere", (0, now))
        if now - since > 60:
            count, since = 0, now
        if count >= 20:
            return self.reply(429, {"error": "Too many attempts. Wait a minute."})
        try:
            name, admin = vcplugin.session_user(
                vcplugin.https_transport(settings["host"], settings["fingerprint"]),
                vcplugin.rest_transport(settings["host"], settings["fingerprint"]),
                str(data.get("session", "")), settings["instanceUuid"])
        except (vcplugin.VCenterError, OSError, http.client.HTTPException) as error:
            failures["vsphere"] = (count + 1, since)
            print("vsphere-signin: %s" % error, file=sys.stderr, flush=True)
            return self.reply(401, {"error": str(error)[:300]})
        role = vsphere_role(name, admin, settings["viewers"])
        print("vsphere-signin: %s -> %s" % (name, role or "refused"), flush=True)
        audit.record("vc:" + name, self.client_address[0], "sign-in", "vSphere Client",
                     "ok" if role else "refused")
        if not role:
            return self.reply(403, {"error": "%s is not a vCenter administrator and has no access to this appliance." % name})
        for old, (_, expiry) in list(sessions.items()):
            if expiry < now:
                sessions.pop(old, None)
                vc_roles.pop(old, None)
        token = secrets.token_urlsafe(32)
        vc_roles[token] = role
        sessions[token] = ("vc:" + name, now + VSPHERE_SECONDS)
        return self.reply(200, {"token": token})

    def vsphere_config(self, data):
        viewers = data.get("viewers")
        if not isinstance(viewers, list) or len(viewers) > 50 or not all(
                isinstance(v, str) and 0 < len(v) <= 200 for v in viewers):
            raise ValueError("Enter up to 50 users, one per line.")
        with lock:
            state = load_state()
            state["vcenterSignin"] = {"enabled": data.get("enabled") is True, "viewers": viewers}
            save_state(state)
        # New rules apply immediately: other sessions through vCenter sign in again.
        end_vsphere_sessions(keep=self.headers.get("X-Backup-Token", "") if data.get("enabled") is True else "")
        return self.reply(200, {})

    # Refuses everyone but administrators.
    def require_admin(self, account):
        if account[1] != "admin":
            raise Forbidden("Administrator role required.")

    # Checks that a folder from a request exists.
    def folder(self, name):
        if name not in config["folders"]:
            raise ValueError("Unknown folder.")
        return name

    # All GET requests: static files, SSO and the read API.
    def do_GET(self):
        url = urlsplit(self.path)
        try:
            if url.path in STATIC:
                name, content_type = STATIC[url.path]
                with open(os.path.join(WEB_DIR, name), "rb") as handle:
                    return self.reply(200, handle.read(), content_type)
            query = {k: v[0] for k, v in parse_qs(url.query).items()}
            if url.path == "/sso/login":
                return self.sso_login()
            if url.path == "/sso/callback":
                return self.sso_callback(query)
            if url.path == "/api/v1/sso":
                return self.reply(200, {"enabled": bool(sso_settings().get("enabled"))})
            if url.path == "/api/v1/vsphere":
                return self.reply(200, {"enabled": vsphere_signin()["enabled"]})
            if url.path == "/api/v1/health":
                return self.reply(200, {"status": "ok"})     # version only after login
            if not url.path.startswith("/api/v1/"):
                return self.reply(404, {"error": "Not found."})
            account = self.authorised()
            if not account:
                return self.reply(401, {"error": "Not logged in."})
            if url.path == "/api/v1/ping":
                return self.reply(200, {})      # keeps an active session alive
            refresh_folders()
            if url.path == "/api/v1/storage":
                self.require_admin(account)
                return self.reply(200, storage_overview())
            if url.path == "/api/v1/sso/config":
                self.require_admin(account)
                settings = sso_settings()
                secret = settings.pop("clientSecret", "")
                return self.reply(200, {"settings": settings, "hasSecret": bool(secret),
                                        "redirectUri": redirect_uri(), "last": sso_last})
            if url.path == "/api/v1/summary":
                result = self.summary()
                source, _, plain = account[0].rpartition(":")
                result["me"] = {"username": plain, "role": account[1], "sso": source == "sso", "vsphere": source == "vc",
                                "totp": not source and "totp" in load_users()["users"].get(plain, {})}
                result["session"] = session_timeouts()
                return self.reply(200, result)
            if url.path == "/api/v1/release":
                return self.reply(200, webextra.release_info(VERSION, time.time(), query.get("force") == "1"))
            if url.path == "/api/v1/update":
                self.require_admin(account)
                return self.reply(200, selfupdate.status())
            if url.path == "/api/v1/ssh-check":
                return self.reply(200, ssh_status())
            if url.path == "/api/v1/audit":
                self.require_admin(account)
                return self.reply(200, {"entries": audit.read()})
            if url.path == "/api/v1/notifications":
                self.require_admin(account)
                settings = notify_settings()
                password, secret = settings.pop("smtpPassword"), settings.pop("graphSecret")
                return self.reply(200, {"settings": settings, "hasPassword": bool(password), "hasSecret": bool(secret),
                                        "folders": config["folders"]})
            if url.path == "/api/v1/users":
                self.require_admin(account)
                users = load_users()["users"]
                return self.reply(200, {"users": [{"username": n, "role": users[n]["role"],
                                                    "totp": "totp" in users[n]} for n in sorted(users)]})
            if url.path == "/api/v1/integration":
                self.require_admin(account)
                state = load_state()
                return self.reply(200, {"origins": state.get("origins", []),
                                        "installed": config.get("frameAncestors", []),
                                        "operations": state.get("operations", {}),
                                        "signin": {k: v for k, v in vsphere_signin(state).items()
                                                   if k in ("available", "enabled", "viewers")},
                                        "vcenter": state.get("vcenter", {})})
            if url.path == "/api/v1/backups":
                folder = self.folder(query.get("folder", ""))
                policy = policy_for(load_state(), folder)
                backups = list_backups(config["root"], folder, policy["depth"], config["folders"])
                doomed = {b["path"] for b in expired(backups, policy, time.time())} if policy["enabled"] else set()
                for item in backups:
                    item["expired"] = item["path"] in doomed
                return self.reply(200, {"folder": folder, "policy": policy, "backups": backups})
            return self.reply(404, {"error": "Not found."})
        except Forbidden as error:
            return self.reply(403, {"error": str(error)})
        except ValueError as error:
            return self.reply(400, {"error": str(error)})
        except OSError as error:
            print("error: %s" % error, file=sys.stderr, flush=True)
            return self.reply(500, {"error": "Reading the storage failed."})

    # All POST requests: login and changes.
    def do_POST(self):
        path = urlsplit(self.path).path
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 <= length <= 16000:
                raise ValueError("Request too large.")
            data = json.loads(self.rfile.read(length) or b"{}")
            if not isinstance(data, dict):
                raise ValueError("Invalid request.")
            if path == "/api/v1/login":
                return self.login(data)
            if path == "/api/v1/sso/session":
                return self.sso_session(data)
            if path == "/api/v1/vsphere/session":
                return self.vsphere_session(data)
            account = self.authorised()
            if not account:
                return self.reply(401, {"error": "Not logged in."})
            if path == "/api/v1/logout":
                sessions.pop(self.headers.get("X-Backup-Token", ""), None)
                sso_roles.pop(self.headers.get("X-Backup-Token", ""), None)
                vc_roles.pop(self.headers.get("X-Backup-Token", ""), None)
                return self.reply(200, {})
            # Read-only calls are not logged.
            if path not in ("/api/v1/retention/preview", "/api/v1/sso/certificate") and not path.endswith("/certificate"):
                self.event = [account[0], path[len("/api/v1/"):], audit.summarise(data)]
            if path == "/api/v1/update":
                self.require_admin(account)
                selfupdate.request()
                return self.reply(200, {})
            if path == "/api/v1/session-timeout":
                self.require_admin(account)
                write_json(SESSION_FILE, webextra.check_timeouts(data))
                return self.reply(200, {})
            if path == "/api/v1/notifications":
                self.require_admin(account)
                refresh_folders()
                with lock:
                    write_json(NOTIFY_FILE, notify.check_settings(data, notify_settings()))
                return self.reply(200, {})
            if path == "/api/v1/graph-setup":
                self.require_admin(account)
                return self.graph_setup(account[0], data)
            if path == "/api/v1/notifications/test":
                self.require_admin(account)
                settings = notify_settings()
                if not notify.configured(settings):
                    raise ValueError("Save a mail server or a webhook first.")
                _, errors = notify.deliver(settings, "Backup Depot %s: test" % config.get("hostName", ""),
                                           "This is a test message.")
                if errors:
                    raise ValueError("; ".join(errors))
                return self.reply(200, {})
            if path == "/api/v1/notifications/report":
                self.require_admin(account)
                if not notify.configured(notify_settings()):
                    raise ValueError("Save a mail server or a webhook first.")
                refresh_folders()
                _, errors = send_report(time.time())
                if errors:
                    raise ValueError("; ".join(errors))
                return self.reply(200, {})
            if path == "/api/v1/totp":
                if ":" in account[0]:
                    raise ValueError("Set this up where your account is managed.")
                return self.two_step(account[0], data)
            if path in ("/api/v1/sso/config", "/api/v1/sso/certificate"):
                self.require_admin(account)
                return self.sso_config(path.rsplit("/", 1)[1], data)
            if path == "/api/v1/password":
                if ":" in account[0]:
                    raise ValueError("Change your password where your account is managed.")
                return self.change_password(account[0], data)
            if path == "/api/v1/users":
                self.require_admin(account)
                change_user(account[0], data, self.headers.get("X-Backup-Token", ""))
                return self.reply(200, {})
            refresh_folders()
            if path == "/api/v1/storage":
                self.require_admin(account)
                admin_request(data)
                return self.reply(200, {})
            if path == "/api/v1/integration":
                self.require_admin(account)
                origins = data.get("origins")
                if not isinstance(origins, list) or len(origins) > 10 or not all(
                        isinstance(o, str) and ORIGIN.match(o) for o in origins):
                    raise ValueError("Use up to 10 addresses such as https://operations.example.com")
                with lock:
                    state = load_state()
                    state["origins"] = origins
                    save_state(state)
                return self.reply(200, {"origins": origins})
            if path.startswith("/api/v1/operations/"):
                self.require_admin(account)
                return self.operations(path.rsplit("/", 1)[1], data)
            if path == "/api/v1/vsphere/config":
                self.require_admin(account)
                return self.vsphere_config(data)
            if path.startswith("/api/v1/vcenter/"):
                self.require_admin(account)
                return self.vcenter(path.rsplit("/", 1)[1], data)
            if path in ("/api/v1/retention", "/api/v1/retention/run"):
                self.require_admin(account)
            folder = self.folder(data.get("folder"))
            if path == "/api/v1/retention/preview":
                policy = check_policy(data.get("policy") or {})
                backups = list_backups(config["root"], folder, policy["depth"], config["folders"])
                return self.reply(200, {"total": len(backups), "expired": expired(backups, policy, time.time())})
            if path == "/api/v1/retention":
                policy = check_policy(data.get("policy") or {})
                with lock:
                    state = load_state()
                    state["policies"][folder] = policy
                    save_state(state)
                return self.reply(200, {"policy": policy})
            if path == "/api/v1/retention/run":
                return self.reply(200, run_retention(folder, "manual"))
            return self.reply(404, {"error": "Not found."})
        except Forbidden as error:
            return self.reply(403, {"error": str(error)})
        except (ValueError, AttributeError, TypeError) as error:
            return self.reply(400, {"error": str(error)})
        except OSError as error:
            print("error: %s" % error, file=sys.stderr, flush=True)
            return self.reply(500, {"error": "The storage operation failed."})

    # Login with a local account, with a limit on failed attempts.
    def login(self, data):
        client, now = self.client_address[0], time.time()
        count, since = failures.get(client, (0, now))
        if now - since > 60:
            count, since = 0, now
        if count >= 5:
            return self.reply(429, {"error": "Too many attempts. Wait a minute."})
        name = str(data.get("username", ""))
        # Somebody may type a password in the name field: log only things that can be a name.
        self.event = [name if USERNAME.match(name) else "(invalid name)", "sign-in", "local account"]
        users = load_users()["users"]
        user = users.get(name)
        # Also compute for an unknown name, so the response time reveals nothing.
        valid = verify_password(str(data.get("password", ""))[:128], user["hash"] if user else config["passwordHash"])
        if not user or not valid:
            failures[client] = (count + 1, since)
            return self.reply(401, {"error": "Wrong user name or password."})
        if "totp" in user:
            code = str(data.get("code", ""))[:20]
            if not code:
                self.event = None
                return self.reply(401, {"error": "Enter the code from your authenticator app.", "totp": True})
            wrong, first = failures.get("code:" + name, (0, now))
            if now - first > CODE_SECONDS:
                wrong, first = 0, now
            if wrong >= CODE_FAILURES:
                return self.reply(429, {"error": "Too many wrong codes. Wait 15 minutes.", "totp": True})
            with lock:
                stored = load_users()
                entry = stored["users"][name].get("totp")
                accepted = entry is not None and webextra.second_factor(entry, code, now)
                if accepted:
                    write_json(USERS_FILE, stored)      # a code works once
            if not accepted:
                failures[client] = (count + 1, since)
                failures["code:" + name] = (wrong + 1, first)
                return self.reply(401, {"error": "Wrong code.", "totp": True})
            failures.pop("code:" + name, None)
        failures.pop(client, None)
        for token, (_, expiry) in list(sessions.items()):
            if expiry < now:
                sessions.pop(token, None)
                last_seen.pop(token, None)
        token = secrets.token_urlsafe(32)
        sessions[token] = (name, now + session_timeouts()["max"] * 60)
        last_seen[token] = now
        return self.reply(200, {"token": token})

    def graph_setup(self, user, data):
        """Create the app registration for e-mail with a temporary sign-in at Microsoft."""
        if data.get("action") == "start":
            tenant = str(data.get("tenant", "")).strip()
            sender = str(data.get("sender", "")).strip()
            recipients = data.get("recipients")
            # Check the mail fields before anything is created at Microsoft.
            current = notify_settings()
            mail = {"mailMethod": "graph", "graphTenant": tenant or "00000000-0000-0000-0000-000000000000",
                    "sender": sender, "recipients": recipients,
                    "graphClientId": "00000000-0000-0000-0000-000000000000", "graphSecret": "x"}
            notify.check_settings(dict(current, **mail), current)
            grant = data.get("grant") is True
            pending = graphsetup.start(tenant, grant)
            pending.update(user=user, grant=grant, mail=dict(mail, graphTenant=tenant))
            with lock:
                prune(graph_pending, time.time())
                for old in [k for k, v in graph_pending.items() if v["user"] == user]:
                    del graph_pending[old]
                key = secrets.token_urlsafe(16)
                graph_pending[key] = pending
            return self.reply(200, {"id": key, "code": pending["code"], "url": pending["url"],
                                    "interval": pending["interval"]})
        if data.get("action") != "poll":
            raise ValueError("Unknown action.")
        key = str(data.get("id", ""))
        pending = graph_pending.get(key)
        if not pending or pending["user"] != user or pending["expires"] <= time.time():
            raise ValueError("The code expired. Start again.")
        try:
            signed_in = graphsetup.poll(pending["mail"]["graphTenant"], pending["device"])
        except ValueError:
            graph_pending.pop(key, None)
            raise
        if signed_in is None:
            self.event = None                   # waiting is not worth a log line
            return self.reply(200, {"waiting": True})
        with lock:
            if graph_pending.pop(key, None) is None:
                raise ValueError("This setup is already being finished.")
        token, pending["mail"]["graphTenant"] = signed_in
        made = graphsetup.create(token, config.get("hostName", ""), pending["grant"])
        with lock:
            current = notify_settings()
            settings = notify.check_settings(
                dict(current, **dict(pending["mail"], graphClientId=made["clientId"], graphSecret=made["secret"])), current)
            settings.update(graphObjectId=made["objectId"], graphExpires=made["expires"])
            write_json(NOTIFY_FILE, settings)
        print("Microsoft 365 application %s created" % made["clientId"], flush=True)
        return self.reply(200, {"name": made["name"], "granted": pending["grant"], "expires": made["expires"]})

    def two_step(self, name, data):
        """Switch two-step verification on or off for your own local account."""
        action = data.get("action")
        with lock:
            stored = load_users()
            user = stored["users"][name]
            if action in ("start", "disable") and not verify_password(str(data.get("current", ""))[:128], user["hash"]):
                raise ValueError("Current password is not correct.")
            if action == "start":
                secret = webextra.new_secret()
                user["totpPending"] = secret
                write_json(USERS_FILE, stored)
                return self.reply(200, {"secret": secret,
                                        "uri": webextra.otpauth(secret, name, config.get("hostName", ""))})
            if action == "enable":
                secret = user.get("totpPending")
                counter = webextra.check_code(secret, data.get("code", ""), time.time(), 0) if secret else None
                if counter is None:
                    raise ValueError("Wrong code. Check the key and the clock of your phone and of the appliance.")
                codes = webextra.new_recovery_codes()
                user["totp"] = {"secret": secret, "used": counter, "recovery": [webextra.code_hash(c) for c in codes]}
                del user["totpPending"]
                write_json(USERS_FILE, stored)
            elif action == "disable":
                user.pop("totp", None)
                user.pop("totpPending", None)
                write_json(USERS_FILE, stored)
            else:
                raise ValueError("Unknown action.")
        end_sessions(name, keep=self.headers.get("X-Backup-Token", ""))
        return self.reply(200, {"recovery": codes} if action == "enable" else {})

    def operations(self, action, data):
        """Put a dashboard into VCF Operations. The password is not stored."""
        host = str(data.get("host", "")).strip().lower()
        if not opsinstall.HOST.match(host):
            raise ValueError("Enter the VCF Operations name without https://")
        try:
            if action == "certificate":
                return self.reply(200, {"fingerprint": opsinstall.server_fingerprint(host)})
            if action != "install":
                return self.reply(404, {"error": "Not found."})
            appliance = str(data.get("applianceUrl", ""))
            if not ORIGIN.match(appliance) or not appliance.startswith("https://"):
                raise ValueError("The appliance address must start with https://")
            username = str(data.get("username", ""))
            source = str(data.get("authSource", "")).strip()
            send = opsinstall.https_transport(host, str(data.get("fingerprint", "")))
            opsinstall.install(send, username, str(data.get("password", "")), source, appliance + "/?embed=1",
                               sso=bool(sso_settings().get("enabled")))
        except opsinstall.OpsError as error:
            opsinstall.log("%s of %s failed: %s" % (action, host, error))
            raise
        except (OSError, http.client.HTTPException) as error:
            opsinstall.log("cannot reach %s: %r" % (host, error))
            raise ValueError("Cannot reach VCF Operations: %s" % error)
        except (KeyError, zipfile.BadZipFile) as error:
            opsinstall.log("unexpected answer from %s: %r" % (host, error))
            raise ValueError("Unexpected answer from VCF Operations: %r" % error)
        with lock:
            state = load_state()
            origin = "https://" + host
            if origin not in state.get("origins", []):
                state["origins"] = state.get("origins", []) + [origin]
            state["operations"] = {"host": host, "username": username, "authSource": source,
                                   "installed": int(time.time())}
            save_state(state)
        print("dashboard in VCF Operations %s installed" % host, flush=True)
        return self.reply(200, {"installed": True})

    def vcenter(self, action, data):
        """Register or remove the plug-in in the vSphere Client. The password is not stored."""
        host = str(data.get("host", "")).strip().lower()
        if not opsinstall.HOST.match(host):
            raise ValueError("Enter the vCenter name without https://")
        try:
            if action == "certificate":
                return self.reply(200, {"fingerprint": opsinstall.server_fingerprint(host)})
            if action not in ("install", "remove"):
                return self.reply(404, {"error": "Not found."})
            username = str(data.get("username", ""))
            fingerprint, uuid = str(data.get("fingerprint", "")), ""
            send = vcplugin.https_transport(host, fingerprint)
            if action == "install":
                appliance = str(data.get("applianceUrl", ""))
                if not ORIGIN.match(appliance):
                    raise ValueError("The appliance address must start with https://")
                vcplugin.run(send, username, str(data.get("password", "")),
                             appliance + "/plugin.json", vcplugin.own_fingerprint())
                uuid = vcplugin.instance_uuid(send)
            else:
                vcplugin.run(send, username, str(data.get("password", "")))
        except ValueError:
            raise
        except (OSError, http.client.HTTPException) as error:
            raise ValueError("Cannot reach vCenter: %s" % error)
        with lock:
            state = load_state()
            origin = "https://" + host
            if action == "install":
                if origin not in state.get("origins", []):
                    state["origins"] = state.get("origins", []) + [origin]
                state["vcenter"] = {"host": host, "username": username, "installed": int(time.time()),
                                    "fingerprint": fingerprint, "instanceUuid": uuid}
            else:
                state["vcenter"] = {"host": host, "username": username}
            save_state(state)
        end_vsphere_sessions(keep=self.headers.get("X-Backup-Token", ""))
        print("vCenter-plug-in %s: %s" % (action, host), flush=True)
        return self.reply(200, {"action": action})

    # Change your own password.
    def change_password(self, name, data):
        with lock:
            users = load_users()
            user = users["users"][name]
            if not verify_password(str(data.get("current", ""))[:128], user["hash"]):
                raise ValueError("Current password is not correct.")
            user["hash"] = hash_password(check_password(str(data.get("new", ""))))
            write_json(USERS_FILE, users)
        end_sessions(name, keep=self.headers.get("X-Backup-Token", ""))
        return self.reply(200, {})

    # Overview of disk and folders for the web page.
    def summary(self):
        state = load_state()
        usage = shutil.disk_usage(config["root"])
        folders = []
        expect = notify_settings()["expect"]
        for name in config["folders"]:
            policy = policy_for(state, name)
            entry = {"name": name, "policy": policy, "count": 0, "size": 0, "latest": None, "error": None,
                     "expectHours": expect.get(name, 0), "overdue": False, "issue": ""}
            try:
                backups = list_backups(config["root"], name, policy["depth"], config["folders"])
                entry["count"] = len(backups)
                entry["size"] = sum(b["size"] for b in backups)
                entry["latest"] = backups[0]["modified"] if backups else None
                entry["overdue"] = notify.overdue(entry["latest"], entry["expectHours"], time.time())
                entry["issue"] = "; ".join(webextra.newest_issues(backups, time.time())[:3])
                if not os.path.isdir(folder_path(config["root"], name)):
                    entry["error"] = "Folder is missing."
            except (OSError, ValueError) as error:
                entry["error"] = str(error)
            folders.append(entry)
        # Suggestion for the setup page: registered vCenter, otherwise the address from the installation.
        embed = config.get("frameAncestors") or [""]
        vcenter = state.get("vcenter", {}).get("host") or embed[0].replace("https://", "")
        return {"hostName": config.get("hostName", ""), "version": VERSION, "about": ABOUT, "runHour": RUN_HOUR,
                "sftpUser": config.get("sftpUser", ""), "vcenterHost": vcenter,
                "sshFingerprints": ssh_fingerprints(), "daysUntilFull": disk_forecast(),
                "certificateDays": webextra.certificate_days(TLS_CERT, time.time()),
                "disk": {"total": usage.total, "used": usage.used, "free": usage.free},
                "folders": folders, "history": state["history"][:20]}


# ------------------------------------------------------------------ self-test
def selftest():
    """Checks the removal rules in a temporary folder; does not touch /backup."""
    global STATE_FILE
    original, saved_config, audit_path = STATE_FILE, dict(config), audit.PATH
    with tempfile.TemporaryDirectory() as temp:
        audit.PATH = os.path.join(temp, "audit.log")
        root = os.path.join(temp, "backup")
        old, now = time.time() - 100 * 86400, time.time()

        def make(relative, when):
            path = os.path.join(root, relative)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w") as handle:
                handle.write("x")
            os.utime(path, (when, when))

        for number in range(4):
            make("vc/host1/b%d/data" % number, old + number)
        make("vc/host2/only/data", old)
        make("vc/host1/fresh/data", now)
        make("vc/loose.txt", old)
        make("vc/keepme/sub/data", old)
        for stamp in ("M_9.1_1", "S_9.1_2"):
            make("vcsa/vCenter/sn_vc01/%s/database_full_backup.tar.gz" % stamp, old)
            make("vcsa/vCenter/sn_vc01/%s/vpxd.gz" % stamp, old)
        for depth in (1, 2, 3, 4):
            found = list_backups(root, "vcsa", depth, ["vcsa"])
            assert sorted(b["path"] for b in found) == ["vCenter/sn_vc01/M_9.1_1", "vCenter/sn_vc01/S_9.1_2"], (depth, found)
            assert {b["group"] for b in found} == {"vCenter/sn_vc01"} and found[0]["files"] == 2
        outside = os.path.join(temp, "outside")
        os.makedirs(outside)
        with open(os.path.join(outside, "precious"), "w") as handle:
            handle.write("x")
        os.symlink(outside, os.path.join(root, "vc", "host1", "link"))

        STATE_FILE = os.path.join(temp, "state.json")
        config.update(root=root, folders=["vc", "vc/keepme/sub"])
        try:
            save_state({"policies": {"vc": {"enabled": True, "maxAgeDays": 30, "keep": 2, "depth": 2}},
                        "history": []})
            removed = sorted(run_retention("vc", "test")["removed"])
            assert removed == ["host1/b0", "host1/b1", "host1/b2"], removed
            assert os.path.exists(os.path.join(outside, "precious"))
            assert os.path.exists(os.path.join(root, "vc/host2/only/data"))
            assert os.path.exists(os.path.join(root, "vc/keepme/sub/data"))
            assert os.path.exists(os.path.join(root, "vc/loose.txt"))
            os.symlink(outside, os.path.join(root, "evil"))
            try:
                folder_path(root, "evil")
                raise AssertionError("symlinked folder not refused")
            except ValueError:
                pass
            for bad in ({}, dict(DEFAULT_POLICY, keep=0), dict(DEFAULT_POLICY, depth=True)):
                try:
                    check_policy(bad)
                    raise AssertionError("invalid policy accepted")
                except ValueError:
                    pass
        finally:
            STATE_FILE, audit.PATH = original, audit_path
            config.clear()
            config.update(saved_config)
    print("self-test passed")


def selftest_web():
    """Tests login, roles and user management over HTTP on localhost."""
    global STATE_FILE, USERS_FILE, NOTIFY_FILE, USAGE_FILE, SESSION_FILE
    saved_files, saved_config = (STATE_FILE, USERS_FILE, NOTIFY_FILE, audit.PATH, USAGE_FILE), dict(config)
    saved_session = SESSION_FILE
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with tempfile.TemporaryDirectory() as temp:
        STATE_FILE = os.path.join(temp, "state.json")
        USERS_FILE = os.path.join(temp, "users.json")
        NOTIFY_FILE = os.path.join(temp, "notify.json")
        audit.PATH = os.path.join(temp, "audit.log")
        USAGE_FILE = os.path.join(temp, "usage.json")
        SESSION_FILE = os.path.join(temp, "session.json")
        os.makedirs(os.path.join(temp, "data", "vc"))
        config.update(root=os.path.join(temp, "data"), folders=["vc"], passwordHash=hash_password("Admin-Passw0rd!"))
        quiet = type("Quiet", (Handler,), {"log_message": lambda *args: None})
        server = ThreadingHTTPServer(("127.0.0.1", 0), quiet)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        base = "http://127.0.0.1:%d/api/v1/" % server.server_address[1]

        def call(path, body=None, token=""):
            data = None if body is None else json.dumps(body).encode()
            request = urllib.request.Request(base + path, data=data, headers={"X-Backup-Token": token})
            try:
                with opener.open(request, timeout=20) as response:
                    return response.status, json.load(response)
            except urllib.error.HTTPError as error:
                return error.code, json.load(error)

        def login(name, password):
            return call("login", {"username": name, "password": password})[1].get("token", "")

        try:
            admin = login("admin", "Admin-Passw0rd!")
            assert admin and call("summary", token=admin)[1]["me"]["role"] == "admin"
            about = call("summary", token=admin)[1]["about"]
            assert about["languages"] and all(len(row) == 3 for row in about["software"])
            saved_update = selfupdate.REQUEST_FILE, selfupdate.STATUS_FILE
            selfupdate.REQUEST_FILE, selfupdate.STATUS_FILE = os.path.join(temp, "update-request"), os.path.join(temp, "update.json")
            assert call("update", token=admin) == (200, {})
            assert call("update", {}, admin)[0] == 200 and os.path.exists(selfupdate.REQUEST_FILE)
            assert call("update", {})[0] == 401
            selfupdate.REQUEST_FILE, selfupdate.STATUS_FILE = saved_update
            assert call("session-timeout", {"idle": 1, "max": 60}, admin)[0] == 400
            assert call("session-timeout", {"idle": 5, "max": 60}, admin)[0] == 200
            idle = login("admin", "Admin-Passw0rd!")
            assert call("ping", token=idle)[0] == 200
            last_seen[idle] -= 301
            assert call("ping", token=idle)[0] == 401
            new = {"action": "create", "username": "kijker", "role": "viewer", "password": "Viewer-Passw0rd!"}
            assert call("users", new, admin)[0] == 200
            viewer = login("kijker", "Viewer-Passw0rd!")
            assert call("summary", token=viewer)[0] == 200
            assert call("users", token=viewer)[0] == 403
            assert call("users", new, viewer)[0] == 403
            assert call("retention", {"folder": "vc", "policy": DEFAULT_POLICY}, viewer)[0] == 403
            assert call("retention", {"folder": "vc", "policy": DEFAULT_POLICY}, admin)[0] == 200
            assert call("users", {"action": "delete", "username": "admin"}, admin)[0] == 400
            assert call("password", {"current": "fout", "new": "Other-Passw0rd!"}, viewer)[0] == 400
            assert call("password", {"current": "Viewer-Passw0rd!", "new": "Other-Passw0rd!"}, viewer)[0] == 200
            assert login("kijker", "Other-Passw0rd!")
            assert call("integration", {"origins": ["https://x.example; script-src *"]}, admin)[0] == 400
            assert call("integration", {"origins": ["https://ops.example.com"]}, admin)[0] == 200
            assert "https://ops.example.com" in frame_ancestors()
            assert call("operations/certificate", {"host": "bad host/"}, admin)[0] == 400
            assert call("vcenter/certificate", {"host": "bad host/"}, admin)[0] == 400
            assert call("vcenter/install", {"host": "vc"}, viewer)[0] == 403
            assert call("storage", token=viewer)[0] == 403
            assert call("storage", {"action": "folder-add", "folder": "x"}, viewer)[0] == 403
            assert call("vsphere")[1] == {"enabled": False}
            assert call("vsphere/session", {"session": "x"})[0] == 401
            assert call("vsphere/config", {"enabled": True, "viewers": []}, viewer)[0] == 403
            assert vsphere_role("A\\b", True, []) == "admin" and vsphere_role("A\\b", False, ["a\\B"]) == "viewer"
            assert vsphere_role("A\\b", False, []) is None
            assert call("notifications", {"expect": {"vc": 1}}, viewer)[0] == 403
            assert call("notifications", {"expect": {"vc": 1}}, admin)[0] == 200
            assert call("summary", token=admin)[1]["folders"][0]["overdue"] is True
            assert "overdue:vc" in current_problems(time.time())
            assert call("audit", token=viewer)[0] == 403
            entries = call("audit", token=admin)[1]["entries"]
            assert entries[0]["action"] == "notifications" and entries[0]["result"] == "ok"
            assert "Passw0rd" not in json.dumps(entries)
            record_usage(time.time())
            assert "Open problems:" in report_text(time.time())
            assert call("totp", {"action": "start", "current": "wrong"}, viewer)[0] == 400
            secret = call("totp", {"action": "start", "current": "Other-Passw0rd!"}, viewer)[1]["secret"]
            assert call("totp", {"action": "enable", "code": "x"}, viewer)[0] == 400
            code = webextra.totp(secret, int(time.time() // 30))
            recovery = call("totp", {"action": "enable", "code": code}, viewer)[1]["recovery"]
            second = {"username": "kijker", "password": "Other-Passw0rd!"}
            assert call("login", second)[1]["totp"] is True
            assert call("login", dict(second, code=code))[0] == 401          # used already
            assert call("login", dict(second, code=recovery[0]))[0] == 200
            assert call("login", dict(second, code=recovery[0]))[0] == 401
            assert call("users", {"action": "update", "username": "kijker", "totp": False}, admin)[0] == 200
            assert login("kijker", "Other-Passw0rd!")
            viewer = login("kijker", "Other-Passw0rd!")
            assert call("users", {"action": "delete", "username": "kijker"}, admin)[0] == 200
            assert call("summary", token=viewer)[0] == 401
        finally:
            server.shutdown()
            server.server_close()
            sessions.clear()
            last_seen.clear()
            SESSION_FILE = saved_session
            failures.clear()
            STATE_FILE, USERS_FILE, NOTIFY_FILE, audit.PATH, USAGE_FILE = saved_files
            config.clear()
            config.update(saved_config)
    print("web interface self-test passed")


def reset_totp(name):
    """For the console: switches two-step verification off when the phone and recovery codes are lost."""
    info = os.stat(USERS_FILE)
    with open(USERS_FILE, encoding="utf-8") as handle:
        data = json.load(handle)
    if name not in data["users"]:
        raise SystemExit("Unknown user.")
    data["users"][name].pop("totp", None)
    write_json(USERS_FILE, data)
    os.chown(USERS_FILE, info.st_uid, info.st_gid)       # keep it readable for the service
    print("Two-step verification is off for %s." % name)


# Starts the web interface on port 443, or runs the self-tests.
def main():
    if len(sys.argv) == 3 and sys.argv[1] == "--reset-totp":
        return reset_totp(sys.argv[2])
    if "--selftest" in sys.argv:
        selftest()
        selftest_web()
        notify.selftest()
        webextra.selftest()
        graphsetup.selftest()
        opsinstall.selftest()
        selfupdate.selftest()
        sso.selftest()
        vcplugin.selftest()
        return backupadmin.selftest()
    with open(CONFIG_FILE, encoding="utf-8") as handle:
        config.update(json.load(handle))
    config.setdefault("root", "/backup")
    config["live"] = True
    load_users()
    backupadmin.quiet_tls_errors()
    server = ThreadingHTTPServer(("0.0.0.0", 443), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain("/etc/backupweb/tls.crt", "/etc/backupweb/tls.key")
    # Handshake only in the request thread, so a slow client blocks nobody.
    server.socket = context.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
    threading.Thread(target=scheduler, daemon=True).start()
    threading.Thread(target=notifier, daemon=True).start()
    server.serve_forever()


if __name__ == "__main__":
    main()
