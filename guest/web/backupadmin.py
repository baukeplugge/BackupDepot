#!/usr/bin/env python3
"""Root service for SFTP users and backup folders.

The web interface runs without privileges and prepares a request; systemd starts this script as root.
Everything in that request is treated as untrusted.

Extra users share the UID of the first SFTP user (so retention keeps working). The
separation is in the chroot: /srv/sftp/<name> only holds bind mounts of the allowed folders.
"""
import base64
import contextlib
import ipaddress
import json
import os
import re
import socketserver
import ssl
import stat
import subprocess
import sys
import tempfile

USERNAME = re.compile(r"^[a-z][a-z0-9_-]{1,30}\Z")
PART = re.compile(r"^[A-Za-z0-9_-]{1,40}\Z")
HASH = re.compile(r"^\$6\$[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{86}\Z")
GROUP = "bkusers"
ROOT = "/backup"
CHROOTS = "/srv/sftp"
CONFIG_FILE = "/etc/backupweb/config.json"
SSHD_CONFIG = "/etc/ssh/sshd_config"
REQUEST_FILE = "/var/lib/backupweb/request.json"
STATE_DIR = "/var/lib/backupadmin"
MGMT_DIR = "/var/lib/backupmgmt"
KEYS_DIR = "/etc/ssh/backupkeys"           # public keys, read by sshd before the chroot
KEY = re.compile(r"^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521)) ([A-Za-z0-9+/]+={0,2})(?: ([ -~]{0,100}))?\Z")
LIMIT = 100
DIRECTORY = getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)


# ---------------------------------------------------------------------- noise
def quiet_tls_errors():
    """A browser that rejects the certificate or drops the connection is not a program error."""
    original = socketserver.BaseServer.handle_error

    def handle_error(server, request, client_address):
        if not isinstance(sys.exc_info()[1], (ssl.SSLError, ConnectionError, TimeoutError)):
            original(server, request, client_address)
    socketserver.BaseServer.handle_error = handle_error


# ----------------------------------------------------------------- checks
def check_folder(name):
    parts = name.split("/") if isinstance(name, str) else []
    if not 1 <= len(parts) <= 4 or not all(PART.match(p) for p in parts):
        raise ValueError("Folder: up to 4 levels of letters, digits, _ and -, for example vcf/nsx")
    return name


# Checks a user name for an SFTP account.
def check_username(name):
    if not isinstance(name, str) or not USERNAME.match(name):
        raise ValueError("Username: 2-31 characters, lower case letters, digits, _ and -")
    return name


# Checks the folders a user is given.
def check_grants(folders, known):
    if not isinstance(folders, list) or not folders or any(f not in known for f in folders):
        raise ValueError("Select at least one existing folder.")
    return sorted(set(folders))


def outermost(folders):
    """A folder below an already granted folder does not need its own mount."""
    return sorted(f for f in set(folders) if not any(f.startswith(other + "/") for other in folders))


def check_keys(text):
    """One public key per line, without options (those could widen what the key may do)."""
    if not isinstance(text, str):
        raise ValueError("Invalid SSH key list.")
    keys = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        match = KEY.match(line)
        try:
            blob = base64.b64decode(match.group(2), validate=True)
            kind = match.group(1).encode()
            if blob[:4 + len(kind)] != len(kind).to_bytes(4, "big") + kind:
                raise ValueError("type")
        except (AttributeError, ValueError):
            raise ValueError("Not a public SSH key: %s..." % line[:40])
        keys.append(line)
    if len(keys) > 10:
        raise ValueError("At most 10 keys per user.")
    return keys


def read_keys(name):
    try:
        with open(os.path.join(KEYS_DIR, name), encoding="ascii") as handle:
            return [line.strip() for line in handle if line.strip()]
    except FileNotFoundError:
        return []


def check_networks(values):
    """IP addresses or networks a login may come from."""
    if not isinstance(values, list) or len(values) > 20:
        raise ValueError("Enter at most 20 addresses or networks.")
    result = []
    for value in values:
        try:
            if "%" in str(value):               # an IPv6 zone may hold any text
                raise ValueError("zone")
            network = ipaddress.ip_network(str(value).strip(), strict=False)
        except ValueError:
            raise ValueError("Not an IP address or network: %s" % str(value)[:50])
        if network.prefixlen == 0:
            raise ValueError("Leave the list empty to allow every address.")
        result.append(str(network))
    return list(dict.fromkeys(result))


BEGIN, END = "# BEGIN backup-appliance %s", "# END backup-appliance %s"


def managed_block(text, name, body, before_match):
    """Replaces the section this appliance manages; sshd uses the first value it finds."""
    begin, end = BEGIN % name, END % name
    text = re.sub(r"(?ms)^%s\n.*?^%s\n" % (re.escape(begin), re.escape(end)), "", text)
    if not body:
        return text
    block = "%s\n%s%s\n" % (begin, body, end)
    first = re.search(r"(?m)^(Match |# BEGIN backup-appliance sources$)", text) if before_match else None
    position = first.start() if first else (len(text) if before_match else 0)
    head = text[:position]
    return head + ("\n" if head and not head.endswith("\n") else "") + block + text[position:]


def sources_body(sources):
    """Match blocks that take away every login method for other addresses."""
    return "".join("Match User %s Address *,%s\n    PasswordAuthentication no\n    PubkeyAuthentication no\n"
                   "    KbdInteractiveAuthentication no\n" % (name, ",".join("!" + n for n in networks))
                   for name, networks in sorted(sources.items()) if networks)


def merged(folders, state):
    """All folders, including added ones, without those deleted or renamed here."""
    removed = set(state.get("removed", []))
    return [f for f in dict.fromkeys(list(folders) + state["folders"]) if f not in removed]


# ------------------------------------------------------------------ files
def read_json(path, default):
    try:
        with open(path, encoding="utf-8") as handle:
            return json.load(handle)
    except FileNotFoundError:
        return default


# Writes JSON in one go, with the given permissions.
def write_json(path, data, mode, gid=None):
    temp = path + ".tmp"
    with open(temp, "w", encoding="utf-8") as handle:
        json.dump(data, handle, indent=2)
    os.chmod(temp, mode)
    if gid is not None:
        os.chown(temp, 0, gid)
    os.replace(temp, path)


def open_folder(root, folder, create=None):
    """Opens root/folder without ever following a symbolic link; returns a descriptor."""
    handle = os.open(root, os.O_RDONLY | DIRECTORY)
    try:
        for part in folder.split("/"):
            made = False
            if create:
                try:
                    os.mkdir(part, 0o750, dir_fd=handle)
                    made = True
                except FileExistsError:
                    pass
            child = os.open(part, os.O_RDONLY | DIRECTORY, dir_fd=handle)
            os.close(handle)
            handle = child
            if made:
                os.fchown(handle, *create)
                os.fchmod(handle, 0o750)
        return handle
    except OSError:
        os.close(handle)
        raise ValueError("Cannot use folder /%s (a file or link is in the way, or it is missing)." % folder)


# --------------------------------------------------------------------- mounts
def mounts_under(base):
    with open("/proc/self/mountinfo", encoding="utf-8") as handle:
        points = [line.split()[4] for line in handle]
    return [p for p in points if p.startswith(base + "/")]


# Bind mounts a backup folder into the chroot of a user.
def bind(root, folder, target):
    source = open_folder(root, folder)
    try:
        subprocess.run(["mount", "--no-canonicalize", "--bind", "/proc/self/fd/%d" % source, target],
                       check=True, pass_fds=(source,))
    finally:
        os.close(source)


# Unmounts a folder from a chroot.
def unmount(target):
    subprocess.run(["umount", "--lazy", target], check=True)


def make_dirs(base, relative):
    """Folders inside the chroot: owned by root and not writable by others (required by sshd)."""
    path = base
    for part in [""] + relative.split("/"):
        path = os.path.join(path, part) if part else path
        os.makedirs(path, exist_ok=True)
        os.chmod(path, 0o755)
    return path


def remove_empty(base, path):
    """Empty folders only, never recursive: backups may be mounted below."""
    while path == base or path.startswith(base + "/"):
        try:
            os.rmdir(path)
        except OSError:
            return
        path = os.path.dirname(path)


# Makes the mounts of a user match the folders of that user.
def sync_mounts(name, folders):
    base = os.path.join(CHROOTS, name)
    wanted = {os.path.join(base, f): f for f in outermost(folders)}
    current = mounts_under(base)
    for target in sorted(current, key=len, reverse=True):
        if target not in wanted:
            unmount(target)
            remove_empty(base, target)
    if folders:
        os.makedirs(CHROOTS, exist_ok=True)
        os.chmod(CHROOTS, 0o755)
        make_dirs(CHROOTS, name)
    for target, folder in wanted.items():
        if target not in current:
            make_dirs(base, folder)
            bind(ROOT, folder, target)
    if not folders:
        remove_empty(base, base)


def chroot_config(text, name, directory):
    """Replaces the ChrootDirectory in the 'Match User <name>' block made by the installation."""
    pattern = r"(?m)^(Match User %s\n(?:[ \t]+.*\n)*?[ \t]+ChrootDirectory )\S+$" % re.escape(name)
    changed, count = re.subn(pattern, lambda match: match.group(1) + directory, text)
    if count != 1:
        raise ValueError("The SSH configuration of the first user is not as installed; nothing changed.")
    return changed


# ----------------------------------------------------------------- system
class System:
    """All changes to the operating system; replaced in the self-test."""

    # Real execution on the system; the self-test replaces this class.
    def __init__(self, primary):
        import grp
        import pwd
        self.grp, self.pwd = grp, pwd
        account = pwd.getpwnam(primary)
        self.uid, self.gid = account.pw_uid, account.pw_gid
        if self.uid == 0:
            raise ValueError("The SFTP user may not be root.")

    def exists(self, name):
        for lookup in (self.pwd.getpwnam, self.grp.getgrnam):
            try:
                lookup(name)
                return True
            except KeyError:
                pass
        return False

    def add_user(self, name):
        subprocess.run(["useradd", "-o", "-u", str(self.uid), "-g", str(self.gid), "-G", GROUP,
                        "-M", "-d", "/", "-s", "/bin/false", name], check=True)

    def set_password(self, name, hashed):
        subprocess.run(["chpasswd", "-e"], input="%s:%s\n" % (name, hashed), text=True, check=True)
        subprocess.run(["chage", "-M", "99999", "-d", subprocess.check_output(
            ["date", "+%F"], text=True).strip(), name], check=True)

    def delete_user(self, name):
        if self.pwd.getpwnam(name).pw_uid != self.uid:
            raise ValueError("This account is not a backup user.")
        # -f: the UID is shared with the web service, which is always "in use".
        subprocess.run(["userdel", "-f", name], check=True)

    def create_folder(self, folder):
        os.close(open_folder(ROOT, folder, create=(self.uid, self.gid)))

    def sync(self, name, folders):
        sync_mounts(name, folders)

    def set_keys(self, name, keys):
        path = os.path.join(KEYS_DIR, name)
        if not keys:
            if os.path.exists(path):
                os.remove(path)
            return
        os.makedirs(KEYS_DIR, exist_ok=True)
        os.chmod(KEYS_DIR, 0o755)
        with open(path + ".tmp", "w", encoding="ascii") as handle:
            handle.write("\n".join(keys) + "\n")
        os.chmod(path + ".tmp", 0o644)
        os.replace(path + ".tmp", path)

    def check_unused(self, folders):
        """NFS shares and folder limits refer to a folder by name."""
        nfs = read_json(os.path.join(MGMT_DIR, "protocols.json"), {}).get("nfs", {}).get("folders", [])
        limits = read_json(os.path.join(MGMT_DIR, "quota.json"), {})
        for folder in folders:
            if folder in nfs:
                raise ValueError("/%s is shared over NFS; remove that on the management page first." % folder)
            entry = limits.get(folder, {})
            if entry.get("gb") or entry.get("blocked"):
                raise ValueError("/%s has a folder limit; set it to 0 on the management page first." % folder)

    def check_empty(self, folder):
        handle = open_folder(ROOT, folder)
        try:
            for _, directories, files, current in os.fwalk(".", dir_fd=handle):
                links = [d for d in directories
                         if stat.S_ISLNK(os.stat(d, dir_fd=current, follow_symlinks=False).st_mode)]
                if files or links:
                    raise ValueError("/%s still contains files; only an empty folder can be deleted." % folder)
        finally:
            os.close(handle)

    def delete_folder(self, folder):
        """Removes empty directories only; a file that appeared meanwhile stops it."""
        handle = open_folder(ROOT, folder)
        try:
            for _, directories, _, current in os.fwalk(".", topdown=False, dir_fd=handle):
                for name in directories:
                    os.rmdir(name, dir_fd=current)
        finally:
            os.close(handle)
        parent, name = self._parent(folder)
        try:
            os.rmdir(name, dir_fd=parent)
        finally:
            os.close(parent)

    def rename_folder(self, folder, target):
        parent, name = self._parent(folder)
        try:
            new = target.rsplit("/", 1)[-1]
            try:
                os.stat(new, dir_fd=parent, follow_symlinks=False)
                raise ValueError("Something with the name /%s already exists." % target)
            except FileNotFoundError:
                pass
            os.rename(name, new, src_dir_fd=parent, dst_dir_fd=parent)
        finally:
            os.close(parent)

    def _parent(self, folder):
        head, _, name = folder.rpartition("/")
        return (open_folder(ROOT, head) if head else os.open(ROOT, os.O_RDONLY | DIRECTORY)), name

    def set_chroot(self, name, directory):
        with open(SSHD_CONFIG, encoding="utf-8") as handle:
            text = handle.read()
        self._write_sshd(text, chroot_config(text, name, directory))

    def set_exempt(self, networks):
        """Addresses OpenSSH never blocks for failed or broken connections (OpenSSH 9.8 and later)."""
        with open(SSHD_CONFIG, encoding="utf-8") as handle:
            text = handle.read()
        body = "PerSourcePenaltyExemptList %s\n" % ",".join(networks) if networks else ""
        try:
            self._write_sshd(text, managed_block(text, "exempt", body, False))
        except subprocess.CalledProcessError:
            raise ValueError("This version of OpenSSH does not accept the exemption list; nothing changed.")

    def set_sources(self, sources, name):
        with open(SSHD_CONFIG, encoding="utf-8") as handle:
            text = handle.read()
        self._write_sshd(text, managed_block(text, "sources", sources_body(sources), True))
        # Prove that sshd applies the rule; otherwise it would only look protected.
        networks = [ipaddress.ip_network(n) for n in sources.get(name, [])]
        if not networks:
            return
        for test in ("192.0.2.254", "198.51.100.254", "203.0.113.254"):
            if not any(ipaddress.ip_address(test) in n for n in networks):
                seen = subprocess.run(["sshd", "-T", "-C", "user=%s,host=test,addr=%s" % (name, test)],
                                      capture_output=True, text=True).stdout
                if "passwordauthentication no" not in seen or "pubkeyauthentication no" not in seen:
                    self._write_sshd(managed_block(text, "sources", sources_body(sources), True), text)
                    raise ValueError("SSH did not apply the address limit; nothing changed.")
                return

    def _write_sshd(self, text, changed):
        if changed == text:
            return
        temp = SSHD_CONFIG + ".new"
        with open(temp, "w", encoding="utf-8") as handle:
            handle.write(changed)
        os.chmod(temp, 0o600)
        # Have it checked first; an error must not make SFTP unreachable.
        try:
            subprocess.run(["sshd", "-t", "-f", temp], check=True)
            os.replace(temp, SSHD_CONFIG)
        finally:
            if os.path.exists(temp):
                os.remove(temp)
        # If SSH is off, it stays off.
        subprocess.run(["systemctl", "try-reload-or-restart", "sshd"], check=True)


# ------------------------------------------------------------------- actions
def move_folder(request, state, folders, primary, system):
    """Renames a folder, or deletes an empty one, and updates the folder rights."""
    folder = check_folder(request.get("folder"))
    if folder not in folders:
        raise ValueError("Unknown folder.")
    inside = [f for f in folders if f == folder or f.startswith(folder + "/")]
    delete = request.get("action") == "folder-delete"
    renamed = {}
    if delete:
        if len(inside) > 1:
            raise ValueError("Delete the folders inside /%s first." % folder)
    else:
        new = request.get("newName")
        if not isinstance(new, str) or not PART.match(new):
            raise ValueError("New name: letters, digits, _ and - (no /).")
        head = folder.rpartition("/")[0]
        target = check_folder(head + "/" + new if head else new)
        if target in folders:
            raise ValueError("This folder already exists.")
        renamed = {f: target + f[len(folder):] for f in inside}
    accounts = {name: user["folders"] for name, user in state["users"].items()}
    if state.get("primaryFolders"):
        accounts[primary] = state["primaryFolders"]
    affected = {name: grants for name, grants in accounts.items() if set(grants) & set(inside)}
    if delete:
        for name, grants in affected.items():
            if not set(grants) - set(inside):
                raise ValueError("User %s only has this folder; change that user first." % name)
    system.check_unused(inside)
    if delete:
        system.check_empty(folder)
    try:
        for name, grants in affected.items():
            system.sync(name, [f for f in grants if f not in inside])
        if delete:
            system.delete_folder(folder)
        else:
            system.rename_folder(folder, renamed[folder])
    except Exception:
        for name, grants in affected.items():
            system.sync(name, grants)
        raise
    # Remember what is gone, otherwise a reinstallation would list it again.
    state["removed"] = sorted((set(state.get("removed", [])) | set(inside)) - set(renamed.values()))
    state["folders"] = [f for f in state["folders"] if f not in inside] + list(renamed.values())
    folders[:] = [renamed.get(f, f) for f in folders if delete is False or f not in inside]
    for name, grants in affected.items():
        changed = sorted(renamed.get(f, f) for f in grants if not delete or f not in inside)
        if name == primary:
            state["primaryFolders"] = changed
        else:
            state["users"][name]["folders"] = changed
        system.sync(name, changed)


def apply(request, state, folders, primary, system):
    """Carries out a request and updates state. folders: all known folders."""
    action = request.get("action")
    users = state["users"]
    if action == "ssh-exempt":
        networks = check_networks(request.get("exempt"))
        system.set_exempt(networks)
        state["exempt"] = networks
        return
    if action == "folder-add":
        folder = check_folder(request.get("folder"))
        if folder in folders:
            raise ValueError("This folder already exists.")
        if len(folders) >= LIMIT:
            raise ValueError("Too many folders.")
        system.create_folder(folder)
        state["folders"].append(folder)
        state["removed"] = [f for f in state.get("removed", []) if f != folder]
        return
    if action in ("folder-rename", "folder-delete"):
        return move_folder(request, state, folders, primary, system)
    name = check_username(request.get("username"))
    if action == "user-keys":
        if name != primary and name not in users:
            raise ValueError("Unknown backup user.")
        system.set_keys(name, check_keys(request.get("keys")))
        return
    if action == "user-sources":
        if name != primary and name not in users:
            raise ValueError("Unknown backup user.")
        sources = dict(state.get("sources", {}))
        sources[name] = check_networks(request.get("sources"))
        if not sources[name]:
            del sources[name]
        system.set_sources(sources, name)
        state["sources"] = sources
        return
    hashed = request.get("hash")
    if hashed is not None and (not isinstance(hashed, str) or not HASH.match(hashed)):
        raise ValueError("Invalid password hash.")
    if action == "user-password" and name == primary and hashed:
        system.set_password(name, hashed)
        return
    if name == primary and action == "user-folders":
        grants = check_grants(request.get("folders"), folders)
        if set(grants) == set(folders):         # everything: also folders added later
            system.set_chroot(name, ROOT)
            system.sync(name, [])
            state["primaryFolders"] = None
        else:
            system.sync(name, grants)
            system.set_chroot(name, os.path.join(CHROOTS, name))
            state["primaryFolders"] = grants
        return
    if name == primary:
        raise ValueError("The first SFTP user cannot be created or deleted here.")
    if action == "user-create":
        grants = check_grants(request.get("folders"), folders)
        if name in users or system.exists(name):
            raise ValueError("This name is already in use on the appliance.")
        if not hashed:
            raise ValueError("A password is required.")
        if len(users) >= LIMIT:
            raise ValueError("Too many users.")
        system.add_user(name)
        try:
            system.set_password(name, hashed)
            system.sync(name, grants)
        except Exception:
            system.sync(name, [])
            system.delete_user(name)
            raise
        users[name] = {"folders": grants}
        return
    # Only accounts this service created itself.
    if name not in users:
        raise ValueError("Unknown backup user.")
    if action == "user-folders":
        grants = check_grants(request.get("folders"), folders)
        system.sync(name, grants)
        users[name]["folders"] = grants
    elif action == "user-password" and hashed:
        system.set_password(name, hashed)
    elif action == "user-delete":
        system.delete_user(name)
        del users[name]
        system.set_keys(name, [])
        if name in state.get("sources", {}):
            del state["sources"][name]
            system.set_sources(state["sources"], name)
        system.sync(name, [])
    else:
        raise ValueError("Unknown action.")


def take_request():
    """Reads and removes the request. The folder belongs to the web service, so follow no links."""
    try:
        handle = os.open(REQUEST_FILE, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    except OSError:
        os.unlink(REQUEST_FILE)
        return None
    try:
        data = os.read(handle, 20000) if stat.S_ISREG(os.fstat(handle).st_mode) else b""
    finally:
        os.close(handle)
        os.unlink(REQUEST_FILE)
    try:
        request = json.loads(data)
        return request if isinstance(request, dict) else None
    except ValueError:
        return None


@contextlib.contextmanager
def locked():
    """The admin service and a configuration restore must not write at the same time."""
    import fcntl
    os.makedirs(STATE_DIR, exist_ok=True)
    with open(os.path.join(STATE_DIR, "lock"), "w") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        yield


# SFTP users and folders for the configuration export.
def export_users():
    config = read_json(CONFIG_FILE, None)
    state = read_json(os.path.join(STATE_DIR, "state.json"), {"folders": [], "users": {}})
    with open("/etc/shadow", encoding="utf-8") as handle:
        hashes = dict(line.split(":")[:2] for line in handle)
    return {"folders": config["folders"], "primaryFolders": state.get("primaryFolders"),
            "primaryKeys": read_keys(config["sftpUser"]),
            "sources": state.get("sources", {}), "exempt": state.get("exempt", []),
            "users": {n: {"folders": u["folders"], "hash": hashes[n], "keys": read_keys(n)}
                      for n, u in state["users"].items()}}


def restore_users(folders, users, primary_folders, state, known, primary, system):
    """Adds and updates; whatever is not in the backup stays."""
    for folder in folders:
        if folder not in known:
            apply({"action": "folder-add", "folder": folder}, state, known, primary, system)
            known.append(folder)
    for name, user in users.items():
        if name == primary:
            continue
        request = {"username": name, "hash": user["hash"], "folders": user["folders"]}
        if name in state["users"]:
            apply(dict(request, action="user-password"), state, known, primary, system)
            apply(dict(request, action="user-folders"), state, known, primary, system)
        else:
            apply(dict(request, action="user-create"), state, known, primary, system)
        if "keys" in user:
            apply({"action": "user-keys", "username": name, "keys": "\n".join(user["keys"])},
                  state, known, primary, system)
    apply({"action": "user-folders", "username": primary, "folders": primary_folders or known},
          state, known, primary, system)


# Restores SFTP users and folders from an export.
def import_users(folders, users, primary_folders, primary_keys=None, sources=None, exempt=None):
    with locked():
        config = read_json(CONFIG_FILE, None)
        primary = config["sftpUser"]
        system = System(primary)
        state_file = os.path.join(STATE_DIR, "state.json")
        state = read_json(state_file, {"folders": [], "users": {}})
        known = merged(config["folders"], state)
        try:
            restore_users(folders, users, primary_folders, state, known, primary, system)
            if primary_keys is not None:
                system.set_keys(primary, check_keys("\n".join(primary_keys)))
            for name, networks in (sources or {}).items():
                if name != primary and name not in state["users"]:
                    continue                    # for example another first user name
                apply({"action": "user-sources", "username": name, "sources": networks},
                      state, known, primary, system)
            if exempt:
                try:
                    apply({"action": "ssh-exempt", "exempt": exempt}, state, known, primary, system)
                except ValueError as error:
                    print("exemption list not restored: %s" % error, flush=True)
        finally:
            state["primary"] = primary
            write_json(state_file, state, 0o644)
            config["folders"] = merged(config["folders"], state)
            write_json(CONFIG_FILE, config, 0o640, system.gid)
    return system.uid, system.gid


# Handles a request from the web interface, with a lock against concurrency.
def run():
    with locked():
        process_request()


# Reads the request file, carries out the action and writes the result.
def process_request():
    config = read_json(CONFIG_FILE, None)
    primary = config["sftpUser"]
    system = System(primary)
    os.makedirs(STATE_DIR, exist_ok=True)
    os.chmod(STATE_DIR, 0o755)
    state_file = os.path.join(STATE_DIR, "state.json")
    state = read_json(state_file, {"folders": [], "users": {}})
    # Combine folders from the installation and those added later (reinstalling erases nothing).
    folders = merged(config["folders"], state)

    request = take_request()
    result = None
    if request:
        result = {"id": str(request.get("id", ""))[:64], "error": None}
        try:
            apply(request, state, folders, primary, system)
        except ValueError as error:
            result["error"] = str(error)
        except Exception as error:
            print("admin action failed: %r" % error, file=sys.stderr)
            result["error"] = "The action failed; see journalctl -u backupadmin."

    state["primary"] = primary
    write_json(state_file, state, 0o644)
    folders = merged(folders, state)
    # A host name changed on the management page wins over the one from the installation.
    host = read_json(os.path.join(STATE_DIR, "overrides.json"), {}).get("hostName") or config.get("hostName")
    if folders != config["folders"] or host != config.get("hostName"):
        config["folders"], config["hostName"] = folders, host
        write_json(CONFIG_FILE, config, 0o640, system.gid)
    # Restore missing mounts, for example after a reboot.
    mounts = [(name, user["folders"]) for name, user in state["users"].items()]
    if state.get("primaryFolders"):
        mounts.append((primary, state["primaryFolders"]))
    for name, granted in mounts:
        try:
            system.sync(name, granted)
        except Exception as error:
            print("mounts of %s failed: %r" % (name, error), file=sys.stderr)
    if result:
        write_json(os.path.join(STATE_DIR, "result.json"), result, 0o644)


# ----------------------------------------------------------------- self-test
def selftest():
    class Fake:
        def __init__(self):
            self.log = []

        def exists(self, name):
            return name in ("root", "sshd")

        def __getattr__(self, action):
            return lambda *args: self.log.append((action,) + args)

    good = "$6$abcdefgh$" + "a" * 86
    fake, state, folders = Fake(), {"folders": [], "users": {}}, ["vc", "vc/sub", "nsx"]

    def refused(request):
        try:
            apply(request, state, folders, "backup", fake)
        except ValueError:
            return True
        return False

    create = {"action": "user-create", "username": "nsxuser", "hash": good, "folders": ["nsx"]}
    apply(create, state, folders, "backup", fake)
    apply(dict(create, username="second", folders=["nsx", "vc"]), state, folders, "backup", fake)
    assert state["users"]["second"]["folders"] == ["nsx", "vc"]
    before = len(fake.log)
    for bad in (dict(create, username="root"), dict(create, username="Bad Name"), dict(create, username="x\n"),
                dict(create, username="other", folders=["../etc"]), dict(create, username="other", folders=[]),
                dict(create, username="other", hash="plain"), dict(create, username="other", hash=good + "\nroot:x"),
                {"action": "user-delete", "username": "root"}, {"action": "user-delete", "username": "backup"},
                {"action": "user-password", "username": "root", "hash": good},
                {"action": "folder-add", "folder": "../x"}, {"action": "folder-add", "folder": "/etc"},
                {"action": "folder-add", "folder": "vc"}):
        assert refused(bad), bad
    assert len(fake.log) == before
    apply({"action": "folder-add", "folder": "vcf/new"}, state, folders, "backup", fake)
    apply({"action": "user-delete", "username": "nsxuser"}, state, folders, "backup", fake)
    assert state["folders"] == ["vcf/new"] and list(state["users"]) == ["second"]
    apply({"action": "user-folders", "username": "backup", "folders": ["nsx"]}, state, folders, "backup", fake)
    assert state["primaryFolders"] == ["nsx"] and ("set_chroot", "backup", "/srv/sftp/backup") in [
        (c[0], c[1], c[2].replace(os.sep, "/")) for c in fake.log if c[0] == "set_chroot"]
    apply({"action": "user-folders", "username": "backup", "folders": folders}, state, folders, "backup", fake)
    assert state["primaryFolders"] is None
    sample = "Match User backup\n    ChrootDirectory /backup\n    ForceCommand internal-sftp\n"
    assert "ChrootDirectory /srv/sftp/backup\n" in chroot_config(sample, "backup", "/srv/sftp/backup")
    try:
        chroot_config("Match User other\n    ChrootDirectory /x\n", "backup", "/y")
        raise AssertionError("missing block accepted")
    except ValueError:
        pass
    restored, known = {"folders": [], "users": {}}, ["vc"]
    restore_users(["vc", "extra"], {"u9": {"folders": ["extra"], "hash": good}}, None, restored, known, "backup", fake)
    assert restored["users"]["u9"]["folders"] == ["extra"] and restored["folders"] == ["extra"]
    assert outermost(["a/b", "a", "ab", "c/d"]) == ["a", "ab", "c/d"]

    blob = base64.b64encode(b"\x00\x00\x00\x0bssh-ed25519" + b"x" * 36).decode()
    assert check_keys("\nssh-ed25519 %s jan@pc\n" % blob) == ["ssh-ed25519 %s jan@pc" % blob]
    for bad in ('command="sh" ssh-ed25519 ' + blob, "ssh-rsa " + blob, "ssh-ed25519 !!!", "x"):
        try:
            check_keys(bad)
            raise AssertionError("key accepted: %r" % bad)
        except ValueError:
            pass

    moving = {"folders": [], "users": {"u1": {"folders": ["a/b"]}, "u2": {"folders": ["a/b", "c"]}}}
    names = ["a", "a/b", "c"]
    apply({"action": "folder-rename", "folder": "a", "newName": "z"}, moving, names, "backup", fake)
    assert names == ["z", "z/b", "c"] and moving["users"]["u2"]["folders"] == ["c", "z/b"], (names, moving)
    assert merged(["a", "a/b", "c"], moving) == ["c", "z", "z/b"]
    for bad in ({"action": "folder-delete", "folder": "z"}, {"action": "folder-delete", "folder": "z/b"},
                {"action": "folder-rename", "folder": "c", "newName": "z"},
                {"action": "folder-rename", "folder": "c", "newName": ".."}):
        try:
            apply(bad, moving, names, "backup", fake)
            raise AssertionError("folder change accepted: %r" % bad)
        except ValueError:
            pass
    apply({"action": "folder-delete", "folder": "c"}, dict(moving, users={}), names, "backup", fake)
    assert names == ["z", "z/b"]

    assert check_networks([" 10.0.0.5 ", "10.1.0.7/24"]) == ["10.0.0.5/32", "10.1.0.0/24"]
    for bad in (["0.0.0.0/0"], ["x"], "10.0.0.1", ["10.0.0.1\nPermitRootLogin yes"]):
        try:
            check_networks(bad)
            raise AssertionError("networks accepted: %r" % (bad,))
        except ValueError:
            pass
    base = "Port 22\nMatch User backup\n    ChrootDirectory /backup\n"
    limited = managed_block(base, "sources", sources_body({"backup": ["10.0.0.5/32"]}), True)
    assert limited.index("Address *,!10.0.0.5/32") < limited.index("Match User backup\n")
    assert managed_block(limited, "sources", "", True) == base
    assert managed_block(base, "exempt", "PerSourcePenaltyExemptList 10.0.0.0/8\n", False).startswith("# BEGIN")
    limits = {"folders": [], "users": {"u1": {"folders": ["a"]}}}
    apply({"action": "user-sources", "username": "u1", "sources": ["10.0.0.5"]}, limits, ["a"], "backup", fake)
    assert limits["sources"] == {"u1": ["10.0.0.5/32"]}
    apply({"action": "user-delete", "username": "u1"}, limits, ["a"], "backup", fake)
    assert limits["sources"] == {}

    # Real test as root: bind mount through a descriptor and refusing links.
    if getattr(os, "geteuid", lambda: 1)() == 0:
        with tempfile.TemporaryDirectory() as temp:
            root, target = os.path.join(temp, "root"), os.path.join(temp, "target")
            os.makedirs(os.path.join(root, "a", "b"))
            os.mkdir(target)
            open(os.path.join(root, "a", "b", "proof"), "w").close()
            os.symlink("/etc", os.path.join(root, "link"))
            for bad in ("link", "link/x"):
                try:
                    os.close(open_folder(root, bad, create=(0, 0)))
                    raise AssertionError("link followed")
                except ValueError:
                    pass
            bind(root, "a/b", target)
            try:
                assert os.path.exists(os.path.join(target, "proof"))
                assert target in mounts_under(os.path.realpath(temp))
            finally:
                unmount(target)
    print("users and folders self-test passed")


if __name__ == "__main__":
    selftest() if "--selftest" in sys.argv else run()
