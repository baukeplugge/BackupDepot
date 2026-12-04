"""Backup checks, disk forecast, SSH compatibility and two-step verification. Standard library only."""
import base64
import hashlib
import hmac
import http.client
import re
import secrets
import socket
import ssl
import subprocess
import struct
import urllib.parse
import urllib.request

WRITING_SECONDS = 15 * 60       # changed this recently: probably still being written
COMPARE = 5                     # earlier backups used to judge the size
PARTIAL = (".part", ".partial", ".tmp", ".filepart")
ARCHIVE = (".gz", ".tgz", ".tar", ".zip", ".bak", ".enc", ".dmp")


# ----------------------------------------------------------- backup contents
def file_issue(name, size):
    """A problem that one file shows by itself, or an empty string."""
    low = name.lower()
    if low.endswith(PARTIAL):
        return "unfinished file %s" % name[:80]
    if size == 0 and low.endswith(ARCHIVE):
        return "empty file %s" % name[:80]
    return ""


def judge(backups, now):
    """Sets 'writing' and 'issue' on each backup. Signs of trouble only, no proof of a good backup."""
    groups = {}
    for item in backups:
        groups.setdefault((item["group"], item["type"]), []).append(item)
    for items in groups.values():
        items.sort(key=lambda b: b["modified"], reverse=True)
        for index, item in enumerate(items):
            item["writing"] = now - item["modified"] < WRITING_SECONDS
            issue = item.get("issue", "")
            if item["writing"]:
                issue = ""
            elif item["size"] == 0:
                issue = "the backup is empty"
            elif not issue:
                earlier = sorted(b["size"] for b in items[index + 1:index + 1 + COMPARE])
                if len(earlier) >= 3 and item["size"] < earlier[len(earlier) // 2] / 2:
                    issue = "less than half the size of earlier backups"
            item["issue"] = issue
    return backups


def newest_issues(backups, now, days=7):
    """Problems of the newest finished backup per parent folder that was written recently."""
    seen, found = set(), []
    for item in sorted(backups, key=lambda b: b["modified"], reverse=True):
        if item["writing"] or item["group"] in seen:
            continue
        seen.add(item["group"])
        if item["issue"] and now - item["modified"] < days * 86400:
            found.append("%s: %s" % (item["path"], item["issue"]))
    return found


# ------------------------------------------------------------------ forecast
def add_sample(samples, used, now, keep=90):
    """One measurement of the used bytes per day."""
    day = int(now // 86400)
    return [s for s in samples if s[0] != day][-(keep - 1):] + [[day, used]]


def days_until_full(samples, free, window=30):
    """Days left at the average growth of the last 'window' days; None when unknown or not growing."""
    recent = [s for s in samples if samples and s[0] > samples[-1][0] - window]
    if len(recent) < 3:
        return None
    mean_x = sum(s[0] for s in recent) / len(recent)
    mean_y = sum(s[1] for s in recent) / len(recent)
    spread = sum((s[0] - mean_x) ** 2 for s in recent)
    slope = sum((s[0] - mean_x) * (s[1] - mean_y) for s in recent) / spread
    if slope <= 0:
        return None
    return int(min(free / slope, 9999))


# ------------------------------------------------------- two-step verification
def new_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode()


def totp(secret, counter):
    """RFC 6238 with SHA-1 and 6 digits, as authenticator apps expect."""
    digest = hmac.new(base64.b32decode(secret), struct.pack(">Q", counter), hashlib.sha1).digest()
    start = digest[-1] & 15
    return "%06d" % ((struct.unpack(">I", digest[start:start + 4])[0] & 0x7FFFFFFF) % 1000000)


def check_code(secret, code, now, used):
    """The time step the code belongs to, or None. A step that was used before is refused."""
    code = re.sub(r"\s", "", str(code))
    if not re.match(r"^[0-9]{6}\Z", code):
        return None
    for counter in (int(now // 30) + d for d in (0, -1, 1)):
        if counter > used and hmac.compare_digest(totp(secret, counter), code):
            return counter
    return None


def otpauth(secret, username, host):
    label = urllib.parse.quote("Backup Depot:%s@%s" % (username, host))
    return "otpauth://totp/%s?secret=%s&issuer=%s" % (label, secret, urllib.parse.quote("Backup Depot"))


def new_recovery_codes():
    return ["%s-%s" % (secrets.token_hex(3), secrets.token_hex(3)) for _ in range(8)]


def code_hash(code):
    return hashlib.sha256(str(code).strip().lower().encode()).hexdigest()


def second_factor(entry, code, now):
    """entry: {"secret", "used", "recovery"}; changes it when the code is accepted."""
    counter = check_code(entry["secret"], code, now, entry.get("used", 0))
    if counter is not None:
        entry["used"] = counter
        return True
    digest = code_hash(code)
    if digest in entry.get("recovery", []):
        entry["recovery"].remove(digest)
        return True
    return False


# --------------------------------------------------------- SSH compatibility
def parse_kexinit(payload):
    """The name lists of an SSH_MSG_KEXINIT message."""
    if len(payload) < 17 or payload[0] != 20:
        raise ValueError("The SSH server sent an unexpected message.")
    offset, lists = 17, []
    for _ in range(6):
        length = struct.unpack(">I", payload[offset:offset + 4])[0]
        offset += 4
        lists.append(payload[offset:offset + length].decode("ascii", "replace").split(","))
        offset += length
    return dict(zip(("kex", "hostKeys", "cipherIn", "cipherOut", "macIn", "macOut"), lists))


def probe_ssh(address="127.0.0.1", port=22):
    """Reads what the SSH server offers, the same way a client sees it. No login."""
    with socket.create_connection((address, port), timeout=10) as link:
        stream = link.makefile("rb")
        banner = ""
        for _ in range(20):
            banner = stream.readline(512).decode("ascii", "replace").strip()
            if banner.startswith("SSH-"):
                break
        link.sendall(b"SSH-2.0-backupweb_check\r\n")
        length, padding = struct.unpack(">IB", stream.read(5))
        if not 2 <= length <= 65536:
            raise ValueError("The SSH server sent an unexpected message.")
        payload = stream.read(length - 1)[:length - 1 - padding]
    return dict(parse_kexinit(payload), banner=banner)


def rsa_bits(blob):
    """Size of the modulus in an ssh-rsa public key."""
    offset, parts = 0, []
    while offset + 4 <= len(blob):
        length = struct.unpack(">I", blob[offset:offset + 4])[0]
        parts.append(blob[offset + 4:offset + 4 + length])
        offset += 4 + length
    return int.from_bytes(parts[2], "big").bit_length() if len(parts) == 3 else 0


def openssh_version(banner):
    match = re.search(r"OpenSSH_([0-9]+)\.([0-9]+)", banner)
    return (int(match.group(1)), int(match.group(2))) if match else None


def ssh_checks(offer, bits):
    """The requirements the VCF documentation lists for an SFTP server."""
    keys = offer["hostKeys"]
    ecdsa = [k for k in keys if k.startswith("ecdsa-sha2-nistp")]
    rsa = [k for k in keys if k in ("rsa-sha2-256", "rsa-sha2-512")]
    return [
        {"name": "ECDSA host key (256 bit)", "ok": "ecdsa-sha2-nistp256" in ecdsa,
         "detail": ", ".join(ecdsa) or "not offered"},
        {"name": "RSA host key (at least 2048 bit)", "ok": bits >= 2048,
         "detail": "%d bit" % bits if bits else "no RSA key"},
        {"name": "RSA with SHA-2", "ok": bool(rsa), "detail": ", ".join(rsa) or "not offered"},
    ]


# Session timeouts in minutes: "idle" without activity, "max" since signing in.
def check_timeouts(data):
    result = {}
    for key, low, label in (("idle", 5, "idle timeout"), ("max", 15, "maximum session length")):
        value = data.get(key) if isinstance(data, dict) else None
        if type(value) is not int or not low <= value <= 1440:
            raise ValueError("The %s must be %d to 1440 minutes." % (label, low))
        result[key] = value
    if result["idle"] > result["max"]:
        raise ValueError("The idle timeout cannot be longer than the maximum session length.")
    return result


def timeouts(stored, default):
    """The stored timeouts, or the default when nothing valid is stored."""
    try:
        return check_timeouts(stored)
    except ValueError:
        return dict(default)


CERTIFICATE_WARN_DAYS = 30


def days_left(enddate, now):
    """Days until the "notAfter=..." line of openssl, or None."""
    try:
        return int((ssl.cert_time_to_seconds(enddate.strip().split("=", 1)[1]) - now) // 86400)
    except (IndexError, ValueError):
        return None


def certificate_days(path, now):
    try:
        result = subprocess.run(["openssl", "x509", "-in", path, "-noout", "-enddate"],
                                capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return None if result.returncode else days_left(result.stdout, now)


# New versions are published here. Only the version file is read; nothing about the appliance is sent.
REPOSITORY = "https://github.com/baukeplugge/BackupDepot"
VERSION_URL = "https://raw.githubusercontent.com/baukeplugge/BackupDepot/HEAD/guest/web/appversion.py"
CHECK_HOURS = 24
released = {"checked": 0, "latest": "", "error": ""}


def version_number(text):
    """(1, 40, 0) for "1.40.0", or None."""
    match = re.fullmatch(r"(\d{1,5})\.(\d{1,5})\.(\d{1,5})", text)
    return tuple(int(part) for part in match.groups()) if match else None


def fetch_version():
    """The version in the repository. The file is only read, never executed."""
    request = urllib.request.Request(VERSION_URL, headers={"User-Agent": "update-check"})
    with urllib.request.urlopen(request, timeout=8) as response:
        text = response.read(2000).decode("utf-8", "replace")
    match = re.search(r'^VERSION = "([0-9.]+)"\s*$', text, re.MULTILINE)
    if not match or not version_number(match.group(1)):
        raise ValueError("No version found.")
    return match.group(1)


def release_info(current, now, force=False, fetch=fetch_version):
    """What the repository offers, asked at most daily (forced: once a minute) and hourly after a failure."""
    wait = 60 if force else 3600 if released["error"] else CHECK_HOURS * 3600
    if now - released["checked"] >= wait:
        released["checked"] = now
        try:
            released.update(latest=fetch(), error="")
        except (OSError, ValueError, http.client.HTTPException):
            released["error"] = "GitHub could not be reached or has no version yet."
    latest = released["latest"]
    return {"current": current, "latest": latest, "error": released["error"], "checked": int(released["checked"]),
            "newer": bool(latest) and version_number(latest) > version_number(current),
            "page": REPOSITORY, "download": REPOSITORY + "/archive/HEAD.zip"}


def selftest():
    assert version_number("1.10.0") > version_number("1.9.9") and version_number("1.2") is None
    found = release_info("1.0.0", 10**6, fetch=lambda: "1.0.1")
    assert found["newer"] and not release_info("1.0.1", 10**6 + 5, fetch=None)["newer"]

    def offline():
        raise OSError("offline")

    assert release_info("1.0.0", 2 * 10**6, fetch=offline)["error"]
    assert not release_info("1.0.0", 2 * 10**6 + 3600, fetch=lambda: "1.0.0")["error"]
    released.update(checked=0, latest="", error="")
    assert days_left("notAfter=Jan  3 00:00:00 1970 GMT\n", 0) == 2 and days_left("nonsense", 0) is None
    assert check_timeouts({"idle": 5, "max": 15, "x": 1}) == {"idle": 5, "max": 15}
    for bad in (None, {}, {"idle": 4, "max": 60}, {"idle": 60, "max": 30}, {"idle": True, "max": 60},
                {"idle": 10, "max": 1441}):
        assert timeouts(bad, {"idle": 1}) == {"idle": 1}
    def item(path, size, age, issue="", group=""):
        return {"path": path, "group": group, "type": "directory", "size": size, "modified": 1000000 - age,
                "issue": issue}

    found = judge([item("new", 10, 3600), item("a", 100, 90000), item("b", 100, 180000), item("c", 100, 270000),
                   item("busy", 0, 5, "unfinished file x", "g")], 1000000)
    assert found[0]["issue"] == "less than half the size of earlier backups" and not found[1]["issue"]
    assert found[4]["writing"] and not found[4]["issue"]
    assert newest_issues(found, 1000000) == ["new: less than half the size of earlier backups"]
    assert file_issue("x.tar.gz", 0) and file_issue("x.part", 5) and not file_issue("lock", 0)
    samples = []
    for day in range(5):
        samples = add_sample(samples, 100 + 10 * day, day * 86400)
    assert days_until_full(samples, 100) == 10 and days_until_full(samples[:2], 100) is None
    assert days_until_full([[1, 5], [2, 5], [3, 5]], 100) is None
    # Test vector of RFC 6238 (SHA-1), last six digits.
    secret = base64.b32encode(b"12345678901234567890").decode()
    assert totp(secret, 59 // 30) == "287082"
    entry = {"secret": secret, "recovery": [code_hash("abc-def")]}
    assert second_factor(entry, "287082", 59) and not second_factor(entry, "287082", 59)
    assert second_factor(entry, " ABC-DEF ", 59) and not second_factor(entry, "abc-def", 59)

    def names(text):
        return struct.pack(">I", len(text)) + text.encode()

    payload = b"\x14" + bytes(16) + names("kex") + names("ecdsa-sha2-nistp256,rsa-sha2-512") + names("c") * 4
    offer = parse_kexinit(payload)
    assert all(c["ok"] for c in ssh_checks(offer, 3072)) and not ssh_checks(offer, 1024)[1]["ok"]
    blob = names("ssh-rsa") + names("\x01\x00\x01") + struct.pack(">I", 257) + b"\x00\x80" + bytes(255)
    assert rsa_bits(blob) == 2048
    assert openssh_version("SSH-2.0-OpenSSH_9.8p1") == (9, 8)
    print("extra web functions self-test passed")
