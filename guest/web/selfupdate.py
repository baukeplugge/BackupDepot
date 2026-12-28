#!/usr/bin/env python3
"""Installs a newer release on the appliance, started from the web interface.

Runs as root (backupupdate.service) when the web interface creates the request file. The request
carries no data: the address, the public key and the "newer versions only" rule are fixed here,
so whoever controls the web interface can at most install a release signed by the project.
Standard library only.
"""
import base64
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import zipfile

from appversion import VERSION

RELEASES = "https://github.com/baukeplugge/BackupDepot/releases"
# The key of app\update.pub.xml; app\release.ps1 refuses to build a package when they differ.
MODULUS = (
    "xLX8pRM5JQ1+oODQ0Q3GkgLFOKVkm5zMe/TfMveVpsMZvAk50whHA0Alx1M8cTkhv9Ab8onLQC+LvyXXd+U+J7492+24WNSb+P4j7sGKCktpwBLBeklvazn5"
    "TUPTn/VDmlOiJOfPD6o1GDpe30t7bHHn5JeJ5ZSE/WDrEcxzqqNEN+vSU58YftakzldGiGB+PZPnIqtvKTizCAvoXPZy3k6reEJqrSFpLxEcy9s8Hpi72ruG"
    "gDS99yNPCXKN22aGnAlwAWPWj73rfg6csYVdvw34JiqwC8F2Z5faMUnWarf7cF4sgj+9aqMJcINn4ztfPsS12HHheLSTpwB3k8qTwIR+kLcSWt243SUWL9mD"
    "PHKlqlfOa3LvdlZUGvFzACAuWB0H1b84EODvElTJUIDDMwFZvHhOa6Xk+pIQw+zpGrwljtO1exEcbJdMu8OxU3P3XnbPFjFvQJkM2AFikD8jOdADwjk2JvAq"
    "LXGKDvtw9G9SLxw+j//VbhtvqrCx8LtZ")
EXPONENT = 65537
REQUEST_FILE = "/var/lib/backupweb/update-request"
STATUS_FILE = "/var/lib/backupupdate/status.json"     # written by root, read by the web interface
CONFIG_FILE = "/etc/backupweb/config.json"
# Put back when an installation fails halfway.
PROGRAM_DIRS = ("/opt/backupweb", "/opt/backupmgmt", "/opt/backupupdate")
SERVICES = ("backupweb", "backupmgmt")
MAXIMUM = 20 * 1024 * 1024


def version_tuple(text):
    if not re.fullmatch(r"\d{1,4}\.\d{1,4}\.\d{1,4}", text or ""):
        raise ValueError("The release has no valid version number.")
    return tuple(int(part) for part in text.split("."))


def verify(data, signature, modulus=MODULUS, exponent=EXPONENT):
    """RSA PKCS#1 v1.5 with SHA-256; the whole expected block is compared."""
    n = int.from_bytes(base64.b64decode(modulus), "big")
    size = (n.bit_length() + 7) // 8
    value = int.from_bytes(signature, "big")
    digest = bytes.fromhex("3031300d060960864801650304020105000420") + hashlib.sha256(data).digest()
    expected = b"\x00\x01" + b"\xff" * (size - len(digest) - 3) + b"\x00" + digest
    return len(signature) == size and value < n and pow(value, exponent, n).to_bytes(size, "big") == expected


def fetch(url, maximum):
    request = urllib.request.Request(url, headers={"User-Agent": "BackupDepot"})
    with urllib.request.urlopen(request, timeout=30) as response:
        data = response.read(maximum + 1)
    if len(data) > maximum:
        raise ValueError("The download is too large.")
    return data


def newest_package(current, get=fetch, check=verify):
    """(version, zip bytes) of the newest signed release, only when it is newer than this appliance."""
    base = RELEASES + "/latest/download/"
    try:
        manifest = get(base + "appliance.txt", 4096)
        signature = base64.b64decode(get(base + "appliance.sig", 4096).strip())
    except urllib.error.HTTPError as error:
        if error.code == 404:
            raise ValueError("The newest release on GitHub has no update package for the appliance yet. "
                             "Try again later, or update with Backup Depot Setup.")
        raise
    if not check(manifest, signature):
        raise ValueError("The signature of the release is not valid; nothing was installed.")
    values = dict(line.split("=", 1) for line in manifest.decode("ascii").split() if "=" in line)
    version = values.get("version", "")
    if version_tuple(version) <= version_tuple(current):
        raise ValueError("The signed release is version %s, not newer than this appliance (%s)." % (version, current))
    # By version, not "latest": a release published in between must not mix two packages.
    package = get("%s/download/v%s/appliance.zip" % (RELEASES, version), MAXIMUM)
    if hashlib.sha256(package).hexdigest() != values.get("sha256", "").lower():
        raise ValueError("The downloaded package is not the signed one; nothing was installed.")
    return version, package


def unpack(package, folder):
    """Writes the files of the package into the folder; only plain file names are accepted."""
    with zipfile.ZipFile(io.BytesIO(package)) as archive:
        items = archive.infolist()
        if sum(item.file_size for item in items) > MAXIMUM:
            raise ValueError("The package is too large.")
        for item in items:
            if not re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9._-]*", item.filename) or item.filename == "config.json":
                raise ValueError("The package contains an unexpected file.")
            with open(os.path.join(folder, item.filename), "wb") as handle:
                handle.write(archive.read(item))
    # Checked in the package itself: the folder may already hold files of the same name.
    if not {"install-web.sh", "selfupdate.py"} <= {item.filename for item in items}:
        raise ValueError("The package is not complete.")


def write_status(state, message, version=""):
    os.makedirs(os.path.dirname(STATUS_FILE), mode=0o755, exist_ok=True)
    temp = STATUS_FILE + ".new"
    with open(temp, "w") as handle:
        json.dump({"state": state, "message": message, "version": version, "time": int(time.time())}, handle)
    os.chmod(temp, 0o644)
    os.replace(temp, STATUS_FILE)


def install(folder):
    """Runs the installer of the package like an update by the setup program; restores on failure."""
    if not os.path.isfile(CONFIG_FILE):
        raise ValueError("The appliance has no web interface settings.")
    with open(os.path.join(folder, "config.json"), "w") as handle:
        json.dump({"keep": True}, handle)      # install-web.sh keeps the settings of the appliance
    with tempfile.TemporaryDirectory() as saved:
        copies = []
        for number, path in enumerate(PROGRAM_DIRS):
            if os.path.isdir(path):
                copy = os.path.join(saved, str(number))
                shutil.copytree(path, copy)
                copies.append((copy, path))
        result = subprocess.run(["bash", os.path.join(folder, "install-web.sh")], stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, universal_newlines=True, errors="replace")
        print(result.stdout, flush=True)       # journalctl -u backupupdate
        if result.returncode:
            for copy, path in copies:
                shutil.rmtree(path)
                shutil.copytree(copy, path)
            for service in SERVICES:
                subprocess.run(["systemctl", "restart", service])
            last = (result.stdout.strip().splitlines() or ["no output"])[-1]
            raise ValueError("The installation failed and the previous version was put back: %s" % last[-300:])


def run():
    try:
        os.unlink(REQUEST_FILE)
    except FileNotFoundError:
        return
    version = ""
    try:
        write_status("running", "Downloading and checking the release...")
        version, package = newest_package(VERSION)
        with tempfile.TemporaryDirectory() as folder:
            unpack(package, folder)
            write_status("running", "Testing and installing version %s..." % version, version)
            install(folder)
        write_status("done", "Version %s is installed." % version, version)
    except Exception as error:     # everything must end up in the status, the page is waiting for it
        print("update failed: %r" % error, file=sys.stderr, flush=True)
        write_status("failed", str(error), version)


def request():
    """Called by the web interface (not root): asks the root service to update."""
    with open(REQUEST_FILE, "w") as handle:
        handle.write("")


def status():
    try:
        with open(STATUS_FILE) as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return {}


def selftest():
    test_key = (
        "/SPmcyQ/8u8OisB+LDUFFJND4I1GhPoy/8jXsDSf9fpEA5Rwu89A+WoDZ+gyne2rnPxXjLAcsrutIigZM8OImBcMCebkx44BXaxgSj/IRzzYeOedvWty"
        "5i4FNq9VgxMw4dEUomBs83oRng7osX3LyU2TV+CfPjTiTnfASLipfxkBDsQsnUSOMm2r+OGP7zYBkNWltuAJLaacnXWcWFqngFvOlX3zJfw9wradDjz2"
        "E5n5ZzrhyPUP/s+AfhxF20jpJXzfxUUQq6AKf6UUwnqe/Wt0JPWY5w4QDU0xDHpxMDrD5cU0UToeYJDAPJjEahDmRpYKlslVelpZRpNrXqymfQ==")
    signature = base64.b64decode(
        "GFYBjmJLjXNdELVqFbeMzEXj+zNjixh0PyGFlJXS9mNj7rOfxcHWY0rBHYrFLJYu6adKg7NShoe69bMMdVh973j+3cSLWK/9wCYbHZSIV0pD4xPHEAcV"
        "dDQBZtU/f+Fzv+Jm6eklQRO25SwOUt4Qmf3p0hq9lvr8LZ/A+NfgbgJkgVyeZsUT9Tc/OYxmYV+VjorUA/T4Wo1ehqdCQ6ogC/n1aHdZZ3eQshEDYB2"
        "8GJsXDuMzL+vekMot5bUAIl/+XAKN05JTnXcX19y5orqLpqD7s3OKKpm1vvgjaqk3xtbswPhpq9YxXVp7U51JznK9Uq2AWCC1uubpd962aUGrkQ==")
    sample = b"version=9.0.0\nsha256=00\n"
    assert verify(sample, signature, test_key)
    assert not verify(sample + b"x", signature, test_key)
    assert not verify(sample, signature)        # another key
    assert not verify(sample, signature[:-1], test_key)

    def release(version, content, sha=None):
        manifest = ("version=%s\nsha256=%s\n" % (version, sha or hashlib.sha256(content).hexdigest())).encode()
        files = {"appliance.txt": manifest, "appliance.sig": b"AAAA", "appliance.zip": content}
        return lambda url, maximum: files[url.rsplit("/", 1)[1]]

    def refused(call):
        try:
            call()
        except ValueError:
            return True
        return False

    trusted = lambda data, sig: True
    assert newest_package("1.0.0", release("1.0.1", b"zip"), trusted) == ("1.0.1", b"zip")
    assert refused(lambda: newest_package("1.0.1", release("1.0.1", b"zip"), trusted))       # not newer
    assert refused(lambda: newest_package("1.10.0", release("1.9.0", b"zip"), trusted))      # numbers, not text
    assert refused(lambda: newest_package("1.0.0", release("1.0.1", b"zip", "0" * 64), trusted))
    assert refused(lambda: newest_package("1.0.0", release("1.0.1", b"zip"), lambda d, s: False))

    with tempfile.TemporaryDirectory() as folder:
        def archive(*names):
            buffer = io.BytesIO()
            with zipfile.ZipFile(buffer, "w") as handle:
                for name in names:
                    handle.writestr(name, "x")
            return buffer.getvalue()

        unpack(archive("install-web.sh", "selfupdate.py"), folder)
        for bad in ("../x", "a/b", ".hidden", "config.json"):
            assert refused(lambda: unpack(archive("install-web.sh", "selfupdate.py", bad), folder))
        assert refused(lambda: unpack(archive("install-web.sh"), folder))
    print("self-update self-test passed")


if __name__ == "__main__":
    selftest() if "--selftest" in sys.argv else run()
