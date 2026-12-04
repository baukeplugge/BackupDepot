#!/usr/bin/env python3
"""FTP, FTPS, HTTP and HTTPS (WebDAV) for the backup users.

Every connection gets its own process. After login that process chroots into the folder of the
user and drops its root privileges: the same isolation as with SFTP.
"""
import base64
import calendar
import email.utils
import http.client
import io
import os
import posixpath
import shutil
import signal
import socket
import socketserver
import ssl
import stat
import sys
import tempfile
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import quote, unquote, urlsplit
from xml.sax.saxutils import escape

import backupadmin
from backupmgmt import verify_hash

CONFIG = "/var/lib/backupmgmt/protocols.json"
PASSIVE = range(30000, 30101)
PORTS = {"ftp": 21, "http": 80, "https": 8443}
THROTTLE_DIR = "/run/backupproto"
ATTEMPTS, WINDOW = 10, 300       # failed logins per address within this many seconds
PER_ADDRESS = 10                 # concurrent connections per address, per protocol
LOGIN_SECONDS, IDLE_SECONDS = 60, 600


class Throttle:
    """Limit on login attempts per address, shared by all connection processes.

    Every attempt is counted in advance, so guessing in parallel does not help; a successful
    attempt is removed again. Use only while the process is still root (before the chroot).
    """

    def __init__(self, directory):
        self.directory = directory
        os.makedirs(directory, mode=0o700, exist_ok=True)

    def change(self, address, update):
        import fcntl
        name = os.path.join(self.directory, address.replace("/", "_"))
        with open(name, "a+", encoding="ascii") as handle:
            fcntl.flock(handle, fcntl.LOCK_EX)
            handle.seek(0)
            now = time.time()
            stamps = [s for s in handle.read().split() if now - float(s) < WINDOW]
            result = update(stamps, "%.6f" % now)
            handle.seek(0)
            handle.truncate()
            handle.write("\n".join(stamps))
        return result

    def attempt(self, address):
        """Counts an attempt; returns a ticket, or None when the address tried too often."""
        def add(stamps, stamp):
            if len(stamps) >= ATTEMPTS:
                return None
            stamps.append(stamp)
            return stamp
        return self.change(address, add)

    def success(self, address, ticket):
        self.change(address, lambda stamps, now: ticket in stamps and stamps.remove(ticket))


class LimitedForking:
    """Refuses a new connection when an address already has PER_ADDRESS open."""

    def process_request(self, request, client_address):
        self.collect_children()
        running = set(self.active_children or ())
        owners = {pid: a for pid, a in getattr(self, "owners", {}).items() if pid in running}
        if sum(a == client_address[0] for a in owners.values()) >= PER_ADDRESS:
            self.owners = owners
            return self.shutdown_request(request)
        super().process_request(request, client_address)
        for pid in set(self.active_children or ()) - running:
            owners[pid] = client_address[0]
        self.owners = owners


def authenticate(name, password):
    """Returns (chroot folder, uid, gid) or None. Backup users only, never root."""
    config = backupadmin.read_json(backupadmin.CONFIG_FILE, {})
    state = backupadmin.read_json(os.path.join(backupadmin.STATE_DIR, "state.json"), {"users": {}})
    primary = config.get("sftpUser")
    if name == primary:
        root = os.path.join(backupadmin.CHROOTS, name) if state.get("primaryFolders") else backupadmin.ROOT
    elif name in state["users"]:
        root = os.path.join(backupadmin.CHROOTS, name)
    else:
        return None
    with open("/etc/shadow", encoding="utf-8") as handle:
        hashes = dict(line.split(":")[:2] for line in handle)
    if not verify_hash(password, hashes.get(name, "!")):
        return None
    import pwd
    account = pwd.getpwnam(name)
    return (root, account.pw_uid, account.pw_gid) if account.pw_uid else None


# Locks the process into the folder of the user and drops root privileges.
def confine(root, uid, gid):
    os.chroot(root)
    os.chdir("/")
    os.setgroups([])
    os.setgid(gid)
    os.setuid(uid)
    os.umask(0o027)


# Turns a client path into a normalised path inside the chroot.
def resolve(current, argument):
    return posixpath.normpath(posixpath.join(current, argument or "."))


# ----------------------------------------------------------------------- ftp
class FtpHandler(socketserver.BaseRequestHandler):
    def reply(self, text):
        self.control.sendall((text + "\r\n").encode("utf-8", "replace"))

    def secure(self):
        self.control = self.server.tls.wrap_socket(self.control, server_side=True)
        self.reader = self.control.makefile("rb")

    # One FTP connection: reads commands until the client stops.
    def handle(self):
        self.control = self.request
        self.control.settimeout(LOGIN_SECONDS)       # whoever does not log in does not keep a slot busy
        self.reader = self.control.makefile("rb")
        self.user, self.logged_in, self.protected = "", False, False
        self.cwd, self.passive, self.rename, failures = "/", None, None, 0
        self.reply("220 Backup Depot FTP")
        while True:
            line = self.reader.readline(4096)
            if not line:
                return
            command, _, argument = line.decode("utf-8", "replace").rstrip("\r\n").partition(" ")
            command = command.upper()
            if command == "QUIT":
                return self.reply("221 Bye")
            if command == "AUTH" and argument.upper() in ("TLS", "TLS-C", "SSL"):
                if not self.server.allow_tls or isinstance(self.control, ssl.SSLSocket):
                    self.reply("534 TLS is not available")
                else:
                    self.reply("234 Starting TLS")
                    self.secure()
            elif command == "PBSZ":
                self.reply("200 PBSZ=0")
            elif command == "PROT":
                self.protected = argument.upper() == "P"
                self.reply("200 Protection set")
            elif command == "FEAT":
                self.reply("211-Features\r\n AUTH TLS\r\n PBSZ\r\n PROT\r\n UTF8\r\n SIZE\r\n MDTM\r\n EPSV\r\n MLSD\r\n211 End")
            elif command == "OPTS":
                self.reply("200 OK")
            elif command == "USER":
                if not self.server.allow_plain and not isinstance(self.control, ssl.SSLSocket):
                    self.reply("530 Plain FTP is switched off; use FTPS")
                else:
                    self.user, self.logged_in = argument, self.logged_in
                    self.reply("331 Password required")
            elif command == "PASS" and not self.logged_in:
                throttle, address, ticket = self.server.throttle, self.client_address[0], None
                if throttle:
                    ticket = throttle.attempt(address)
                    if not ticket:
                        print("ftp: too many attempts from %s" % address, flush=True)
                        return self.reply("421 Too many attempts; try again later")
                account = self.server.authenticate(self.user, argument) if self.user else None
                if not account:
                    failures += 1
                    time.sleep(2)
                    print("ftp: failed login from %s" % self.client_address[0], flush=True)
                    self.reply("530 Login incorrect")
                    if failures >= 3:
                        return
                    continue
                if throttle:
                    throttle.success(address, ticket)
                confine(*account)
                self.control.settimeout(IDLE_SECONDS)
                self.logged_in = True
                self.reply("230 Logged in")
            elif not self.logged_in:
                self.reply("530 Please log in")
            else:
                try:
                    self.command(command, argument)
                except (OSError, ValueError, ssl.SSLError) as error:
                    self.reply("550 %s" % (getattr(error, "strerror", None) or "Failed"))

    # Opens a listening port for passive data transfer.
    def open_passive(self):
        if self.passive:
            self.passive.close()
        host = self.control.getsockname()[0]
        for port in PASSIVE:
            listener = socket.socket()
            try:
                listener.bind((host, port))
            except OSError:
                listener.close()
                continue
            listener.listen(1)
            listener.settimeout(30)
            self.passive = listener
            return host, port
        raise OSError("No free data port")

    # Accepts the data connection, with TLS if needed.
    def data(self):
        if not self.passive:
            raise ValueError("Use PASV first")
        listener, self.passive = self.passive, None
        with listener:
            self.reply("150 Opening data connection")
            link, address = listener.accept()
        if address[0] != self.client_address[0]:      # nobody else may pick up the data
            link.close()
            raise OSError("Data connection from another address")
        link.settimeout(600)
        if self.protected:
            link = self.server.tls.wrap_socket(link, server_side=True)
        elif not self.server.allow_plain:
            link.close()
            raise OSError("FTPS requires PROT P")
        return link

    # Closes the data connection properly.
    def finish_data(self, link):
        if isinstance(link, ssl.SSLSocket):
            try:
                link = link.unwrap()
            except (OSError, ValueError):
                pass
        link.close()
        self.reply("226 Transfer complete")

    # Directory listing for LIST, NLST and MLSD.
    def listing(self, command, argument):
        words = [w for w in argument.split(" ") if not w.startswith("-")]
        path = resolve(self.cwd, " ".join(words))
        if os.path.isdir(path):
            entries = [(n, os.lstat(posixpath.join(path, n))) for n in sorted(os.listdir(path))]
        else:
            entries = [(posixpath.basename(path), os.lstat(path))]
        lines = []
        for name, info in entries:
            changed = time.gmtime(info.st_mtime)
            if command == "NLST":
                lines.append(name)
            elif command == "MLSD":
                kind = "dir" if stat.S_ISDIR(info.st_mode) else "file"
                lines.append("type=%s;size=%d;modify=%s; %s" % (kind, info.st_size, time.strftime("%Y%m%d%H%M%S", changed), name))
            else:
                lines.append("%s 1 ftp ftp %d %s %s" % (stat.filemode(info.st_mode), info.st_size,
                                                        time.strftime("%b %d %H:%M", changed), name))
        link = self.data()
        link.sendall("".join(l + "\r\n" for l in lines).encode("utf-8", "replace"))
        self.finish_data(link)

    # Carries out an FTP command for a logged-in user.
    def command(self, command, argument):
        path = resolve(self.cwd, argument)
        if command == "SYST":
            self.reply("215 UNIX Type: L8")
        elif command == "NOOP":
            self.reply("200 OK")
        elif command == "TYPE":
            self.reply("200 Type set")           # always binary
        elif command == "PWD":
            self.reply('257 "%s"' % self.cwd.replace('"', '""'))
        elif command in ("CWD", "CDUP"):
            target = resolve(self.cwd, ".." if command == "CDUP" else argument)
            os.chdir(target)
            self.cwd = target
            self.reply("250 OK")
        elif command == "PASV":
            host, port = self.open_passive()
            self.reply("227 Entering Passive Mode (%s,%d,%d)" % (host.replace(".", ","), port // 256, port % 256))
        elif command == "EPSV":
            self.reply("229 Entering Extended Passive Mode (|||%d|)" % self.open_passive()[1])
        elif command in ("LIST", "NLST", "MLSD"):
            self.listing(command, argument)
        elif command in ("STOR", "APPE"):
            with open(path, "ab" if command == "APPE" else "wb") as handle:
                link = self.data()
                while True:
                    block = link.recv(262144)
                    if not block:
                        break
                    handle.write(block)       # a full quota raises an error here
            self.finish_data(link)
        elif command == "RETR":
            with open(path, "rb") as handle:
                link = self.data()
                while True:
                    block = handle.read(262144)
                    if not block:
                        break
                    link.sendall(block)
            self.finish_data(link)
        elif command == "SIZE":
            self.reply("213 %d" % os.stat(path).st_size)
        elif command == "MDTM":
            self.reply("213 %s" % time.strftime("%Y%m%d%H%M%S", time.gmtime(os.stat(path).st_mtime)))
        elif command == "DELE":
            os.remove(path)
            self.reply("250 Deleted")
        elif command == "MKD":
            os.mkdir(path)
            self.reply('257 "%s" created' % path.replace('"', '""'))
        elif command == "RMD":
            os.rmdir(path)
            self.reply("250 Removed")
        elif command == "RNFR":
            os.lstat(path)
            self.rename = path
            self.reply("350 Ready")
        elif command == "RNTO" and self.rename:
            os.rename(self.rename, path)
            self.rename = None
            self.reply("250 Renamed")
        else:
            self.reply("502 Command not implemented")


# FTP server with its own process per connection.
class FtpServer(LimitedForking, socketserver.ForkingTCPServer):
    allow_reuse_address = True
    max_children = 60

    def __init__(self, address, tls, allow_plain, allow_tls, check=authenticate, throttle=None):
        self.tls, self.allow_plain, self.allow_tls, self.authenticate = tls, allow_plain, allow_tls, check
        self.throttle = throttle
        super().__init__(address, FtpHandler)


# ----------------------------------------------------------------- webdav
class DavHandler(BaseHTTPRequestHandler):
    server_version = "backupdav"
    sys_version = ""
    protocol_version = "HTTP/1.1"
    timeout = LOGIN_SECONDS
    account = None

    def log_message(self, *args):
        pass

    # Sends an HTTP response.
    def reply(self, code, body=b"", content_type="text/plain", extra=()):
        self.send_response(code)
        for name, value in extra:
            self.send_header(name, value)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    # Checks the Basic login and locks the process into the user folder.
    def logged_in(self):
        header = self.headers.get("Authorization", "")
        if self.account:                          # this connection belongs to a user
            if header == self.account:
                return True
        elif header.startswith("Basic "):
            try:
                name, _, password = base64.b64decode(header[6:]).decode("utf-8").partition(":")
            except ValueError:
                name, password = "", ""
            throttle, address, ticket = self.server.throttle, self.client_address[0], None
            if throttle:
                ticket = throttle.attempt(address)
                if not ticket:
                    print("http: too many attempts from %s" % address, flush=True)
                    self.close_connection = True
                    self.reply(429, extra=[("Retry-After", str(WINDOW)), ("Connection", "close")])
                    return False
            account = self.server.authenticate(name, password)
            if account:
                if throttle:
                    throttle.success(address, ticket)
                confine(*account)
                self.connection.settimeout(IDLE_SECONDS)
                self.account = header
                return True
            time.sleep(2)
            print("http: failed login from %s" % self.client_address[0], flush=True)
        self.close_connection = True
        self.reply(401, extra=[("WWW-Authenticate", 'Basic realm="Backup"'), ("Connection", "close")])
        return False

    # The path from the URL, inside the chroot.
    def target(self, url=None):
        return resolve("/", "./" + unquote(urlsplit(url or self.path).path).lstrip("/"))

    def blocks(self):
        """The request body, with Content-Length or chunked."""
        if "chunked" in self.headers.get("Transfer-Encoding", "").lower():
            while True:
                size = int(self.rfile.readline(100).split(b";")[0], 16)
                if size == 0:
                    while self.rfile.readline(1000) not in (b"\r\n", b""):
                        pass
                    return
                yield from self.exactly(size)
                self.rfile.readline(10)
        else:
            yield from self.exactly(int(self.headers.get("Content-Length", "0")))

    # Delivers exactly the number of bytes of the upload.
    def exactly(self, size):
        while size > 0:
            block = self.rfile.read(min(size, 262144))
            if not block:
                raise ConnectionError("Upload interrupted")
            size -= len(block)
            yield block

    # Shared handling of all WebDAV methods.
    def serve(self):
        if not self.logged_in():
            return
        try:
            getattr(self, "dav_" + self.command.lower())(self.target())
        except FileNotFoundError:
            self.fail(404)
        except PermissionError:
            self.fail(403)
        except (OSError, ValueError) as error:
            self.fail(507 if getattr(error, "errno", 0) in (28, 122) else 409)

    def fail(self, code):
        self.close_connection = True              # the body may not have been read
        self.reply(code, extra=[("Connection", "close")])

    do_OPTIONS = do_HEAD = do_GET = do_PUT = do_MKCOL = do_DELETE = do_MOVE = do_PROPFIND = serve

    def dav_options(self, path):
        self.reply(200, extra=[("DAV", "1"), ("Allow", "OPTIONS, HEAD, GET, PUT, MKCOL, DELETE, MOVE, PROPFIND")])

    def dav_get(self, path):
        if os.path.isdir(path):
            names = "".join(n + ("/" if os.path.isdir(posixpath.join(path, n)) else "") + "\n" for n in sorted(os.listdir(path)))
            return self.reply(200, names.encode("utf-8", "replace"))
        with open(path, "rb") as handle:
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(os.fstat(handle.fileno()).st_size))
            self.end_headers()
            if self.command != "HEAD":
                shutil.copyfileobj(handle, self.wfile, 262144)

    dav_head = dav_get

    def dav_put(self, path):
        existed = os.path.exists(path)
        with open(path, "wb") as handle:
            for block in self.blocks():
                handle.write(block)
        self.reply(204 if existed else 201)

    def dav_mkcol(self, path):
        if os.path.exists(path):
            return self.reply(405)
        os.mkdir(path)
        self.reply(201)

    def dav_delete(self, path):
        if path == "/":
            raise PermissionError("root")
        if os.path.isdir(path) and not os.path.islink(path):
            shutil.rmtree(path)
        else:
            os.remove(path)
        self.reply(204)

    def dav_move(self, path):
        destination = self.headers.get("Destination")
        if not destination:
            raise ValueError("Destination missing")
        os.rename(path, self.target(destination))
        self.reply(201)

    def dav_propfind(self, path):
        for _ in self.blocks():
            pass
        info = os.lstat(path)
        items = [(path, info)]
        if stat.S_ISDIR(info.st_mode) and self.headers.get("Depth", "1") != "0":
            items += [(posixpath.join(path, n), os.lstat(posixpath.join(path, n))) for n in sorted(os.listdir(path))]
        parts = []
        for name, item in items:
            folder = stat.S_ISDIR(item.st_mode)
            href = quote(name.rstrip("/") + ("/" if folder else "")) or "/"
            kind = "<D:collection/>" if folder else ""
            parts.append("<D:response><D:href>%s</D:href><D:propstat><D:prop><D:displayname>%s</D:displayname>"
                         "<D:resourcetype>%s</D:resourcetype><D:getcontentlength>%d</D:getcontentlength>"
                         "<D:getlastmodified>%s</D:getlastmodified></D:prop><D:status>HTTP/1.1 200 OK</D:status>"
                         "</D:propstat></D:response>" % (escape(href), escape(posixpath.basename(name)), kind,
                                                         item.st_size, email.utils.formatdate(item.st_mtime, usegmt=True)))
        body = '<?xml version="1.0" encoding="utf-8"?><D:multistatus xmlns:D="DAV:">%s</D:multistatus>' % "".join(parts)
        self.reply(207, body.encode("utf-8", "replace"), "application/xml; charset=utf-8")


# WebDAV server over HTTP or HTTPS, with its own process per connection.
class DavServer(LimitedForking, socketserver.ForkingMixIn, HTTPServer):
    max_children = 60

    def __init__(self, address, tls, check=authenticate, throttle=None):
        self.tls, self.authenticate, self.throttle = tls, check, throttle
        super().__init__(address, DavHandler)

    def finish_request(self, request, client_address):
        if self.tls:                    # handshake in the child process, so nobody blocks the others
            request.settimeout(30)
            request = self.tls.wrap_socket(request, server_side=True)
        super().finish_request(request, client_address)


# --------------------------------------------------------------------- start
def tls_context(certificate="/etc/backupweb/tls.crt", key="/etc/backupweb/tls.key"):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(certificate, key)
    return context


def serve_all(servers):
    """Each protocol in its own process; if one stops, systemd restarts everything."""
    children = []
    for server in servers:
        pid = os.fork()
        if pid == 0:
            signal.signal(signal.SIGTERM, signal.SIG_DFL)
            server.serve_forever()
            os._exit(1)
        children.append(pid)
    try:
        os.wait()
    finally:
        for pid in children:
            try:
                os.kill(pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
    sys.exit(1)


# Starts the enabled protocols.
def main():
    config = backupadmin.read_json(CONFIG, {})
    backupadmin.quiet_tls_errors()
    tls = tls_context()
    servers = []
    throttle = Throttle(THROTTLE_DIR)
    if config.get("ftp") or config.get("ftps"):
        servers.append(FtpServer(("0.0.0.0", PORTS["ftp"]), tls, bool(config.get("ftp")), bool(config.get("ftps")),
                                 throttle=throttle))
    if config.get("http"):
        servers.append(DavServer(("0.0.0.0", PORTS["http"]), None, throttle=throttle))
    if config.get("https"):
        servers.append(DavServer(("0.0.0.0", PORTS["https"]), tls, throttle=throttle))
    if servers:
        serve_all(servers)


# ------------------------------------------------------------------ self-test
def selftest():
    """Real test on localhost, with chroot and dropping privileges. Only as root on Linux."""
    assert resolve("/a", "../../..") == "/" and resolve("/a", "b/../c") == "/a/c"
    if getattr(os, "geteuid", lambda: 1)() != 0:
        print("protocol self-test skipped (not root)")
        return
    import ftplib
    with tempfile.TemporaryDirectory() as temp:
        throttle = Throttle(os.path.join(temp, "throttle"))
        tickets = [throttle.attempt("10.0.0.1") for _ in range(ATTEMPTS)]
        assert all(tickets) and throttle.attempt("10.0.0.1") is None and throttle.attempt("10.0.0.2")
        throttle.success("10.0.0.1", tickets[0])
        assert throttle.attempt("10.0.0.1")
        jail = os.path.join(temp, "jail")
        os.makedirs(os.path.join(jail, "data"))
        os.chmod(jail, 0o755)                     # regardless of the umask of root
        os.chown(os.path.join(jail, "data"), 65534, 65534)
        open(os.path.join(temp, "secret"), "w").close()

        def check(name, password):
            return (jail, 65534, 65534) if (name, password) == ("u", "p") else None

        ftp = FtpServer(("127.0.0.1", 0), None, True, False, check)
        dav = DavServer(("127.0.0.1", 0), None, check)
        children = []
        for server in (ftp, dav):
            pid = os.fork()
            if pid == 0:
                server.serve_forever()
                os._exit(0)
            children.append(pid)
        try:
            client = ftplib.FTP()
            client.connect(*ftp.server_address, timeout=10)
            client.login("u", "p")
            client.cwd("data")
            client.mkd("sub")
            client.storbinary("STOR sub/f", io.BytesIO(b"hallo"))
            got = []
            client.retrbinary("RETR sub/f", got.append)
            assert b"".join(got) == b"hallo" and "sub" in client.nlst()
            client.cwd("/../..")
            assert client.pwd() == "/" and "secret" not in client.nlst()
            client.quit()

            def call(method, path, body=None, password="p"):
                connection = http.client.HTTPConnection(*dav.server_address, timeout=10)
                token = base64.b64encode(("u:" + password).encode()).decode()
                connection.request(method, path, body=body, headers={"Authorization": "Basic " + token})
                response = connection.getresponse()
                result = response.status, response.read()
                connection.close()
                return result

            assert call("MKCOL", "/data/d")[0] == 201
            assert call("PUT", "/data/d/f", b"dav")[0] == 201
            assert call("GET", "/data/d/f") == (200, b"dav")
            assert b"/data/d/f" in call("PROPFIND", "/data/d")[1]
            assert call("GET", "/../secret")[0] == 404
            assert call("GET", "/data/d/f", password="x")[0] == 401
        finally:
            for pid in children:
                os.kill(pid, signal.SIGTERM)
                os.waitpid(pid, 0)
            ftp.server_close()
            dav.server_close()
    print("protocol self-test passed")


if __name__ == "__main__":
    selftest() if "--selftest" in sys.argv else main()
