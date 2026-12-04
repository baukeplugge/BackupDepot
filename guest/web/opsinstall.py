"""Installs a dashboard with the appliance page into VCF Operations (suite-api).

Sign-in and content import are documented APIs. The layout of the import zip and the
Text Display widget are derived from the project sentania-labs/vcf-content-factory
and therefore not specified by Broadcom.
"""
import hashlib
import html
import http.client
import io
import json
import re
import secrets
import ssl
import time
import uuid
import zipfile

HOST = re.compile(r"^[A-Za-z0-9.-]{1,253}$")
MARKER = re.compile(r"^[0-9]+L\.v1$")
DASHBOARD_NAME = "Backup Depot"
API = "/suite-api/api/"


# Error that may be shown to the user.
class OpsError(ValueError):
    pass


# One line in the log of the backupweb service. Never pass passwords or tokens.
def log(message):
    print("operations: " + message, flush=True)


# SHA-256 fingerprint of a certificate in DER form.
def fingerprint(der):
    return ":".join("%02X" % b for b in hashlib.sha256(der).digest())


def _context():
    # Verification is done against the fingerprint confirmed by the administrator.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


# Fetches the fingerprint of a server, so the administrator can confirm it.
def server_fingerprint(host):
    connection = http.client.HTTPSConnection(host, 443, context=_context(), timeout=15)
    try:
        connection.connect()
        return fingerprint(connection.sock.getpeercert(binary_form=True))
    finally:
        connection.close()


# HTTPS to VCF Operations with a pinned certificate.
def https_transport(host, expected):
    def send(method, path, headers, body=None):
        connection = http.client.HTTPSConnection(host, 443, context=_context(), timeout=60)
        try:
            connection.connect()
            # Check the certificate first, only then send anything.
            if fingerprint(connection.sock.getpeercert(binary_form=True)) != expected:
                raise OpsError("The certificate of VCF Operations does not match the confirmed fingerprint.")
            connection.request(method, path, body=body, headers=headers)
            response = connection.getresponse()
            return response.status, response.read(50 * 1024 * 1024)
        finally:
            connection.close()
    return send


# Small client for the VCF Operations API.
class Client:
    def __init__(self, send):
        self.send = send
        self.token = None

    def call(self, method, path, body=None, content_type="application/json", accept="application/json"):
        headers = {"Accept": accept}
        if body is not None:
            headers["Content-Type"] = content_type
        if self.token:
            headers["Authorization"] = "OpsToken " + self.token
        status, data = self.send(method, API + path, headers, body)
        if status >= 300:
            detail = data[:300].decode("utf-8", "replace")
            raise OpsError("VCF Operations answered %d on %s: %s" % (status, path, detail))
        return data

    def get_json(self, path):
        data = self.call("GET", path)
        return json.loads(data) if data.strip() else {}

    def status(self, path):
        """Last export or import task; empty when there never was one."""
        try:
            return self.get_json(path)
        except OpsError:
            return {}

    # Signs in and keeps the token.
    def login(self, username, password, source):
        body = {"username": username, "password": password}
        if source:
            body["authSource"] = source
        self.token = json.loads(self.call("POST", "auth/token/acquire", json.dumps(body).encode()))["token"]

    # Waits until an import or export in Operations is done.
    def wait(self, path, previous, pause, attempts=60):
        seen = None
        for _ in range(attempts):
            current = self.get_json(path)
            state = current.get("state", "")
            if state != seen:
                log("%s state: %s" % (path, state or "none"))
                seen = state
            if current != previous and state in ("FINISHED", "FAILED"):
                if state == "FAILED":
                    raise OpsError("Task failed: %s" % json.dumps(current)[:400])
                return current
            time.sleep(pause)
        log("last answer on %s: %s" % (path, json.dumps(current)[:2000]))
        raise OpsError("VCF Operations did not finish the task in time.")

    def discover_owner(self, pause):
        """A trial export gives the marker name and the ID of the owner."""
        path = "content/operations/export"
        previous = self.status(path)
        self.call("POST", path, json.dumps({"scope": "CUSTOM", "contentTypes": ["DASHBOARDS"]}).encode())
        self.wait(path, previous, pause)
        data = self.call("GET", path + "/zip", accept="application/zip")
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            report_existing(archive)
            for name in archive.namelist():
                if MARKER.match(name):
                    return name, str(uuid.UUID(archive.read(name).decode().strip()))
        raise OpsError("The export from VCF Operations has no owner marker; the format is not recognised.")


def export_files(archive, prefix="", depth=0):
    """Every file in an export, also inside nested zips, as (path, content)."""
    for name in archive.namelist():
        data = archive.read(name)
        if depth < 3 and data.startswith(b"PK") and zipfile.is_zipfile(io.BytesIO(data)):
            with zipfile.ZipFile(io.BytesIO(data)) as inner:
                yield from export_files(inner, prefix + name + "!", depth + 1)
        else:
            yield prefix + name, data


def report_existing(archive):
    """Logs what Operations has stored for our dashboard. Diagnosis only, never fatal."""
    found = 0
    try:
        files = list(export_files(archive))
        log("trial export holds: %s" % ", ".join(path for path, _ in files if ".properties" not in path)[:1500])
        for path, data in files:
            try:
                document = json.loads(data)
                dashboards = [d for d in document["dashboards"] if d.get("name") == DASHBOARD_NAME]
            except (ValueError, KeyError, TypeError, AttributeError):
                continue                            # not a dashboard file
            for dashboard in dashboards:
                found += 1
                log("stored dashboard in %s: %s" % (path, json.dumps(
                    {k: v for k, v in dashboard.items() if k != "widgets"})[:1500]))
                log("stored widgets: %s" % json.dumps(dashboard.get("widgets"))[:1500])
                log("export entries: %s" % json.dumps(document.get("entries"))[:500])
        if not found:
            log("the trial export holds no dashboard named %s" % DASHBOARD_NAME)
    except Exception as error:
        log("could not read the trial export: %r" % error)
    return found


def widget_html(url, sso=False):
    """Frame with the appliance page, with a normal link in case Operations drops the frame."""
    page = html.escape(url, quote=True)
    # With VCF SSO on, the link starts that sign-in directly, so there is no login form in between.
    full = html.escape(url.split("?")[0] + ("sso/login" if sso else ""), quote=True)
    return ('<iframe src="%s" title="Backup Depot" width="100%%" height="760" style="border:0"></iframe>'
            '<p><a href="%s" target="_blank" rel="noopener">Open Backup Depot in a new tab</a></p>'
            % (page, full))


def build_content(marker, owner, username, url, now=None, sso=False):
    """Builds the import zip with a dashboard that shows the page in a Text Display."""
    now = int((now or time.time()) * 1000)
    dashboard_id = str(uuid.uuid5(uuid.NAMESPACE_URL, url))       # installing again overwrites
    widget = {
        "id": str(uuid.uuid5(uuid.NAMESPACE_URL, url + "#widget")),
        "type": "TextDisplay", "title": DASHBOARD_NAME, "collapsed": False, "height": 800,
        "gridsterCoords": {"x": 1, "y": 1, "w": 12, "h": 12},
        # VCF Operations 9 refuses Text mode with a URL, so HTML mode with own content.
        "config": {"editorData": widget_html(url, sso), "locationFile": "", "locationUrl": "", "refreshInterval": 300,
                   "refreshContent": {"refreshContent": False}, "title": DASHBOARD_NAME, "viewModeHTML": True},
    }
    dashboard = {
        "id": dashboard_id, "name": DASHBOARD_NAME, "namePath": "", "description": "SFTP backups and retention",
        "userId": owner, "lastUpdateUserId": owner, "shared": True, "temporary": False, "hidden": False,
        "locked": False, "disabled": False, "homeTab": False, "autoswitchEnabled": False,
        "creationTime": now, "lastUpdateTime": now, "importAttempts": 0, "importComplete": True,
        "columnCount": 1, "columnProportion": "1", "gridsterMaxColumns": 12, "rank": 0, "states": [],
        "dashboardNavigations": {}, "widgetInteractions": [], "widgets": [widget],
    }
    inner = io.BytesIO()
    with zipfile.ZipFile(inner, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("dashboard/dashboard.json", json.dumps(
            {"uuid": str(uuid.uuid4()), "entries": {"resourceKind": []}, "dashboards": [dashboard]}))
        for suffix in ("", "_es", "_fr", "_ja"):
            archive.writestr("dashboard/resources/resources%s.properties" % suffix, "")
    outer = io.BytesIO()
    with zipfile.ZipFile(outer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(marker, owner)
        archive.writestr("configuration.json", json.dumps(
            {"type": "CUSTOM", "dashboards": 1, "dashboardsByOwner": [{"owner": owner, "count": 1}]}))
        archive.writestr("usermappings.json", json.dumps(
            {"sources": [], "users": [{"userName": username, "userId": owner}]}))
        archive.writestr("dashboards/" + owner, inner.getvalue())
        archive.writestr("dashboardsharings/" + owner, json.dumps(
            [{"groupName": "Everyone", "sourceType": "LOCAL", "dashboards": [{"dashboardId": dashboard_id}]}]))
    return outer.getvalue()


# Uploads the dashboard package and waits for the result.
def import_content(client, content, pause):
    path = "content/operations/import"
    previous = client.status(path)
    boundary = "----backupweb" + secrets.token_hex(16)
    body = (("--%s\r\nContent-Disposition: form-data; name=\"contentFile\"; filename=\"content.zip\"\r\n"
             "Content-Type: application/zip\r\n\r\n") % boundary).encode() + content + (
                "\r\n--%s--\r\n" % boundary).encode()
    client.call("POST", path + "?force=true", body, "multipart/form-data; boundary=" + boundary)
    return client.wait(path, previous, pause)


def check_result(result):
    """FINISHED is not enough: skipped items also give that status."""
    summaries = result.get("operationSummaries") or []
    imported = sum(s.get("imported", 0) for s in summaries)
    skipped = sum(s.get("skipped", 0) for s in summaries)
    failed = sum(s.get("failed", 0) for s in summaries)
    if failed or skipped or not imported:
        raise OpsError("VCF Operations did not import the dashboard (imported %d, skipped %d, failed %d): %s"
                       % (imported, skipped, failed, json.dumps(result)[:400]))
    return imported


# Complete installation of the dashboard.
def install(send, username, password, source, url, pause=2, sso=False):
    client = Client(send)
    log("signing in as %r (source %r)" % (username, source or "local"))
    client.login(username, password, source)
    log("signed in; trial export to find the owner")
    marker, owner = client.discover_owner(pause)
    log("importing the dashboard for owner %s, page %s" % (owner, url))
    result = import_content(client, build_content(marker, owner, username, url, sso=sso), pause)
    log("import answer: %s" % json.dumps(result)[:2000])
    log("imported %d item(s)" % check_result(result))


def selftest():
    """Runs the installation against a simulated Operations API."""
    owner, calls, jobs = "11111111-2222-3333-4444-555555555555", [], {"export": 0, "import": 0}
    exported = io.BytesIO()
    with zipfile.ZipFile(exported, "w") as archive:
        archive.writestr("123L.v1", owner)
    uploaded = []
    outcome = {"imported": 1, "skipped": 0, "failed": 0}

    def fake(method, path, headers, body=None):
        calls.append((method, path, headers.get("Authorization")))
        if path.endswith("token/acquire"):
            return 200, b'{"token":"t0k"}'
        if path.endswith("export/zip"):
            return 200, exported.getvalue()
        kind = "export" if "export" in path else "import"
        if method == "POST":
            jobs[kind] += 1
            if kind == "import":
                uploaded.append(body)
            return 202, b""
        return 200, json.dumps({"state": "FINISHED", "id": jobs[kind], "operationSummaries": [outcome]}).encode()

    install(fake, "admin", "x", "", "https://bk.example/?embed=1", pause=0)
    assert calls[1][2] == "OpsToken t0k"
    start = uploaded[0].index(b"PK")
    with zipfile.ZipFile(io.BytesIO(uploaded[0][start:])) as archive:
        assert archive.read("123L.v1").decode() == owner
        with zipfile.ZipFile(io.BytesIO(archive.read("dashboards/" + owner))) as inner:
            widget = json.loads(inner.read("dashboard/dashboard.json"))["dashboards"][0]["widgets"][0]
    assert widget["config"]["viewModeHTML"] and not widget["config"]["locationUrl"]
    assert '<iframe src="https://bk.example/?embed=1"' in widget["config"]["editorData"]
    assert '<a href="https://bk.example/"' in widget["config"]["editorData"]
    with zipfile.ZipFile(io.BytesIO(uploaded[0][start:])) as archive:
        assert report_existing(archive) == 1        # finds the dashboard inside the nested zip
    assert '<a href="https://bk.example/sso/login"' in widget_html("https://bk.example/?embed=1", sso=True)
    outcome.update(imported=0, skipped=1)
    try:
        install(fake, "admin", "x", "", "https://bk.example/?embed=1", pause=0)
        raise AssertionError("skipped import not reported")
    except OpsError:
        pass
    print("VCF Operations self-test passed")
