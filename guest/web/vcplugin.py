"""Registers the appliance as a remote plug-in of the vSphere Client (vim25 SOAP API).

Same Extension record as Register-VCenterPlugin.ps1: client type vsphere-client-remote
with the manifest URL and the SHA-256 fingerprint of the appliance certificate.
"""
import http.client
import json
import re
import ssl
import time
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape

import opsinstall
from appversion import VERSION

KEY = "local.backupappliance.plugin"
CERTIFICATE = "/etc/backupweb/tls.crt"


class VCenterError(ValueError):
    pass


# Fingerprint of the own certificate; vCenter trusts the plug-in based on it.
def own_fingerprint(path=CERTIFICATE):
    with open(path, encoding="ascii") as handle:
        pem = handle.read()
    block = re.search("-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", pem, re.S).group(0)
    return opsinstall.fingerprint(ssl.PEM_cert_to_DER_cert(block))


def https_transport(host, expected):
    """Sends SOAP requests and remembers the session cookie; certificate is pinned."""
    cookie = {}

    def send(body):
        connection = http.client.HTTPSConnection(host, 443, context=opsinstall._context(), timeout=60)
        try:
            connection.connect()
            if opsinstall.fingerprint(connection.sock.getpeercert(binary_form=True)) != expected:
                raise VCenterError("The certificate of vCenter does not match the confirmed fingerprint.")
            headers = {"Content-Type": "text/xml; charset=utf-8", "SOAPAction": "urn:vim25/8.0.0.0"}
            headers.update(cookie)
            connection.request("POST", "/sdk", body=body, headers=headers)
            response = connection.getresponse()
            received = response.getheader("Set-Cookie")
            if received:
                cookie["Cookie"] = received.split(";")[0]
            return response.status, response.read(5 * 1024 * 1024)
        finally:
            connection.close()
    return send


# One vim25 SOAP call; a fault becomes a VCenterError.
def call(send, method, kind, reference, arguments=""):
    envelope = ('<?xml version="1.0" encoding="UTF-8"?>'
                '<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/">'
                '<soapenv:Body><%s xmlns="urn:vim25"><_this type="%s">%s</_this>%s</%s></soapenv:Body>'
                '</soapenv:Envelope>') % (method, kind, escape(reference), arguments, method)
    status, data = send(envelope.encode("utf-8"))
    try:
        root = ET.fromstring(data)
    except ET.ParseError:
        raise VCenterError("vCenter answered %d on %s without a valid SOAP response." % (status, method))
    fault = root.find(".//faultstring")
    if status >= 300 or fault is not None:
        text = fault.text if fault is not None and fault.text else "HTTP %d" % status
        raise VCenterError("vCenter refused %s: %s" % (method, text[:300]))
    return root


# XML element with escaped text.
def element(name, value):
    return "<%s>%s</%s>" % (name, escape(value), name)


# The Extension record that describes the plug-in in vCenter.
def extension_xml(url, thumbprint, now):
    description = "<description><label>Backup Depot</label><summary>SFTP backups and retention</summary></description>"
    # The order of the elements is fixed by the vim25 schema.
    server = ("<server>" + element("url", url) + description + element("company", "Local")
              + element("type", "MANIFEST_SERVER") + element("adminEmail", "admin@localhost")
              + element("serverThumbprint", thumbprint) + "</server>")
    client = ("<client>" + element("version", VERSION) + description + element("company", "Local")
              + element("type", "vsphere-client-remote") + element("url", url) + "</client>")
    return ("<extension>" + description + element("key", KEY) + element("company", "Local")
            + element("version", VERSION) + server + client
            + element("lastHeartbeatTime", time.strftime("%Y-%m-%dT%H:%M:%SZ", now)) + "</extension>")


def run(send, username, password, url=None, thumbprint=None):
    """With url: register or update. Without url: remove."""
    def moref(root, name):
        node = root.find(".//{urn:vim25}" + name)
        if node is None or not node.text:
            raise VCenterError("vCenter did not report %s." % name)
        return node.text

    content = call(send, "RetrieveServiceContent", "ServiceInstance", "ServiceInstance")
    sessions = moref(content, "sessionManager")
    manager = moref(content, "extensionManager")
    call(send, "Login", "SessionManager", sessions, element("userName", username) + element("password", password))
    try:
        found = call(send, "FindExtension", "ExtensionManager", manager, element("extensionKey", KEY))
        exists = found.find(".//{urn:vim25}returnval") is not None
        if url is None:
            if not exists:
                raise VCenterError("The plug-in is not registered in this vCenter.")
            call(send, "UnregisterExtension", "ExtensionManager", manager, element("extensionKey", KEY))
        else:
            method = "UpdateExtension" if exists else "RegisterExtension"
            call(send, method, "ExtensionManager", manager, extension_xml(url, thumbprint, time.gmtime()))
    finally:
        try:
            call(send, "Logout", "SessionManager", sessions)
        except (VCenterError, OSError, http.client.HTTPException):
            pass


# --- Sign in with the vSphere Client session ----------------------------------
# The page in the vSphere Client passes on its plug-in session. The appliance exchanges it at
# vCenter for a one-time clone ticket, clones the session of the user with it,
# reads name and rights, and logs the clone out right away.
CLONE_PATH = "/api/ui/vcenter/session/clone-ticket"
ADMIN_PRIVILEGES = ("Authorization.ModifyPermissions", "Extension.Register")
SESSION_TOKEN = re.compile(r"^[\x21-\x7e]{8,4096}$")


def instance_uuid(send):
    """GUID of this vCenter; no login is needed for this."""
    content = call(send, "RetrieveServiceContent", "ServiceInstance", "ServiceInstance")
    node = content.find(".//{urn:vim25}about/{urn:vim25}instanceUuid")
    if node is None or not node.text:
        raise VCenterError("vCenter did not report its instance UUID.")
    return node.text


# JSON requests to vCenter with a pinned certificate.
def rest_transport(host, expected):
    def post(path, headers, body):
        connection = http.client.HTTPSConnection(host, 443, context=opsinstall._context(), timeout=30)
        try:
            connection.connect()
            if opsinstall.fingerprint(connection.sock.getpeercert(binary_form=True)) != expected:
                raise VCenterError("The certificate of vCenter does not match the confirmed fingerprint. "
                                   "Register the plug-in again.")
            connection.request("POST", path, body=body, headers=headers)
            response = connection.getresponse()
            return response.status, response.read(64 * 1024)
        finally:
            connection.close()
    return post


# Trades the plug-in session for a one-time clone ticket.
def clone_ticket(post, session_token, uuid):
    if not SESSION_TOKEN.fullmatch(session_token):
        raise VCenterError("The vSphere Client did not provide a usable session.")
    status, data = post(CLONE_PATH, {"Content-Type": "application/json", "Accept": "application/json",
                                     "vmware-api-session-id": session_token}, json.dumps({"vc_guid": uuid}))
    try:
        ticket = json.loads(data)["session_clone_ticket"]
    except (ValueError, KeyError, TypeError):
        ticket = None
    if status >= 300 or not isinstance(ticket, str):
        detail = data.decode("utf-8", "replace").strip()[:200]
        raise VCenterError("vCenter gave no session ticket (HTTP %d) %s" % (status, detail))
    return ticket


def session_user(send, post, session_token, uuid):
    """Returns (user name, is vCenter administrator)."""
    ticket = clone_ticket(post, session_token, uuid)
    content = call(send, "RetrieveServiceContent", "ServiceInstance", "ServiceInstance")
    found = {}
    for name in ("sessionManager", "authorizationManager", "rootFolder"):
        node = content.find(".//{urn:vim25}" + name)
        if node is None or not node.text:
            raise VCenterError("vCenter did not report %s." % name)
        found[name] = node.text
    sessions = found["sessionManager"]
    session = call(send, "CloneSession", "SessionManager", sessions, element("cloneTicket", ticket))
    try:
        user = session.find(".//{urn:vim25}returnval/{urn:vim25}userName")
        key = session.find(".//{urn:vim25}returnval/{urn:vim25}key")
        if user is None or not user.text or key is None or not key.text:
            raise VCenterError("vCenter did not report who this session belongs to.")
        arguments = ('<entity type="Folder">%s</entity>' % escape(found["rootFolder"])
                     + element("sessionId", key.text)
                     + "".join(element("privId", p) for p in ADMIN_PRIVILEGES))
        answer = call(send, "HasPrivilegeOnEntity", "AuthorizationManager", found["authorizationManager"], arguments)
        granted = [node.text for node in answer.iter("{urn:vim25}returnval")]
        return user.text, granted == ["true"] * len(ADMIN_PRIVILEGES)
    finally:
        try:
            call(send, "Logout", "SessionManager", sessions)
        except (VCenterError, OSError, http.client.HTTPException):
            pass


def signin_selftest():
    def envelope(method, inner):
        return 200, ('<e:Envelope xmlns:e="http://schemas.xmlsoap.org/soap/envelope/"><e:Body>'
                     '<%sResponse xmlns="urn:vim25">%s</%sResponse></e:Body></e:Envelope>'
                     % (method, inner, method)).encode()

    def vcenter(answers, calls):
        def send(body):
            method = ET.fromstring(body)[0][0].tag.split("}")[1]
            calls.append(method)
            return envelope(method, {
                "RetrieveServiceContent": "<returnval><rootFolder>group-d1</rootFolder><sessionManager>S</sessionManager>"
                                          "<authorizationManager>A</authorizationManager>"
                                          "<about><instanceUuid>u-1</instanceUuid></about></returnval>",
                "CloneSession": "<returnval><key>k</key><userName>VSPHERE.LOCAL\\Jan</userName></returnval>",
                "HasPrivilegeOnEntity": "".join("<returnval>%s</returnval>" % a for a in answers),
            }.get(method, ""))
        return send

    def post(path, headers, body):
        assert path == CLONE_PATH and headers["vmware-api-session-id"] == "session-token"
        assert json.loads(body) == {"vc_guid": "u-1"}
        return 201, b'{"session_clone_ticket": "ticket"}'

    calls = []
    assert instance_uuid(vcenter([], calls)) == "u-1"
    del calls[:]
    assert session_user(vcenter(["true", "true"], calls), post, "session-token", "u-1") == ("VSPHERE.LOCAL\\Jan", True)
    assert calls == ["RetrieveServiceContent", "CloneSession", "HasPrivilegeOnEntity", "Logout"], calls
    assert session_user(vcenter(["true", "false"], []), post, "session-token", "u-1")[1] is False
    for bad_post, token in ((lambda *a: (401, b"no"), "session-token"), (post, "x\r\ny: z-long-enough")):
        try:
            clone_ticket(bad_post, token, "u-1")
            raise AssertionError("session accepted")
        except VCenterError:
            pass
    print("vSphere Client sign-in self-test passed")


def selftest():
    """Runs registering and removing against a simulated vCenter."""
    calls, registered = [], []

    def fake(body):
        root = ET.fromstring(body)
        method = root[0][0].tag.split("}")[1]
        calls.append(method)
        inner = ""
        if method == "RetrieveServiceContent":
            inner = "<returnval><sessionManager>S</sessionManager><extensionManager>E</extensionManager></returnval>"
        if method == "FindExtension" and registered:
            inner = "<returnval><key>x</key></returnval>"
        if method in ("RegisterExtension", "UpdateExtension"):
            registered.append(body.decode())
        return 200, ('<e:Envelope xmlns:e="http://schemas.xmlsoap.org/soap/envelope/"><e:Body>'
                     '<%sResponse xmlns="urn:vim25">%s</%sResponse></e:Body></e:Envelope>'
                     % (method, inner, method)).encode()

    run(fake, "a<b", "p&w", "https://bk.example/plugin.json", "AA:BB")
    assert calls == ["RetrieveServiceContent", "Login", "FindExtension", "RegisterExtension", "Logout"], calls
    assert "<serverThumbprint>AA:BB</serverThumbprint>" in registered[0]
    assert "vsphere-client-remote" in registered[0]
    del calls[:]
    run(fake, "a", "b", "https://bk.example/plugin.json", "AA:BB")
    assert "UpdateExtension" in calls
    del calls[:]
    run(fake, "a", "b")
    assert "UnregisterExtension" in calls
    print("vCenter plug-in self-test passed")
    signin_selftest()
