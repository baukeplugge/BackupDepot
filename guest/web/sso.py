"""Sign in with VCF Single Sign-On: OpenID Connect, authorization code flow with PKCE.

All requests from the appliance to the identity broker use TLS with a certificate fingerprint
confirmed by the administrator. The ID token comes directly from the token endpoint over that
connection; OpenID Connect Core 3.1.3.7 then allows TLS validation instead of the signature.
"""
import base64
import hashlib
import http.client
import json
import secrets
import time
from urllib.parse import quote, urlencode, urlsplit

import opsinstall

DISCOVERY = "/.well-known/openid-configuration"
SCOPES = ("openid", "profile", "email", "group", "groups")
# Only these claims count. Deliberately not the display name: it is not unique.
USER_CLAIMS = ("preferred_username", "username", "acct", "upn", "email", "sub")
GROUP_CLAIMS = ("groups", "group_names", "group", "memberOf", "roles")


class SsoError(ValueError):
    pass


# Checks an https address and splits it into host, port and path.
def parts(url):
    split = urlsplit(url)
    if split.scheme != "https" or not split.hostname or split.username or split.query or split.fragment:
        raise SsoError("Use an https address, for example https://broker.example.com/acs/t/CUSTOMER")
    return split.hostname, split.port or 443, split.path


# Fingerprint of the identity broker, for the administrator to confirm.
def server_fingerprint(issuer):
    host, port, _ = parts(issuer)
    connection = http.client.HTTPSConnection(host, port, context=opsinstall._context(), timeout=15)
    try:
        connection.connect()
        return opsinstall.fingerprint(connection.sock.getpeercert(binary_form=True))
    finally:
        connection.close()


# HTTPS to the broker with a pinned certificate.
def https_transport(issuer, expected):
    home = parts(issuer)[:2]

    def send(method, url, headers, body=None):
        split = urlsplit(url)
        if split.scheme != "https" or (split.hostname, split.port or 443) != home:
            raise SsoError("The identity broker points to another server: %s" % split.netloc)
        connection = http.client.HTTPSConnection(home[0], home[1], context=opsinstall._context(), timeout=20)
        try:
            connection.connect()
            # Check the certificate first, only then send anything.
            if opsinstall.fingerprint(connection.sock.getpeercert(binary_form=True)) != expected:
                raise SsoError("The certificate of the identity broker does not match the confirmed fingerprint.")
            path = split.path + ("?" + split.query if split.query else "")
            connection.request(method, path, body=body, headers=headers)
            response = connection.getresponse()
            return response.status, response.read(1024 * 1024)
        finally:
            connection.close()
    return send


# Request that must return a JSON object.
def get_json(send, method, url, headers, body=None):
    status, data = send(method, url, headers, body)
    try:
        value = json.loads(data)
    except ValueError:
        value = None
    if status >= 300 or not isinstance(value, dict):
        detail = value.get("error_description") or value.get("error") if isinstance(value, dict) else None
        raise SsoError("The identity broker answered %d%s" % (status, ": %s" % str(detail)[:200] if detail else ""))
    return value


# Fetches and checks the OpenID discovery document.
def discover(send, issuer):
    document = get_json(send, "GET", issuer.rstrip("/") + DISCOVERY, {"Accept": "application/json"})
    if str(document.get("issuer", "")).rstrip("/") != issuer.rstrip("/"):
        raise SsoError("The issuer reported by the broker differs: %s" % document.get("issuer"))
    for key in ("authorization_endpoint", "token_endpoint"):
        if not str(document.get(key, "")).startswith("https://"):
            raise SsoError("The broker does not report %s." % key)
    return document


# Base64url without padding, as OAuth uses it.
def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def begin(document, client_id, redirect_uri):
    """Returns (address for the browser, secrets the appliance keeps itself)."""
    pending = {"state": secrets.token_urlsafe(24), "nonce": secrets.token_urlsafe(24), "verifier": secrets.token_urlsafe(48)}
    supported = document.get("scopes_supported") or ["openid", "profile", "email"]
    query = {"response_type": "code", "client_id": client_id, "redirect_uri": redirect_uri,
             "scope": " ".join(s for s in SCOPES if s == "openid" or s in supported),
             "state": pending["state"], "nonce": pending["nonce"], "code_challenge_method": "S256",
             "code_challenge": b64url(hashlib.sha256(pending["verifier"].encode()).digest())}
    url = document["authorization_endpoint"]
    return url + ("&" if "?" in url else "?") + urlencode(query), pending


def finish(send, document, settings, redirect_uri, code, pending, now=None):
    """Exchanges the code and returns the verified claims."""
    form = {"grant_type": "authorization_code", "code": code, "redirect_uri": redirect_uri,
            "code_verifier": pending["verifier"]}
    headers = {"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"}
    methods = document.get("token_endpoint_auth_methods_supported") or ["client_secret_basic"]
    if "client_secret_basic" in methods:
        pair = "%s:%s" % (quote(settings["clientId"], safe=""), quote(settings["clientSecret"], safe=""))
        headers["Authorization"] = "Basic " + base64.b64encode(pair.encode()).decode()
    else:
        form.update(client_id=settings["clientId"], client_secret=settings["clientSecret"])
    tokens = get_json(send, "POST", document["token_endpoint"], headers, urlencode(form))
    try:
        payload = tokens["id_token"].split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        audience = claims["aud"] if isinstance(claims["aud"], list) else [claims["aud"]]
        valid = (claims["iss"] == document["issuer"] and settings["clientId"] in audience
                 and claims["exp"] > (now or time.time()) - 60 and claims["nonce"] == pending["nonce"])
    except (KeyError, IndexError, TypeError, ValueError, AttributeError):
        raise SsoError("The identity broker sent an unreadable ID token.")
    if not valid:
        raise SsoError("The ID token is not meant for this sign-in (issuer, client, time or nonce).")
    if document.get("userinfo_endpoint") and tokens.get("access_token"):
        extra = get_json(send, "GET", document["userinfo_endpoint"],
                         {"Authorization": "Bearer " + tokens["access_token"], "Accept": "application/json"})
        if extra.get("sub") == claims.get("sub"):
            claims = dict(extra, **claims)
    return claims


# All text values of the named claims.
def values(claims, names):
    found = []
    for name in names:
        value = claims.get(name)
        found += [v for v in (value if isinstance(value, list) else [value]) if isinstance(v, str) and v]
    return found


# The name under which the user is shown.
def identity(claims):
    return (values(claims, USER_CLAIMS) or ["unknown"])[0]


def role_for(claims, settings):
    """'admin', 'viewer' or None. Whoever is on neither list does not get in."""
    mine = {v.casefold() for v in values(claims, USER_CLAIMS + GROUP_CLAIMS)}
    for role, key in (("admin", "admins"), ("viewer", "viewers")):
        if mine & {v.casefold() for v in settings.get(key, [])}:
            return role
    return None


# Checks the SSO settings from a request.
def check_settings(data, current):
    issuer = str(data.get("issuer", "")).strip()
    parts(issuer)
    settings = {"enabled": data.get("enabled") is True, "issuer": issuer,
                "clientId": str(data.get("clientId", "")).strip(),
                "clientSecret": str(data.get("clientSecret") or current.get("clientSecret", "")),
                "fingerprint": str(data.get("fingerprint", ""))}
    for key in ("admins", "viewers"):
        entries = data.get(key)
        if not isinstance(entries, list) or len(entries) > 50 or not all(isinstance(e, str) and 0 < len(e) <= 200 for e in entries):
            raise SsoError("Enter up to 50 users or groups, one per line.")
        settings[key] = entries
    if not settings["clientId"] or not settings["clientSecret"] or len(settings["fingerprint"]) != 95:
        raise SsoError("Enter the client ID and client secret, and confirm the certificate.")
    if settings["enabled"] and not (settings["admins"] or settings["viewers"]):
        raise SsoError("Add at least one user or group, otherwise nobody can sign in with SSO.")
    return settings


def selftest():
    """Complete sign-in against a simulated identity broker."""
    issuer = "https://broker.example/acs/t/X"
    document = {"issuer": issuer, "authorization_endpoint": issuer + "/authorize", "token_endpoint": issuer + "/token",
                "userinfo_endpoint": issuer + "/userinfo", "scopes_supported": ["openid", "group"]}
    settings = check_settings({"enabled": True, "issuer": issuer, "clientId": "id", "clientSecret": "s e:c",
                               "fingerprint": ":".join(["AA"] * 32), "admins": ["VCF-Admins"], "viewers": ["jan@example"]}, {})
    url, pending = begin(document, "id", "https://bk.example/sso/callback")
    assert url.startswith(issuer + "/authorize?") and "code_challenge_method=S256" in url and "scope=openid+group" in url
    good = {"iss": issuer, "aud": "id", "exp": 2000, "nonce": pending["nonce"], "sub": "u1"}

    def broker(token_claims):
        def send(method, url, headers, body=None):
            if url.endswith("/token"):
                assert "code_verifier=" in body and headers["Authorization"].startswith("Basic ")
                token = "x." + b64url(json.dumps(token_claims).encode()) + ".y"
                return 200, json.dumps({"id_token": token, "access_token": "a"}).encode()
            return 200, json.dumps({"sub": "u1", "group_names": ["vcf-admins"], "nonce": "other"}).encode()
        return send

    claims = finish(broker(good), document, settings, "r", "c", pending, now=1000)
    assert role_for(claims, settings) == "admin" and claims["nonce"] == pending["nonce"] and identity(claims) == "u1"
    assert role_for({"email": "Jan@Example"}, settings) == "viewer"
    assert role_for({"name": "VCF-Admins", "sub": "u2"}, settings) is None
    for change in ({"iss": "https://evil"}, {"aud": "other"}, {"exp": 1}, {"nonce": "x"}):
        try:
            finish(broker(dict(good, **change)), document, settings, "r", "c", pending, now=1000)
            raise AssertionError("token accepted: %r" % change)
        except SsoError:
            pass
    for bad in ("http://broker.example", "https://a@broker.example", "broker"):
        try:
            parts(bad)
            raise AssertionError("address accepted: %r" % bad)
        except SsoError:
            pass
    print("VCF SSO self-test passed")
