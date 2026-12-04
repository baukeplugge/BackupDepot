"""Creates the Microsoft 365 app registration for e-mail with a temporary sign-in of an administrator.

Device code flow: the administrator signs in at Microsoft, the appliance never sees the password. The
token stays in memory, no refresh token is requested, and nothing of the sign-in is stored.
"""
import base64
import json
import time
import urllib.error
import urllib.parse
import urllib.request

import notify

# Public client "Microsoft Graph Command Line Tools" of Microsoft: the application that is signed in to.
CLIENT = "14d82eec-204b-4c2f-b7e8-296a70dab67e"
LOGIN = "https://login.microsoftonline.com/%s/oauth2/v2.0/%s"
GRAPH = "https://graph.microsoft.com/v1.0"
# Without a tenant Microsoft takes the home tenant of whoever signs in.
ANY_TENANT = "organizations"
GRAPH_APP = "00000003-0000-0000-c000-000000000000"
SECRET_DAYS = 365


def send(method, url, body=None, headers=None):
    """One HTTPS request; returns (status, answer as a dictionary)."""
    request = urllib.request.Request(url, data=body, headers=headers or {}, method=method)
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            status, raw = response.status, response.read(500000)
    except urllib.error.HTTPError as error:
        status, raw = error.code, error.read(100000)
    except OSError as error:
        raise ValueError("Cannot reach %s: %s" % (urllib.parse.urlsplit(url).hostname, error))
    try:
        answer = json.loads(raw) if raw else {}
    except ValueError:
        answer = {}
    return status, answer if isinstance(answer, dict) else {}


def explain(answer, status):
    error = answer.get("error")
    text = answer.get("error_description") or (error.get("message") if isinstance(error, dict) else error)
    return "Microsoft answered %d: %s" % (status, (str(text or "no explanation").splitlines() or [""])[0][:300])


def form(url, fields, request):
    return request("POST", url, urllib.parse.urlencode(fields).encode(),
                   {"Content-Type": "application/x-www-form-urlencoded"})


def start(tenant, grant, request=send):
    """Asks for a code. grant: also give consent for Mail.Send to every mailbox."""
    if tenant and not (notify.GUID.match(tenant) or notify.HOST.match(tenant)):
        raise ValueError("Enter the tenant ID or domain, or leave it empty.")
    rights = ["Application.ReadWrite.All"] + (["AppRoleAssignment.ReadWrite.All"] if grant else [])
    # openid: the answer then says which tenant was signed in to.
    scope = " ".join(["openid"] + ["https://graph.microsoft.com/" + r for r in rights])
    status, answer = form(LOGIN % (tenant or ANY_TENANT, "devicecode"), {"client_id": CLIENT, "scope": scope}, request)
    if status != 200:
        raise ValueError(explain(answer, status))
    return {"device": answer["device_code"], "code": answer["user_code"], "url": answer["verification_uri"],
            "interval": max(5, int(answer.get("interval", 5))),
            "expires": time.time() + min(900, int(answer.get("expires_in", 900)))}


def signed_in_tenant(id_token):
    """The tenant ID in the ID token; it came straight from Microsoft over TLS."""
    try:
        part = id_token.split(".")[1]
        tenant = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))["tid"]
    except (AttributeError, IndexError, KeyError, TypeError, ValueError):
        return ""
    return tenant if notify.GUID.match(str(tenant)) else ""


def poll(tenant, device, request=send):
    """(access token, tenant ID), or None while the administrator has not finished signing in."""
    status, answer = form(LOGIN % (tenant or ANY_TENANT, "token"), {
        "client_id": CLIENT, "device_code": device,
        "grant_type": "urn:ietf:params:oauth:grant-type:device_code"}, request)
    if status == 200:
        found = tenant or signed_in_tenant(answer.get("id_token"))
        if not found:
            raise ValueError("The sign-in did not say which tenant it was. Fill in the tenant and start again.")
        return answer["access_token"], found
    if answer.get("error") in ("authorization_pending", "slow_down"):
        return None
    if answer.get("error") == "authorization_declined":
        raise ValueError("The sign-in was refused.")
    if answer.get("error") == "expired_token":
        raise ValueError("The code expired. Start again.")
    raise ValueError(explain(answer, status))


def create(token, host_name, grant, request=send, pause=time.sleep):
    """App registration, service principal, client secret and optionally Mail.Send for every mailbox."""
    def graph(method, path, body=None, attempts=1):
        headers = {"Authorization": "Bearer " + token, "Content-Type": "application/json"}
        for attempt in range(attempts):
            status, answer = request(method, GRAPH + path, None if body is None else json.dumps(body).encode(), headers)
            if status < 300:
                return answer
            # A new object takes a few seconds to appear everywhere.
            if status not in (400, 404) or attempt == attempts - 1:
                raise ValueError(explain(answer, status))
            pause(3)

    new = {"displayName": ("Backup Depot (%s)" % host_name)[:120], "signInAudience": "AzureADMyOrg"}
    if grant:
        found = graph("GET", "/servicePrincipals?$filter=appId%%20eq%%20'%s'&$select=id,appRoles" % GRAPH_APP)
        api = found["value"][0]
        role = next(r["id"] for r in api["appRoles"]
                    if r["value"] == "Mail.Send" and "Application" in r["allowedMemberTypes"])
        new["requiredResourceAccess"] = [{"resourceAppId": GRAPH_APP, "resourceAccess": [{"id": role, "type": "Role"}]}]
    app = graph("POST", "/applications", new)
    try:
        principal = graph("POST", "/servicePrincipals", {"appId": app["appId"]}, attempts=5)
        if grant:
            graph("POST", "/servicePrincipals/%s/appRoleAssignedTo" % api["id"],
                  {"principalId": principal["id"], "resourceId": api["id"], "appRoleId": role}, attempts=5)
        expires = int(time.time()) + SECRET_DAYS * 86400
        secret = graph("POST", "/applications/%s/addPassword" % app["id"], {"passwordCredential": {
            "displayName": "Backup Depot",
            "endDateTime": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(expires))}}, attempts=5)
    except (ValueError, KeyError) as error:
        try:
            graph("DELETE", "/applications/%s" % app["id"], attempts=3)      # no half set up application
        except ValueError:
            raise ValueError("%s. Delete the app registration %s yourself." % (error, new["displayName"]))
        raise ValueError(str(error))
    return {"clientId": app["appId"], "objectId": principal["id"], "secret": secret["secretText"],
            "expires": expires, "name": new["displayName"]}


def selftest():
    """Runs against a simulated Microsoft."""
    calls, fail = [], []
    tid = "11111111-2222-3333-4444-555555555555"
    claims = base64.urlsafe_b64encode(json.dumps({"tid": tid}).encode()).decode().rstrip("=")

    def fake(method, url, body=None, headers=None):
        calls.append((method, url.split("?")[0]))
        if url.endswith("/devicecode"):
            return 200, {"device_code": "d", "user_code": "ABC", "verification_uri": "https://microsoft.com/devicelogin"}
        if url.endswith("/token"):
            return (400, {"error": "authorization_pending"}) if len(calls) < 3 else (200, {"access_token": "t", "id_token": "h.%s.s" % claims})
        if "$filter" in url:
            return 200, {"value": [{"id": "graph", "appRoles": [
                {"id": "r1", "value": "Mail.Send", "allowedMemberTypes": ["Application"]}]}]}
        if url.endswith("/applications"):
            return 201, {"id": "obj", "appId": "app"}
        if url.endswith("/addPassword"):
            return (403, {"error": {"message": "no"}}) if fail else (200, {"secretText": "s3cret"})
        return (204, {}) if method == "DELETE" else (201, {"id": "sp"})

    assert start("contoso.com", False, fake)["code"] == "ABC"
    assert poll("contoso.com", "d", fake) is None and poll("contoso.com", "d", fake) == ("t", "contoso.com")
    assert poll("", "d", fake) == ("t", tid) and signed_in_tenant("x") == "" and signed_in_tenant(None) == ""
    assert start("", False, fake)["code"] == "ABC" and "/organizations/" in calls[-1][1]
    try:
        start("a/b", False, fake)
        raise AssertionError("tenant accepted")
    except ValueError:
        pass
    del calls[:]
    result = create("t", "host", False, fake)
    assert result["secret"] == "s3cret" and result["objectId"] == "sp"
    assert not any("appRoleAssignedTo" in url for _, url in calls)
    del calls[:]
    create("t", "host", True, fake)
    assert any("appRoleAssignedTo" in url for _, url in calls)
    fail.append(True)
    try:
        create("t", "host", False, fake, pause=lambda seconds: None)
        raise AssertionError("failure ignored")
    except ValueError:
        assert calls[-1] == ("DELETE", GRAPH + "/applications/obj")
