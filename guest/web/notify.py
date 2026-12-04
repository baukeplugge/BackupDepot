"""Warnings about missed backups and a full disk, sent by e-mail and/or webhook. Standard library only."""
import json
import re
import smtplib
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from email.message import EmailMessage

ADDRESS = re.compile(r"^[^@\s,;<>\"]{1,64}@[A-Za-z0-9.-]{1,190}\Z")
HOST = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?\Z")
WEBHOOK = re.compile(r"^https?://[^\s\"<>]{1,500}\Z")
SECURITY = ("none", "starttls", "tls")
GUID = re.compile(r"^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}\Z")
LOGIN = "https://login.microsoftonline.com/%s/oauth2/v2.0/token"
GRAPH = "https://graph.microsoft.com/v1.0/users/%s/sendMail"
REPEAT_SECONDS = 24 * 3600      # remind while a problem stays
DEFAULTS = {"expect": {}, "diskPercent": 90, "webhook": "", "smtpHost": "", "smtpPort": 25,
            "smtpSecurity": "none", "smtpUser": "", "smtpPassword": "", "sender": "", "recipients": [],
            "mailMethod": "smtp", "graphTenant": "", "graphClientId": "", "graphSecret": "",
            "graphObjectId": "", "graphExpires": 0,
            "checkContent": True, "forecastDays": 14, "report": False, "reportDay": 0}


def with_defaults(settings):
    return dict(DEFAULTS, **(settings or {}))


def check_settings(data, current):
    """Checks the settings from a request. An empty mail password keeps the stored one."""
    current = with_defaults(current)
    if not isinstance(data, dict):
        raise ValueError("Invalid notification settings.")
    expect = data.get("expect", current["expect"])
    if not isinstance(expect, dict) or not all(
            isinstance(k, str) and type(v) is int and 0 <= v <= 8760 for k, v in expect.items()):
        raise ValueError("Maximum age: whole hours from 0 (off) to 8760.")
    percent = data.get("diskPercent", current["diskPercent"])
    if type(percent) is not int or not 0 <= percent <= 99:
        raise ValueError("Disk warning: a percentage from 0 (off) to 99.")
    forecast = data.get("forecastDays", current["forecastDays"])
    if type(forecast) is not int or not 0 <= forecast <= 365:
        raise ValueError("Forecast warning: days from 0 (off) to 365.")
    day = data.get("reportDay", current["reportDay"])
    if type(day) is not int or not 0 <= day <= 6:
        raise ValueError("Choose a day of the week for the report.")
    webhook = str(data.get("webhook", "")).strip()
    if webhook and not WEBHOOK.match(webhook):
        raise ValueError("The webhook must be an address starting with https:// or http://")
    method = data.get("mailMethod", "smtp")
    if method not in ("smtp", "graph"):
        raise ValueError("Send e-mail with smtp or graph.")
    graph = method == "graph"
    entered = str(data.get("graphSecret", ""))
    tenant = str(data.get("graphTenant", "")).strip() if graph else ""
    client = str(data.get("graphClientId", "")).strip() if graph else ""
    secret = str(data.get("graphSecret", "")) if graph else ""
    host = "" if graph else str(data.get("smtpHost", "")).strip()
    port = data.get("smtpPort", 25)
    security = data.get("smtpSecurity", "none")
    user = str(data.get("smtpUser", "")).strip()
    sender = str(data.get("sender", "")).strip()
    recipients = data.get("recipients", [])
    if not isinstance(recipients, list) or len(recipients) > 10 or not all(
            isinstance(r, str) and ADDRESS.match(r) for r in recipients):
        raise ValueError("Enter up to 10 valid e-mail addresses.")
    if host:
        if not HOST.match(host) or type(port) is not int or not 1 <= port <= 65535 or security not in SECURITY:
            raise ValueError("Enter a mail server, a port and none, starttls or tls.")
        if not ADDRESS.match(sender) or not recipients:
            raise ValueError("E-mail needs a sender address and at least one recipient.")
    if graph:
        if not secret and tenant == current["graphTenant"] and client == current["graphClientId"]:
            secret = current["graphSecret"]     # only for the same application
        if not (GUID.match(tenant) or HOST.match(tenant)) or not GUID.match(client):
            raise ValueError("Enter the tenant ID (or domain) and the application (client) ID.")
        if not secret or len(secret) > 500:
            raise ValueError("Enter the client secret (the value, not the secret ID).")
        if not ADDRESS.match(sender) or not recipients:
            raise ValueError("E-mail needs a sender address and at least one recipient.")
    password = str(data.get("smtpPassword", ""))
    if not password and user and user == current["smtpUser"] and host == current["smtpHost"]:
        password = current["smtpPassword"]      # never send a stored password to another server
    if user and password and security == "none":
        raise ValueError("A mail password needs starttls or tls.")
    # What the automatic setup recorded stays with the same application and secret.
    same = graph and client == current["graphClientId"]
    return {"graphObjectId": current["graphObjectId"] if same else "",
            "graphExpires": current["graphExpires"] if same and not entered else 0,
            "expect": {k: v for k, v in expect.items() if v}, "diskPercent": percent, "webhook": webhook,
            "smtpHost": host, "smtpPort": port if host else 25, "smtpSecurity": security if host else "none",
            "smtpUser": user if host else "", "smtpPassword": password if host and user else "",
            "sender": sender, "recipients": recipients,
            "mailMethod": method, "graphTenant": tenant, "graphClientId": client, "graphSecret": secret,
            "checkContent": data.get("checkContent", current["checkContent"]) is True,
            "forecastDays": forecast, "report": data.get("report", current["report"]) is True, "reportDay": day}


def overdue(latest, hours, now):
    """latest: time of the newest backup or None; hours: maximum age, 0 = not watched."""
    return bool(hours) and (latest is None or now - latest > hours * 3600)


def report_due(settings, last_week, now):
    """The week to report, or None. now: a time.struct_time in local time."""
    week = "%d-%d" % (now.tm_year, (now.tm_yday - now.tm_wday + 6) // 7)
    if settings["report"] and now.tm_wday == settings["reportDay"] and now.tm_hour >= 7 and week != last_week:
        return week
    return None


def configured(settings):
    return bool(settings["webhook"] or settings["smtpHost"] or settings["mailMethod"] == "graph")


def send_mail(settings, subject, text):
    mail = EmailMessage()
    mail["Subject"], mail["From"], mail["To"] = subject, settings["sender"], ", ".join(settings["recipients"])
    mail.set_content(text)
    context = ssl.create_default_context()
    if settings["smtpSecurity"] == "tls":
        link = smtplib.SMTP_SSL(settings["smtpHost"], settings["smtpPort"], timeout=20, context=context)
    else:
        link = smtplib.SMTP(settings["smtpHost"], settings["smtpPort"], timeout=20)
    with link:
        if settings["smtpSecurity"] == "starttls":
            link.starttls(context=context)
        if settings["smtpUser"]:
            link.login(settings["smtpUser"], settings["smtpPassword"])
        link.send_message(mail)


def post(url, body, headers):
    """HTTPS POST that returns the answer; an error carries the explanation of Microsoft."""
    try:
        with urllib.request.urlopen(urllib.request.Request(url, data=body, headers=headers), timeout=20) as response:
            return response.read(100000)
    except urllib.error.HTTPError as error:
        try:
            answer = json.loads(error.read(100000))
            detail = answer.get("error_description") or answer["error"]["message"]
        except (ValueError, KeyError, TypeError, AttributeError):
            detail = error.reason
        raise ValueError("%s answered %d: %s" % (urllib.parse.urlsplit(url).hostname, error.code,
                                                 str(detail).splitlines()[0] if detail else ""))


def send_graph(settings, subject, text, request=post):
    """Microsoft 365: sign in as the application, then send as the sender mailbox."""
    answer = request(LOGIN % urllib.parse.quote(settings["graphTenant"], safe=""), urllib.parse.urlencode({
        "client_id": settings["graphClientId"], "client_secret": settings["graphSecret"],
        "scope": "https://graph.microsoft.com/.default", "grant_type": "client_credentials"}).encode(),
        {"Content-Type": "application/x-www-form-urlencoded"})
    token = json.loads(answer)["access_token"]
    message = {"subject": subject, "body": {"contentType": "Text", "content": text},
               "toRecipients": [{"emailAddress": {"address": r}} for r in settings["recipients"]]}
    request(GRAPH % urllib.parse.quote(settings["sender"], safe="@"),
            json.dumps({"message": message, "saveToSentItems": False}).encode(),
            {"Content-Type": "application/json", "Authorization": "Bearer " + token})


def send_webhook(settings, subject, text):
    body = json.dumps({"text": "%s\n%s" % (subject, text), "subject": subject}).encode()
    request = urllib.request.Request(settings["webhook"], data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=20) as response:
        response.read(1000)


def deliver(settings, subject, text):
    """Sends over every configured channel; returns (number sent, error messages)."""
    sent, errors = 0, []
    graph = settings["mailMethod"] == "graph"
    for name, wanted, function in (("e-mail", graph or settings["smtpHost"], send_graph if graph else send_mail),
                                   ("webhook", settings["webhook"], send_webhook)):
        if not wanted:
            continue
        try:
            function(settings, subject, text)
            sent += 1
        except Exception as error:      # smtplib and urllib raise many kinds
            errors.append("%s failed: %s" % (name, str(error)[:200]))
    return sent, errors


def due(problems, sent, now):
    """problems: {key: text}. Returns (lines to send, new record of what was sent)."""
    lines, record = [], {}
    for key, text in sorted(problems.items()):
        last = sent.get(key, {}).get("time", 0)
        if now - last >= REPEAT_SECONDS:
            lines.append("PROBLEM: " + text)
            record[key] = {"time": now, "text": text}
        else:
            record[key] = sent[key]
    for key, entry in sorted(sent.items()):
        if key not in problems:
            lines.append("RESOLVED: " + entry.get("text", key))
    return lines, record


def selftest():
    assert not overdue(None, 0, 100) and overdue(None, 1, 100)
    assert overdue(0, 1, 3601) and not overdue(0, 1, 3600)
    lines, record = due({"a": "A"}, {}, 100000)
    assert lines == ["PROBLEM: A"]
    assert due({"a": "A"}, record, 100100)[0] == []
    assert due({"a": "A"}, record, 100000 + REPEAT_SECONDS)[0] == ["PROBLEM: A"]
    assert due({}, record, 100100) == (["RESOLVED: A"], {})
    good = {"smtpHost": "mail", "smtpPort": 587, "smtpSecurity": "starttls", "smtpUser": "u", "smtpPassword": "p",
            "sender": "a@b.nl", "recipients": ["c@d.nl"], "expect": {"vc": 26, "x": 0}}
    stored = check_settings(good, {})
    assert stored["expect"] == {"vc": 26} and stored["smtpPassword"] == "p"
    assert check_settings(dict(good, smtpPassword=""), stored)["smtpPassword"] == "p"
    assert check_settings(dict(good, smtpPassword="", smtpHost="other"), stored)["smtpPassword"] == ""
    for change in ({"recipients": ["a@b.nl\nBcc: x@y.nl"]}, {"sender": ""}, {"webhook": "file:///etc/passwd"},
                   {"smtpSecurity": "none"}, {"diskPercent": 100}, {"expect": {"vc": -1}}):
        try:
            check_settings(dict(good, **change), {})
            raise AssertionError("notification setting accepted: %r" % change)
        except ValueError:
            pass
    app = {"mailMethod": "graph", "graphTenant": "contoso.onmicrosoft.com", "graphSecret": "s3cret",
           "graphClientId": "11111111-2222-3333-4444-555555555555", "sender": "a@b.nl", "recipients": ["c@d.nl"]}
    stored = check_settings(app, {})
    assert configured(stored) and stored["smtpHost"] == ""
    assert check_settings(dict(app, graphSecret=""), stored)["graphSecret"] == "s3cret"
    for change in ({"graphSecret": ""}, {"graphTenant": "a/b"}, {"graphClientId": "x"}, {"sender": ""}):
        try:
            check_settings(dict(app, **change), {})
            raise AssertionError("graph setting accepted: %r" % change)
        except ValueError:
            pass
    calls = []

    def fake(url, body, headers):
        calls.append((url, body, headers))
        return b'{"access_token": "T"}'

    send_graph(stored, "s", "t", fake)
    assert calls[0][0].endswith("/contoso.onmicrosoft.com/oauth2/v2.0/token") and b"client_credentials" in calls[0][1]
    assert calls[1][0].endswith("/users/a@b.nl/sendMail") and calls[1][2]["Authorization"] == "Bearer T"
    assert json.loads(calls[1][1])["message"]["toRecipients"][0]["emailAddress"]["address"] == "c@d.nl"
    monday = time.struct_time((2026, 12, 7, 8, 0, 0, 0, 341, 0))
    week = report_due({"report": True, "reportDay": 0}, "", monday)
    assert week and report_due({"report": True, "reportDay": 0}, week, monday) is None
    assert report_due({"report": False, "reportDay": 0}, "", monday) is None
    print("notification self-test passed")
