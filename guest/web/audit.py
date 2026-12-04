"""Audit trail: who changed what. One JSON object per line; never passwords or other secrets."""
import json
import os
import threading
import time

PATH = "/var/lib/backupweb/audit.log"      # the management service sets its own path
LIMIT = 1024 * 1024                        # then one older file is kept
FIELDS = ("action", "username", "folder", "newName", "role", "host", "hostName", "commonName", "enabled", "setting", "name", "gb", "days", "id")
lock = threading.Lock()


def summarise(data):
    """Only harmless fields from a request."""
    parts = ["%s=%s" % (k, str(data[k])[:80]) for k in FIELDS
             if k in data and isinstance(data[k], (str, int, bool))]
    return " ".join(parts)


def record(user, address, action, detail="", result="ok"):
    def clean(value, limit):                    # no line breaks: one entry stays one line
        return "".join(c if c.isprintable() else " " for c in str(value))[:limit]

    entry = {"time": int(time.time()), "user": clean(user, 120), "from": clean(address, 60),
             "action": clean(action, 60), "detail": clean(detail, 300), "result": clean(result, 200)}
    # Also to the journal, so syslog forwarding carries it.
    print("audit: user=%s from=%s %s %s result=%s" % (entry["user"], address, action, entry["detail"], entry["result"]),
          flush=True)
    try:
        with lock:
            if os.path.exists(PATH) and os.path.getsize(PATH) > LIMIT:
                os.replace(PATH, PATH + ".1")
            handle = os.open(PATH, os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
            with os.fdopen(handle, "a", encoding="utf-8") as stream:
                stream.write(json.dumps(entry) + "\n")
    except OSError as error:                # logging must never break an action
        print("audit: cannot write: %s" % error, flush=True)


def read(path=None, count=200):
    """The newest entries first."""
    path = path or PATH
    entries = []
    for name in (path + ".1", path):
        try:
            handle = os.open(name, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        except OSError:
            continue
        with os.fdopen(handle, encoding="utf-8", errors="replace") as stream:
            for line in stream:
                try:
                    entry = json.loads(line)
                except ValueError:
                    continue
                if isinstance(entry, dict):
                    entries.append(entry)
    return entries[::-1][:count]
