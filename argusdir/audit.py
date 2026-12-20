from __future__ import annotations

import hashlib
import json
import os
import threading
from datetime import datetime, timezone

from argusdir.errors import InputError

GENESIS = "0" * 64


def _digest(previous, body):
    return hashlib.sha256((previous + body).encode("utf-8")).hexdigest()


def verify_audit_log(filepath):
    previous, count = GENESIS, 0
    try:
        with open(filepath, encoding="utf-8") as stream:
            for line in stream:
                entry = json.loads(line)
                seal = entry.pop("seal")
                if seal != _digest(previous, json.dumps(entry, sort_keys=True)):
                    return False, count, previous
                previous, count = seal, count + 1
    except OSError:
        raise InputError("audit log could not be read") from None
    except (ValueError, KeyError, AttributeError, TypeError):
        return False, count, previous
    return True, count, previous


class AuditLog:
    def __init__(self, filepath, engagement=""):
        self.lock = threading.Lock()
        self.engagement = engagement
        self.previous = GENESIS
        if os.path.exists(filepath):
            intact, _, self.previous = verify_audit_log(filepath)
            if not intact:
                raise InputError("audit log failed verification; choose a new file")
        try:
            descriptor = os.open(filepath, os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o600)
        except OSError:
            raise InputError("audit log could not be opened") from None
        self.stream = os.fdopen(descriptor, "a", encoding="utf-8")

    def write(self, method, url, outcome, size=0):
        with self.lock:
            entry = {
                "time": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
                "engagement": self.engagement, "method": method, "url": url,
                "outcome": outcome, "bytes": size,
            }
            self.previous = _digest(self.previous, json.dumps(entry, sort_keys=True))
            entry["seal"] = self.previous
            self.stream.write(json.dumps(entry, sort_keys=True) + "\n")
            self.stream.flush()

    def close(self):
        with self.lock:
            self.stream.close()
