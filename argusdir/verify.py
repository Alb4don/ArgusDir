from __future__ import annotations

import json
import re
from dataclasses import dataclass

from argusdir.registry import verifiers

ENV_LINE = re.compile(r"^(?:export\s+)?([A-Z][A-Z0-9_]{1,63})\s*=", re.M)
HTML = re.compile(r"^\s*(?:<!--.*?-->\s*)*<(?:!doctype html|html|head|body)\b", re.I | re.S)
PRIVATE_KEY = re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----")
SQL = re.compile(r"^\s*(?:--\s*(?:MySQL|MariaDB|PostgreSQL|phpMyAdmin)|/\*!\d|CREATE\s+(?:TABLE|DATABASE)\b|INSERT\s+INTO\b|DROP\s+TABLE\b)", re.I | re.M)
HTPASSWD = re.compile(r"^[^:\s#]{1,64}:(?:\$apr1\$|\$2[aby]\$|\$[56]\$|\{SHA\})", re.M)
LISTING = re.compile(r"<title>\s*(?:index of /|directory listing (?:for|of|--))|<h1>\s*index of /", re.I)
MAGIC = {
    ".zip": (b"PK\x03\x04", b"PK\x05\x06"), ".gz": (b"\x1f\x8b",), ".tgz": (b"\x1f\x8b",),
    ".7z": (b"7z\xbc\xaf\x27\x1c",), ".rar": (b"Rar!\x1a\x07",), ".sqlite": (b"SQLite format 3\x00",),
    ".sqlite3": (b"SQLite format 3\x00",), ".pdf": (b"%PDF-",),
}


@dataclass(frozen=True)
class Verification:
    state: str
    evidence: str = ""


def looks_like_html(response):
    return bool(HTML.match(response.text[:4096]))


def has_listing(response):
    return response.status_code == 200 and bool(LISTING.search(response.text[:16384]))


def _tail(token):
    return token.rstrip("/").rsplit("/", 1)[-1].lower()


def _expect(found, evidence, response):
    if found:
        return Verification("confirmed", evidence)
    if looks_like_html(response):
        return Verification("contradicted", "an HTML page was served in place of the expected content")
    return None


@verifiers.register("git")
def check_git(token, response):
    path = token.lower()
    if path.endswith(".git/head"):
        return _expect(re.match(r"(?:ref: refs/|[0-9a-f]{40}\s*\Z)", response.text), "Git HEAD reference", response)
    if path.endswith(".git/config"):
        return _expect(re.search(r"^\[core\]", response.text, re.M), "Git configuration section", response)
    if path.endswith(".git/index"):
        return _expect(response.content.startswith(b"DIRC"), "Git index signature", response)
    if path.endswith(".git/logs/head"):
        return _expect(re.match(r"[0-9a-f]{40} [0-9a-f]{40} ", response.text), "Git reference log", response)
    return None


@verifiers.register("environment")
def check_environment(token, response):
    tail = _tail(token)
    if tail != ".env" and not tail.startswith(".env."):
        return None
    names = [] if looks_like_html(response) else list(dict.fromkeys(ENV_LINE.findall(response.text)))
    shown = ", ".join(names[:6]) + (", ..." if len(names) > 6 else "")
    return _expect(names, f"{len(names)} variable name(s): {shown}; values not stored", response)


@verifiers.register("credentials")
def check_credentials(token, response):
    tail = _tail(token)
    if tail.startswith(".htpasswd"):
        return _expect(HTPASSWD.search(response.text), "password hash entries", response)
    if tail in ("id_rsa", "id_dsa", "id_ecdsa", "id_ed25519") or tail.endswith((".pem", ".key", ".ppk")):
        found = PRIVATE_KEY.search(response.text) or response.text.startswith("PuTTY-User-Key-File-")
        return _expect(found, "private key header", response)
    return None


@verifiers.register("database")
def check_database(token, response):
    tail = _tail(token)
    if tail.endswith((".sql", ".dump")):
        return _expect(SQL.search(response.text), "SQL statements", response)
    if tail.endswith(".db"):
        return _expect(response.content.startswith(MAGIC[".sqlite"]), "SQLite file signature", response)
    return None


@verifiers.register("file-signature")
def check_signature(token, response):
    tail = _tail(token)
    if tail.endswith(".tar"):
        return _expect(response.content[257:262] == b"ustar", "tar archive signature", response)
    for extension, values in MAGIC.items():
        if tail.endswith(extension):
            return _expect(response.content.startswith(values), f"{extension[1:]} file signature", response)
    return None


@verifiers.register("source-backup")
def check_source_backup(token, response):
    if not re.search(r"\.(?:php|inc)(?:\.(?:bak|old|orig|save|swp|txt)|~)\Z", _tail(token)):
        return None
    return _expect("<?php" in response.text or response.content.startswith(b"b0VIM"), "unrendered source code", response)


@verifiers.register("diagnostics")
def check_diagnostics(token, response):
    tail, text = _tail(token), response.text
    if tail in ("phpinfo", "phpinfo.php", "info.php"):
        return Verification("confirmed", "phpinfo output") if "phpinfo()" in text and "PHP Version" in text else None
    if tail == "server-status":
        return Verification("confirmed", "Apache status page") if "Apache Server Status" in text else None
    return None


@verifiers.register("metadata")
def check_metadata(token, response):
    tail, text = _tail(token), response.text
    if tail == "robots.txt":
        return _expect(re.search(r"^\s*user-agent\s*:", text, re.I | re.M), "crawler rules", response)
    if tail.startswith("sitemap") and tail.endswith(".xml"):
        return _expect(re.search(r"<(?:urlset|sitemapindex)\b", text), "sitemap document", response)
    if tail == ".ds_store":
        return _expect(response.content.startswith(b"\x00\x00\x00\x01Bud1"), "Finder metadata signature", response)
    return None


@verifiers.register("json")
def check_json(token, response):
    tail = _tail(token)
    if not (tail.endswith(".json") or tail == "actuator") or response.truncated:
        return None
    try:
        data = json.loads(response.text)
    except (ValueError, RecursionError):
        return _expect(False, "", response)
    if isinstance(data, dict) and ("openapi" in data or "swagger" in data):
        return Verification("confirmed", "OpenAPI description")
    if tail == "actuator":
        found = isinstance(data, dict) and "_links" in data
        return Verification("confirmed", "Spring Boot actuator index") if found else None
    return Verification("confirmed", "valid JSON document")


def verify(token, response):
    if response.status_code not in (200, 206):
        return Verification("unverified")
    if has_listing(response):
        return Verification("confirmed", "directory listing")
    for _, check in verifiers.items():
        result = check(token, response)
        if result is not None:
            return result
    return Verification("probable", "response differs from random paths of the same shape")
