from __future__ import annotations

import base64
import ipaddress
import os
import re
import tempfile
import unicodedata
from dataclasses import dataclass
from urllib.parse import unquote, urlsplit

from argusdir.errors import InputError

MAX_TOKEN = 512
MAX_URL = 2048
PATH_TOKEN = re.compile(r"[A-Za-z0-9._~!$&'()*+,;=:@%-][A-Za-z0-9/._~!$&'()*+,;=:@%-]*\Z")
BAD_ESCAPE = re.compile(r"%(?![0-9A-Fa-f]{2})")
HOST_LABEL = re.compile(r"(?!-)[a-z0-9_-]{1,63}(?<!-)\Z")
HEADER_NAME = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]{1,128}\Z")
FORMULA_START = ("=", "+", "-", "@")


@dataclass(frozen=True)
class Target:
    base_url: str
    scheme: str
    host: str
    port: int
    netloc: str
    authorization: str = ""


def is_safe_path_token(candidate):
    if not isinstance(candidate, str) or not candidate or len(candidate) > MAX_TOKEN:
        return False
    if not PATH_TOKEN.match(candidate) or BAD_ESCAPE.search(candidate):
        return False
    decoded = candidate
    for _ in range(3):
        if "\\" in decoded or any(part in (".", "..") for part in decoded.split("/")):
            return False
        if any(unicodedata.category(ch) == "Cc" for ch in decoded):
            return False
        following = unquote(decoded)
        if following == decoded:
            return True
        decoded = following
    return False


def clean_wordlist_entry(line):
    return line.strip().lstrip("/").replace(" ", "%20")


def safe_text(value, limit=200):
    text = value if isinstance(value, str) else str(value)
    cleaned = "".join(ch if unicodedata.category(ch)[0] != "C" else "?" for ch in text[: limit * 4])
    return cleaned if len(cleaned) <= limit else cleaned[: limit - 3] + "..."


def has_terminal_control(value):
    return any((ord(ch) < 32 and ch not in "\t\r\n") or 127 <= ord(ch) < 160 for ch in value)


def csv_cell(value):
    raw = "" if value is None else str(value)
    text = "".join(ch if unicodedata.category(ch) != "Cc" else " " for ch in raw)
    return f"'{text}" if text.lstrip().startswith(FORMULA_START) else text


def normalize_host(host):
    candidate = host.strip().strip("[]").rstrip(".").lower()
    if not candidate:
        raise InputError("target has no hostname")
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        pass
    try:
        ascii_host = candidate.encode("idna").decode("ascii")
    except UnicodeError:
        raise InputError("target hostname is not valid") from None
    if len(ascii_host) > 253 or not all(HOST_LABEL.match(label) for label in ascii_host.split(".")):
        raise InputError("target hostname is not valid")
    return ascii_host


def format_netloc(scheme, host, port):
    shown = f"[{host}]" if ":" in host else host
    default = 443 if scheme == "https" else 80
    return shown if port == default else f"{shown}:{port}"


def parse_target(url):
    if not isinstance(url, str):
        raise InputError("target must be text")
    text = unicodedata.normalize("NFKC", url.strip())
    if not text or len(text) > MAX_URL:
        raise InputError("target is empty or too long")
    if any(unicodedata.category(ch)[0] == "C" or ch.isspace() or ch == "\\" for ch in text):
        raise InputError("target contains characters that are not allowed")
    if "://" not in text:
        text = f"http://{text}"
    try:
        parts = urlsplit(text)
        port = parts.port
    except ValueError:
        raise InputError("target is not a valid URL") from None
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise InputError("target must use http or https")
    if parts.query or parts.fragment:
        raise InputError("target must not contain a query string or fragment")
    host = normalize_host(parts.hostname or "")
    port = port or (443 if scheme == "https" else 80)
    path = parts.path.strip("/")
    if path and not is_safe_path_token(path):
        raise InputError("target path contains characters that are not allowed")
    authorization = ""
    if parts.username is not None:
        pair = f"{unquote(parts.username)}:{unquote(parts.password or '')}"
        authorization = "Basic " + base64.b64encode(pair.encode("utf-8")).decode("ascii")
    netloc = format_netloc(scheme, host, port)
    base = f"{scheme}://{netloc}" + (f"/{path}" if path else "")
    return Target(base, scheme, host, port, netloc, authorization)


def parse_header(text):
    name, separator, value = text.partition(":")
    name, value = name.strip(), value.strip()
    if not separator or not HEADER_NAME.match(name):
        raise InputError("headers must look like 'Name: value'")
    if any(unicodedata.category(ch) == "Cc" for ch in value) or len(value) > 8192:
        raise InputError(f"header '{safe_text(name, 40)}' has a value that is not allowed")
    if name.lower() in ("content-length", "transfer-encoding", "connection"):
        raise InputError(f"header '{name}' is managed by the tool")
    return name, value


def atomic_write(filepath, text):
    folder = os.path.dirname(os.path.abspath(filepath))
    handle, temporary = tempfile.mkstemp(prefix=".argus-", dir=folder)
    try:
        with os.fdopen(handle, "w", encoding="utf-8", newline="") as stream:
            stream.write(text)
        os.replace(temporary, filepath)
    except BaseException:
        if os.path.exists(temporary):
            os.unlink(temporary)
        raise
