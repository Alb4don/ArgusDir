from __future__ import annotations

import fnmatch
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import unquote, urlsplit

from argusdir.errors import ExcludedPath, InputError, ScopeError, WindowClosed
from argusdir.validation import normalize_host, parse_header

KNOWN_KEYS = frozenset(["id", "hosts", "exclude_paths", "window", "max_rps", "headers"])
IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")


@dataclass(frozen=True)
class Engagement:
    identifier: str
    hosts: tuple = ()
    exclude_paths: tuple = ()
    start: datetime | None = None
    end: datetime | None = None
    max_rps: float | None = None
    headers: tuple = field(default=(), repr=False)


def _moment(value, name):
    try:
        moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (AttributeError, ValueError):
        raise InputError(f"engagement window '{name}' must be an ISO 8601 date and time") from None
    if moment.tzinfo is None:
        raise InputError(f"engagement window '{name}' must include a UTC offset")
    return moment


def _strings(data, key):
    value = data.get(key, [])
    if not isinstance(value, list) or not all(isinstance(item, str) and item for item in value):
        raise InputError(f"engagement field '{key}' must be a list of text values")
    return value


def _host_rule(text):
    wildcard = text.startswith("*.")
    host, port = text[2:] if wildcard else text, None
    match = re.match(r"(\[[^\]]+\]|[^:]+):(\d{1,5})\Z", host)
    if match:
        host, port = match.group(1), int(match.group(2))
        if not 0 < port < 65536:
            raise InputError("engagement host has an invalid port")
    return wildcard, normalize_host(host), port


def load_engagement(filepath):
    try:
        with open(filepath, encoding="utf-8") as stream:
            data = json.loads(stream.read(1_000_000))
    except OSError:
        raise InputError("engagement file could not be read") from None
    except ValueError:
        raise InputError("engagement file is not valid JSON") from None
    if not isinstance(data, dict):
        raise InputError("engagement file must contain a JSON object")
    unknown = set(data) - KNOWN_KEYS
    if unknown:
        raise InputError("engagement file has unknown fields: " + ", ".join(sorted(map(str, unknown)))[:120])
    identifier = data.get("id")
    if not isinstance(identifier, str) or not IDENTIFIER.match(identifier):
        raise InputError("engagement 'id' must use letters, digits, dot, dash or underscore")
    hosts = tuple(_host_rule(item) for item in _strings(data, "hosts"))
    if not hosts:
        raise InputError("engagement 'hosts' must list at least one host")
    window = data.get("window", {})
    if not isinstance(window, dict) or set(window) - {"start", "end"}:
        raise InputError("engagement 'window' accepts only 'start' and 'end'")
    start = _moment(window["start"], "start") if "start" in window else None
    end = _moment(window["end"], "end") if "end" in window else None
    if start and end and start >= end:
        raise InputError("engagement window ends before it starts")
    max_rps = data.get("max_rps")
    if max_rps is not None and (isinstance(max_rps, bool) or not isinstance(max_rps, (int, float)) or not 0 < max_rps <= 10000):
        raise InputError("engagement 'max_rps' must be a number above zero")
    headers = tuple(parse_header(item) for item in _strings(data, "headers"))
    return Engagement(identifier, hosts, tuple(_strings(data, "exclude_paths")), start, end, max_rps, headers)


def canonical_path(path):
    text = path
    for _ in range(3):
        following = unquote(text)
        if following == text:
            break
        text = following
    return "/" + re.sub(r"/{2,}", "/", text).strip("/").lower()


class Scope:
    def __init__(self, target, engagement=None, exclude_paths=()):
        self.target = target
        self.engagement = engagement
        patterns = list(exclude_paths) + list(engagement.exclude_paths if engagement else ())
        self.patterns = [canonical_path(item) for item in patterns]
        if engagement and not self._listed(target.host, target.port):
            raise ScopeError(f"{target.netloc} is not listed in engagement '{engagement.identifier}'")

    def _listed(self, host, port):
        for wildcard, allowed, allowed_port in self.engagement.hosts:
            matches = host.endswith(f".{allowed}") if wildcard else host == allowed
            if matches and allowed_port in (None, port):
                return True
        return False

    def allows_host(self, host, port, scheme):
        if self.engagement and self._listed(host, port):
            return True
        if host != self.target.host:
            return False
        upgrade = self.target.scheme == "http" and self.target.port == 80 and scheme == "https" and port == 443
        return port == self.target.port or upgrade

    def excluded(self, path):
        candidate = canonical_path(path)
        for pattern in self.patterns:
            if candidate == pattern or candidate.startswith(pattern.rstrip("/") + "/") or fnmatch.fnmatchcase(candidate, pattern):
                return True
        return False

    def check(self, url, now=None):
        parts = urlsplit(url)
        try:
            host = normalize_host(parts.hostname or "")
            port = parts.port or (443 if parts.scheme == "https" else 80)
        except ValueError:
            raise ScopeError("redirect target is not a valid address") from None
        if parts.scheme not in ("http", "https") or not self.allows_host(host, port, parts.scheme):
            raise ScopeError("address is outside the scope")
        if self.excluded(parts.path):
            raise ExcludedPath("path is excluded")
        if self.engagement:
            moment = now or datetime.now(timezone.utc)
            if self.engagement.start and moment < self.engagement.start:
                raise WindowClosed("the engagement window has not opened yet")
            if self.engagement.end and moment >= self.engagement.end:
                raise WindowClosed("the engagement window has closed")
