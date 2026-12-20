from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from argusdir.errors import InputError
from argusdir.validation import parse_header


@dataclass(frozen=True)
class Settings:
    threads: int = 10
    timeout: float = 8
    retries: int = 1
    delay: float = 0.0
    jitter: float = 0.05
    max_rps: float | None = None
    depth: int = 0
    head_first: bool = False
    user_agent: str | None = None
    headers: tuple = field(default=(), repr=False)
    proxy: str | None = field(default=None, repr=False)
    replay_proxy: str | None = field(default=None, repr=False)
    env_proxy: bool = False
    client_cert: object = field(default=None, repr=False)
    follow_redirects: bool = False
    insecure: bool = False
    allow_private: bool = False
    max_body: int = 1024 * 1024
    max_requests: int = 200000
    max_retry_after: float = 2.0
    adaptive_budget: int = 60
    extensions: tuple = ()
    seeds: bool = False
    exclude_paths: tuple = ()
    exclude_status: frozenset = frozenset()
    exclude_size: frozenset = frozenset()
    exclude_regex: object = None
    auth_check: str | None = None
    no_color: bool = False

    @classmethod
    def from_args(cls, args):
        def number(name, low, high, default, kind=float):
            value = getattr(args, name, default)
            if value is None:
                return default
            valid = isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)
            if not valid or not low <= value <= high:
                raise InputError(f"--{name.replace('_', '-')} must be between {low:g} and {high:g}")
            return kind(value)

        def flag(name):
            return bool(getattr(args, name, False))

        headers = [item if isinstance(item, tuple) else parse_header(item) for item in getattr(args, "headers", None) or ()]
        user_agent = getattr(args, "user_agent", None)
        if user_agent:
            user_agent = parse_header(f"User-Agent: {user_agent}")[1]
        extensions = tuple(dict.fromkeys("." + item.strip().lstrip(".") for item in getattr(args, "extensions", None) or () if item.strip(" .")))
        if not all(re.fullmatch(r"\.[A-Za-z0-9][A-Za-z0-9.]{0,15}", item) for item in extensions):
            raise InputError("extensions may contain only letters, digits and dots")
        pattern = getattr(args, "exclude_regex", None)
        try:
            compiled = re.compile(pattern) if pattern else None
        except re.error:
            raise InputError("--exclude-regex is not a valid regular expression") from None
        max_rps = getattr(args, "max_rps", None)
        return cls(
            threads=number("threads", 1, 200, 10, int), timeout=number("timeout", 0.1, 300, 8),
            retries=number("retries", 0, 10, 1, int), delay=number("delay", 0, 60, 0.0), jitter=number("jitter", 0, 60, 0.05),
            max_rps=number("max_rps", 0.01, 10000, None) if max_rps is not None else None,
            depth=number("depth", 0, 10, 0, int), head_first=flag("head_first"), user_agent=user_agent, headers=tuple(headers),
            proxy=proxy_url(getattr(args, "proxy", None)), replay_proxy=proxy_url(getattr(args, "replay_proxy", None)),
            env_proxy=flag("env_proxy"), client_cert=getattr(args, "client_cert", None),
            follow_redirects=flag("follow_redirects"), insecure=flag("insecure"), allow_private=flag("allow_private"),
            max_body=number("max_body", 1024, 64 * 1024 * 1024, 1024 * 1024, int),
            max_requests=number("max_requests", 1, 10**8, 200000, int),
            max_retry_after=number("max_retry_after", 0, 300, 2.0),
            adaptive_budget=number("adaptive_budget", 0, 100000, 60, int), extensions=extensions, seeds=flag("seeds"),
            exclude_paths=tuple(getattr(args, "exclude_paths", None) or ()),
            exclude_status=frozenset(getattr(args, "exclude_status", None) or ()),
            exclude_size=frozenset(getattr(args, "exclude_size", None) or ()),
            exclude_regex=compiled, auth_check=getattr(args, "auth_check", None), no_color=flag("no_color"),
        )


def proxy_url(value):
    if not value:
        return None
    try:
        parts = urlsplit(value)
        valid = parts.scheme in ("http", "https", "socks5", "socks5h") and parts.hostname and parts.port
    except ValueError:
        valid = False
    if not valid:
        raise InputError("proxy must look like http://host:port or socks5h://host:port")
    if parts.scheme.startswith("socks"):
        try:
            __import__("socks")
        except ImportError:
            raise InputError("SOCKS proxies need the optional package: pip install 'argusdir[socks]'") from None
    return value
