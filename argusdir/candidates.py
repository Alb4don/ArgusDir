from __future__ import annotations

import re
from itertools import zip_longest
from urllib.parse import urlsplit

from argusdir.baseline import EXTENSION, last_segment, parent_of
from argusdir.registry import generators
from argusdir.validation import is_safe_path_token

EXTENSIONS = (".php", ".bak", ".zip", ".old", ".txt", ".html", ".json", ".sql", ".log", ".jsp", ".aspx", ".asp", ".tar.gz", ".xml")
CHILDREN = (
    "admin", "api", "login", "config", "backup", "index.php", "users", "test", "uploads", "dev", "docs", "data",
    "assets", "js", "css", "images", "includes", "private", "internal", "logs", "scripts", "temp", "vendor", "public", "media",
)
VARIANTS = {
    ".env": (".env.local", ".env.production", ".env.bak", ".env.old", ".env.example", ".env.dev", ".env.staging"),
    ".git": (".git/config", ".git/index", ".git/logs/HEAD", ".gitignore"),
    ".svn": (".svn/wc.db", ".svn/entries"),
    ".htaccess": (".htaccess.bak", ".htaccess.old"),
    ".htpasswd": (".htpasswd.bak", ".htpasswd.old"),
}
FOLLOW_UPS = {".git": ".git/HEAD", ".svn": ".svn/wc.db"}
NO_DERIVATION = frozenset(["robots.txt", "sitemap.xml", "favicon.ico", "security.txt"])
LINK = re.compile(r"(?:href|src|action)\s*=\s*[\"']([^\"'<>\s]{1,512})[\"']", re.I)
SIDE_EFFECT = re.compile(r"(?:log[-_]?out|sign[-_]?out|log[-_]?off|delete|remove|destroy|unsubscribe|reset|shutdown|sair)", re.I)


def _kind(token):
    tail = last_segment(token)
    if tail.startswith("."):
        return "dot"
    return "file" if EXTENSION.match(tail) else "directory"


@generators.register("variant")
def variants(token):
    if _kind(token) != "dot":
        return []
    parent = parent_of(token)
    return [f"{parent}/{item}" if parent else item for item in VARIANTS.get(last_segment(token).lower(), ())]


@generators.register("suffix")
def suffixes(token):
    base, kind = token.rstrip("/"), _kind(token)
    if kind == "file":
        return [f"{base}{ending}" for ending in (".bak", ".old", "~", ".orig", ".save", ".txt", ".swp")]
    if kind == "directory":
        parent, tail = parent_of(token), last_segment(token)
        names = (f"{tail}_old", f"{tail}_bak", f"{tail}-old", f"{tail}2", f"old_{tail}", f"{tail}_backup", f"{tail}-dev")
        return [f"{parent}/{name}" if parent else name for name in names]
    return []


@generators.register("extension")
def extensions(token):
    return [f"{token.rstrip('/')}{ending}" for ending in EXTENSIONS] if _kind(token) == "directory" else []


@generators.register("pattern")
def children(token):
    return [f"{token.rstrip('/')}/{name}" for name in CHILDREN] if _kind(token) == "directory" else []


def generate(discovered):
    tagged = []
    sources = [token for token in discovered if last_segment(token).lower() not in NO_DERIVATION]
    for arm, build in generators.items():
        rows = [list(build(token)) for token in sources]
        for layer in zip_longest(*rows):
            tagged.extend((item, arm) for item in layer if item and is_safe_path_token(item))
    return list(dict.fromkeys(tagged))


def _relative(url, target):
    try:
        parts = urlsplit(url)
        if parts.netloc and (parts.hostname or "").lower() != target.host:
            return None
    except ValueError:
        return None
    if not parts.path.startswith("/"):
        return None
    prefix = urlsplit(target.base_url).path.rstrip("/") + "/"
    if not parts.path.startswith(prefix):
        return None
    token = parts.path[len(prefix):].lstrip("/")
    return token if token and is_safe_path_token(token) and not SIDE_EFFECT.search(token) else None


def links_in(text, target, limit=50):
    found = (_relative(match.group(1), target) for match in LINK.finditer(text[:262144]))
    return list(dict.fromkeys(item for item in found if item))[:limit]


def seeds_from(robots, sitemap, target, limit=500):
    entries = re.findall(r"^\s*(?:dis)?allow\s*:\s*(/[^\s#*$]*)", robots[:262144], re.I | re.M)
    entries += re.findall(r"<loc>\s*([^<\s]{1,2048})\s*</loc>", sitemap[:1048576], re.I)
    found = (_relative(entry, target) for entry in entries)
    return list(dict.fromkeys(item for item in found if item))[:limit]
