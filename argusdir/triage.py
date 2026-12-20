from __future__ import annotations

import json
import os
import re
import sys
from collections import Counter
from urllib.parse import unquote, urlsplit

from argusdir.errors import InputError
from argusdir.validation import safe_text

SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
LABELS = {rank: label for label, rank in SEVERITY_RANK.items()}
ORDER = tuple(SEVERITY_RANK)
DEFAULT = ("resource", "info", "The resource is reachable.", "Check whether it should be public.")
RULES = [
    ("version-control", r"(^|/)\.(git|svn|hg)(/|$)", "critical",
     "Version control metadata can expose source history and committed credentials.",
     "Block the directory, remove it from the web root and rotate any committed secrets."),
    ("environment-file", r"(^|/)\.(env|htpasswd)([./]|$)", "critical",
     "Environment and password files usually hold credentials.",
     "Deny access to dotfiles, move secrets out of the web root and rotate exposed values."),
    ("private-key", r"(id_rsa|id_dsa|id_ecdsa|id_ed25519|\.pem|\.ppk|\.key)$", "critical",
     "Private key material allows impersonation.",
     "Revoke the key, remove the file and review where the key was used."),
    ("database-export", r"\.(sql|dump|db|sqlite3?)(\.(gz|zip|bak|old))?$", "critical",
     "Database exports can expose complete datasets.",
     "Remove the file and review access logs for earlier downloads."),
    ("application-config", r"(wp-config|config\.(php|inc|ya?ml|json)|settings\.py)(\.|~|$)", "high",
     "Application configuration can hold database and API credentials.",
     "Confirm the file is not served as text, restrict it and rotate any exposed values."),
    ("backup-file", r"(\.(bak|old|orig|save|swp|swo|tmp|copy)|~)$", "high",
     "Backup and editor files often expose source code or earlier configuration.",
     "Delete stray backups and block these extensions at the server."),
    ("archive", r"\.(zip|tar|gz|tgz|rar|7z)$", "high",
     "Archives in the web root can contain source code or data.",
     "Remove the archive and check whether it was downloaded."),
    ("diagnostic-page", r"(^|/)(phpinfo(\.php)?|info\.php|server-status|server-info)/?$", "high",
     "Diagnostic pages disclose environment details, internal paths or live requests.",
     "Remove the page or restrict it to administrators."),
    ("database-console", r"(^|/)(phpmyadmin|adminer(\.php)?|pma)(/|$)", "high",
     "A public database console gives direct access to data when credentials are weak.",
     "Restrict it by network, require strong authentication and keep it patched."),
    ("actuator", r"(^|/)actuator(/|$)", "high",
     "Actuator endpoints can disclose configuration, environment and heap data.",
     "Disable sensitive endpoints or require authentication."),
    ("backup-directory", r"(^|/)(backup|backups|bak)(/|$)", "high",
     "Backup directories often hold archives and exports.",
     "Restrict access and keep backups outside the web root."),
    ("administration", r"(^|/)(admin|administrator|manage|console|dashboard|wp-admin)(/|$)", "medium",
     "This is an administrative entry point.",
     "Confirm it requires strong authentication and limits repeated attempts."),
    ("login", r"(^|/)(login|signin|auth|portal)(/|\.|$)", "medium",
     "This is an authentication entry point.",
     "Review lockout, multi-factor authentication and credential stuffing controls."),
    ("api", r"(^|/)(api|graphql|swagger|openapi)(/|\.|$)", "medium",
     "The API may expose undocumented or unauthenticated operations.",
     "List the operations and check access control on each one."),
]
COMPILED = [(name, re.compile(pattern, re.I), *rest) for name, pattern, *rest in RULES]


def path_of(url):
    try:
        return unquote(urlsplit(url).path) or "/"
    except ValueError:
        return "/"


def lower(severity, steps=1, floor="info"):
    return LABELS[max(SEVERITY_RANK[floor], SEVERITY_RANK[severity] - steps)]


def triage_finding(finding):
    url = str(finding.get("url", ""))
    try:
        status = int(finding.get("status") or 0)
    except (TypeError, ValueError):
        status = 0
    listing = bool(finding.get("directory_listing"))
    verification = finding.get("verification") or "unverified"
    category, severity, reason, recommendation = DEFAULT
    path = path_of(url)
    for name, pattern, level, why, fix in COMPILED:
        if pattern.search(path):
            category, severity, reason, recommendation = name, level, why, fix
            break
    if listing and SEVERITY_RANK[severity] < SEVERITY_RANK["high"]:
        category, severity = "directory-listing", "high"
        reason, recommendation = "Directory listing exposes file names and structure.", "Disable directory listing on the server."
    note, access = "", "open" if status in (200, 206) else "other"
    if status in (401, 403):
        access, severity = "restricted", lower(severity)
        note = "exists but is access controlled"
    elif 300 <= status < 400:
        access, severity = "redirect", lower(severity, 2)
        note = "redirects; check the destination"
    elif status >= 500:
        access = "error"
        note = "returns a server error"
        if SEVERITY_RANK[severity] < SEVERITY_RANK["medium"]:
            category, severity = "server-error", "medium"
            reason = "Server errors can disclose internal details or point to an unstable endpoint."
            recommendation = "Suppress detailed errors and investigate the cause."
    if verification == "contradicted":
        severity = "info"
        note = "the content does not match the file name"
    elif verification == "dismissed":
        severity, note = "info", "marked false by the operator"
    certainty = {"confirmed": 3, "probable": 2, "unverified": 1}.get(verification, 0)
    return {
        "url": url, "path": path, "status": status, "severity": severity, "category": category,
        "score": SEVERITY_RANK[severity] * 100 + certainty * 10 + (5 if access == "open" else 0),
        "access": access, "accessible": access == "open", "verification": verification,
        "evidence": str(finding.get("evidence") or ""), "reason": reason, "recommendation": recommendation,
        "note": note, "cms": finding.get("cms"), "directory_listing": listing,
    }


def triage_all(findings):
    return sorted((triage_finding(item) for item in findings), key=lambda item: (-item["score"], item["url"]))


def severity_counts(items):
    counts = Counter(item["severity"] for item in items)
    return [(label, counts[label]) for label in ORDER if counts[label]]


def load_findings(source):
    try:
        if source == "-":
            text = sys.stdin.read()
        else:
            if not os.path.isfile(source):
                raise InputError(f"findings file not found: {safe_text(source)}")
            with open(source, encoding="utf-8") as stream:
                text = stream.read()
    except (OSError, UnicodeDecodeError):
        raise InputError("findings could not be read") from None
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        try:
            data = [json.loads(line) for line in text.splitlines() if line.strip()]
        except (ValueError, RecursionError):
            raise InputError("findings are not valid JSON") from None
    if isinstance(data, dict):
        data = next((data[key] for key in ("findings", "results", "paths") if isinstance(data.get(key), list)), [data])
    if not isinstance(data, list):
        raise InputError("expected a list of findings")
    return [item for item in data if isinstance(item, dict) and isinstance(item.get("url"), str) and item["url"]]


def compare(before, after):
    left, right = ({item["url"]: item for item in items} for items in (before, after))
    changed = []
    for url in sorted(set(left) & set(right)):
        old, new = left[url], right[url]
        fields = [name for name in ("status", "signature", "verification") if name in old and name in new and old[name] != new[name]]
        if fields:
            changed.append({"url": url, "fields": fields, "before": old.get("status"), "after": new.get("status")})
    return {"new": sorted(set(right) - set(left)), "gone": sorted(set(left) - set(right)), "changed": changed}


class TriageSession:
    def __init__(self, findings):
        self.items = triage_all(findings)

    def select(self, text):
        low = text.lower()
        levels = [label for label in ORDER if re.search(rf"\b{label}\b", low)]
        if levels:
            return f"{' and '.join(levels)} findings", [item for item in self.items if item["severity"] in levels]
        status = re.search(r"(?<!\d)([1-5]\d\d)s?(?!\d)", low)
        if status:
            return f"status {status.group(1)}", [item for item in self.items if item["status"] == int(status.group(1))]
        for state in ("confirmed", "probable", "unverified", "contradicted", "dismissed"):
            if state in low:
                return f"{state} findings", [item for item in self.items if item["verification"] == state]
        if re.search(r"\b(next|first|start|prioriti\w*|important|worst|recommend)\b", low):
            return "look at these first", [item for item in self.items if SEVERITY_RANK[item["severity"]] >= 3][:8] or self.items[:5]
        if re.search(r"\b(all|list|everything|results|findings|summary|overview|recap)\b", low):
            return "all findings", self.items
        return None, []

    def find(self, text):
        needle = text.strip().strip("\"'").lower()
        needle = path_of(needle) if "://" in needle else needle
        exact = [item for item in self.items if item["path"].lower().strip("/") == needle.strip("/")]
        return exact or [item for item in self.items if needle and needle in item["url"].lower()]
