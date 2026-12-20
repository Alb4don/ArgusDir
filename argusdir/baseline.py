from __future__ import annotations

import hashlib
import re
import secrets
import string
import threading
from collections import Counter
from dataclasses import dataclass
from html import unescape
from urllib.parse import unquote, urlsplit

TEXT_LIMIT = 65536
TITLE = re.compile(r"<(title|h1)\b[^>]*>(.*?)</\1\s*>", re.I | re.S)
TAG = re.compile(r"<[^>]{0,2000}>")
VOLATILE = re.compile(r"\b(?:[0-9a-f]{8}-[0-9a-f-]{27}|[0-9a-f]{12,}|\d{4,}|\d{1,2}:\d{2}(?::\d{2})?)\b", re.I)
WORD = re.compile(r"[\w#]+|§")
NOT_FOUND = re.compile(
    r"\b(?:404|not found|page (?:does not|doesn't) exist|no longer exists|"
    r"n[aã]o encontrad[ao]|p[aá]gina n[aã]o existe|no encontrad[ao])\b", re.I)
EXTENSION = re.compile(r".+\.([A-Za-z0-9]{1,6})\Z")


@dataclass(frozen=True)
class Signature:
    status: int
    location: str
    words: Counter
    digest: str
    length: int
    heading: str
    empty: bool


@dataclass(frozen=True)
class Control:
    samples: tuple
    threshold: float


@dataclass(frozen=True)
class Assessment:
    label: str
    similarity: float
    signature: Signature


def last_segment(token):
    return token.rstrip("/").rsplit("/", 1)[-1]


def heading_of(text):
    found = (unescape(TAG.sub(" ", match.group(2))) for match in TITLE.finditer(text[:TEXT_LIMIT]))
    return " ".join(" ".join(found).split())[:300]


def declares_not_found(text):
    return bool(NOT_FOUND.search(heading_of(text)))


def _token_pattern(token, whole):
    forms = {token, token.strip("/"), unquote(token).strip("/")}
    tail = last_segment(token)
    if not whole and len(tail) >= 2:
        forms |= {tail, unquote(tail)}
    ordered = sorted((re.escape(form.lower()) for form in forms if form), key=len, reverse=True)
    return re.compile(r"(?<![a-z0-9])(?:" + "|".join(ordered) + r")(?![a-z0-9])") if ordered else None


def build_signature(response, token="", whole=False):
    pattern = _token_pattern(token, whole) if token else None

    def generic(text):
        lowered = unescape(text).lower()
        if pattern:
            lowered = pattern.sub("§", lowered)
        return VOLATILE.sub("#", lowered)

    text = response.text[:TEXT_LIMIT]
    location = response.headers.get("location", "") or ""
    if location:
        parts = urlsplit(location)
        location = generic(f"{parts.netloc}{parts.path}?{parts.query}")
    tokens = WORD.findall(generic(text))
    words = Counter(zip(tokens, tokens[1:])) if len(tokens) > 1 else Counter(tokens)
    source = " ".join(tokens).encode("utf-8") if text else response.content
    digest = hashlib.sha256(f"{response.status_code}|{location}|".encode("utf-8", "replace") + source).hexdigest()
    return Signature(response.status_code, location, words, digest, len(response.content), heading_of(text).lower(), not response.content)


def similarity(left, right):
    if left.digest == right.digest:
        return 1.0
    if left.status != right.status or left.location != right.location:
        return 0.0
    if left.empty or right.empty:
        return 1.0 if left.empty and right.empty else 0.0
    total = sum(left.words.values()) + sum(right.words.values())
    if not total:
        return 0.0
    small, large = sorted((left.words, right.words), key=len)
    shared = sum(min(count, large[word]) for word, count in small.items())
    return 2.0 * shared / total


def make_control(samples):
    if not samples:
        return None
    agreement = similarity(samples[0], samples[1]) if len(samples) > 1 and samples[0].status == samples[1].status else 1.0
    return Control(tuple(samples), max(0.5, min(0.98, agreement - 0.02)))


def shape_of(token):
    tail = last_segment(token)
    if tail.lower().startswith(".ht"):
        return ".ht"
    if tail.startswith("."):
        return "dot"
    match = EXTENSION.match(tail)
    if match:
        return "." + match.group(1).lower()
    return "dir" if token.endswith("/") else "plain"


def parent_of(token):
    return token.strip("/").rpartition("/")[0]


def control_token(parent, shape):
    alphabet = string.ascii_lowercase + string.digits
    name = secrets.choice(string.ascii_lowercase) + "".join(secrets.choice(alphabet) for _ in range(13))
    styled = {"plain": name, "dot": f".{name}", ".ht": f".ht{name}", "dir": f"{name}/"}.get(shape, f"{name}{shape}")
    return f"{parent}/{styled}" if parent else styled


class ControlBook:
    def __init__(self, probe):
        self.probe = probe
        self.lock = threading.Lock()
        self.locks = {}
        self.controls = {}

    def control_for(self, parent, shape):
        key = (parent, shape)
        with self.lock:
            guard = self.locks.setdefault(key, threading.Lock())
        with guard:
            if key not in self.controls:
                samples = []
                for _ in range(2):
                    token = control_token(parent, shape)
                    response = self.probe(token)
                    if response is not None:
                        samples.append(build_signature(response, token))
                control = make_control(samples)
                if control is None:
                    return None
                self.controls[key] = control
            return self.controls[key]

    def assess(self, response, token):
        signature = build_signature(response, token)
        control = self.control_for(parent_of(token), shape_of(token))
        if control is None:
            return Assessment("uncontrolled", 0.0, signature)
        views = (signature, build_signature(response, token, whole=True), build_signature(response))
        best = max(similarity(view, sample) for view in views for sample in control.samples)
        if best >= control.threshold:
            return Assessment("baseline", best, signature)
        headings = {sample.heading for sample in control.samples}
        if best >= control.threshold - 0.06 and signature.heading in headings:
            return Assessment("ambiguous", best, signature)
        return Assessment("distinct", best, signature)
