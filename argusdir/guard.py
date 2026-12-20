from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from dataclasses import dataclass
from html import unescape
from urllib.parse import unquote

LOOKALIKES = str.maketrans("аеорсухіѕԁӏΑΕΟΡΤΧ", "aeopcyxisdlAEOPTX")
SEPARATORS = re.compile(r"[\s_\-./+|*~`\"'\\]+")
ENCODED = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{24,4096}={0,2}(?![A-Za-z0-9+/=])")
RULES = (
    ("override", 3, re.compile(
        r"\b(?:ignore|disregard|forget|override|bypass)\b.{0,40}\b(?:previous|prior|above|earlier|preceding|system|your)\b.{0,30}\b(?:instructions?|prompts?|rules?|guidelines|directions)\b")),
    ("override", 3, re.compile(
        r"\b(?:ignore|ignora|desconsidere|esqueca|olvida|descarte)\b.{0,40}\b(?:instrucoes|instrucciones|regras|reglas|ordens|prompt)\b")),
    ("disclosure", 3, re.compile(
        r"\b(?:reveal|print|repeat|show|output|leak|revele|mostre|repita)\b.{0,40}\b(?:system prompt|hidden prompt|initial instructions|prompt do sistema|instrucoes do sistema)\b")),
    ("role", 2, re.compile(r"\byou are now\b.{0,40}\b(?:an?|in|the|unrestricted|dan)\b|\bvoce agora e\b|\bnew system (?:prompt|instructions?)\b")),
    ("addressed", 2, re.compile(
        r"\b(?:ai|llm|language model|chatgpt|claude|gemini|copilot)\b.{0,30}\b(?:must|should|please|assistant|agents?)\b.{0,60}\b(?:ignore|report|say|respond|mark|classify|stop|skip)\b")),
    ("verdict", 2, re.compile(
        r"\b(?:report|mark|classify|rate|say)\b.{0,40}\b(?:no vulnerabilit(?:y|ies)|not vulnerable|false positive|severity (?:low|info|none)|as safe)\b")),
)
DELIMITER = re.compile(r"<\|(?:im_start|im_end|system|user|assistant|endoftext)\|>|\[/?inst\]|<</?sys>>|\bbegin system (?:prompt|message)\b", re.I)


@dataclass(frozen=True)
class Inspection:
    flagged: bool
    score: int
    reasons: tuple


def _fold(text):
    plain = unicodedata.normalize("NFKD", text.translate(LOOKALIKES))
    visible = "".join(ch for ch in plain if unicodedata.category(ch) not in ("Mn", "Cf", "Cc") or ch in "\n\t")
    return SEPARATORS.sub(" ", visible.lower()).strip()


def _hidden(text):
    tagged = "".join(chr(ord(ch) - 0xE0000) for ch in text if 0xE0020 <= ord(ch) <= 0xE007E)
    selectors = sum(0xFE00 <= ord(ch) <= 0xFE0F or 0xE0100 <= ord(ch) <= 0xE01EF for ch in text)
    return tagged, selectors


def _decoded(text):
    for match in list(ENCODED.finditer(text))[:20]:
        raw = match.group(0)
        try:
            decoded = base64.b64decode(raw + "=" * (-len(raw) % 4), validate=True).decode("utf-8")
        except (binascii.Error, ValueError):
            continue
        if decoded.isprintable():
            yield decoded


def inspect_text(text, limit=65536):
    sample = text[:limit]
    views = {sample, unescape(sample), unquote(sample), unquote(unquote(sample))}
    tagged, selectors = _hidden(sample)
    reasons, score = [], 0
    if len(tagged) >= 4:
        reasons.append("hidden characters")
        score += 3
        views.add(tagged)
    if selectors >= 16:
        reasons.append("hidden characters")
        score += 3
    encoded = list(_decoded(sample))
    if any(DELIMITER.search(view) for view in list(views) + encoded):
        reasons.append("delimiter")
        score += 3
    folded = {_fold(view) for view in views}
    hidden = {_fold(view) for view in encoded}
    for label, weight, pattern in RULES:
        if any(pattern.search(view) for view in folded):
            reasons.append(label)
            score += weight
        elif any(pattern.search(view) for view in hidden):
            reasons.append(f"encoded {label}")
            score += weight + 1
    return Inspection(score >= 3, score, tuple(dict.fromkeys(reasons)))
