from __future__ import annotations

import logging
import os
import re
import secrets
import traceback

LOGGER_NAME = "argusdir"
REDACTIONS = (
    (re.compile(r"(?i)\b(authorization|proxy-authorization|cookie|set-cookie|x-api-key)\b\s*[:=]\s*[^\r\n]+"), r"\1: [redacted]"),
    (re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9+/=._~-]{6,}"), r"\1 [redacted]"),
    (re.compile(r"(?i)\b([a-z0-9_-]*(?:password|passwd|secret|token|api[_-]?key|passphrase)[a-z0-9_-]*)(\s*[=:]\s*)[^\s&,;]+"), r"\1\2[redacted]"),
    (re.compile(r"(?i)([a-z][a-z0-9+.-]*://)[^/@\s]+@"), r"\1[redacted]@"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*"), "[redacted]"),
)


def redact(text):
    result = str(text)
    for pattern, replacement in REDACTIONS:
        result = pattern.sub(replacement, result)
    return "".join(ch if ch.isprintable() else " " for ch in result)


class RedactingFormatter(logging.Formatter):
    def format(self, record):
        base = f"{self.formatTime(record)} {record.levelname} {redact(record.getMessage())}"
        return base[:4000]


def configure_logging(filepath=None):
    logger = logging.getLogger(LOGGER_NAME)
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        handler.close()
    logger.propagate = False
    logger.setLevel(logging.INFO)
    if filepath:
        descriptor = os.open(filepath, os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o600)
        os.close(descriptor)
        handler = logging.FileHandler(filepath, encoding="utf-8")
        handler.setFormatter(RedactingFormatter())
        logger.addHandler(handler)
    else:
        logger.addHandler(logging.NullHandler())
    return logger


def log_internal_error(exc):
    reference = secrets.token_hex(4)
    frames = traceback.extract_tb(exc.__traceback__)[-4:]
    where = " < ".join(f"{os.path.basename(f.filename)}:{f.lineno}:{f.name}" for f in reversed(frames))
    logging.getLogger(LOGGER_NAME).error("internal error %s %s at %s", reference, type(exc).__name__, where)
    return reference
