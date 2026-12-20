from __future__ import annotations

import logging
import threading
from collections import Counter

from argusdir.logs import LOGGER_NAME
from argusdir.validation import safe_text

HOSTILE = frozenset(["decompression_bomb", "slow_response", "private_address"])
MESSAGES = {
    "decompression_bomb": "compressed response expanded far beyond its size and was cut off",
    "slow_response": "response was held open past the deadline and was closed",
    "private_address": "hostname resolved to a private address and was blocked",
    "out_of_scope_redirect": "redirect pointed outside the scope and was not followed",
    "excessive_retry_after": "server asked for a long pause; the wait was capped",
    "terminal_control": "response metadata contained terminal control characters",
    "instruction_text": "response contained text aimed at language models",
    "store_tampering": "a database record failed its integrity check and was ignored",
    "model_output_rejected": "language model output failed validation and was discarded",
    "prompt_blocked": "a prompt was withheld from the language model",
}


class SecurityMonitor:
    def __init__(self, threshold=5):
        self.threshold = threshold
        self.counts = Counter()
        self.lock = threading.Lock()

    def record(self, kind, detail=""):
        if kind not in MESSAGES:
            raise KeyError(kind)
        with self.lock:
            self.counts[kind] += 1
            first = self.counts[kind] <= 20
        if first:
            logging.getLogger(LOGGER_NAME).warning("security event %s %s", kind, safe_text(detail, 160))

    def tripped(self):
        with self.lock:
            return sum(self.counts[kind] for kind in HOSTILE) >= self.threshold

    def summary(self):
        with self.lock:
            return [{"kind": kind, "count": count, "message": MESSAGES[kind]} for kind, count in sorted(self.counts.items())]

    def reset(self):
        with self.lock:
            self.counts.clear()
