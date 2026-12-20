from __future__ import annotations

import math
import re
import threading

from argusdir.baseline import declares_not_found

FEATURES = (
    "bias", "similarity", "not_found_heading", "password_field", "form", "html",
    "file_path_html", "short_body", "success", "redirect", "client_error", "server_error", "link_density",
)
FILE_PATH = re.compile(r"\.(?!html?\Z|php\Z|aspx?\Z|jsp\Z)[a-z0-9]{1,6}\Z", re.I)
MINIMUM_PER_CLASS = 10


def extract_features(token, response, assessment):
    text = response.text[:65536]
    lowered = text.lower()
    html = "<html" in lowered or "<body" in lowered
    words = max(1, len(text) // 6)
    status = response.status_code
    return [
        1.0,
        assessment.similarity,
        float(declares_not_found(text)),
        float('type="password"' in lowered or "type='password'" in lowered),
        float("<form" in lowered),
        float(html),
        float(html and bool(FILE_PATH.search(token))),
        1.0 / (1.0 + len(response.content) / 1024.0),
        float(200 <= status < 300),
        float(300 <= status < 400),
        float(400 <= status < 500),
        float(status >= 500),
        min(1.0, lowered.count("href=") * 10.0 / words),
    ]


class RelevanceModel:
    def __init__(self, state=None, rate=0.3, decay=0.001):
        self.rate = rate
        self.decay = decay
        self.lock = threading.Lock()
        self.weights = [0.0] * len(FEATURES)
        self.seen = [0, 0]
        self.changed = False
        if self._valid(state):
            self.weights = [float(value) for value in state["weights"]]
            self.seen = [int(value) for value in state["seen"]]

    @staticmethod
    def _valid(state):
        if not isinstance(state, dict) or state.get("features") != list(FEATURES):
            return False
        weights, seen = state.get("weights"), state.get("seen")
        numbers = isinstance(weights, list) and len(weights) == len(FEATURES) and all(
            isinstance(value, (int, float)) and math.isfinite(value) and abs(value) < 100 for value in weights)
        counts = isinstance(seen, list) and len(seen) == 2 and all(isinstance(value, int) and value >= 0 for value in seen)
        return numbers and counts

    def _probability(self, features):
        total = sum(weight * value for weight, value in zip(self.weights, features))
        return 1.0 / (1.0 + math.exp(-max(-30.0, min(30.0, total))))

    @property
    def ready(self):
        return min(self.seen) >= MINIMUM_PER_CLASS

    def predict(self, features):
        with self.lock:
            return self._probability(features) if self.ready else None

    def learn(self, features, relevant):
        label = 1 if relevant else 0
        with self.lock:
            self.seen[label] += 1
            balance = min(3.0, sum(self.seen) / (2.0 * self.seen[label]))
            for _ in range(3):
                error = (label - self._probability(features)) * balance
                self.weights = [
                    max(-20.0, min(20.0, weight + self.rate * (error * value - self.decay * weight)))
                    for weight, value in zip(self.weights, features)
                ]
            self.changed = True

    def state(self):
        with self.lock:
            return {"features": list(FEATURES), "weights": list(self.weights), "seen": list(self.seen)}
