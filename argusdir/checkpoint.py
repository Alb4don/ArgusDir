from __future__ import annotations

import json
import threading

from argusdir.errors import InputError
from argusdir.validation import atomic_write, is_safe_path_token


class Checkpoint:
    def __init__(self, filepath, flush_every=100):
        self.filepath = filepath
        self.flush_every = max(1, flush_every)
        self.lock = threading.Lock()
        self.write_lock = threading.Lock()
        self.data = {}
        self.counter = 0
        self.failed = False

    def load(self):
        try:
            with open(self.filepath, encoding="utf-8") as stream:
                raw = json.load(stream)
            restored = {}
            for target, state in raw.items():
                completed = {item for item in state.get("completed", []) if is_safe_path_token(item)}
                results = [item for item in state.get("results", []) if isinstance(item, dict) and isinstance(item.get("url"), str)]
                restored[target] = {"completed": completed, "results": results}
        except OSError:
            raise InputError("checkpoint file could not be read") from None
        except (ValueError, AttributeError, TypeError):
            raise InputError("checkpoint file is damaged; use --no-resume to start again") from None
        with self.lock:
            self.data = restored

    def _entry(self, target):
        return self.data.setdefault(target, {"completed": set(), "results": []})

    def state(self, target):
        with self.lock:
            entry = self._entry(target)
            return set(entry["completed"]), list(entry["results"])

    def mark(self, target, token):
        with self.lock:
            self._entry(target)["completed"].add(token)
            self.counter += 1
            due = self.counter % self.flush_every == 0
        if due:
            self.flush()

    def add_result(self, target, result):
        with self.lock:
            self._entry(target)["results"].append(result)

    def flush(self):
        with self.write_lock:
            with self.lock:
                payload = {
                    target: {"completed": sorted(state["completed"]), "results": list(state["results"])}
                    for target, state in self.data.items()
                }
            try:
                atomic_write(self.filepath, json.dumps(payload, ensure_ascii=False))
            except OSError:
                self.failed = True
