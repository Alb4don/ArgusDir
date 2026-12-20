from __future__ import annotations

import random
import threading
import time


class RateController:
    def __init__(self, base_delay=0.0, jitter=0.05, max_rps=None, stop=None, max_spacing=2.0):
        self.base_delay = max(0.0, base_delay)
        self.jitter = max(0.0, jitter)
        self.interval = 1.0 / max_rps if max_rps else 0.0
        self.max_spacing = max_spacing
        self.stop = stop or threading.Event()
        self.lock = threading.Lock()
        self.next_slot = 0.0
        self.host_backoff = {}
        self.host_slot = {}
        self.raised_at = {}
        self.successes = {}
        self.rng = random.SystemRandom()

    def register_result(self, host, throttled, pause=0.0):
        with self.lock:
            now = time.monotonic()
            current = self.host_backoff.get(host, 0.0)
            if throttled:
                self.successes[host] = 0
                if now - self.raised_at.get(host, -1.0) >= 0.5:
                    self.host_backoff[host] = min(self.max_spacing, max(0.05, current * 2))
                    self.raised_at[host] = now
                self.host_slot[host] = max(self.host_slot.get(host, 0.0), now + pause)
            elif current:
                self.successes[host] = self.successes.get(host, 0) + 1
                if self.successes[host] >= 20:
                    self.successes[host] = 0
                    self.host_backoff[host] = current * 0.8 if current > 0.01 else 0.0

    def wait(self, host):
        with self.lock:
            now = time.monotonic()
            slot = max(now, self.next_slot, self.host_slot.get(host, 0.0))
            if self.interval:
                self.next_slot = slot + self.interval
            spacing = self.host_backoff.get(host, 0.0)
            if spacing:
                self.host_slot[host] = slot + spacing
        delay = slot - now + self.base_delay + (self.rng.uniform(0.0, self.jitter) if self.jitter else 0.0)
        if delay > 0:
            self.stop.wait(delay)
        return not self.stop.is_set()
