from __future__ import annotations

import math
import random
import threading
from collections import defaultdict, deque

PRIOR_LIMIT = 8.0


class Allocator:
    def __init__(self, arms=(), rng=None):
        self.rng = rng or random.SystemRandom()
        self.lock = threading.Lock()
        self.pulls = dict.fromkeys(arms, 0)
        self.rewards = dict.fromkeys(arms, 0.0)
        self.prior = {}

    def load_prior(self, history):
        for arm, (successes, pulls) in history.items():
            scale = min(1.0, PRIOR_LIMIT / pulls) if pulls else 0.0
            self.prior[arm] = (successes * scale, (pulls - successes) * scale)

    def update(self, arm, reward):
        with self.lock:
            self.pulls[arm] = self.pulls.get(arm, 0) + 1
            self.rewards[arm] = self.rewards.get(arm, 0.0) + min(1.0, max(0.0, float(reward)))

    def stats(self):
        with self.lock:
            return {arm: (count, self.rewards[arm] / count if count else 0.0) for arm, count in self.pulls.items()}

    def totals(self):
        with self.lock:
            return {arm: (self.rewards[arm], count) for arm, count in self.pulls.items() if count}

    def select(self, arms):
        raise NotImplementedError


class ThompsonAllocator(Allocator):
    def select(self, arms):
        with self.lock:
            best, chosen = -1.0, None
            for arm in arms:
                won, lost = self.prior.get(arm, (0.0, 0.0))
                count, reward = self.pulls.get(arm, 0), self.rewards.get(arm, 0.0)
                draw = self.rng.betavariate(1.0 + won + reward, 1.0 + lost + count - reward)
                if draw > best:
                    best, chosen = draw, arm
            return chosen


class UCBAllocator(Allocator):
    def select(self, arms):
        with self.lock:
            total = max(1, sum(self.pulls.get(arm, 0) for arm in arms))

            def score(arm):
                count = self.pulls.get(arm, 0)
                if not count:
                    return math.inf
                return self.rewards[arm] / count + math.sqrt(2.0 * math.log(total) / count)

            return max(arms, key=score)


class RoundRobinAllocator(Allocator):
    def __init__(self, arms=(), rng=None):
        super().__init__(arms, rng)
        self.turn = 0

    def select(self, arms):
        ordered = sorted(arms)
        self.turn += 1
        return ordered[(self.turn - 1) % len(ordered)]


class CandidatePool:
    def __init__(self):
        self.queues = defaultdict(deque)
        self.known = set()

    def extend(self, tagged):
        for candidate, arm in tagged:
            if candidate not in self.known:
                self.known.add(candidate)
                self.queues[arm].append(candidate)

    def arms(self):
        return [arm for arm, queue in self.queues.items() if queue]

    def draw(self, allocator, count, skip=frozenset()):
        chosen = []
        while len(chosen) < count:
            arms = self.arms()
            if not arms:
                break
            arm = allocator.select(arms)
            candidate = self.queues[arm].popleft()
            if candidate not in skip:
                chosen.append((candidate, arm))
        return chosen
