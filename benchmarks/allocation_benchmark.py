from __future__ import annotations

import argparse
import json
import random
import statistics

from argusdir.allocation import CandidatePool, RoundRobinAllocator, ThompsonAllocator, UCBAllocator
from argusdir.candidates import generate
from argusdir.runtime import DEFAULT_WORDS

PROFILES = {
    "children": {"pattern": 0.20, "suffix": 0.01, "extension": 0.01, "variant": 0.01},
    "backups": {"pattern": 0.02, "suffix": 0.15, "extension": 0.06, "variant": 0.05},
    "extensions": {"pattern": 0.02, "suffix": 0.01, "extension": 0.15, "variant": 0.02},
    "equal": {"pattern": 0.05, "suffix": 0.05, "extension": 0.05, "variant": 0.05},
    "nothing": {"pattern": 0.0, "suffix": 0.0, "extension": 0.0, "variant": 0.0},
}
BATCH = 10


def make_site(rates, rng):
    discovered = sorted(rng.sample(DEFAULT_WORDS, rng.randint(3, 10)))
    tagged = generate(discovered)
    return tagged, {candidate for candidate, arm in tagged if rng.random() < rates[arm]}


def run(allocator, site, budget):
    tagged, present = site
    pool = CandidatePool()
    pool.extend(tagged)
    spent = found = 0
    while spent < budget:
        chosen = pool.draw(allocator, min(BATCH, budget - spent))
        if not chosen:
            break
        spent += len(chosen)
        for candidate, arm in chosen:
            hit = candidate in present
            found += hit
            allocator.update(arm, hit)
    return found


def history(rates, rng, budget, scans=5):
    totals = {}
    for _ in range(scans):
        allocator = ThompsonAllocator(rng=rng)
        allocator.load_prior(totals)
        run(allocator, make_site(rates, rng), budget)
        for arm, (won, pulls) in allocator.totals().items():
            before = totals.get(arm, (0.0, 0.0))
            totals[arm] = (before[0] * 0.8 + won, before[1] * 0.8 + pulls)
    return totals


def interval(differences, rng, rounds=1000):
    means = sorted(statistics.fmean(rng.choices(differences, k=len(differences))) for _ in range(rounds))
    return means[int(rounds * 0.025)], means[int(rounds * 0.975)]


def benchmark(sites, budget, seed):
    results = []
    for name, rates in PROFILES.items():
        rng = random.Random(f"{seed}-{name}-{budget}")
        scores = {"static": [], "ucb1": [], "thompson": [], "thompson with history": [], "misleading history": []}
        other = list(PROFILES.values())[(list(PROFILES).index(name) + 1) % 3]
        for _ in range(sites):
            site = make_site(rates, rng)
            learned = ThompsonAllocator(rng=rng)
            learned.load_prior(history(rates, rng, budget))
            scores["static"].append(run(RoundRobinAllocator(), site, budget))
            scores["ucb1"].append(run(UCBAllocator(), site, budget))
            scores["thompson"].append(run(ThompsonAllocator(rng=rng), site, budget))
            scores["thompson with history"].append(run(learned, site, budget))
            misled = ThompsonAllocator(rng=rng)
            misled.load_prior(history(other, rng, budget))
            scores["misleading history"].append(run(misled, site, budget))
        for method, values in scores.items():
            low, high = interval([value - base for value, base in zip(values, scores["static"])], rng)
            results.append({
                "budget": budget, "profile": name, "method": method, "mean_found": round(statistics.fmean(values), 2),
                "difference_low": round(low, 2), "difference_high": round(high, 2),
            })
    return results


def main():
    parser = argparse.ArgumentParser(description="Compare request allocation methods on simulated sites.")
    parser.add_argument("--sites", type=int, default=400)
    parser.add_argument("--budgets", type=int, nargs="+", default=[60, 200])
    parser.add_argument("--seed", type=int, default=2026)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    rows = [row for budget in args.budgets for row in benchmark(args.sites, budget, args.seed)]
    if args.json:
        print(json.dumps(rows, indent=2))
        return
    print(f"{'budget':>6}  {'profile':<11}{'method':<23}{'found':>6}  95% interval of difference from static")
    for row in rows:
        print(f"{row['budget']:>6}  {row['profile']:<11}{row['method']:<23}{row['mean_found']:>6.2f}  {row['difference_low']:+.2f} to {row['difference_high']:+.2f}")


if __name__ == "__main__":
    main()
