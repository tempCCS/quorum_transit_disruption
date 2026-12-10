"""Admit a periodic stream of quorum collections against per-bin port capacity."""
import argparse
from collections import Counter
import json
from pathlib import Path

from integer_planner import Policy, Instance, solve
from scale import fixture, SEEDS

HERE = Path(__file__).resolve().parent
RATES = (100, 200, 500, 1000)


def repeated(instance, batches):
    """Convolve relative traffic bins with the number of arrivals per 10 ms slot."""
    menus = {}
    for signer, choices in instance.menus.items():
        policies = []
        for plan in choices:
            traffic = Counter()
            for (event, port, direction, delay), size in plan.traffic.items():
                for slot, arrivals in enumerate(batches):
                    if arrivals:
                        traffic[event, port, direction, (slot + delay) % len(batches)] += size * arrivals
            policies.append(Policy(plan.name, plan.requires, plan.weight, traffic, plan.exposure))
        menus[signer] = policies
    return Instance(menus, instance.offers, instance.required, instance.installed_bytes,
                    instance.exposure_limit)


def check_convolution(instance, batches):
    """Cross-check one full cycle after warm-up with explicit transaction start times."""
    period = len(batches)
    for signer, plans in repeated(instance, batches).menus.items():
        for actual, base in zip(plans, instance.menus[signer]):
            expected = Counter()
            longest = max((k[-1] for k in base.traffic), default=0)
            for start in range(-longest, period):
                for (event, pool, direction, slot), amount in base.traffic.items():
                    t = start + slot
                    if 0 <= t < period:
                        expected[event, pool, direction, t] += batches[start % period] * amount
            if +expected != actual.traffic:
                raise ValueError("Periodic coefficients differ from explicit overlapping collections")


def evaluate():
    rows = []
    for seed in SEEDS:
        base = fixture(128, seed)
        for rate in RATES:
            for pattern in ('even', 'burst'):
                batches = [rate // 100] if pattern == 'even' else [rate // 20, 0, 0, 0, 0]
                if seed == SEEDS[0]:
                    check_convolution(base, batches)
                model = repeated(base, batches)
                solution = solve(model, 60)
                if solution['status'] not in ('Optimal', 'Infeasible'):
                    raise ValueError(f"Unresolved solve: {seed} {rate} {pattern} {solution['status']}")
                rows.append(dict(seed=seed, rate=rate, pattern=pattern,
                                 status=solution['status'], cost=solution['cost']))
    return rows


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--check', action='store_true')
    args = cli.parse_args()
    results = evaluate()
    if args.check:
        if results != json.loads((HERE / 'overlap-load.json').read_text()):
            raise ValueError('Steady-state admission costs changed')
        print('Periodic admission reproduced across three committees, four rates and two arrival patterns.')
    else:
        print(json.dumps(results, indent=2))
