"""Benchmark the integer planner with independently replayable incumbents."""
import argparse
from collections import Counter
import itertools
import json
import math
from pathlib import Path
import platform
import random
from statistics import median
from time import perf_counter

from integer_planner import Instance, Offer, Policy, solve, verify

SIZES = (10, 25, 50, 100, 128, 250, 500, 1000)
SEEDS = (17, 43, 71)
SLOT_MS = 10
DEADLINE = 80
# USD cents/port-hour, AWS hosted connections outside Japan, excludes DTO and partner fees.
TARIFF = ((50, 3), (100, 6), (200, 8), (500, 20))
EVENTS = ('healthy', 'A-down', 'B-down', 'shared-return-denial')


def capacity(mbps):
    return mbps * 1000 * SLOT_MS // 8


def fixture(n, seed):
    rng = random.Random(seed)
    offers = [Offer(pool, price, capacity(rate)) for pool in 'CD' for rate, price in TARIFF]
    menus, total = {}, 0
    for v in range(n):
        weight = rng.choice((1, 1, 2, 3, 5))
        total += weight
        primary, backup = rng.choice('AB'), rng.choice('CD')
        duration = {primary: rng.choice((14, 24, 38, 49)),
                    backup: rng.choice((32, 43, 62, 76))}
        # One shared return permission covers both routes to this group.
        shared = rng.random() < .11
        delays = []
        for event in EVENTS:
            down = ({event[0]} if event in ('A-down', 'B-down') else set())
            if event == 'shared-return-denial' and shared:
                down = set(duration)
            delays.append({r: math.inf if r in down else t for r, t in duration.items()})

        options = []
        for first, second in ((primary, backup), (backup, primary)):
            for wait in (None, 10, 30):
                required = frozenset([backup]) if first == backup or wait is not None else frozenset()
                name = first if wait is None else f'{first}/{second}@{wait}'
                weight_by_event, load, audience = [], Counter(), {}
                for e, times in enumerate(delays):
                    sends = [(first, 0)]
                    if wait is not None and times[first] > wait:
                        sends.append((second, wait))
                    first_arrival = min(start + times[route] for route, start in sends)
                    weight_by_event.append(weight * int(first_arrival <= DEADLINE))
                    for route, start in sends:
                        load[e, route, 'forward', start // SLOT_MS] += 512
                        if math.isfinite(times[route]):
                            end = start + times[route]
                            load[e, route, 'return', end // SLOT_MS] += 1024
                        audience[e, route] = weight
                options.append(Policy(name, required, tuple(weight_by_event), dict(load), audience))
        menus[str(v)] = options
    target = 2 * total // 3 + 1
    return Instance(menus, offers, (target,) * len(EVENTS),
                    {pool: capacity(rate) for pool, rate in [('A', 100), ('B', 200)]})


def oracle(instance):
    """Independent small search for the least affordable capacity tier per pool and plan."""
    best = None
    voters = list(instance.menus)
    for indexes in itertools.product(*(range(len(instance.menus[v])) for v in voters)):
        chosen = dict(zip(voters, indexes))
        plans = [instance.menus[v][c] for v, c in chosen.items()]
        misses = [e for e, q in enumerate(instance.required) if sum(p.weight[e] for p in plans) < q]
        if misses and (not instance.scenario_mass or
                       sum(instance.scenario_mass[e] for e in misses) > instance.miss_budget):
            continue
        if any(sum(p.exposure.get(key, 0) for p in plans) > limit
               for key, limit in instance.exposure_limit.items()):
            continue
        loads = Counter()
        for p in plans:
            loads.update(p.traffic)
        peak = {}
        for (_, pool, _, _), amount in loads.items():
            peak[pool] = max(peak.get(pool, 0), amount)
        needed = set().union(*(p.requires for p in plans))
        available = dict(instance.installed_bytes)
        price = 0
        for pool in needed | set(peak):
            residual = max(0, peak.get(pool, 0) - available.get(pool, 0))
            if residual == 0 and pool not in needed:
                continue
            candidates = [o.price for o in instance.offers if o.pool == pool and o.slot_bytes >= residual]
            if not candidates:
                break
            price += min(candidates)
        else:
            if best is None or price < best:
                best = price
    return best


def oracle_checks():
    for n in (2, 3, 4, 5):
        for seed in SEEDS:
            i = fixture(n, seed)
            for strict in (False, True):
                if strict:
                    i.installed_bytes = {'A': 512, 'B': 1024}
                    i.offers = [Offer(o.pool, o.price, 1024 + k * 512) for k, o in enumerate(i.offers)]
                result = solve(i)
                cost = oracle(i)
                if result['cost'] != cost or result['status'] != ('Infeasible' if cost is None else 'Optimal'):
                    raise ValueError(f"Oracle discrepancy {(n,seed,strict,cost,result)}")


def chance_checks():
    # A rare late reply can be accepted; an exposure or capacity excess cannot.
    key = (1, 'installed', 'forward', 0)
    menu = [Policy('base', frozenset(), (1, 0), {key: 2}, {(1,'X'): 1}),
            Policy('buy', frozenset(['paid']), (1, 1))]
    for budget, bandwidth, privacy, wanted in ((0,2,1,8), (1,2,1,0), (1,1,1,8), (1,2,0,8)):
        instance = Instance({'signer':menu}, [Offer('paid',8)], (1,1),
                            {'installed': bandwidth}, {(1,'X'):privacy}, (9,1), budget)
        result = solve(instance)
        if result['status'] != 'Optimal' or result['cost'] != wanted or oracle(instance) != wanted:
            raise ValueError("Empirical chance constraint mismatch")


def check_record(path):
    with path.open() as f:
        data = json.load(f)
    expected = set(itertools.product(SIZES, SEEDS))
    keys = [(r['n'], r['seed']) for r in data['runs']]
    if set(keys) != expected or len(keys) != len(expected):
        raise ValueError("Incomplete benchmark")
    for r in data['runs']:
        i = fixture(r['n'], r['seed'])
        if r['cost'] is not None:
            cost = verify(i, r['selected'], r['purchased'])
            if cost != r['cost'] or r['dual'] > cost + 1.e-5:
                raise ValueError("Bad archived witness or bound")
        if r['status'] == 'Optimal' and abs(r['cost']-r['dual']) > 1.e-5:
            raise ValueError("Nonzero bound gap")
        rerun = solve(i, data['time_limit_s'])
        if (rerun['status'], rerun['cost']) != (r['status'], r['cost']):
            raise ValueError(f"Fresh solve disagrees at N={r['n']}, seed={r['seed']}")
        if r['n'] == 1000:
            for menu in i.menus.values():
                for plan in menu:
                    plan.traffic = {}
            relaxed = solve(i, data['time_limit_s'])
            original = r['capacity_ablation']
            if (relaxed['status'], relaxed['cost']) != (original['status'], original['cost']):
                raise ValueError("Capacity ablation discrepancy")
    oracle_checks()
    chance_checks()
    print("Reproduced 24 scale optima, 3 capacity ablations, 24 robust and 4 chance oracle checks.")


def table_rows(record):
    rows = []
    for n in sorted({r['n'] for r in record['runs']}):
        trials = [r for r in record['runs'] if r['n'] == n]
        if any(r['status'] != 'Optimal' for r in trials):
            raise ValueError("The manuscript table requires certified optima")
        totals = [r['compile_s'] + r['build_s'] + r['solve_s'] for r in trials]
        low, high = min(r['cost'] for r in trials), max(r['cost'] for r in trials)
        price = str(low) if low == high else f'{low}--{high}'
        rows.append(f'{n:,} & {median(totals):.3f} & {price}' + chr(92)*2)
    return '\n'.join([r'\newcommand{\ilpScaleRows}{%', *rows, '}'])


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--out', type=Path)
    p.add_argument('--table', type=Path, help='render the manuscript table rows from a recorded run')
    p.add_argument('--check', type=Path)
    p.add_argument('--sizes', type=int, nargs='+', default=SIZES)
    p.add_argument('--seeds', type=int, nargs='+', default=SEEDS)
    p.add_argument('--limit', type=float, default=30)
    a = p.parse_args()
    if a.table:
        print(table_rows(json.loads(a.table.read_text())))
        return
    if a.check:
        return check_record(a.check)
    if not a.out:
        p.error('--out or --check is required')
    import highspy
    cpu = platform.processor()
    info = Path('/proc/cpuinfo')
    if info.exists():
        cpu = next((l.split(':',1)[1].strip() for l in info.read_text().splitlines()
                    if l.startswith('model name')), cpu)
    data = dict(python=platform.python_version(), solver=highspy.Highs().version(), cpu=cpu,
                threads=1, time_limit_s=a.limit, deadline_ms=DEADLINE, runs=[])
    for n, seed in itertools.product(a.sizes, a.seeds):
        start = perf_counter()
        instance = fixture(n, seed)
        compiled = perf_counter()
        r = solve(instance, a.limit)
        r.update(n=n, seed=seed, compile_s=compiled-start)
        if n == 1000:
            # Keep purchase requirements, menus, weights and scenarios. Remove only capacity limits.
            for menu in instance.menus.values():
                for plan in menu:
                    plan.traffic = {}
            loose = solve(instance, a.limit)
            r['capacity_ablation'] = {key: loose[key] for key in ('status','cost','dual','solve_s')}
        data['runs'].append(r)
        a.out.write_text(json.dumps(data, separators=(',',':'))+'\n')
        print(n, seed, r['status'], r['cost'], r['dual'], round(r['solve_s'],3), flush=True)


if __name__ == '__main__':
    main()
