"""Measure finite-catalogue scaling with nested synthetic disruption sets and time bins."""
import argparse
from collections import Counter
import itertools
import json
from pathlib import Path
import platform
import random
from time import perf_counter

import highspy
from integer_planner import Instance, Offer, Policy, solve, verify
from scale import TARIFF

ROOT = Path(__file__).resolve().parent
EVENT_COUNTS = (10, 100, 500, 1000)
BIN_MS = (20, 10, 5)
DESIGNS = [(24, count, width) for count in EVENT_COUNTS for width in BIN_MS]
DESIGNS += [(128, count, 10) for count in (100, 1000)]
LIMIT = 25


def fixture(n, count, window):
    rng = random.Random(1903)
    failures = [frozenset(combo) for k in (1, 2, 3, 4)
                for combo in itertools.combinations(range(16), k)]
    rng.shuffle(failures)
    events = [frozenset(), *failures[:count - 1]]
    def caps(rate):
        return rate * 1000 * window // 8
    offers = [Offer(pool, price, caps(rate)) for pool in ('C', 'D') for rate, price in TARIFF]
    menus = {}
    weights = []
    affected = [0] * count
    for i in range(n):
        w = rng.randint(1, 5)
        weights.append(w)
        primary, backup = rng.choice('AB'), rng.choice('CD')
        risk = set(rng.sample(range(16), 4))
        primary_time, backup_time = rng.randint(10, 40), rng.randint(25, 50)
        unavailable = [bool(f & risk) for f in events]
        for e, down in enumerate(unavailable):
            affected[e] |= int(down) << i
        menu = []
        for policy in ('primary', 'retry', 'backup'):
            earned, load, audience = [], Counter(), {}
            for e, down in enumerate(unavailable):
                uses_primary = policy != 'backup'
                uses_backup = policy == 'backup' or (policy == 'retry' and (down or primary_time > 20))
                received = False
                if uses_primary:
                    load[e, primary, 'forward', 0] += 512
                    audience[e, primary] = w
                    if not down:
                        load[e, primary, 'return', primary_time // window] += 1024
                        received = primary_time <= 80
                if uses_backup:
                    t = 20 if policy == 'retry' else 0
                    load[e, backup, 'forward', t // window] += 512
                    load[e, backup, 'return', (t + backup_time) // window] += 1024
                    audience[e, backup] = w
                    received |= t + backup_time <= 80
                earned.append(w if received else 0)
            required = frozenset() if policy == 'primary' else frozenset([backup])
            menu.append(Policy(policy, required, tuple(earned), dict(load), audience))
        menus[str(i)] = menu
    total = sum(weights)
    limits = {(e, p): (3 * total) // 4 for e in range(count) for p in 'ABCD'}
    return Instance(menus, offers, (2 * total // 3 + 1,) * count,
                    {'A': caps(100), 'B': caps(200)}, limits), len(set(affected))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group()
    group.add_argument('--run', action='store_true')
    group.add_argument('--table', action='store_true')
    args = parser.parse_args()
    path = ROOT / 'event-scale.json'
    if args.table:
        rows = json.loads(path.read_text())['rows']
        values = {(r['events'], r['bin_ms']): r['total_s'] for r in rows if r['n'] == 24}
        print(r'\newcommand{\eventScaleRows}{%')
        for count in EVENT_COUNTS:
            cells = [f'{count:,}', *[f'{values[count, width]:.3f}' for width in BIN_MS]]
            print(' & '.join(cells) + r' \\')
        print('}')
        return
    if args.run:
        result = dict(threads=1, limit_s=LIMIT, solver=highspy.Highs().version(),
                      python=platform.python_version(), rows=[])
    else:
        result = json.loads(path.read_text())
        if [(r['n'], r['events'], r['bin_ms']) for r in result['rows']] != DESIGNS:
            raise ValueError('Incomplete event scale sweep')
    for k, (n, count, width) in enumerate(DESIGNS):
        start = perf_counter()
        model, signatures = fixture(n, count, width)
        scored = perf_counter()
        if args.run:
            row = solve(model, LIMIT)
            row.update(n=n, events=count, bin_ms=width, distinct_failed_signer_sets=signatures,
                       scoring_s=scored-start, total_s=perf_counter()-start)
            result['rows'].append(row)
            path.write_text(json.dumps(result, indent=2) + '\n')
            print(count, width, row['rows'], row['cost'], row['status'], round(row['total_s'],2), flush=True)
        else:
            row = result['rows'][k]
            if (signatures != row['distinct_failed_signer_sets'] or row['status'] != 'Optimal'
                or verify(model, row['selected'], row['purchased']) != row['cost']
                or row['dual'] != row['cost']):
                raise ValueError(f'Invalid archived solution at {count} events, {width} ms')
            if row['columns'] != 3 * n + len(model.offers):
                raise ValueError('Wrong policy and purchase count')
    if not args.run:
        print('Event and time-bin scale witnesses verified.')


if __name__ == '__main__':
    main()
