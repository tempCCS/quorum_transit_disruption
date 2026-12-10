"""Alternate RTT reserve policies and the nondominated integer-timer frontier."""

import argparse
import json
import math
import random

import numpy as np
import tails

PROBE = 28
DEADLINE = 135
SAMPLE_SIZE = 32
SEED = 98361


def split():
    days = tails.daily(tails.paired_trace()[PROBE])
    return [
        np.concatenate(
            [r for day, r in days.items() if (day < tails.TRAIN_DAYS) == training]
        )
        for training in (True, False)
    ]


def timers(train, deadline=DEADLINE):
    alternate = train[:, 3] + tails.route_floor()[1]
    result = {"primary-only": deadline}
    for percent in (50, 90, 95, 99):
        reserve = np.quantile(alternate, percent / 100, method="inverted_cdf")
        result[f"p{percent}"] = max(0, math.floor(deadline - reserve))
    return result


def schedule(deadline=DEADLINE):
    train, test = split()
    waits = timers(train, deadline)
    rng = random.Random(SEED)
    selected = rng.sample(list(test), SAMPLE_SIZE)
    jobs = [
        dict(
            probe=PROBE,
            slot=int(r[0]),
            added_ms=[None if np.isinf(x) else round(x, 3) for x in r[2:]],
            deadline=deadline,
            policy=name,
            timer=timer,
        )
        for r in selected
        for name, timer in waits.items()
    ]
    rng.shuffle(jobs)
    return jobs


def scores(deadline=DEADLINE):
    train, test = split()
    pairs = test[:, 2:] + tails.route_floor()
    healthy = int((pairs[:, 0] <= deadline).sum())
    points = {}
    for t in range(deadline + 1):
        timely, _, redundant = tails.outcome(pairs, t, deadline)
        points[t] = (
            int(redundant.sum()) / healthy if healthy else None,
            int(timely.sum()) / len(test),
        )
    frontier = []
    best = -1
    comparable = set(points.values()) if healthy else set()
    for x, y in sorted(comparable, key=lambda p: (p[0], -p[1])):
        if y > best:
            frontier.append([x, y])
            best = y
    return dict(
        heldout=len(test),
        primary_timely=healthy,
        frontier=frontier,
        rules={k: [t, *points[t]] for k, t in timers(train, deadline).items()},
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--deadline", type=int, choices=(80, 135), default=135)
    print(json.dumps(scores(parser.parse_args().deadline), indent=1))
