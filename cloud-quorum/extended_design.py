"""Calibrate finite menus and construct balanced trials for the two-relay study."""
import math
from pathlib import Path
import random
import sys

from worker import DEADLINE, PRIMARY, WEIGHTS

CONDITIONS = ("healthy", "london", "toronto")
POLICIES = ("primary", "fixed", "retry-all", "selective", "adaptive")
WAITS = (35, 80)


def other_route(signer, route):
    if route == PRIMARY[signer]:
        return "r2"
    if route == "r2":
        return PRIMARY[signer]
    raise ValueError(f"Invalid route for {signer}: {route}")


def conditions(seed, episodes):
    """Each consecutive triplet is balanced; adjacent episodes always differ."""
    rng = random.Random(seed)
    order = []
    while len(order) < episodes:
        block = list(CONDITIONS)
        rng.shuffle(block)
        while order and block[0] == order[-1]:
            rng.shuffle(block)
        order.extend(block)
    return order[:episodes]


def calibration(seed, per_condition=16):
    return [dict(round=f"cal-{i}-{cond}", policy="calibration", condition=cond,
                 first=dict(PRIMARY), retry={})
            for i, cond in enumerate(conditions(seed, 3 * per_condition))]


def adaptive_first(previous, initial):
    """Switch signers whose requested route missed the deadline last time."""
    if previous is None:
        return dict(initial)
    if previous["policy"] != "adaptive":
        raise ValueError("Adaptive feedback must be from this policy")
    timely = {r["signer"] for r in previous["replies"] if r["ms"] <= DEADLINE}
    return {a["signer"]: a["route"] if a["signer"] in timely else
            other_route(a["signer"], a["route"]) for a in previous["sends"]}


def _fit(rows, allow_retry):
    # The experiment driver fits these policies locally. Remote workers need
    # only the frozen menus and adaptive_first, so they do not need the solver.
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "observer-planner"))
    from integer_planner import Instance, Offer, Policy, solve

    n = len(rows)
    menus, choices, offers = {}, {}, []
    # Priorities after quorum success are dispatched retries, armed timers and
    # then the sum of capped mean signer arrival times (integer milliseconds).
    latency_scale = 1 + len(WEIGHTS) * (DEADLINE + 1)
    retry_scale = latency_scale * (1 + len(WEIGHTS))
    for signer, weight in WEIGHTS.items():
        times = []
        for row in rows:
            sent = {s["route"]: s["ms"] for s in row["sends"] if s["signer"] == signer}
            if set(sent) != {PRIMARY[signer], "r2"}:
                raise ValueError("Calibration needs two dispatches per signer")
            delays = dict.fromkeys(sent, math.inf)
            for reply in row["replies"]:
                if reply["signer"] == signer:
                    route = reply["route"]
                    delays[route] = min(delays[route], reply["ms"] - sent[route])
            times.append(delays)
        menus[signer], choices[signer] = [], []
        for first in (PRIMARY[signer], "r2"):
            other = other_route(signer, first)
            for wait in ((None, *WAITS) if allow_retry else (None,)):
                arrivals = []
                retries = 0
                for pair in times:
                    elapsed = pair[first]
                    if wait is not None and elapsed > wait:
                        retries += 1
                        elapsed = min(elapsed, wait + pair[other])
                    arrivals.append(elapsed)
                tie = round(sum(min(t, DEADLINE + 1) for t in arrivals) / n)
                cost = retries * retry_scale + (wait is not None) * latency_scale + tie
                label = f"{signer}/{first}/{wait}"
                offers.append(Offer(label, cost, 0))
                menus[signer].append(Policy(label, frozenset([label]),
                                             tuple(weight if t <= DEADLINE else 0 for t in arrivals)))
                choices[signer].append((first, wait))
    def attempt(misses):
        instance = Instance(menus, offers, (67,) * n, scenario_mass=(1,) * n, miss_budget=misses)
        result = solve(instance)
        if result["status"] not in ("Optimal", "Infeasible"):
            raise RuntimeError(f"Unresolved calibration fit: {result['status']}")
        return result

    # No policy can recover an event for which even the per-signer upper
    # envelope supplies too little weight.
    lower = sum(sum(max(p.weight[e] for p in ps) for ps in menus.values()) < 67 for e in range(n))
    upper = n
    result = attempt(lower)
    if result["status"] != "Optimal":
        lower += 1
        while lower < upper:
            mid = (lower + upper) // 2
            result = attempt(mid)
            if result["status"] == "Optimal":
                upper = mid
            else:
                lower = mid + 1
        result = attempt(lower)
    if result["status"] != "Optimal":
        raise RuntimeError("No executable calibration plan")
    first, retries = {}, {}
    for signer, index in result["selected"].items():
        route, wait = choices[signer][index]
        first[signer] = route
        if wait is not None:
            retries[signer] = wait
    return first, retries, lower, result["cost"]


def design(rows):
    if not rows or len({r["round"] for r in rows}) != len(rows):
        raise ValueError("Empty or duplicated calibration rounds")
    counts = [sum(r["round"].endswith("-" + c) for r in rows) for c in CONDITIONS]
    if min(counts) == 0 or len(set(counts)) != 1 or sum(counts) != len(rows):
        raise ValueError("Require balanced calibration conditions")
    fixed, _, fixed_misses, fixed_cost = _fit(rows, False)
    first, retry, misses, cost = _fit(rows, True)
    return dict(fixed=fixed, selective_first=first, retry=retry,
                fixed_misses=fixed_misses, selective_misses=misses,
                fixed_objective=fixed_cost, selective_objective=cost)


def episode(plan, seed, index, condition, cycles=5):
    if condition not in CONDITIONS:
        raise ValueError("Unknown relay condition")
    trials = []
    rng = random.Random(f"{seed}/{index}")
    for cycle in range(cycles):
        order = list(POLICIES)
        rng.shuffle(order)
        for policy in order:
            first, retry = PRIMARY, {}
            if policy in ("fixed", "adaptive"):
                first = plan["fixed"]
            elif policy == "selective":
                first, retry = plan["selective_first"], plan["retry"]
            elif policy == "retry-all":
                retry = dict.fromkeys(WEIGHTS, WAITS[0])
            trials.append(dict(round=f"ep-{index}-{cycle}-{policy}-{condition}",
                               episode=index, cycle=cycle, condition=condition, policy=policy,
                               first=dict(first), retry=dict(retry)))
    return trials
