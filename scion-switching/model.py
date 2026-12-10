"""Enumerate the collector's fixed and informed choices in a small SCION lab."""

from itertools import permutations
import random


def calibration_orders(study):
    return [dict(study["installed"], C=[route]) for route in (*study["installed"]["C"], study["offer"]["route"])]


def choose(study, inventory):
    events = study["events"]
    base = study["installed"]["C"]
    offered = study["offer"]["route"]
    timers = study["retry_options_ms"]
    deadline = study["deadline_ms"]

    def travel(route, event):
        extra = study["extra_return_delay_ms"] if route in events[event] else 0
        return inventory[route]["median_ms"] + extra

    def prediction(routes, timer, event):
        arrivals = {study["collector"]: 0}
        for peer, order in dict(study["installed"], C=routes).items():
            arrivals[peer] = min(i * timer + travel(route, event) for i, route in enumerate(order))
        weight = sum(w for p, w in study["weights"].items() if arrivals[p] <= deadline)
        return {"arrivals_ms": arrivals, "weight": weight}

    cases = {}
    def add(name, cost, informed, selector, timer):
        cases[name] = {}
        for event in events:
            routes = selector(event)
            cases[name][event] = dict(cost=cost, informed=informed, retry_ms=timer,
                                      installed=dict(study["installed"], C=routes),
                                      predicted=prediction(routes, timer, event))

    for route in base:
        add(f"single-{route}", 0, False, lambda e: [route], study["retry_ms"])
    for order in permutations(base):
        for timer in timers:
            add(f"{order[0]}-then-{order[1]}-{timer}", 0, False, lambda e: list(order), timer)
    add("informed-single", 0, True, lambda e: [min(base, key=lambda r: travel(r, e))], study["retry_ms"])
    add("buy-single", study["offer"]["cost"], False, lambda e: [offered], study["retry_ms"])

    # Every zero-cost route order for each family is included above. One extra
    # route exists: a passing one-route witness at its price proves optimality
    # whenever all zero-cost choices in that family fail.
    single = [f"single-{r}" for r in base]
    families = {"one request": single, "informed one request": ["informed-single"]}
    for timer in timers:
        families[f"retry {timer} ms"] = single + [
            f"{order[0]}-then-{order[1]}-{timer}" for order in permutations(base)]
    optimum = {}
    for scope, event_set in {"one slow path at most": [e for e in events if len(events[e]) <= 1],
                             "including both slow": list(events)}.items():
        optimum[scope] = {}
        for family, names in families.items():
            witnesses = []
            for name in [*names, "buy-single"]:
                cells = cases[name]
                if all(cells[e]["predicted"]["weight"] >= study["threshold"] for e in event_set):
                    witnesses.append(name)
            if witnesses:
                cost = min(cases[n][event_set[0]]["cost"] for n in witnesses)
                best = [n for n in witnesses if cases[n][event_set[0]]["cost"] == cost]
            else:
                # Other positive-cost orderings were not enumerated.
                cost, best = None, []
            optimum[scope][family] = dict(cost=cost, witnesses=best, events=event_set)
    return {"cases": cases, "minimum": optimum}


def schedule(study, cases):
    rng = random.Random(study["seed"])
    result = []
    for block in range(study["blocks"]):
        events = list(study["events"])
        rng.shuffle(events)
        for event in events:
            names = list(study.get("measured_methods", cases))
            rng.shuffle(names)
            result.append({"block": block, "event": event, "methods": names})
    return result
