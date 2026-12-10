"""Exhaustive small-committee repair using measured paths and one preselected sender rule."""

from itertools import combinations, permutations, product
from math import isfinite
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scion-assessment"))
from policy import trace


def verdict(bounds, threshold):
    if bounds["min"] >= threshold:
        return "reached"
    if bounds["max"] < threshold:
        return "missed"
    return "indeterminate"


class _Assessment:
    def __init__(self, config, inventory, snapshots, scenarios, weights, threshold):
        self.config = config
        self.collector = config["collector"]
        self.weights = config["weights"] if weights is None else weights
        self.threshold = config["threshold"] if threshold is None else threshold
        if set(self.weights) != set(config["installed"]) | {self.collector}:
            raise ValueError("Voting weights and installed committee disagree")
        if (any(type(w) is not int or w < 0 for w in self.weights.values()) or
                type(self.threshold) is not int or not 0 < self.threshold <= sum(self.weights.values())):
            raise ValueError("Invalid voting weights or fixed quorum threshold")
        if not 0 < config["deadline_ms"] <= config["observe_ms"]:
            raise ValueError("Deadline must be inside the observation window")
        if not scenarios:
            raise ValueError("At least one event is required")
        self.inventory = inventory
        for key, route in inventory.items():
            if (route["peer"] not in config["installed"] or not isfinite(route["median_ms"])
                    or route["median_ms"] < 0):
                raise ValueError(f"Invalid calibrated voter or time for {key}")
        self.scenarios = scenarios
        self.route_status = {}
        self.survivor_bounds = {}
        for event, specification in scenarios.items():
            offline = specification.get("offline", [])
            if set(offline) - self.weights.keys():
                raise ValueError(f"Unknown offline voter in {event}")
            snap = specification["policy"]
            if snap not in self.route_status:
                self.route_status[snap] = {key: trace(snapshots[snap], route["interfaces"])["status"]
                                           for key, route in inventory.items()}
            self.survivor_bounds[event] = sum(w for peer, w in self.weights.items() if peer not in offline)

    def check_sender(self, installed, retry_ms):
        if set(installed) != set(self.config["installed"]) or not 0 < retry_ms < self.config["observe_ms"]:
            raise ValueError("Invalid sender committee or retry timer")
        for peer, routes in installed.items():
            if (not 1 <= len(routes) <= 2 or len(routes) != len(set(routes))
                    or any(self.inventory[r]["peer"] != peer for r in routes)):
                raise ValueError(f"Invalid primary/standby paths for {peer}")

    def arrival(self, ms):
        if ms is None or ms > self.config["observe_ms"]:
            return "missing"
        return "timely" if ms <= self.config["deadline_ms"] else "late"

    def outcome(self, installed, retry_ms):
        results = {}
        for name, event in self.scenarios.items():
            offline = event.get("offline", [])
            route_status = self.route_status[event["policy"]]
            voters = {}
            reachable = {"min": 0, "max": 0}
            timely = {"min": 0, "max": 0}
            for peer, weight in self.weights.items():
                possible, permitted = [], []
                if self.collector in offline:
                    reason = "collector offline"
                elif peer in offline:
                    reason = "voter offline"
                elif peer == self.collector:
                    possible, permitted = [0], [0]
                    reason = "local vote"
                else:
                    reason = "installed paths"
                    for index, route in enumerate(installed[peer]):
                        # The primary remains outstanding after the one permitted retry.
                        # If it already replied before the timer, the alternate cannot beat it.
                        ms = index * retry_ms + self.inventory[route]["median_ms"]
                        if route_status[route] != "blocked":
                            possible.append(ms)
                        if route_status[route] == "permitted":
                            permitted.append(ms)
                early, late = min(possible, default=None), min(permitted, default=None)
                best, worst = self.arrival(early), self.arrival(late)
                timely["min"] += weight if worst == "timely" else 0
                timely["max"] += weight if best == "timely" else 0
                reachable["min"] += weight if permitted else 0
                reachable["max"] += weight if possible else 0
                voters[peer] = {
                    "status": best if best == worst else "unknown", "reason": reason,
                    "earliest_ms": early, "latest_ms": late,
                    "reachable": "permitted" if permitted else "unknown" if possible else "blocked",
                }
            results[name] = {
                "voters": voters, "timely_weight": timely, "reachable_weight": reachable,
                "quorum": verdict(timely, self.threshold),
                "reachable_quorum": verdict(reachable, self.threshold),
            }
        return results


def evaluate(config, inventory, snapshots, scenarios, installed, retry_ms, weights=None, threshold=None):
    """Predict one frozen configuration for every named event, under both criteria."""
    model = _Assessment(config, inventory, snapshots, scenarios, weights, threshold)
    model.check_sender(installed, retry_ms)
    return model.outcome(installed, retry_ms)


def solve(config, inventory, snapshots, offers, scenarios, retry_options=(55, 105),
          weights=None, threshold=None, objective="timed"):
    """Search every subset, and every one- or two-path sender order and common timer.

    One decision must cover all events. Unknown route evidence is evaluated both
    optimistically and conservatively. Median RTTs are timing estimates on those paths.
    """
    if objective not in ("timed", "connectivity"):
        raise ValueError("Expected timed or connectivity objective")
    model = _Assessment(config, inventory, snapshots, scenarios, weights, threshold)
    base = config["installed"]
    timers = sorted(set(retry_options))
    if not timers:
        raise ValueError("At least one deployable timer is required")
    for timer in timers:
        model.check_sender(base, timer)
    existing = {r for paths in base.values() for r in paths}
    if (existing & offers.keys() or set(offers) - inventory.keys() or
            any(type(cost) is not int or cost <= 0 for cost in offers.values())):
        raise ValueError("Offers must be calibrated additional paths with positive integer costs")

    metric = "timely_weight" if objective == "timed" else "reachable_weight"
    summaries = []
    best_rank = best_plan = None
    peers = sorted(base)
    for size in range(len(offers) + 1):
        for purchase in combinations(sorted(offers), size):
            cost = sum(offers[r] for r in purchase)
            orders = []
            for peer in peers:
                available = list(base[peer]) + [r for r in purchase if inventory[r]["peer"] == peer]
                orders.append([order for n in range(1, min(2, len(available)) + 1)
                               for order in permutations(available, n)])
            count = certified = possible = 0
            peak_low = peak_high = 0
            for choices in product(*orders):
                routes = {peer: list(order) for peer, order in zip(peers, choices)}
                primary_changes = sum(routes[p][0] != base[p][0] for p in peers)
                slot_changes = sum(len(set(enumerate(routes[p])) ^ set(enumerate(base[p]))) for p in peers)
                for timer in timers:
                    events = model.outcome(routes, timer)
                    # Taking the worst event *inside* the loop enforces a single
                    # implementable sender rule for the whole scenario family.
                    low = min(e[metric]["min"] for e in events.values())
                    high = min(e[metric]["max"] for e in events.values())
                    peak_low, peak_high = max(peak_low, low), max(peak_high, high)
                    count += 1
                    possible += high >= model.threshold
                    if low < model.threshold:
                        continue
                    certified += 1
                    rank = (cost, primary_changes, slot_changes, abs(timer - config["retry_ms"]),
                            purchase, choices, timer)
                    if best_rank is None or rank < best_rank:
                        best_rank = rank
                        best_plan = {"purchase": list(purchase), "cost": cost, "installed": routes,
                                     "retry_ms": timer, "events": events}
            summaries.append({
                "purchase": list(purchase), "cost": cost, "configurations": count,
                "certified_configurations": certified, "possible_configurations": possible,
                "best_worst_event_weight": {"min": peak_low, "max": peak_high},
            })

    certified_cost = best_plan["cost"] if best_plan else None
    optimistic_cost = min((s["cost"] for s in summaries if s["possible_configurations"]), default=None)
    minimum = certified_cost if certified_cost == optimistic_cost else None
    if best_plan and minimum is not None:
        status = "feasible"
    else:
        status = "infeasible" if optimistic_cost is None else "indeterminate"
    return {
        "objective": objective, "weights": dict(model.weights), "threshold": model.threshold,
        "status": status, "minimum_cost": minimum, "certified_cost": certified_cost,
        "optimistic_cost": optimistic_cost, "selected": best_plan,
        "optimal_purchases": [s["purchase"] for s in summaries
                              if s["certified_configurations"] and s["cost"] == minimum],
        "survivor_bounds": model.survivor_bounds,
        "insufficient_survivors": [name for name, n in model.survivor_bounds.items() if n < model.threshold],
        "route_status": model.route_status, "purchases": summaries,
    }
