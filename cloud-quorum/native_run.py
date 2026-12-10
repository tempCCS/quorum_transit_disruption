"""Fit policies on paired native SCION samples using the existing binary planner."""

import extended_design
from extended_design import conditions as conditions
from worker import DEADLINE, PRIMARY, WEIGHTS

BASE = {s: ("r1" if s in ("s2", "s3") else "r2") for s in WEIGHTS}
TRANSITS = {"r1": "london", "r2": "toronto"}


def other(route):
    return {"r1": "r2", "r2": "r1"}[route]


def physical(s, logical):
    if logical == PRIMARY[s]:
        return BASE[s]
    if logical == "r2":
        return other(BASE[s])
    raise ValueError(f"Unknown planner option {logical} for {s}")


def logical(s, actual):
    if actual == BASE[s]:
        return PRIMARY[s]
    if actual == other(BASE[s]):
        return "r2"
    raise ValueError(f"Unknown transit {actual} for {s}")


def mapped(routes, convert):
    return {s: convert(s, r) for s, r in routes.items()}


def calibration(seed, per_condition=6):
    return [dict(t, first=dict(BASE)) for t in extended_design.calibration(seed, per_condition)]


def design(rows):
    # The prior planner indexes the two candidates per signer with legacy labels.
    # Convert only in its private calibration representation; all archived paths
    # retain the physical transit labels measured by the native endpoints.
    rows_for_fit = []
    for row in rows:
        transformed = dict(row)
        for key in ("sends", "replies"):
            transformed[key] = [dict(p, route=logical(p["signer"], p["route"])) for p in row[key]]
        rows_for_fit.append(transformed)
    plan = extended_design.design(rows_for_fit)
    return dict(
        plan,
        fixed=mapped(plan["fixed"], physical),
        selective_first=mapped(plan["selective_first"], physical),
    )


def episode(plan, seed, index, condition, cycles=5):
    as_logical = dict(
        plan, fixed=mapped(plan["fixed"], logical), selective_first=mapped(plan["selective_first"], logical)
    )
    return [
        dict(t, first=mapped(t["first"], physical))
        for t in extended_design.episode(as_logical, seed, index, condition, cycles)
    ]


def adaptive(previous, first):
    if previous is None:
        return dict(first)
    assert previous["policy"] == "adaptive"
    timely = {r["signer"] for r in previous["replies"] if r["ms"] <= DEADLINE}
    return {
        a["signer"]: a["route"] if a["signer"] in timely else other(a["route"]) for a in previous["sends"]
    }
