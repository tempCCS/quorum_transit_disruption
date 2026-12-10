"""Replay repeated collection on the purchased two-route committee schedules."""

import argparse
from hashlib import sha256
import json
from pathlib import Path

import numpy as np

HORIZONS = (1, 10, 50, 100)
TRIALS = 2000
SEED = 20261210


def replay(plan, seed):
    rows = plan["rows"]
    active = sorted({r["first"] for r in rows})
    providers = sorted(set(active) | {r["backup"] for r in rows if r["backup"] is not None})
    pos = {p: i for i, p in enumerate(providers)}
    first_load = np.zeros(len(pos), dtype=np.int64)
    paired = []
    for r in rows:
        first_load[pos[r["first"]]] += r["weight"]
        if r["backup"] is not None:
            if r["first"] == r["backup"]:
                raise ValueError("Expected distinct providers")
            paired.append((pos[r["first"]], pos[r["backup"]], r["weight"]))

    events, coin = (np.random.default_rng(s) for s in np.random.SeedSequence(seed).spawn(2))
    # A draw is healthy with probability 1/2, otherwise one initial provider is late.
    draws = events.choice([pos[p] for p in active], size=(TRIALS, HORIZONS[-1]))
    draws[events.random(draws.shape) < 0.5] = -1
    refreshed = events.random(draws.shape) < 0.2
    for t in range(1, HORIZONS[-1]):
        draws[:, t] = np.where(refreshed[:, t], draws[:, t], draws[:, t-1])

    # The first successful fair retry is geometric in the number of eligible rounds.
    # One random variable per signer/replicate couples all four horizons.
    first_coin_success = coin.geometric(0.5, size=(len(paired), TRIALS))
    # Any per-replicate maximum is between these first-contact and all-route envelopes.
    all_routes = first_load.copy()
    for _, alternate, weight in paired:
        all_routes[alternate] += weight
    bounds = [100 * int(v.max()) / plan["total"] for v in (first_load, all_routes)]
    stats = {}
    for t in HORIZONS:
        counts = {pos[p]: (draws[:, :t] == pos[p]).sum(axis=1) for p in active}
        fixed = np.tile(first_load, (TRIALS, 1))
        randomized = fixed.copy()
        for j, (start, alternate, weight) in enumerate(paired):
            fixed[:, alternate] += weight * (counts[start] > 0)
            randomized[:, alternate] += weight * (counts[start] >= first_coin_success[j])
        # With exactly two routes, pinning the last success and fixed first both have
        # used the same routes through the first initial failure, and both thereafter.
        stats[t] = {}
        for name, matrix in (("static", fixed), ("last_success", fixed), ("fair_retry", randomized)):
            percent = matrix.max(axis=1) * (100 / plan["total"])
            dual = (matrix.sum(axis=1) - first_load.sum()) * (100 / plan["total"])
            stats[t][name] = {"mean_pct": float(percent.mean()), "mcse_pp": float(percent.std(ddof=1) / np.sqrt(TRIALS)),
                              "dual_contact_pct": float(dual.mean()), "dual_mcse_pp": float(dual.std(ddof=1) / np.sqrt(TRIALS))}
    return {"peak_bounds_pct": bounds, "estimates": stats}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("plans", type=Path)
    args = parser.parse_args()
    data = args.plans.read_bytes()
    plans = json.loads(data)
    if set(plans) != {"Sui", "Solana"}:
        raise ValueError("Expected both purchased plans")
    results = {c: replay(plans[c], SEED+i) for i, c in enumerate(("Sui", "Solana"))}
    print(json.dumps({"seed": SEED, "replicates": TRIALS, "plans_sha256": sha256(data).hexdigest(),
                      "horizons": HORIZONS, "results": results}, indent=2))


if __name__ == "__main__":
    main()
