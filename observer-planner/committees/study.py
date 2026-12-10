"""Robust procurement on historical voting weights and abstract transit interfaces."""

from collections import Counter
import argparse
import csv
import itertools
import json
from pathlib import Path
import random
import sys
from tempfile import NamedTemporaryFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from integer_planner import Instance, Offer, Policy, solve, verify
from scale import capacity

TRANSITS = "ABCDE"
RATES = dict(C=(50, 3), D=(100, 6), E=(200, 8))
CAPS = (100, 50, 40, 35, 30, 25, 20)
DEADLINE = 80
SUI_EPOCH = 1336


def population(chain):
    if chain == "Solana":
        table = json.loads((HERE / "solana.json").read_text())
        return table["total"], table["groups"]
    h = json.loads((HERE.parents[1] / f"committee-weights/epoch{SUI_EPOCH}.json").read_text())
    groups = [(1, w) for w, count in h["histogram"] for _ in range(count)]
    if h["epoch"] != SUI_EPOCH or len(groups) != 122 or sum(w for _, w in groups) != 10000:
        raise ValueError("Unexpected Sui committee snapshot")
    return 10000, groups


def events(budget):
    # Each affected synthetic interface either drops replies or adds 100 ms.
    choices = tuple(itertools.product(("delay", "drop"), (0, 12)))
    result = [("healthy", {}), ("tier", {}), ("hosting", {})]
    for transit in TRANSITS:
        for size in range(1, budget + 1):
            for lanes in itertools.combinations(range(2), size):
                for actions in itertools.product(choices, repeat=size):
                    result.append((transit, dict(zip(lanes, actions))))
    return result


def instance(chain, cap, budget, seed=5972, *, deadline=DEADLINE):
    total, groups = population(chain)
    rng = random.Random(seed)
    scenarios = events(budget)
    menus = {}
    for i, (count, weight) in enumerate(groups):
        primary = rng.choice("AB")
        backup = rng.choice("CDE")
        lane = {r: rng.randrange(2) for r in (primary, backup)}
        # Co-hosted members retain one placement and one collection policy.
        zone = rng.randrange(10)
        base = {primary: rng.choice((16, 27, 36)), backup: rng.choice((31, 49, 62))}
        choices = []
        for first, second, timer in (
            (primary, None, 0),
            (backup, None, 0),
            (primary, backup, 12),
            (primary, backup, 30),
        ):
            weights, traffic, exposures = [], Counter(), {}
            for e, (failure, lanes) in enumerate(scenarios):

                def rtt(r, start):
                    action = lanes.get(lane[r]) if failure == r else None
                    if action and start < action[1]:
                        action = None
                    kind = action[0] if action else None
                    if kind == "drop" or (failure == "hosting" and zone == 0):
                        return float("inf")
                    return base[r] + (
                        100
                        if kind == "delay" or (failure == "tier" and r in "AB")
                        else 0
                    )

                sends = [(first, 0)]
                if second and rtt(first, 0) > timer:
                    sends.append((second, timer))
                weights.append(
                    weight * int(any(t + rtt(r, t) <= deadline for r, t in sends))
                )
                for r, t in sends:
                    traffic[e, r, "fwd", t // 10] += count * 512
                    duration = rtt(r, t)
                    if duration != float("inf"):
                        traffic[e, r, "rev", int(t + duration) // 10] += count * 1024
                    exposures[e, r] = weight
            paid = frozenset([backup]) if backup in (first, second) else frozenset()
            choices.append(
                Policy(
                    f"{first}/{second}@{timer}",
                    paid,
                    tuple(weights),
                    dict(traffic),
                    exposures,
                )
            )
        menus[str(i)] = choices
    limits = {
        (i, r): total * cap // 100 for i in range(len(scenarios)) for r in TRANSITS
    }
    return Instance(
        menus,
        [Offer(r, price, capacity(rate)) for r, (rate, price) in RATES.items()],
        (2 * total // 3 + 1,) * len(scenarios),
        {r: capacity(200) for r in "AB"},
        limits,
    )


def survival_metrics(model, selected):
    plans = [model.menus[i][choice] for i, choice in selected.items()]
    delivered = [sum(weights) for weights in zip(*(plan.weight for plan in plans))]
    installed = [options[0] for options in model.menus.values()]
    baseline = [sum(weights) for weights in zip(*(plan.weight for plan in installed))]
    # The initial three rows are healthy, shared upstream slowdown and hosting outage.
    return dict(
        worst_weight=min(delivered),
        min_as_weight=min(delivered[3:]),
        baseline_min_as_weight=min(baseline[3:]),
    )


def study_cases(deadline):
    cases = [(2, cap) for cap in CAPS]
    if deadline == DEADLINE:
        cases.insert(0, (1, 40))
    return cases


def run(output_path, deadline):
    rows = []
    for chain in ("Sui", "Solana"):
        for budget, cap in study_cases(deadline):
            model = instance(chain, cap, budget, deadline=deadline)
            result = solve(model, 45)
            if result["status"] not in ("Optimal", "Infeasible"):
                raise RuntimeError(f"Unclosed solve for {chain}, b={budget}, cap={cap}: {result['status']}")
            row = dict(chain=chain, cap=cap, budget=budget, deadline_ms=deadline, **result)
            if chain == "Sui":
                row["epoch"] = SUI_EPOCH
            if result["cost"] is not None:
                row.update(survival_metrics(model, result["selected"]))
            rows.append(row)
            print(
                chain,
                budget,
                cap,
                result["status"],
                result["cost"],
                round(result["solve_s"], 3),
                flush=True,
            )
    with NamedTemporaryFile(mode="w", dir=output_path.parent, delete=False) as output:
        json.dump(rows, output, separators=(",", ":"))
        output.write("\n")
    Path(output.name).replace(output_path)


def assignment_sweep():
    """Vary generated placements and RTTs together at the reported 40% cap."""
    writer = csv.writer(sys.stdout, lineterminator="\n")
    writer.writerow(("chain", "seed", "status", "cost_cents", "total_weight",
                     "primary_min_as_weight", "repair_min_as_weight"))
    for chain in ("Sui", "Solana"):
        total, _ = population(chain)
        for seed in range(5972, 5982):
            model = instance(chain, cap=40, budget=2, seed=seed)
            result = solve(model, 45)
            if result["status"] == "Infeasible":
                primary_only = {i: 0 for i in model.menus}
                baseline = survival_metrics(model, primary_only)["baseline_min_as_weight"]
                writer.writerow((chain, seed, "Infeasible", "", total, baseline, ""))
                continue
            if result["status"] != "Optimal":
                raise RuntimeError(f"{chain} seed {seed}: {result['status']}")
            cost = verify(model, result["selected"], result["purchased"])
            assert cost == result["cost"] == result["dual"]
            weights = survival_metrics(model, result["selected"])
            writer.writerow((chain, seed, "Optimal", cost, total,
                             weights["baseline_min_as_weight"], weights["min_as_weight"]))


def check(result_path, deadline):
    rows = json.loads(result_path.read_text())
    expected = {
        (c, b, k)
        for c in ("Sui", "Solana")
        for b, k in study_cases(deadline)
    }
    assert {(r["chain"], r["budget"], r["cap"]) for r in rows} == expected and len(
        rows
    ) == len(expected)
    for r in rows:
        if r["chain"] == "Sui":
            assert r["epoch"] == SUI_EPOCH
        assert r.get("deadline_ms", DEADLINE) == deadline
        model = instance(r["chain"], r["cap"], r["budget"], deadline=deadline)
        if r["cost"] is not None:
            assert verify(model, r["selected"], r["purchased"]) == r["cost"]
            assert r["dual"] == r["cost"]
            for key, value in survival_metrics(model, r["selected"]).items():
                assert r[key] == value
        repeat = solve(model, 45)
        assert (repeat["status"], repeat["cost"]) == (r["status"], r["cost"])
    print("Historical committee costs verified")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--check", action="store_true")
    action.add_argument("--assignment-sweep", action="store_true")
    parser.add_argument("--deadline", type=int, choices=(80, 150), default=DEADLINE)
    args = parser.parse_args()
    path = HERE / ("results.json" if args.deadline == DEADLINE else "results-150ms.json")
    if args.check:
        check(path, args.deadline)
    elif args.assignment_sweep:
        if args.deadline != DEADLINE:
            parser.error("the archived assignment sweep uses an 80 ms deadline")
        assignment_sweep()
    else:
        run(path, args.deadline)
