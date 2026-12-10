"""Plan individually routable votes on anonymous customer-provider incidence graphs."""
import argparse
from collections import Counter, defaultdict
from itertools import combinations
import json
from math import ceil
from pathlib import Path
from random import Random
from time import perf_counter
from tempfile import TemporaryDirectory

import highspy as hs
import numpy as np

HERE = Path(__file__).resolve().parent


def read(name):
    return json.loads((HERE / name).read_text())


def snapshot(chain):
    if chain == "Sui":
        groups = read("sui-providers.json")["groups"]
        weights = read("sui-host-weights.json")
        graph = [g["providers"] for g in groups]
        assert all(sum(w) == g["weight"] and len(w) == g["validators"]
                   for w, g in zip(weights, groups, strict=True))
    else:
        groups = read("solana.json")["groups"]
        graph = read("provider-incidence.json")
        # Within-host stakes are unobserved. Distribute the integer remainder exactly.
        weights = [[w // n + int(i < w % n) for i in range(n)] for n, w in groups]
    return graph, weights


def design(graph, weights, assignment, reach, seed):
    sizes = Counter(p for host in graph for p in host)
    rng = Random(seed)
    initial = [None if not hosts else rng.choice(hosts) if assignment == "random"
               else max(hosts, key=lambda p: (sizes[p], -p)) for hosts in graph]
    # Nested per-provider contractual coverage; installed edges remain available.
    rng = Random(8675309)
    covered = {p: set() for p in sizes}
    for p in sorted(sizes):
        neighbors = [h for h, providers in enumerate(graph) if p in providers]
        rng.shuffle(neighbors)
        covered[p].update(neighbors[:ceil(reach * len(neighbors))])
    return initial, covered


def solve(graph, weights, *, total, assignment="common", cap=100, reach=1, seed=5901, paired=False):
    started = perf_counter()
    initial, covers = design(graph, weights, assignment, reach, seed)
    providers = sorted(covers)
    events = [(p,) for p in providers]
    if paired:
        top = sorted(providers, key=lambda p: (-sum(p in host for host in graph), p))[:5]
        events.extend(combinations(top, 2))
    model = hs.Highs()
    model.setOptionValue("output_flag", False)
    model.setOptionValue("threads", 1)
    model.setOptionValue("mip_rel_gap", 0.)
    model.setOptionValue("time_limit", 120. if paired else 20.)
    model.setOptionValue("mip_abs_gap", .9)
    inf = hs.kHighsInf
    def var(cost, maximum, integer=True):
        col = model.getNumCol()
        model.addCol(cost, 0, maximum, 0, [], [])
        if integer:
            model.changeColIntegrality(col, hs.HighsVarType.kInteger)
        return col

    def row(low, high, terms):
        if terms:
            ix, coef = zip(*terms)
            model.addRow(low, high, len(ix), ix, coef)

    # Lexicographic objective. A feasible plan can need at most one reply
    # slot per routed signer on its bought port (one bought route per signer).
    signer_count = sum(map(len, weights))
    bought = {p: var(signer_count + 1, 1) for p in providers}
    peak = {p: var(1, signer_count, integer=False) for p in providers}
    if total < sum(map(sum, weights)):
        raise ValueError("Assigned stake exceeds full committee denominator")
    q = 2 * total // 3 + 1
    mapped = sum(sum(w) for ps, w in zip(graph, weights) if ps)
    concentration = total * cap // 100
    initial_weights = Counter()
    for incumbent, votes in zip(initial, weights, strict=True):
        if incumbent is not None:
            initial_weights[incumbent] += sum(votes)
    # Any weight moved off one initially over-cap provider needs a purchased
    # first route. Every such contract can carry at most the policy cap.
    floor_count = max(ceil(max(0, w - concentration) / concentration)
                      for w in initial_weights.values())
    if any(mapped - w < q for w in initial_weights.values()):
        floor_count = max(1, floor_count)
    row(floor_count, inf, [(j,1) for j in bought.values()])
    first_load = defaultdict(list)
    standby_load = defaultdict(list)
    direct_ports = defaultdict(list)
    retry_ports = defaultdict(list)
    failures = defaultdict(list)
    purchase_terms = defaultdict(list)
    choices = []
    by_provider = {p: [e for e in events if p in e] for p in providers}
    for h, (inc, ps, votes) in enumerate(zip(initial, graph, weights, strict=True)):
        if inc is None:
            continue
        menu = [(inc, None)]
        for p in ps:
            if p != inc and h in covers[p]:
                menu.extend([(p, None), (inc, p)])
        for weight, count in sorted(Counter(votes).items()):
            options = []
            for first, backup in menu:
                col = var(0, count)
                options.append((col, 1))
                choices.append((h, weight, inc, first, backup, col))
                first_load[first].append((col, weight))
                if backup is not None:
                    standby_load[first, backup].append((col, weight))
                    retry_ports[first, backup].append((col, 1))
                paid = backup if backup is not None else first if first != inc else None
                if paid is not None:
                    purchase_terms[h, paid].append((col, 1))
                    if backup is None:
                        direct_ports[paid].append((col, 1))
                for e in by_provider[first]:
                    if backup is None or backup in e:
                        failures[e].append((col, weight))
            row(count, count, options)

    for (host, p), terms in purchase_terms.items():
        row(-inf, 0, terms + [(bought[p], -len(weights[host]))])
    for e in events:
        row(-inf, mapped - q, failures[e])
    for p in providers:
        row(-inf, 0, direct_ports[p] + [(peak[p], -1)])
        if cap < 100:
            load = var(0, concentration, integer=False)
            row(0, 0, first_load[p] + [(load, -1)])
        for e in events:
            retries = [term for f in e for term in retry_ports.get((f, p), ())]
            if retries:
                row(-inf, 0, retries + [(peak[p], -1)])
                if cap < 100:
                    extra = [term for f in e for term in standby_load[f, p]]
                    row(-inf, concentration, extra + [(load, 1)])
    build = perf_counter() - started
    model.run()
    status = model.modelStatusToString(model.getModelStatus())
    result = dict(status=status, cap=cap, assignment=assignment, reach=reach, seed=seed,
                  events=len(events), rows=model.getNumRow(), columns=model.getNumCol(),
                  build_s=build, solve_s=perf_counter()-started-build)
    solution = model.getSolution()
    if not solution.value_valid or status not in ("Optimal", "Time limit reached"):
        return result, None
    value = solution.col_value
    plans = [dict(host=h, weight=w, installed=i, first=f, backup=b)
             for h, w, i, f, b, col in choices for _ in range(round(value[col]))]
    contracts = [p for p in providers if value[bought[p]] > .5]
    gb = Counter()
    peak_votes = Counter()
    for event in [(), *events]:
        observed = Counter()
        base, retry = Counter(), Counter()
        timely = 0
        for v in plans:
            w, first, back = v["weight"], v["first"], v["backup"]
            observed[first] += w
            if first != v["installed"]:
                base[first] += 1
                gb[first] += 512 + 1024 * (first not in event)
            if first not in event:
                timely += w
            elif back is not None:
                observed[back] += w
                retry[back] += 1
                gb[back] += 512 + 1024 * (back not in event)
                timely += w * (back not in event)
        assert timely >= q and (cap == 100 or max(observed.values()) <= concentration)
        for p in contracts:
            peak_votes[p] = max(peak_votes[p], base[p], retry[p])
    for h, votes in enumerate(weights):
        represented = sorted(v["weight"] for v in plans if v["host"] == h)
        assert represented == (sorted(votes) if graph[h] else [])
    assert set(contracts) == {r for v in plans for r in (v["first"], v["backup"]) if r is not None and r != v["installed"]}
    # A closed bound on the primary objective suffices to certify count even
    # when a timed solve has not proved the secondary bandwidth tie-break.
    lower = max(floor_count, ceil((model.getInfo().mip_dual_bound - signer_count - 1e-5) /
                                  (signer_count + 1)))
    result["count_lb"] = lower if status != "Optimal" else len(contracts)
    result["capacity_optimal"] = status == "Optimal"
    if result["count_lb"] == len(contracts):
        result["status"] = "Optimal count"
    if result["capacity_optimal"]:
        assert abs(model.getObjectiveValue() - len(contracts)*(signer_count+1)-sum(peak_votes.values()))<.01
    # 1,024 B in a 10 ms slot -> 0.8192 Mb/s. Conservative reservation also
    # covers requests without a reply. First and timeout replies occupy distinct bins.
    result.update(contracts=contracts, peak_mbps={p: n * .8192 for p,n in peak_votes.items()},
                  gb_per_hour={p: gb[p]*3600 / ((1+len(events))*1e9) for p in contracts})
    return result, dict(total=total, rows=plans)


def sensitivity(rows):
    # Reprice the same unit-optimal deployments. Draw one schedule of provider
    # prices per replicate and apply it to both plans for a paired comparison.
    output = {}
    for chain, profiles in rows.items():
        a, b = profiles
        rng = Random(6122026)
        ratios = defaultdict(list)
        for _ in range(100):
            tariffs = {p: (rng.uniform(.5, 1.5), rng.uniform(.01, .05))
                       for p in sorted(set(a["contracts"] + b["contracts"]))}
            for setup in (1, 5, 10):
                def bill(r):
                    total = 0.
                    for p in r["contracts"]:
                        mbps = r["peak_mbps"][p]
                        tier = next(price for limit, price in [(50,.03),(100,.06),(200,.08),(500,.20),(1000,.33)] if limit >= mbps)
                        rel, transfer = tariffs[p]
                        total += .03 * setup + tier * rel + transfer * r["gb_per_hour"][p]
                    return total
                ratios[setup].append(bill(b)/bill(a))
        output[chain] = {str(s): list(np.quantile(x, [.25,.5,.75])) for s,x in ratios.items()}
    return output


def main(out):
    out.mkdir(parents=True, exist_ok=True)
    rows, schedules, profiles = [], {}, {}
    for chain in ("Sui", "Solana"):
        graph, weights = snapshot(chain)
        total = 10_000 if chain == "Sui" else read("solana.json")["total"]
        def evaluate(**kwargs):
            r, schedule = solve(graph, weights, total=total, **kwargs)
            r["chain"] = chain
            print(chain, kwargs, r["status"], r.get("contracts"), round(r["solve_s"],2), flush=True)
            rows.append(r)
            (out/"contract-results.json").write_text(json.dumps(rows, indent=2)+"\n")
            if r["status"] not in ("Optimal count","Infeasible"):
                raise RuntimeError(f"Unresolved model: {r['status']}")
            return r, schedule
        uncapped, _ = evaluate()
        capped, plan = evaluate(cap=40)
        profiles[chain] = uncapped, capped
        schedules[chain] = plan
        (out/"contract-plans.json").write_text(json.dumps(schedules,separators=(",",":"))+"\n")
        for reach in (.75, .5, .25):
            evaluate(cap=40, reach=reach)
        for seed in range(5901,5906):
            for cap in (100,40):
                evaluate(cap=cap, assignment="random", seed=seed)
        evaluate(cap=40, paired=True)
        evaluate(cap=25)
    (out/"contract-prices.json").write_text(json.dumps(sensitivity(profiles), indent=2)+"\n")


def check_archived():
    def key(row):
        return tuple(row[k] for k in ("chain", "cap", "assignment", "seed", "reach", "events"))

    with TemporaryDirectory() as directory:
        out = Path(directory)
        main(out)
        expected = {key(r): r for r in read("contract-results.json")}
        actual = {key(r): r for r in json.loads((out / "contract-results.json").read_text())}
        if expected.keys() != actual.keys():
            raise ValueError("Different set of provider experiments")
        for k, original in expected.items():
            r = actual[k]
            if len(r["contracts"]) != len(original["contracts"]):
                raise ValueError(f"Contract count differs for {k}")
            if r["capacity_optimal"] and original["capacity_optimal"]:
                if not np.isclose(sum(r["peak_mbps"].values()), sum(original["peak_mbps"].values())):
                    raise ValueError(f"Optimal capacity differs for {k}")
        # Prices are paired to the original fixed portfolios. Other tied plans
        # can use different providers and have different transfer bills.
        profiles = {}
        for chain in ("Sui", "Solana"):
            events = 156 if chain == "Sui" else 194
            profiles[chain] = []
            for cap in (100, 40):
                profile = expected[chain, cap, "common", 5901, 1, events].copy()
                for field in ("peak_mbps", "gb_per_hour"):
                    profile[field] = {int(p): v for p, v in profile[field].items()}
                profiles[chain].append(profile)
        if sensitivity(profiles) != read("contract-prices.json"):
            raise ValueError("Price sensitivity differs from recorded portfolios")
        print(f"Verified {len(actual)} contract-count optima and paired prices.")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("output", type=Path, nargs="?")
    cli.add_argument("--check", action="store_true")
    args = cli.parse_args()
    if args.check:
        check_archived()
    elif args.output:
        main(args.output)
    else:
        cli.error("Supply an output directory or --check.")
