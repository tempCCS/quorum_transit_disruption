"""Sample CAIDA customer ASes to contextualize shared providers in the two snapshots."""

import argparse
import bz2
import csv
from collections import Counter, defaultdict
from hashlib import sha256
from itertools import combinations
import json
from math import ceil, comb
from pathlib import Path
from random import Random
from statistics import median

from hosting_overlap import SNAPSHOT_SHA256

HERE = Path(__file__).resolve().parent
DRAWS = 1000
SEED = 20261210


ASDB_DIGEST = "00ba179031d6eac793638c9ad1dd2ff03f71424b53a2f4dc2b6fffbed2095938"
HOSTING_LABELS = {"Hosting and Cloud Provider", "Hosting, Cloud Provider, Data Center, Server Colocation"}


def hosting_industry(path):
    if sha256(path.read_bytes()).hexdigest() != ASDB_DIGEST:
        raise ValueError("Expected the March 2026 ASdb snapshot")
    with path.open(newline="") as stream:
        rows = csv.reader(stream)
        next(rows)
        return {int(row[0].removeprefix("AS")): bool(HOSTING_LABELS.intersection(row[1:]))
                for row in rows if row}


def relationships(path, digest):
    if sha256(path.read_bytes()).hexdigest() != digest:
        raise ValueError(f"Unexpected CAIDA snapshot: {path.name}")
    parents = defaultdict(set)
    with bz2.open(path, "rt") as stream:
        for line in stream:
            if line.startswith("#"):
                continue
            provider, customer, relation, *_ = line.strip().split("|")
            if relation == "-1":
                parents[int(customer)].add(int(provider))
    return dict(parents)


def metrics(neighbors):
    n = len(neighbors)
    shared = sum(not a.isdisjoint(b) for a, b in combinations(neighbors, 2))
    counts = Counter(p for row in neighbors for p in row)
    return shared / comb(n, 2), max(counts.values()) / n


def summarize(samples, observed):
    ordered = sorted(samples)
    return {"median": median(ordered), "p025": ordered[ceil(.025 * len(ordered)) - 1],
            "p975": ordered[ceil(.975 * len(ordered)) - 1],
            "draws_ge_observed": sum(x >= observed for x in ordered)}


def study(committee, parents, industry):
    observed = [set(v) for v in committee if v]
    pair_share, coverage = metrics(observed)
    n = len(observed)
    degrees = sorted(map(len, observed))
    strata = defaultdict(list)
    hosts = sorted(parents)
    for host in hosts:
        strata[len(parents[host])].append(host)
    study = {"n": n, "universe": len(hosts),
             "degree": {"min": min(degrees), "median": median(degrees),
                        "p90": degrees[ceil(.90*n)-1]},
             "observed_pair_share": pair_share, "observed_top_provider_coverage": coverage}
    counts = sorted(Counter(degrees).items())
    hosting = [h for h in hosts if industry.get(h)]
    study["hosting_universe"] = len(hosting)
    for design in ("uniform", "degree_matched", "hosting_only"):
        rng = Random(SEED)
        shares, covered = [], []
        for _ in range(DRAWS):
            if design == "uniform":
                selected = rng.sample(hosts, n)
            elif design == "hosting_only":
                selected = rng.sample(hosting, n)
            else:
                selected = [host for degree, k in counts for host in rng.sample(strata[degree], k)]
            share, top = metrics([parents[h] for h in selected])
            shares.append(share)
            covered.append(top)
        study[design] = {"pair_share": summarize(shares, pair_share),
                         "top_provider_coverage": summarize(covered, coverage)}
    return study


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="Directory holding the dated CAIDA .bz2 files and asdb.csv")
    args = parser.parse_args()
    sui = json.loads((HERE / "sui-providers.json").read_text())
    solana = json.loads((HERE / "provider-incidence.json").read_text())
    industry = hosting_industry(args.directory / "asdb.csv")
    results = {"seed": SEED, "draws_per_design": DRAWS, "asdb_sha256": ASDB_DIGEST}
    for chain, date, digest, rows in (
        ("Sui", "20261201", sui["sources"]["relationships"]["sha256"], [r["providers"] for r in sui["groups"]]),
        ("Solana", "20261101", SNAPSHOT_SHA256, solana),
    ):
        graph = relationships(args.directory / f"{date}.as-rel2.txt.bz2", digest)
        results[chain] = {"snapshot": date, "sha256": digest, **study(rows, graph, industry)}
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
