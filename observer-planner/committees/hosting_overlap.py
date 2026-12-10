"""Measure inferred direct-provider overlap across distinct historical hosting ASes."""

import argparse
import bz2
from collections import Counter
from hashlib import sha256
from itertools import combinations
import json
from math import comb
from pathlib import Path

HERE = Path(__file__).resolve().parent
SNAPSHOT_SHA256 = "14c2137b8a9390c36da7dea8ec74ab93069828b58dbeb2f279688cf06c41dbf4"


def histogram(values):
    return {str(value): count for value, count in sorted(Counter(values).items())}


def tabulate(graph, hosts):
    if sha256(graph.read_bytes()).hexdigest() != SNAPSHOT_SHA256:
        raise ValueError("Expected the CAIDA serial-2 snapshot dated 2026-11-01")

    providers = {asn: set() for asn in hosts}
    seen = set()
    with bz2.open(graph, "rt") as stream:
        for row in stream:
            if row.startswith("#"):
                continue
            left, right, kind, *_ = row.rstrip().split("|")
            a, b = int(left), int(right)
            if a in hosts:
                seen.add(a)
            if b in hosts:
                seen.add(b)
                if kind == "-1":
                    providers[b].add(a)

    known = [upstreams for upstreams in providers.values() if upstreams]
    return {
        "hosting_asns_seen": len(seen),
        "direct_providers_per_host": histogram(map(len, providers.values())),
        "common_providers_per_pair_with_provider_data": histogram(
            len(first & second) for first, second in combinations(known, 2)
        ),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--graph", type=Path, help="recompute from the CAIDA .bz2 file")
    args = parser.parse_args()
    hosts = set(map(int, (HERE / "hosting-asns.txt").read_text().splitlines()))
    archived = json.loads((HERE / "hosting-overlap.json").read_text())
    if args.graph:
        actual = tabulate(args.graph, hosts)
        if actual != archived:
            raise ValueError("Computed provider histograms differ from the archive")
    degree = archived["direct_providers_per_host"]
    overlap = archived["common_providers_per_pair_with_provider_data"]
    n = len(hosts) - degree.get("0", 0)
    comparable = sum(overlap.values())
    sharing = comparable - overlap.get("0", 0)
    if sum(degree.values()) != len(hosts) or comparable != comb(n, 2):
        raise ValueError("Inconsistent host or pair totals")
    if (archived["hosting_asns_seen"], len(hosts), n, sharing, comparable) != (85, 85, 82, 1695, 3321):
        raise ValueError("Host and shared-provider totals differ from the manuscript")
    print(f"{n}/{len(hosts)} hosts have inferred providers; {sharing}/{comparable} pairs share one or more.")


if __name__ == "__main__":
    main()
