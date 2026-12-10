"""Join advertised Sui endpoints to routing data and price aggregate provider access."""

import argparse
from bisect import bisect_left
import bz2
from collections import Counter, defaultdict
from datetime import date, datetime, timezone
import gzip
from hashlib import sha256
from ipaddress import ip_address
from itertools import combinations
import json
from pathlib import Path

from provider_graph import planner, solve


HERE = Path(__file__).resolve().parent
AGGREGATE = HERE / "sui-providers.json"
RESULTS = HERE / "sui-provider-results.json"
BASE = "https://data.caida.org/datasets/"
SOURCES = {
    "ipv4": (BASE + "routing/routeviews-prefix2as/2026/12/routeviews-rv2-20261207-1200.pfx2as.gz",
             "8d98a17a778c5e1479e8f383138195d91323b31c60ab65a7eb2118586efeba1c"),
    "ipv6": (BASE + "routing/routeviews6-prefix2as/2026/12/routeviews-rv6-20261208-1200.pfx2as.gz",
             "ec270dfbe6f0dfe8deaeb8b3cb45e6c42f05423c04c1844a6f36843490ef3c2b"),
    "relationships": (BASE + "as-relationships/serial-2/20261201.as-rel2.txt.bz2",
                      "d247eb71610cef51c717bc05b5290d1715bef7b088341d65d52402f1e2bcce62"),
}


def checked_path(directory, source):
    url, digest = SOURCES[source]
    path = directory / url.rsplit("/", 1)[1]
    if sha256(path.read_bytes()).hexdigest() != digest:
        raise ValueError(f"Unexpected SHA-256 for {path.name}")
    return path


def prefix_origins(addresses, directory):
    """Keep only matches at the longest prefix; ambiguous origin fields stay unresolved."""
    mapped = {}
    for family, bits in ((4, 32), (6, 128)):
        targets = sorted({int(ip) for ip in addresses if ip.version == family and ip.is_global})
        if not targets:
            continue
        best = {}
        with gzip.open(checked_path(directory, f"ipv{family}"), "rt") as rows:
            for line in rows:
                prefix, size, origins = line.split()
                size = int(size)
                start = int(ip_address(prefix))
                stop = start + (1 << (bits - size))
                lo = bisect_left(targets, start)
                hi = bisect_left(targets, stop, lo)
                for target in targets[lo:hi]:
                    old_size, old_origins = best.get(target, (-1, set()))
                    if size > old_size:
                        best[target] = (size, {origins})
                    elif size == old_size:
                        old_origins.add(origins)
        for ip in addresses:
            if ip.version != family or int(ip) not in best:
                continue
            _, origins = best[int(ip)]
            if len(origins) == 1:
                origin = next(iter(origins))
                if origin.isdecimal() and int(origin) > 0:
                    mapped[str(ip)] = int(origin)
    return mapped


def classify(row, origins):
    if not row["complete"]:
        return None, "incomplete_dns"
    addresses = {str(ip_address(s)) for s in row["ips"]}
    if not addresses:
        return None, "no_address"
    candidates = {origins.get(s) for s in addresses}
    if None in candidates:
        return None, "unmapped_or_ambiguous_origin"
    if len(candidates) != 1:
        return None, "different_origins_across_answers"
    return candidates.pop(), "unique_origin"


def customer_graph(directory, hosts):
    customers = defaultdict(set)
    indices = {asn: index for index, asn in enumerate(hosts)}
    with bz2.open(checked_path(directory, "relationships"), "rt") as stream:
        for line in stream:
            if line.startswith("#"):
                continue
            parent, child, relation, *_ = line.rstrip().split("|")
            if relation == "-1" and int(child) in indices:
                customers[int(parent)].add(indices[int(child)])
    # Preserve different providers with identical customer sets as separate offers.
    graph = [[] for _ in hosts]
    for p, served in enumerate(sorted(tuple(sorted(c)) for c in customers.values())):
        for i in served:
            graph[i].append(p)
    return graph


def derive(dns_file, directory):
    raw = dns_file.read_bytes()
    evidence = json.loads(raw)
    epoch = evidence["epoch"]
    if epoch != 1336 or (evidence["current_epoch_before"], evidence["current_epoch_after"]) != (epoch, epoch):
        raise ValueError("Dated routing inputs require endpoints captured during Sui epoch 1336")
    capture_start = datetime.fromisoformat(evidence["retrieved_start_utc"])
    capture_end = datetime.fromisoformat(evidence["retrieved_end_utc"])
    epoch_start = datetime.fromisoformat(evidence["start"].replace("Z", "+00:00"))
    if (not epoch_start <= capture_start <= capture_end
            or capture_end.astimezone(timezone.utc).date() != date(2026, 12, 9)):
        raise ValueError("Endpoint capture timestamp differs from the published study date")
    rows = evidence["rows"]
    roster = json.loads((HERE / "suiscan-roster.json").read_text())
    addresses = sorted({row["address"].lower() for row in rows})
    roster_digest = sha256("".join(address + "\n" for address in addresses).encode("ascii")).hexdigest()
    if (len(addresses) != len(rows) or len(addresses) != roster["distinct_addresses"]
            or epoch != roster["epoch"] or roster_digest != roster["address_set_sha256"]):
        raise ValueError("On-chain accounts differ from the dated SuiScan validator list")
    if (any(type(row["voting_power"]) is not int or row["voting_power"] < 0 for row in rows)
            or sum(row["voting_power"] for row in rows) != 10000):
        raise ValueError("Sui committee weights must sum to 10,000")
    ips = {ip_address(s) for row in rows for s in row["ips"]}
    origins = prefix_origins(ips, directory)
    counts, weights = Counter(), Counter()
    by_status, status_weights = Counter(), Counter()
    for row in rows:
        host, status = classify(row, origins)
        counts[host] += 1
        weights[host] += row["voting_power"]
        by_status[status] += 1
        status_weights[status] += row["voting_power"]

    hosts = sorted(h for h in counts if h is not None)
    graph = customer_graph(directory, hosts)
    if counts[None]:
        hosts.append(None)
        graph.append([])
    groups = [{"validators": counts[h], "weight": weights[h], "providers": providers}
              for h, providers in zip(hosts, graph)]
    status = {s: {"validators": count, "weight": status_weights[s]}
              for s, count in sorted(by_status.items())}
    return {
        "chain": "Sui", "epoch": epoch,
        "epoch_start_utc": evidence["start"], "graphql_endpoint": evidence["endpoint"],
        "graphql_page_sha256": evidence["page_sha256"],
        "dns_resolver": evidence["dns_resolver"], "dns_client_subnet": evidence["dns_edns_client_subnet"],
        "dns_start_utc": evidence["retrieved_start_utc"], "dns_end_utc": evidence["retrieved_end_utc"],
        "evidence_sha256": sha256(raw).hexdigest(),
        "sources": {k: {"url": u, "sha256": d} for k, (u, d) in SOURCES.items()},
        "classification": status, "origin_groups": sum(h is not None for h in hosts),
        "groups": groups,
    }


def summarize(archive):
    groups = archive["groups"]
    observed = [g for g in groups if g["providers"]]
    shared = sum(not set(a["providers"]).isdisjoint(b["providers"]) for a, b in combinations(observed, 2))
    return dict(epoch=archive["epoch"], validators=sum(g["validators"] for g in groups),
                total=sum(g["weight"] for g in groups), origin_groups=archive["origin_groups"],
                groups_with_provider=len(observed),
                validators_with_provider=sum(g["validators"] for g in observed),
                weight_with_provider=sum(g["weight"] for g in observed),
                distinct_providers=len({p for g in observed for p in g["providers"]}),
                provider_links=sum(len(g["providers"]) for g in observed),
                pairs_sharing_a_provider=shared, pairs_with_provider=len(observed)*(len(observed)-1)//2)


def evaluate(archive, *, plotted_only=False):
    graph = [g["providers"] for g in archive["groups"]]
    groups = [(g["validators"], g["weight"]) for g in archive["groups"]]
    total = sum(w for _, w in groups)
    if total != 10000:
        raise ValueError("Full committee denominator is required")
    scenarios = [("common", cap, 0, None) for cap in (100, 40, 30)]
    scenarios += [("common", 40, rate, None) for rate in (500, 1000)]
    scenarios += [("uniform", 40, 0, seed) for seed in range(5901, 5906)]
    if plotted_only:
        scenarios = [("common", cap, 0, None) for cap in (100, 40)]
    results = []
    for incumbent, cap, rate, seed in scenarios:
        model = planner(graph, groups, total, cap, incumbent, seed, rate=rate)
        solved = solve(model, time_limit=120)
        if solved["status"] not in ("Optimal", "Infeasible"):
            raise ValueError(f"Unresolved instance: {solved['status']}")
        bought = sorted(model.offers[j].price for j in solved.get("purchased", []))
        results.append(dict(chain="Sui", epoch=archive["epoch"], incumbent=incumbent, cap=cap,
                            collections_per_second=rate, uniform_incumbent_seed=seed,
                            status=solved["status"], cost=solved["cost"], contract_prices=bought))
    return results


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    action = cli.add_mutually_exclusive_group()
    action.add_argument("--derive", nargs=2, type=Path, metavar=("DNS_JSON", "CAIDA_DIR"),
                        help="print anonymized groups from captured evidence and dated CAIDA files")
    action.add_argument("--individual", nargs=2, type=Path, metavar=("DNS_JSON", "ORIGIN_JSON"),
                        help="print individual voting weights within each anonymous host")
    action.add_argument("--summary", action="store_true")
    action.add_argument("--check", action="store_true", help="solve again and compare status and optima")
    args = cli.parse_args()
    if args.derive:
        print(json.dumps(derive(*args.derive), indent=2))
        return
    archive = json.loads(AGGREGATE.read_text())
    if args.individual:
        dns_file, origins_file = args.individual
        if sha256(dns_file.read_bytes()).hexdigest() != archive["evidence_sha256"]:
            raise ValueError("Endpoint snapshot differs from the archived graph")
        origins = json.loads(origins_file.read_text())
        votes = defaultdict(list)
        for record in json.loads(dns_file.read_text())["rows"]:
            host, _ = classify(record, origins)
            votes[host].append(record["voting_power"])
        hosts = sorted(h for h in votes if h is not None)
        if None in votes:
            hosts.append(None)
        groups = [sorted(votes[h]) for h in hosts]
        for group, old in zip(groups, archive["groups"], strict=True):
            if (len(group), sum(group)) != (old["validators"], old["weight"]):
                raise ValueError("Per-validator weights disagree with the hosting snapshot")
        print(json.dumps(groups))
        return
    if args.summary:
        print(json.dumps(summarize(archive), indent=2))
        return
    results = evaluate(archive)
    if args.check:
        archived = json.loads(RESULTS.read_text())
        # A tie in the optimum need not select identical price tiers.
        for recorded, actual in zip(archived, results, strict=True):
            recorded = recorded.copy()
            prices = recorded.pop("contract_prices")
            if recorded["status"] == "Optimal" and sum(prices) != recorded["cost"]:
                raise ValueError("Archived contract prices do not sum to the optimum")
            if recorded != {k: v for k, v in actual.items() if k != "contract_prices"}:
                raise ValueError("Recomputed provider cost or status differs")
        print(f"Verified {len(results)} Sui endpoint-origin planning scenarios.")
    else:
        print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
