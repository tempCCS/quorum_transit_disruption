"""Measure the transit audience of collector-issued requests in the SCION switching archive."""

import argparse
from collections import defaultdict
import csv
from dataclasses import dataclass
from itertools import groupby
from pathlib import Path
import sys

SWITCHING = Path(__file__).resolve().parents[1] / "scion-switching"
sys.path.insert(0, str(SWITCHING))
from switching import check as verify_archive


@dataclass
class Round:
    block: int
    number: int
    timely: bool
    requests: list
    by_deadline: dict
    full_window: dict
    max_transit_weight: int


def transits(interfaces):
    """Collapse adjacent ingress/egress IAs and exclude the endpoint ASes."""
    path = [ia for ia, _ in groupby(entry.split("#")[0] for entry in interfaces)]
    if len(path) < 2 or len(path) != len(set(path)):
        raise ValueError(f"Expected an inter-AS lab path with no repeated AS: {path}")
    return set(path[1:-1])


def round_metrics(study, row):
    remotes = set(study["weights"]) - {study["collector"]}
    by_deadline = {voter: set() for voter in remotes}
    full_window = {voter: set() for voter in remotes}
    for attempt in row["attempts"]:
        elapsed = attempt["elapsed_ms"]
        if not 0 <= elapsed <= study["observe_ms"]:
            raise ValueError("Attempt outside the observation window")
        audience = transits(attempt["interfaces"])
        peer = attempt["peer"]
        full_window[peer].update(audience)
        if elapsed <= row["deadline_ms"]:
            by_deadline[peer].update(audience)
    transit_weights = defaultdict(int)
    for peer, audience in full_window.items():
        for transit in audience:
            transit_weights[transit] += study["weights"][peer]
    return Round(row["block"], row["round"], row["timely_weight"] >= study["threshold"],
                 row["attempts"], by_deadline, full_window, max(transit_weights.values(), default=0))


def labels(audience):
    return ", ".join(sorted(ia.rsplit(":", 1)[-1] for ia in audience)) or "none"


def limits(values):
    values = list(values)
    lo, hi = min(values), max(values)
    return str(lo) if lo == hi else f"{lo}–{hi}"


def write_csv(cells, stream):
    writer = csv.writer(stream, lineterminator="\n")
    writer.writerow(["method", "event", "block", "round", "quorum_by_deadline", "peer",
                     "requests_to_peer", "transits_by_deadline", "transits_full_window",
                     "transits_added_after_deadline", "round_max_transit_weight"])
    for (method, event), rounds in cells.items():
        for row in rounds:
            for peer in sorted(row.full_window):
                audience = row.full_window[peer]
                early = row.by_deadline[peer]
                writer.writerow([method, event, row.block, row.number, int(row.timely), peer,
                                 sum(a["peer"] == peer for a in row.requests),
                                 " ".join(sorted(early)), " ".join(sorted(audience)),
                                 " ".join(sorted(audience - early)), row.max_transit_weight])


def report(study, plans, cells):
    focal = "C"
    events = list(study["events"])
    single = [e for e in events if len(study["events"][e]) <= 1]
    methods = sorted(plans["cases"])
    fixed = [m for m in methods if not any(c["informed"] for c in plans["cases"][m].values())]
    purchase = {m: plans["cases"][m][events[0]]["cost"] for m in methods}
    allowed = {r["via"] for r in study["routes"] if r["id"] in study["installed"][focal]}
    paid = {r["via"] for r in study["routes"] if r["id"] == study["offer"]["route"]}
    rows = [r for group in cells.values() for r in group]
    n_requests = sum(len(r.requests) for r in rows)
    deadline = study["deadline_ms"]
    full = study["observe_ms"]
    late = sum(a["elapsed_ms"] > deadline for r in rows for a in r.requests)
    added_late = sum(len(r.full_window[focal] - r.by_deadline[focal]) for r in rows)
    lines = [
        "# Which transits could see a collector contact a signer?", "",
        f"{len(rows)} held-out rounds and {n_requests:,} logged outgoing requests. The "
        f"committee needed {study['threshold']} units by {deadline} ms. "
        f"{focal} held {study['weights'][focal]} units. Each cell below gives timely "
        f"quorums / rounds, then the number of distinct transit ASes on requests to {focal} "
        f"by {deadline} ms and through the {full} ms observation window. A range gives the "
        "minimum and maximum across rounds in that cell.", "",
        "| Sender | " + " | ".join(events) + " |",
        "|---|" + "---:|" * len(events)]
    for method in methods:
        values = []
        for event in events:
            group = cells[method, event]
            early = limits(len(r.by_deadline[focal]) for r in group)
            all_as = limits(len(r.full_window[focal]) for r in group)
            values.append(f"{sum(r.timely for r in group)}/{len(group)}, {early} / {all_as}")
        lines.append(f"| {method} | " + " | ".join(values) + " |")

    lines.extend(["", "## Least expenditure meeting all observed rounds", "",
                  "The audience cap and request budget apply to each full round, and "
                  "the allowlist applies to every contacted transit for C. The request "
                  "budget counts requests to all three remote signers. Costs are the "
                  "study’s illustrative purchase units. Each minimum ranges over "
                  "the specified tested methods. Each scope includes healthy operation.", "",
                  "| Slow paths | Sender | Allowed C transits | C transit cap | Total request cap | Least cost | Passing methods at that cost |",
                  "|---|---|---|---:|---:|---:|---:|"])
    policies = [
        (single, fixed, allowed | paid, 2, 4),
        (single, fixed, allowed | paid, 1, 4),
        (single, fixed, allowed | paid, 2, 3),
        (single, fixed, allowed, 1, 4),
        (single, fixed, paid, 1, 4),
        (single, ["informed-single"], allowed, 1, 3),
        (events, fixed, allowed | paid, 2, 4),
        (events, fixed, allowed, 2, 4),
    ]
    for scope, eligible, allowlist, cap, budget in policies:
        winners = []
        for method in eligible:
            group = [r for e in scope for r in cells[method, e]]
            if all(r.timely and len(r.requests) <= budget and len(r.full_window[focal]) <= cap
                   and r.full_window[focal] <= allowlist for r in group):
                winners.append(purchase[method])
        least_cost = min(winners) if winners else "none"
        sender = "fixed" if eligible == fixed else "informed"
        count = winners.count(least_cost)
        condition = "either single" if scope == single else "including both"
        lines.append(f"| {condition} | {sender} | {labels(allowlist)} | {cap} | {budget} "
                     f"| {least_cost} | {count} |")

    lines.extend(["", "## Two privacy requirements on the same requests", "",
                  "Among methods that reach a quorum in every healthy and single-slowdown round, "
                  "group those with the same expenditure and the same two worst-case observations. "
                  "The first privacy quantity counts transits on requests to C. The second totals "
                  "the public weights of distinct remote signers contacted through any one transit "
                  "in a single round. These weights describe relationships available to an observer. "
                  "A successful signature is unnecessary for exposure.", "",
                  "| Sender | Cost | Maximum C audience | Maximum weight at one transit | Methods |",
                  "|---|---:|---:|---:|---:|"])
    outcomes = defaultdict(int)
    for method in methods:
        group = [r for event in single for r in cells[method, event]]
        if all(r.timely for r in group):
            sender = "fixed" if method in fixed else "informed"
            audience = max(len(r.full_window[focal]) for r in group)
            peak_weight = max(r.max_transit_weight for r in group)
            outcomes[sender, purchase[method], audience, peak_weight] += 1
    for (sender, cost, audience, peak_weight), count in sorted(outcomes.items()):
        lines.append(f"| {sender} | {cost} | {audience} | {peak_weight} | {count} |")

    lines.extend(["", "## Provider identity and delayed exposure", "",
                  "The following union covers the three conditions with at most one slow "
                  "path. Each entry lists the signers whose contact with A was potentially "
                  "visible to that transit at least once across those rounds. Different "
                  "rows may exercise different routes through an already used provider.", "",
                  "| Sender | " + " | ".join(f"Transit {labels({ia})}" for ia in sorted(allowed | paid)) + " |",
                  "|---|" + "---|" * len(allowed | paid)])
    for method in ("single-c112", "c112-then-c111-10", "informed-single", "buy-single"):
        observables = defaultdict(set)
        for event in single:
            for row in cells[method, event]:
                for signer, audience in row.full_window.items():
                    for ia in audience:
                        observables[ia].add(signer)
        values = [", ".join(sorted(observables[ia])) or "—" for ia in sorted(allowed | paid)]
        lines.append(f"| {method} | " + " | ".join(values) + " |")
    lines.extend(["", f"Across all methods and conditions, {late} requests began after the "
                  f"{deadline} ms deadline. These added {added_late} distinct C-facing "
                  "transit contacts when counted separately per round. Counting only requests "
                  "before the voting deadline would omit those exposures.", "",
                  "All inferred audiences describe possible visibility of an endpoint-AS "
                  "contact on the selected outgoing path. The archive contains sender-side "
                  "dispatch records and independently verifiable signed replies. Transit-side "
                  "receipt, payload classification and knowledge gained by an operator were unmeasured."])
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, default=SWITCHING / "recorded")
    parser.add_argument("--rounds-csv", action="store_true", help="emit one row per round and signer")
    args = parser.parse_args()
    study, plans, raw, _ = verify_archive(args.archive)
    cells = {key: [round_metrics(study, row) for row in group] for key, group in sorted(raw.items())}
    if args.rounds_csv:
        write_csv(cells, sys.stdout)
    else:
        print(report(study, plans, cells))


if __name__ == "__main__":
    main()
