"""Compare frozen voter predictions with distinct, signed SCION vote receipts."""

import argparse
from collections import Counter
from datetime import datetime
import hashlib
import json
from pathlib import Path
from statistics import median
import struct
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from policy import ia_bytes

# The same wire format, public fixture keys and native collector serve both experiments.
sys.path.append(str(Path(__file__).resolve().parents[1] / "scion-grants"))
from audit import read_rows, require, verify_round


def public_keys(config):
    keys = {}
    for peer in config["weights"]:
        if peer != config["collector"]:
            seed = hashlib.sha256(("scion-grants/public-test-key/" + peer).encode()).digest()
            keys[peer] = Ed25519PrivateKey.from_private_bytes(seed).public_key()
    return keys


def path_fingerprint(interfaces):
    """Match SCION snet.Fingerprint: hash a sequence of big-endian IA/IFID uint64 pairs."""
    require(bool(interfaces), "Route has no inter-AS interfaces")
    digest = hashlib.sha256()
    for entry in interfaces:
        ia, ifid = entry.split("#")
        digest.update(ia_bytes(ia))
        digest.update(struct.pack(">Q", int(ifid)))
    return digest.hexdigest()


def check_inventory(config, inventory):
    remote = set(config["weights"]) - {config["collector"]}
    require(set(config["installed"]) == remote, "Installed route policy must include every remote voter")
    seen = set()
    for peer, selected in config["installed"].items():
        require(1 <= len(selected) <= 2 and len(selected) == len(set(selected)),
                f"Invalid primary/standby configuration for {peer}")
        for route in selected:
            entry = inventory[route]
            require(entry["peer"] == peer and route not in seen, f"Route identity mismatch for {route}")
            require(entry["fingerprint"] == path_fingerprint(entry["interfaces"]),
                    f"Invalid interface fingerprint for {route}")
            seen.add(route)


def check_attempts(inventory, row):
    finished = row.get("batch_finished_utc")
    if finished is not None:
        finished = datetime.fromisoformat(finished.replace("Z", "+00:00"))
        require(finished.utcoffset() is not None, "Batch timestamp must identify its time zone")
    for attempt in row["attempts"]:
        route = attempt["route"]
        expected = inventory[route]
        for field in ("peer", "via", "fingerprint", "interfaces"):
            require(attempt[field] == expected[field],
                    f"Attempt differs from frozen route {route} in {field}")
        if finished is not None:
            expires = datetime.fromisoformat(attempt["expiry"].replace("Z", "+00:00"))
            require(expires.utcoffset() is not None and expires > finished,
                    f"Path {route} cannot be confirmed valid through the end of the batch")


def check_sender(config, row):
    arrivals = {r["peer"]: r["elapsed_ms"] for r in row["receipts"]}
    for peer, routes in config["installed"].items():
        attempts = [a for a in row["attempts"] if a["peer"] == peer]
        used = [a["route"] for a in attempts]
        require(used and used == routes[:len(used)], f"Sender differs from frozen route order for {peer}")
        if len(attempts) == 2:
            sent = attempts[1]["elapsed_ms"]
            require(config["retry_ms"] <= sent <= config["observe_ms"],
                    f"Standby attempt outside retry window for {peer}")
            require(arrivals.get(peer, float("inf")) >= sent, f"Retry after verified reply from {peer}")
        elif len(routes) == 2:
            require(peer in arrivals, f"Missing standby attempt for silent voter {peer}")


def route_diagnosis(installed, inventory, traces):
    """Retain each directional verdict and the egresses with matching drop rules."""
    rows = []
    for peer, ordered in installed.items():
        for i, route in enumerate(ordered):
            row = {"voter": peer, "role": "primary" if i == 0 else "standby",
                   "route": route, "transit": inventory[route]["via"]}
            for name in ("outward", "return"):
                leg = traces[route][name]
                drops = [{"egress": hop["egress"], "device": hop["device"]} for hop in leg["hops"]
                         if hop["status"] == "blocked" and any(rule["action"] == "drop" for rule in hop["matches"])]
                row[name] = {"status": leg["status"], "drop_egresses": drops}
            rows.append(row)
    return rows


def compare(config, inventory, frozen, rows, schedule, excluded_nonces=()):
    """Return per-round comparisons. Unknown predictions are carried as bounded weight."""
    check_inventory(config, inventory)
    keys = public_keys(config)
    route_peers = {name: route["peer"] for name, route in inventory.items()}
    weights = config["weights"]
    require(0 < config["threshold"] <= sum(weights.values()), "Invalid fixed quorum threshold")
    require(0 < config["retry_ms"] < config["observe_ms"] and
            0 < config["deadline_ms"] <= config["observe_ms"], "Invalid collector timing")
    expected = set()
    for batch in schedule:
        event, block, n = batch["event"], batch["block"], batch["rounds"]
        require(event in frozen and type(n) is int and n > 0, "Invalid scheduled batch")
        for i in range(1, n + 1):
            key = (block, event, i)
            require(key not in expected, f"Repeated scheduled round {key}")
            expected.add(key)
    require({e for _, e, _ in expected} == set(frozen), "Frozen events differ from scheduled events")
    seen = set()
    nonces = set(excluded_nonces)
    rounds, events = [], {}
    signatures = 0
    for event, prediction in frozen.items():
        require(set(prediction["voters"]) == set(weights), f"Incomplete voter predictions for {event}")
        statuses = {p: v["status"] for p, v in prediction["voters"].items()}
        require(set(statuses.values()) <= {"timely", "late", "missing", "unknown"},
                f"Unsupported voter prediction for {event}")
        require(statuses[config["collector"]] == "timely", "Collector supplies its own vote at time zero")
        low = sum(weights[p] for p, s in statuses.items() if s == "timely")
        high = low
        for peer, status in statuses.items():
            if status != "unknown":
                continue
            timing = prediction["voters"][peer]
            if ("earliest_ms" not in timing or
                    (timing["earliest_ms"] is not None and timing["earliest_ms"] <= config["deadline_ms"])):
                high += weights[peer]
        quorum = "indeterminate"
        if low >= config["threshold"]:
            quorum = "yes"
        elif high < config["threshold"]:
            quorum = "no"
        if "quorum" in prediction:
            expected_verdict = {"yes": "reached", "no": "missed", "indeterminate": "indeterminate"}[quorum]
            require(prediction["quorum"] == expected_verdict,
                    f"Frozen quorum verdict disagrees with voter predictions in {event}")
        if "timely_weight" in prediction:
            require(prediction["timely_weight"] == {"min": low, "max": high},
                    f"Frozen timely weight disagrees with voter predictions in {event}")
        events[event] = {"predicted_weight_bounds": [low, high], "predicted_quorum": quorum,
                         "voters": {p: {"predicted": s, "observed": Counter(),
                                        "earliest_ms": prediction["voters"][p].get("earliest_ms"),
                                        "latest_ms": prediction["voters"][p].get("latest_ms")}
                                    for p, s in statuses.items()},
                         "rounds": 0, "timely_quorums": 0, "voter_mismatches": 0,
                         "quorum_mismatches": 0, "indeterminate_voter_predictions": 0}
        if "routes" in prediction:
            events[event]["routes"] = route_diagnosis(config["installed"], inventory, prediction["routes"])
    for row in rows:
        key = row["block"], row["event"], row["round"]
        require(key in expected and key not in seen, f"Unexpected or repeated round {key}")
        seen.add(key)
        check_attempts(inventory, row)
        signatures += verify_round(config, row, keys, route_peers, nonces, config["installed"])
        check_sender(config, row)
        by_peer = {r["peer"]: r for r in row["receipts"]}
        event = events[row["event"]]
        voters = {}
        for peer in weights:
            receipt = by_peer.get(peer)
            elapsed = 0 if peer == config["collector"] else None
            if receipt is not None:
                elapsed = receipt["elapsed_ms"]
            observed = "missing" if elapsed is None else ("timely" if elapsed <= config["deadline_ms"] else "late")
            predicted = event["voters"][peer]["predicted"]
            matches = None if predicted == "unknown" else predicted == observed
            voters[peer] = {"predicted": predicted, "observed": observed, "matches": matches,
                            "elapsed_ms": elapsed, "reply_route": receipt["route"] if receipt else None}
            event["voters"][peer]["observed"][observed] += 1
            event["voter_mismatches"] += matches is False
            event["indeterminate_voter_predictions"] += matches is None
        quorum = row["timely_weight"] >= config["threshold"]
        predicted_quorum = event["predicted_quorum"]
        matches = None if predicted_quorum == "indeterminate" else (predicted_quorum == "yes") == quorum
        event["rounds"] += 1
        event["timely_quorums"] += quorum
        event["quorum_mismatches"] += matches is False
        rounds.append({"block": key[0], "event": key[1], "round": key[2], "voters": voters,
                       "timely_weight": row["timely_weight"], "quorum_ms": row["quorum_ms"],
                       "quorum_matches": matches})
    require(seen == expected, f"Missing held-out rounds {sorted(expected - seen)}")
    return {"events": events, "rounds": rounds, "signatures": signatures, "weights": weights,
            "threshold": config["threshold"], "deadline_ms": config["deadline_ms"],
            "observe_ms": config["observe_ms"], "collector": config["collector"]}


def report(result):
    text = ["# SCION committee assessment", "",
            f"Collector {result['collector']} needs {result['threshold']} of "
            f"{sum(result['weights'].values())} voting units by {result['deadline_ms']} ms. "
            f"The observation window closes at {result['observe_ms']} ms.", "",
            "| Event | Predicted timely weight | Observed timely weight | Predicted quorum | "
            "Timely quorums / rounds | Quorum mismatches |",
            "|---|---:|---:|---|---:|---:|"]
    voter_table = ["", "| Event | Voter (weight) | Predicted | Model arrival (ms) | On time | Late | Missing | "
                   "Median verified arrival (ms) |", "|---|---|---|---:|---:|---:|---:|---:|"]
    for event, info in result["events"].items():
        rows = [r for r in result["rounds"] if r["event"] == event]
        observed = [r["timely_weight"] for r in rows]
        lo, hi = info["predicted_weight_bounds"]
        predicted = str(lo) if lo == hi else f"{lo}–{hi}"
        weights = str(min(observed)) if min(observed) == max(observed) else f"{min(observed)}–{max(observed)}"
        text.append(f"| {event} | {predicted} | {weights} | {info['predicted_quorum']} | "
                    f"{info['timely_quorums']}/{info['rounds']} | {info['quorum_mismatches']} |")
        for peer, v in info["voters"].items():
            counts = v["observed"]
            times = [r["voters"][peer]["elapsed_ms"] for r in rows if r["voters"][peer]["elapsed_ms"] is not None]
            middle = f"{median(times):.2f}" if times else "—"
            earliest, latest = v["earliest_ms"], v["latest_ms"]
            model = "—"
            if earliest is not None:
                model = f"{earliest:.2f}"
                if latest != earliest:
                    model += "–unknown" if latest is None else f"–{latest:.2f}"
            voter_table.append(f"| {event} | {peer} ({result['weights'][peer]}) | {v['predicted']} | {model} | "
                               f"{counts.get('timely', 0)} | {counts.get('late', 0)} | "
                               f"{counts.get('missing', 0)} | {middle} |")
    text.extend(voter_table)
    for event, data in result["events"].items():
        routes = data.get("routes", [])
        if not routes or (event != "restricted" and all(
                r[d]["status"] == "permitted" for r in routes for d in ("outward", "return"))):
            continue
        text.extend(["", f"### Installed routes during the {event} condition", "",
                     "Each direction is evaluated against the recorded egress filters. A return-path "
                     "verdict describes what a reply would encounter if the request reached its voter. "
                     "The interface names below identify matching drop rules.", "",
                     "| Voter | Installed route | Transit AS | Request | Return |", "|---|---|---|---|---|"])
        for r in routes:
            legs = []
            for d in ("outward", "return"):
                leg = r[d]
                locations = ", ".join(f"`{h['egress']}` ({h['device']})" for h in leg["drop_egresses"])
                legs.append(leg["status"] + (" at " + locations if locations else ""))
            text.append(f"| {r['voter']} | {r['role']} `{r['route']}` | `{r['transit']}` | "
                        f"{legs[0]} | {legs[1]} |")
    deviations = sum(e["voter_mismatches"] for e in result["events"].values())
    unknown = sum(e["indeterminate_voter_predictions"] for e in result["events"].values())
    text.extend(["", f"The audit verified {result['signatures']} remote signatures across "
                 f"{len(result['rounds'])} held-out rounds. It found {deviations} voter outcome mismatches "
                 f"and {unknown} voter outcomes with unknown predictions. Missing means the collector "
                 "recorded no verified arrival within its observation window. The collector contributes "
                 "its own vote at time zero.", "",
                 "The publicly reproducible lab keys sign the voter identity, phase, round, challenge "
                 "and route label. Timing, interface selections and fingerprints come from the collector."])
    return "\n".join(text) + "\n"


def read_archive(directory):
    directory = Path(directory)
    def load(name):
        return json.loads((directory / name).read_text())
    config = load("committee.json")
    inventory = load("inventory.json")
    check_inventory(config, inventory)
    keys = public_keys(config)
    route_peers = {route: data["peer"] for route, data in inventory.items()}
    calibration = read_rows(directory, "calibration.jsonl")
    challenges = set()
    prescribed = config["installed"]
    n_batches = max(len(v) for v in prescribed.values())
    batch_rounds = {b: set() for b in range(n_batches)}
    for row in calibration:
        batch = row["batch"]
        require(type(batch) is int and batch in batch_rounds, f"Unexpected calibration batch {batch}")
        require(row["round"] not in batch_rounds[batch], "Repeated calibration round within a batch")
        batch_rounds[batch].add(row["round"])
        attempts = {a["peer"]: a["route"] for a in row["attempts"]}
        intended = {peer: routes[min(batch, len(routes)-1)] for peer, routes in prescribed.items()}
        require(attempts == intended and len(row["attempts"]) == len(intended),
                f"Unexpected calibration path selection in batch {batch}")
        check_attempts(inventory, row)
        verify_round(config, row, keys, route_peers, challenges, config["installed"])
    count = load("freeze.json")["calibration_rounds_per_batch"]
    require(count > 0 and all(ids == set(range(1, count + 1)) for ids in batch_rounds.values()),
            "Incomplete or unbalanced calibration batches")
    return compare(config, inventory, load("predictions.json"), read_rows(directory, "rounds.jsonl"),
                   load("schedule.json"), challenges)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--json", action="store_true", help="Print each voter comparison for each round")
    args = parser.parse_args()
    comparison = read_archive(args.directory)
    print(json.dumps(comparison, indent=2) if args.json else report(comparison), end="\n" if args.json else "")
