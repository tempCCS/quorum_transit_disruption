"""Verify signed lab replies and reconcile the collector logs with the trial schedule.

The public fixture keys cover the reported voter, phase, round, nonce and route
label. The collector supplies elapsed times and path observations.
"""

import argparse
import base64
from collections import Counter
import hashlib
import json
from math import isfinite
from pathlib import Path
import re

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import analysis
import lab


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read_rows(directory, name):
    with (directory / name).open() as source:
        return [json.loads(line) for line in source if line.strip()]


def audit_schedule(config, frozen, metadata, rows, filters):
    blocks = range(metadata["blocks"])
    count = metadata["rounds_per_batch"]
    expected = {(b, e, g) for b in blocks for e in config["events"] for g in frozen["routes"]}
    batches = Counter((r["block"], r["event"], r["grant"]) for r in rows)
    require(batches == dict.fromkeys(expected, count), "Missing, extra, or incomplete trial batch")
    round_ids = {(r["block"], r["event"], r["grant"], r["round"]) for r in rows}
    expected_ids = {(*case, n) for case in expected for n in range(1, count + 1)}
    require(round_ids == expected_ids, "Missing, repeated, or unexpected evaluation round")
    expected_filters = {key for key in expected if config["events"][key[1]]}
    actual_filters = Counter((r["block"], r["event"], r["grant"]) for r in filters)
    require(actual_filters == dict.fromkeys(expected_filters, 1), "Missing or extra filter snapshot")
    def interface(link):
        return link["source"], link["target"], link["device"]
    interfaces = {interface(link) for link in metadata["lab"]["interfaces"] if lab.affected(link)}
    require(bool(interfaces), "No policy interfaces in metadata")
    for record in filters:
        observed = Counter(interface(link) for link in record["stats"])
        require(observed == dict.fromkeys(interfaces, 1), "Filter snapshot interface mismatch")
        drops = 0
        for link in record["stats"]:
            actions = [action for f in link["filters"] for action in f.get("options", {}).get("actions", [])]
            require(bool(actions), f"No filter action recorded on {interface(link)}")
            if link["source"] == config["collector"]:
                drops += sum(action["stats"]["drops"] for action in actions)
        require(drops > 0, "No outgoing policy drops observed at the collector in a withdrawal batch")


def audit_calibration(config, metadata, rows, samples):
    base = {route["peer"]: route["id"] for route in config["routes"] if route["id"] in config["base"]}
    by_id = {route["id"]: route for route in config["routes"]}
    batches = [base]
    for grant in config["grants"].values():
        route = grant["route"]
        batches.append({**base, by_id[route]["peer"]: route})
    count = metadata["calibration_rounds_per_batch"]
    expected = Counter(tuple(sorted(batch.items())) for batch in batches)
    actual = {}
    seen = set()
    reconstructed = {route: [] for route in by_id}
    for row in rows:
        ident = row["batch"], row["round"]
        require(ident not in seen, "Duplicate calibration round")
        seen.add(ident)
        received = {}
        for receipt in row["receipts"]:
            peer, route = receipt["peer"], receipt["route"]
            if peer == config["collector"]:
                continue
            require(peer not in received and by_id[route]["peer"] == peer,
                    "Duplicate or misassigned calibration receipt")
            received[peer] = route
            reconstructed[route].append(receipt["elapsed_ms"])
        mask = tuple(sorted(received.items()))
        if row["batch"] in actual:
            require(actual[row["batch"]] == mask, "Routes changed within a calibration batch")
        actual[row["batch"]] = mask
    batch_sizes = Counter(row["batch"] for row in rows)
    require(batch_sizes == dict.fromkeys(range(len(batches)), count),
            "Missing, extra, or incomplete calibration batch")
    require(seen == {(b, n) for b in range(len(batches)) for n in range(1, count + 1)},
            "Missing or unexpected calibration round")
    require(Counter(actual.values()) == expected, "Calibration does not cover every offered route")
    require(reconstructed == samples, "Saved calibration differs from the archived receipt times")


def verify_round(config, row, keys, route_peers, challenges, allowed):
    require(type(row["round"]) is int and row["round"] >= 1, "Invalid round number")
    require(row["phase"] == "scion-grants/v1/vote", "Unexpected phase")
    nonce = row["nonce"]
    require(isinstance(nonce, str) and re.fullmatch("[0-9a-f]{32}", nonce), "Malformed challenge")
    require(nonce not in challenges, "A challenge was reused")
    challenges.add(nonce)
    require(row["deadline_ms"] == config["deadline_ms"], "Unexpected round deadline")
    sent = {}
    for attempt in row["attempts"]:
        peer, route = attempt["peer"], attempt["route"]
        require(peer in keys and route_peers.get(route) == peer, "Unknown attempt identity or route")
        if allowed is not None:
            require(route in allowed[peer], "Attempt on an unpurchased route")
        elapsed = attempt["elapsed_ms"]
        require(isfinite(elapsed) and elapsed >= 0 and (peer, route) not in sent,
                "Invalid or duplicate attempt")
        sent[peer, route] = elapsed

    arrivals = {config["collector"]: 0}
    for receipt in row["receipts"]:
        peer, route = receipt["peer"], receipt["route"]
        require((peer, route) in sent and peer not in arrivals, "Unmatched or duplicate voter receipt")
        raw = base64.b64decode(receipt["signed_reply"], validate=True)
        require(len(raw) == receipt["bytes"], "Signed reply length differs from recorded length")
        reply = json.loads(raw)
        expected = {"phase": row["phase"], "nonce": nonce, "round": row["round"],
                    "peer": peer, "route": route}
        require(reply["vote"] == expected, "Signed vote differs from recorded phase/challenge/round/peer/route")
        message = json.dumps(expected, separators=(",", ":"), ensure_ascii=False).encode()
        try:
            keys[peer].verify(base64.b64decode(reply["signature"], validate=True), message)
        except InvalidSignature as err:
            raise ValueError(f"Invalid signature for round {row['round']} peer {peer}") from err
        elapsed = receipt["elapsed_ms"]
        require(isfinite(elapsed) and sent[peer, route] <= elapsed <= config["observe_ms"],
                "Receipt outside its send and observation interval")
        arrivals[peer] = elapsed

    weights = config["weights"]
    timely = analysis.timely_weight(arrivals, weights, row["deadline_ms"])
    crossing = analysis.first_quorum(arrivals, weights, config["threshold"])
    require(row["timely_weight"] == timely and row["quorum_ms"] == crossing,
            "Threshold result differs from observed verified first replies")
    return len(arrivals) - 1


def audit(directory):
    directory = Path(directory)
    def load(name):
        return json.loads((directory / name).read_text())
    config = load("scenario.json")
    frozen = load("plan.json")
    metadata = load("metadata.json")
    samples = load("calibration.json")
    calibration = read_rows(directory, "calibration-rounds.jsonl")
    evaluation = read_rows(directory, "rounds.jsonl")
    filters = read_rows(directory, "filters.jsonl")
    audit_schedule(config, frozen, metadata, evaluation, filters)
    audit_calibration(config, metadata, calibration, samples)
    require(frozen == analysis.plan(config, samples), "Frozen plan disagrees with submitted samples")
    routes = {r["id"]: r["peer"] for r in config["routes"]}
    # The keys are publicly specified lab fixtures, as in the native voter.
    keys = {}
    for peer in config["weights"]:
        if peer != config["collector"]:
            seed = hashlib.sha256(("scion-grants/public-test-key/" + peer).encode()).digest()
            keys[peer] = Ed25519PrivateKey.from_private_bytes(seed).public_key()
    challenges = set()
    ncal = sum(verify_round(config, row, keys, routes, challenges, None) for row in calibration)
    neval = sum(verify_round(config, row, keys, routes, challenges, frozen["routes"][row["grant"]])
                for row in evaluation)
    return {"calibration_rounds": len(calibration), "calibration_signatures": ncal,
            "evaluation_rounds": len(evaluation), "evaluation_signatures": neval,
            "distinct_challenges": len(challenges), "filter_snapshots": len(filters)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("results", type=Path, help="Pilot archive directory")
    print(json.dumps(audit(parser.parse_args().results), indent=2))
