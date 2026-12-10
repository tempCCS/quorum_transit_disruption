"""Audit native vote collection and score two quorum rules on the same signed receipts."""

from collections import Counter
from math import ceil, floor
from pathlib import Path
from statistics import median
import sys

sys.path.append(str(Path(__file__).resolve().parents[1] / "scion-assessment"))
from verify import check_attempts, check_inventory, check_sender, path_fingerprint, public_keys
from audit import require, verify_round
from analysis import first_quorum


def outcome(arrival, deadline):
    if arrival is None:
        return "missing"
    return "timely" if arrival <= deadline else "late"


def compare(config, inventory, cases, schedule, rows, calibration=(), count_threshold=3):
    """Authenticate each receipt once and check measurements against the frozen cases."""
    weights, local = config["weights"], config["collector"]
    unit_weights = dict.fromkeys(weights, 1)
    require(0 < count_threshold <= len(weights), "Invalid count quorum")
    require(0 < config["threshold"] <= sum(weights.values()), "Invalid stake quorum")
    require(local in weights, "Collector is absent from the committee")
    keys = public_keys(config)
    route_peers = {name: entry["peer"] for name, entry in inventory.items()}
    eligible = {p: [r for r, peer in route_peers.items() if peer == p] for p in keys}
    for route, item in inventory.items():
        require(item["peer"] in keys and item["fingerprint"] == path_fingerprint(item["interfaces"]),
                f"Unrecognized voter or invalid interface fingerprint for {route}")

    nonces = set()
    calibration_signatures = 0
    for row in calibration:
        check_attempts(inventory, row)
        calibration_signatures += verify_round(config, row, keys, route_peers, nonces, eligible)

    expected = set()
    for batch in schedule:
        n, label = batch["rounds"], batch["case"]
        require(type(n) is int and n > 0 and label in cases, "Unknown or empty scheduled batch")
        for i in range(1, n + 1):
            key = batch["block"], label, i
            require(key not in expected, f"Duplicated scheduled round {key}")
            expected.add(key)
    require({label for _, label, _ in expected} == set(cases), "Some frozen cases have no scheduled rounds")

    senders, summaries = {}, {}
    for label, case in cases.items():
        offline = set(case["offline"])
        require(offline <= keys.keys(), f"Invalid offline voters for {label}")
        sender = dict(config, installed=case["installed"], retry_ms=case["retry_ms"],
                      deadline_ms=case.get("deadline_ms", config["deadline_ms"]))
        check_inventory(sender, inventory)
        require(0 < sender["deadline_ms"] <= sender["observe_ms"] and
                0 < sender["retry_ms"] < sender["observe_ms"], f"Invalid collector timing for {label}")
        senders[label] = sender
        voters = case["voters"]
        require(set(voters) == set(weights), f"Incomplete frozen voter predictions for {label}")
        statuses = {p: v["status"] for p, v in voters.items()}
        require(set(statuses.values()) <= {"timely", "late", "missing", "unknown"} and
                statuses[local] == "timely", f"Invalid frozen voter status for {label}")
        require(all(statuses[p] == "missing" for p in offline), f"Offline voter predicted to reply in {label}")
        timely = {p for p, status in statuses.items() if status == "timely"}
        possibly_timely = timely | {p for p, s in statuses.items() if s == "unknown" and
                                    ("earliest_ms" not in voters[p] or
                                     (voters[p]["earliest_ms"] is not None and
                                      voters[p]["earliest_ms"] <= sender["deadline_ms"]))}
        summaries[label] = {
            "method": case["method"], "scenario": case["scenario"], "policy": case["policy"],
            "installed": case["installed"],
            "offline": sorted(offline), "purchase": case["purchase"], "retry_ms": sender["retry_ms"],
            "deadline_ms": sender["deadline_ms"], "rounds": 0, "stake_passes": 0, "count_passes": 0,
            "predicted_weight_bounds": [sum(weights[p] for p in group) for group in (timely, possibly_timely)],
            "predicted_count_bounds": [len(timely), len(possibly_timely)],
            "survivor_weight": sum(w for p, w in weights.items() if p not in offline),
            "voters": {p: {"predicted": status, "observed": Counter()} for p, status in statuses.items()},
            "voter_mismatches": 0, "unknown_predictions": 0,
            "requests_sent": 0, "request_bytes": 0, "standby_sends_ms": [],
        }

    measured, seen, signatures = [], set(), 0
    for row in rows:
        label = row["case"]
        key = row["block"], label, row["round"]
        require(key in expected and key not in seen, f"Missing schedule entry or duplicated measurement {key}")
        seen.add(key)
        sender, summary = senders[label], summaries[label]
        check_attempts(inventory, row)
        signatures += verify_round(sender, row, keys, route_peers, nonces, sender["installed"])
        check_sender(sender, row)
        for attempt in row["attempts"]:
            size = attempt["bytes"]
            require(type(size) is int and size > 0, f"Invalid request payload size in {key}")
            summary["requests_sent"] += 1
            summary["request_bytes"] += size
            ordered = sender["installed"][attempt["peer"]]
            if len(ordered) == 2 and ordered[1] == attempt["route"]:
                summary["standby_sends_ms"].append(attempt["elapsed_ms"])
        arrivals = {local: 0}
        arrivals.update({r["peer"]: r["elapsed_ms"] for r in row["receipts"]})
        require(not set(arrivals).intersection(summary["offline"]), f"Received a vote from a stopped service in {key}")
        voters = {}
        for peer, item in summary["voters"].items():
            actual = outcome(arrivals.get(peer), sender["deadline_ms"])
            predicted = item["predicted"]
            item["observed"][actual] += 1
            summary["voter_mismatches"] += predicted != "unknown" and predicted != actual
            summary["unknown_predictions"] += predicted == "unknown"
            voters[peer] = {"predicted": predicted, "observed": actual, "time_ms": arrivals.get(peer)}
        count = sum(t <= sender["deadline_ms"] for t in arrivals.values())
        count_ms = first_quorum(arrivals, unit_weights, count_threshold)
        summary["rounds"] += 1
        summary["stake_passes"] += row["timely_weight"] >= sender["threshold"]
        summary["count_passes"] += count >= count_threshold
        measured.append({"case": label, "block": row["block"], "round": row["round"],
                         "weight": row["timely_weight"], "count": count, "stake_ms": row["quorum_ms"],
                         "count_ms": count_ms, "voters": voters})
    require(seen == expected, f"Missing evaluation rounds {sorted(expected - seen)}")
    return {"weights": weights, "stake_threshold": config["threshold"], "count_threshold": count_threshold,
            "observe_ms": config["observe_ms"], "calibration_rounds": len(calibration),
            "calibration_signatures": calibration_signatures, "signatures": signatures,
            "cases": summaries, "rounds": measured}


def spread(numbers):
    lo, hi = min(numbers), max(numbers)
    return str(lo) if lo == hi else f"{lo}–{hi}"


def restricted_deadline_range(result):
    labels = ("restricted/timed-80", "restricted/connectivity-80")
    if any(label not in result["cases"] for label in labels):
        return ""
    timed, connectivity = ([r["stake_ms"] for r in result["rounds"] if r["case"] == label]
                           for label in labels)
    window = result["observe_ms"]
    intro = ("Under the restricted policy, we re-scored the recorded stake quorum times "
             "with both 80 ms sender configurations held fixed. ")
    if not timed or not connectivity:
        return intro + "One or both configurations had no recorded rounds for this comparison."
    if None in timed:
        return intro + (f"Only {len(timed) - timed.count(None)}/{len(timed)} timed-plan rounds reached "
                        f"quorum within {window} ms, so no observed deadline captured every timed-plan round.")
    latest = max(timed)
    observed = [t for t in connectivity if t is not None]
    if observed and latest >= min(observed):
        return intro + (f"The latest timed-plan crossing was {latest} ms and the earliest connectivity-plan "
                        f"crossing was {min(observed)} ms. No deadline captured every timed-plan round "
                        "while excluding every connectivity-plan round in this sample.")
    low = ceil(latest)
    high = ceil(min(observed)) - 1 if observed else floor(window)
    if low < high:
        interval = f"Every whole-millisecond deadline from {low} through {high} ms inclusive"
    elif low == high:
        interval = f"A deadline of {low} ms"
    elif observed:
        interval = f"Every deadline from {latest} ms up to, but excluding, {min(observed)} ms"
    else:
        interval = f"Every deadline from {latest} through {window} ms inclusive"
    return intro + (f"{interval} admitted a quorum in {len(timed)}/{len(timed)} timed-plan rounds "
                    f"and 0/{len(connectivity)} connectivity-plan rounds in this sample.")


def report(result):
    """Render every planned comparison, retaining zero-success cases and late quorums."""
    lines = ["# SCION quorum repair", "",
             f"The fixed committee has {sum(result['weights'].values())} voting units and "
             f"{len(result['weights'])} voters. The stake threshold is {result['stake_threshold']}. "
             f"The count rule needs {result['count_threshold']} distinct voters. "
             "Both columns score the same verified replies and include the collector's local vote.", ""]
    if "plans" in result:
        lines.extend(["## What the planner could cover", "",
                      "The planner enumerated the offered route subsets, allowed send orders and retry timers. "
                      "Each configuration must work across its entire list of events. The zero-cost column gives "
                      "the greatest worst-event weight attainable by reconfiguring the installed routes. "
                      "The timed objective uses the configured deadline and calibrated path times. "
                      "The connectivity objective counts votes with a permitted round trip regardless of latency.", "",
                      "| Search | Events | Objective | Threshold | Best zero-cost weight | "
                      "Minimum cost (units) | Selected addition | Survivor shortfall |",
                      "|---|---|---|---:|---:|---:|---|---|"])
        for label, plan in result["plans"].items():
            zero, = (p for p in plan["purchases"] if not p["purchase"])
            zero_weight = spread(zero["best_worst_event_weight"].values())
            shortfalls = ", ".join(f"{event} ({plan['survivor_bounds'][event]} available)"
                                   for event in plan["insufficient_survivors"]) or "none"
            selected = plan["selected"]
            additions = "—" if selected is None else ", ".join(selected["purchase"]) or "none"
            cost = plan["minimum_cost"] if plan["minimum_cost"] is not None else plan["status"]
            events = ", ".join(plan["survivor_bounds"])
            lines.append(f"| {label} | {events} | {plan['objective']} | {plan['threshold']} | "
                         f"{zero_weight} | {cost} | {additions} | {shortfalls} |")
        lines.append("")
    lines.extend(["## Tested configurations", "",
                  "Each row shows the sender configuration installed before a round. "
                  "An arrow runs from a primary path to its standby. A sender waits for the "
                  "specified retry timer before sending on that standby if the vote is still missing.", ""])
    peers = sorted(next(iter(result["cases"].values()))["installed"])
    lines.extend(["| Method | Added routes | Retry / deadline (ms) | " +
                  " | ".join(f"Paths to {peer}" for peer in peers) + " |",
                  "|---|---|---:|" + "---|" * len(peers)])
    tested = set()
    for case in result["cases"].values():
        paths = tuple(" → ".join(f"`{route}`" for route in case["installed"][p]) for p in peers)
        key = (case["method"], tuple(case["purchase"]), case["retry_ms"], case["deadline_ms"], paths)
        if key in tested:
            continue
        tested.add(key)
        lines.append(f"| {case['method']} | {', '.join(case['purchase']) or 'none'} | "
                     f"{case['retry_ms']} / {case['deadline_ms']} | " + " | ".join(paths) + " |")
    lines.extend(["", "## Held-out results", "",
             "| Case | Active policy | Stopped voters | Added routes | Retry / deadline (ms) | "
             "Predicted / observed timely weight | Stake quorums / rounds | "
             "Predicted / observed timely voters | Count quorums / rounds | Median stake quorum (ms) |",
             "|---|---|---|---|---:|---:|---:|---:|---:|---:|"])
    voter_lines = ["", "## Predicted and observed votes", "",
                   "Each voter cell gives its predicted status followed by observed rounds on time / late / missing. "
                   f"The collector observes each round for {result['observe_ms']} ms.", "",
                   "| Case | " + " | ".join(f"{p} ({w} units)" for p, w in result["weights"].items()) + " |",
                   "|---|" + "---|" * len(result["weights"])]
    for label, data in result["cases"].items():
        sample = [r for r in result["rounds"] if r["case"] == label]
        present = [r["stake_ms"] for r in sample if r["stake_ms"] is not None]
        crossing = "—" if not present else f"{median(present):.2f} ({len(present)}/{len(sample)})"
        n = data["rounds"]
        lines.append(f"| {label} | {data['policy']} | {', '.join(data['offline']) or 'none'} | "
                     f"{', '.join(data['purchase']) or 'none'} | {data['retry_ms']} / {data['deadline_ms']} | "
                     f"{spread(data['predicted_weight_bounds'])} / {spread([r['weight'] for r in sample])} | "
                     f"{data['stake_passes']}/{n} | {spread(data['predicted_count_bounds'])} / "
                     f"{spread([r['count'] for r in sample])} | {data['count_passes']}/{n} | {crossing} |")
        cells = []
        for p in result["weights"]:
            voter = data["voters"][p]
            counts = "/".join(str(voter["observed"][s]) for s in ("timely", "late", "missing"))
            cells.append(f"{voter['predicted']} · {counts}")
        voter_lines.append(f"| {label} | " + " | ".join(cells) + " |")
    lines.extend(["", "Median stake quorum includes late crossings within the observation window. "
                  "The parenthesis gives the number of rounds in which a quorum eventually arrived. "
                  "The timely-quorum columns apply the deadline."])
    interval = restricted_deadline_range(result)
    if interval:
        lines.extend(["", interval])
    traffic = {}
    events = ("healthy", "restricted")
    for data in result["cases"].values():
        if data["scenario"] in events:
            n = data["rounds"]
            times = data["standby_sends_ms"]
            traffic.setdefault(data["method"], {})[data["scenario"]] = [
                f"{data['requests_sent'] / n:.2f}", f"{data['request_bytes'] / n:.1f}",
                f"{median(times):.2f}" if times else "—"]
    if traffic:
        lines.extend(["", "## Collector request traffic", "",
                      "Each round includes every outgoing primary and standby request. Bytes cover application "
                      "request payloads only. Standby time is the median dispatch time from round start on the "
                      "collector clock. A dash means no standby was sent in that condition.", "",
                      "| Method | Healthy sends/round | Healthy bytes/round | Healthy standby (ms) | "
                      "Restricted sends/round | Restricted bytes/round | Restricted standby (ms) |",
                      "|---|---:|---:|---:|---:|---:|---:|"])
        for method, cells in traffic.items():
            values = [value for event in events for value in cells.get(event, ["n/a"] * 3)]
            lines.append(f"| {method} | " + " | ".join(values) + " |")
    lines.extend([*voter_lines, ""])
    mismatch = sum(c["voter_mismatches"] for c in result["cases"].values())
    unknown = sum(c["unknown_predictions"] for c in result["cases"].values())
    lines.extend([f"Across {len(result['rounds'])} held-out rounds, the auditor verified "
                  f"{result['signatures']} remote signatures. There were {mismatch} per-voter outcome mismatches "
                  f"and {unknown} unknown predictions. The separate {result['calibration_rounds']} calibration "
                  f"rounds supplied {result['calibration_signatures']} verified remote replies.", "",
                  "Ed25519 fixture keys authenticate the nonce, round, voter, phase, and route label. "
                  "The collector records first verified arrival times and selected path fingerprints."])
    return "\n".join(lines) + "\n"
