"""Choose grants on calibration data and audit the resulting collector receipts."""

import argparse
from collections import defaultdict
import json
from math import isfinite
from pathlib import Path
from statistics import mean, median


def first_quorum(arrivals, weights, threshold):
    total = 0
    for peer, elapsed in sorted(arrivals.items(), key=lambda item: item[1]):
        total += weights[peer]
        if total >= threshold:
            return elapsed
    return None


def timely_weight(arrivals, weights, deadline):
    return sum(weights[peer] for peer, elapsed in arrivals.items() if elapsed <= deadline)


def plan(config, calibration):
    """Choose before trials. Route costs are incremental costs of one grant."""
    weights = config["weights"]
    collector = config["collector"]
    remote = [peer for peer in weights if peer != collector]
    routes = {route["id"]: route for route in config["routes"]}
    medians = {}
    for key in routes:
        samples = calibration[key]
        if not samples or any(not isfinite(value) or value < 0 for value in samples):
            raise ValueError(f"Route {key} needs finite healthy calibration RTTs")
        medians[key] = median(samples)
    if "none" in config["grants"] or not remote:
        raise ValueError("Use a distinct name for each grant and include remote voters")
    if not 0 < config["threshold"] <= sum(weights.values()):
        raise ValueError("Threshold must be attainable by the full committee")
    if not 0 <= config["retry_ms"] <= config["observe_ms"]:
        raise ValueError("Retry must be inside the observation window")
    if not 0 <= config["deadline_ms"] <= config["observe_ms"]:
        raise ValueError("Deadline must be inside the observation window")
    if config["events"].get("healthy") != []:
        raise ValueError("The healthy control must have no disabled dependencies")

    offers = {"none": {"cost": 0}, **config["grants"]}
    ordered, predictions, healthy_mean, feasible = {}, {}, {}, []
    for grant, offer in offers.items():
        if offer["cost"] > config["budget"]:
            continue
        installed = list(config["base"])
        if grant != "none":
            installed.append(offer["route"])
        peers = {}
        for peer in remote:
            choices = [key for key in installed if routes[key]["peer"] == peer]
            if not 1 <= len(choices) <= 2 or len(choices) != len(set(choices)):
                raise ValueError(f"{grant}/{peer} needs a primary and at most one alternate")
            peers[peer] = sorted(choices, key=lambda key: (medians[key], key))
        ordered[grant] = peers
        outcomes = {}
        for event, disabled in config["events"].items():
            arrivals = {collector: 0}
            for peer, choices in peers.items():
                # An unacknowledged primary remains outstanding after the retry.
                # Only the evaluator knows which attempts will arrive.
                candidates = [attempt * config["retry_ms"] + medians[key]
                              for attempt, key in enumerate(choices)
                              if not set(disabled).intersection(routes[key]["depends_on"])]
                if candidates and min(candidates) <= config["observe_ms"]:
                    arrivals[peer] = min(candidates)
            outcomes[event] = {
                "arrivals_ms": arrivals,
                "quorum_ms": first_quorum(arrivals, weights, config["threshold"]),
                "timely_weight": timely_weight(arrivals, weights, config["deadline_ms"]),
            }
        predictions[grant] = outcomes
        arrivals = outcomes["healthy"]["arrivals_ms"]
        if any(peer not in arrivals for peer in remote):
            raise ValueError(f"Healthy median RTT exceeds observation window for {grant}")
        healthy_mean[grant] = mean(arrivals[peer] for peer in remote)
        if all(outcome["timely_weight"] >= config["threshold"] for outcome in outcomes.values()):
            feasible.append(grant)

    fastest = min(healthy_mean.values())
    cheapest = min((offers[grant]["cost"] for grant in feasible), default=None)
    return {
        "routes": ordered, "predictions": predictions, "healthy_mean_ms": healthy_mean,
        "normal_choice": [grant for grant, value in healthy_mean.items() if value == fastest],
        "quorum_choice": [grant for grant in feasible if offers[grant]["cost"] == cheapest],
        "quorum_feasible": bool(feasible),
    }


def observed_arrivals(config, row, allowed):
    collector = config["collector"]
    arrivals = {collector: 0}
    for receipt in row.get("receipts") or []:
        peer, elapsed = receipt["peer"], receipt["elapsed_ms"]
        if peer not in config["weights"] or not isfinite(elapsed) or elapsed < 0:
            raise ValueError(f"Invalid receipt in round {row['round']}")
        if peer != collector and receipt["route"] not in allowed.get(peer, ()):
            raise ValueError(f"Unpurchased route in round {row['round']}")
        arrivals[peer] = min(arrivals.get(peer, elapsed), elapsed)
    computed = timely_weight(arrivals, config["weights"], config["deadline_ms"])
    if row["timely_weight"] != computed or row["deadline_ms"] != config["deadline_ms"]:
        raise ValueError(f"Collector timely weight/deadline disagrees in round {row['round']}")
    crossing = first_quorum(arrivals, config["weights"], config["threshold"])
    recorded = row["quorum_ms"]
    if recorded is None:
        if crossing is not None and crossing <= config["deadline_ms"]:
            raise ValueError(f"Missing timely quorum timestamp in round {row['round']}")
    elif crossing is None or not isfinite(recorded) or abs(crossing - recorded) > 0.05:
        raise ValueError(f"Collector quorum timestamp disagrees in round {row['round']}")
    return arrivals


def report(config, frozen, rows):
    """Render trial counts and observed distributions without imputing lost votes."""
    weights = config["weights"]
    unit = dict.fromkeys(weights, 1)
    unit_threshold = (2 * len(unit)) // 3 + 1
    deadline, observe = config["deadline_ms"], config["observe_ms"]
    groups = defaultdict(list)
    attempts = defaultdict(list)
    identifiers = set()
    for row in rows:
        case = row["event"], row["grant"]
        identifier = (*case, row["block"], row["round"])
        if identifier in identifiers or case[0] not in config["events"]:
            raise ValueError(f"Duplicate or unrecognized round {identifier}")
        identifiers.add(identifier)
        allowed = frozen["routes"][case[1]]
        groups[case].append(observed_arrivals(config, row, allowed))
        sent = row["attempts"] or []
        if any(a["route"] not in allowed.get(a["peer"], ()) for a in sent):
            raise ValueError(f"Attempt on an unpurchased route in round {identifier}")
        attempts[case].append(sent)

    normal = ", ".join(frozen["normal_choice"])
    resilient = ", ".join(frozen["quorum_choice"]) or "no feasible purchase"
    lines = [
        "# Backup grant pilot", "",
        f"The normal-latency rule selected **{normal}**. The quorum rule selected **{resilient}**.",
        "", "The normal rule minimizes the unweighted mean of predicted healthy response times "
        "across remote voters. The quorum rule finds all minimum-cost affordable purchases that meet "
        "the weighted threshold in every configured event. Both rules use the same healthy median "
        "RTTs and the same timeout policy.", "",
        "The observed healthy mean uses rounds with a receipt from every remote voter. "
        "The last column reports how many rounds qualified.", "",
        "| Grant | Predicted healthy mean RTT (ms) | Observed healthy mean RTT (ms) "
        "| Complete healthy rounds / total |",
        "|---|---:|---:|---:|",
    ]
    for grant, elapsed in frozen["healthy_mean_ms"].items():
        healthy = groups["healthy", grant]
        complete = [mean(value for peer, value in times.items() if peer != config["collector"])
                    for times in healthy if len(times) == len(weights)]
        measured = f"{mean(complete):.2f}" if complete else "—"
        lines.append(f"| {grant} | {elapsed:.2f} | {measured} | {len(complete)}/{len(healthy)} |")
    lines.extend([
        "", f"## Vote collection by {deadline:g} ms", "",
        f"The stake threshold is {config['threshold']} of {sum(weights.values())}. "
        f"The equal-vote control requires {unit_threshold} of {len(unit)} voters on the same receipts. "
        "Times use the collector clock. Each signer counts once, including the collector at 0 ms.",
        "", "| Event | Grant | Predicted timely weight | Observed weight (min–max) | "
        "Timely stake quorums / rounds | Timely equal-vote quorums / rounds | "
        "Median timely stake quorum (ms) |",
        "|---|---|---:|---:|---:|---:|---:|",
    ])
    sensitivities = []
    traffic = []
    cutoffs = sorted({deadline / 2, deadline, observe})
    for event in config["events"]:
        for grant in frozen["routes"]:
            observations = groups.get((event, grant), [])
            if not observations:
                raise ValueError(f"Missing trial cell {event}/{grant}")
            n = len(observations)
            timely = [timely_weight(arrivals, weights, deadline) for arrivals in observations]
            times = [first_quorum(arrivals, weights, config["threshold"]) for arrivals in observations]
            passed = [t for t in times if t is not None and t <= deadline]
            unit_passed = sum(timely_weight(a, unit, deadline) >= unit_threshold for a in observations)
            predicted = frozen["predictions"][grant][event]["timely_weight"]
            median_time = f"{median(passed):.2f}" if passed else "—"
            lines.append(f"| {event} | {grant} | {predicted} | {min(timely)}–{max(timely)} "
                         f"| {len(passed)}/{n} | {unit_passed}/{n} | {median_time} |")
            fractions = [f"{sum(t is not None and t <= d for t in times)}/{n}" for d in cutoffs]
            sensitivities.append(f"| {event} | {grant} | " + " | ".join(fractions) + " |")
            sent = attempts[event, grant]
            byte_counts = [sum(a["bytes"] for a in batch) for batch in sent]
            retries = [a["elapsed_ms"] for batch in sent for a in batch
                       if a["route"] in frozen["routes"][grant][a["peer"]][1:]]
            retry_time = f"{median(retries):.2f}" if retries else "—"
            traffic.append(f"| {event} | {grant} | {mean(byte_counts):.1f} | {len(retries)} "
                           f"| {retry_time} |")
    lines.extend(["", "## Deadline sensitivity", "",
                  "Each column counts successful weighted quorums for a different cutoff using "
                  "the same receipts and the same retry timer. Missing votes stay missing.", "",
                  "| Event | Grant | " + " | ".join(f"{d:g} ms" for d in cutoffs) + " |",
                  "|---|---|" + "---:|" * len(cutoffs), *sensitivities,
                  "", "## Requests sent by the collector", "",
                  "Bytes count application request payloads. Alternate send times are measured "
                  "from round start. Each alternate uses the same timeout rule.", "",
                  "| Event | Grant | Mean request bytes per round | Alternate attempts "
                  "| Median alternate send time (ms) |", "|---|---|---:|---:|---:|", *traffic])
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("results", type=Path, help="Directory containing the four run files")
    parser.add_argument("--scenario", type=Path, help="Override the saved scenario.json")
    args = parser.parse_args()
    config = json.loads((args.scenario or args.results / "scenario.json").read_text())
    calibration = json.loads((args.results / "calibration.json").read_text())
    frozen = json.loads((args.results / "plan.json").read_text())
    if plan(config, calibration) != frozen:
        raise ValueError("The saved plan differs from the calibration and scenario")
    with (args.results / "rounds.jsonl").open() as stream:
        rows = [json.loads(line) for line in stream if line.strip()]
    print(report(config, frozen, rows), end="")


if __name__ == "__main__":
    main()
