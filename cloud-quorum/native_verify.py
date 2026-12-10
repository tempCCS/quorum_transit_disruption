"""Audit signed native SCION trials against both transits and seven endpoint logs."""

import argparse
import base64
import json
from collections import Counter, defaultdict
from pathlib import Path
from statistics import mean, median

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from extended_design import CONDITIONS, POLICIES
from extended_verify import (
    COLLECTORS,
    RELAYS,
    elapsed,
    identity,
    read_json,
    records,
    require,
    signed_round,
)
from native_run import BASE, TRANSITS, adaptive, design, other
from worker import DEADLINE, HORIZON, WEIGHTS

AS = {
    r: f"1-ff00:0:{n}"
    for r, n in zip((*RELAYS, *COLLECTORS, *WEIGHTS), (110, 111, 301, 302, 201, 202, 203, 204, 205))
}


def border_contacts(folder, partial):
    observed = Counter()
    for via in RELAYS:
        for row in records(folder / f"{via}.jsonl", partial):
            wire = base64.b64decode(row["scion_datagram"], validate=True)
            header = 4 * wire[5]
            require(
                len(wire) >= header + 8 and header >= 28 and wire[4] == 17,
                "Malformed captured SCION/UDP datagram",
            )
            packet = json.loads(wire[header + 8 :])
            key = identity(packet)
            require(
                key == identity(row)
                and key[-1] == via
                and "signature" not in packet
                and key[0] in COLLECTORS
                and key[-2] in WEIGHTS
                and row["underlay_dst_port"] == {"c1": 51002, "c2": 51003}[key[0]],
                f"Inconsistent transit-ingress evidence on {via}",
            )
            observed[key] += 1
    return observed


def endpoint_paths(folder, partial):
    buckets = defaultdict(set)
    for role in (*COLLECTORS, *WEIGHTS):
        for row in records(folder / f"{role}-paths.jsonl", partial):
            event = row["event"]
            if event == "path":
                continue
            key = identity(row)
            c, _, _, s, via = key
            require(
                row["role"] == role and via in RELAYS and c in COLLECTORS and s in WEIGHTS,
                "Invalid native-path record",
            )
            reply = row["reply"]
            sender, receiver = (s, c) if reply else (c, s)
            require(
                row["peer"] == (sender if event == "rx" else receiver)
                and role == (receiver if event == "rx" else sender),
                "Wrong SCION peer",
            )
            if event == "rx":
                require(
                    via == row["via"]
                    and row["path_type"] == 1
                    and row["hop_fields"]
                    and row["ingress_if"] == {"r1": 1, "r2": 2}[via],
                    "Declared path differs from received SCION interface",
                )
                terminal = row["hop_fields"][-1]
                require(
                    terminal["cons_ingress" if terminal["cons_dir"] else "cons_egress"]
                    == row["ingress_if"],
                    "Decoded terminal hop disagrees with ingress",
                )
            elif event == "tx" and not reply:
                interfaces = row["interfaces"]
                require(
                    row["fingerprint"]
                    and len(interfaces) == 4
                    and all(a + "#" in i for a, i in zip((AS[c], AS[via], AS[via], AS[s]), interfaces)),
                    "Unexpected daemon path for request",
                )
            elif event not in ("tx", "missing-path", "write-error"):
                raise ValueError(f"Unrecognized endpoint event {event}")
            buckets[event, reply].add(key)
    return buckets


def signer_receipts(folder, partial):
    received = set()
    for signer in WEIGHTS:
        for row in records(folder / f"{signer}-receipts.jsonl", partial):
            key = identity(row)
            c, r, _, s, via = key
            require(
                c in COLLECTORS and s == signer and via == row["actual_via"] and via in RELAYS,
                "Signer logged an unexpected requester or transit",
            )
            hold = 240 if r.endswith("-" + TRANSITS[via]) else 0
            require(
                row["hold_ms"] == hold
                and elapsed(row["signer_elapsed_ms"])
                and row["signer_elapsed_ms"] + 0.5 >= hold,
                "Wrong signer hold",
            )
            received.add(key)
    return received


def check_dispatch(row, trial, history):
    c, name = row["collector"], row["round"]
    require(
        all(row.get(k) == trial.get(k) for k in ("policy", "condition", "retry", "episode", "cycle"))
        and name.endswith("-" + trial["condition"]),
        f"Wrong policy metadata at {c}/{name}",
    )
    if "at_utc" in trial:
        require(-0.02 <= row["utc"] - trial["at_utc"] <= 1.1, "Dispatch outside scheduled slot")
    first = adaptive(history, trial["first"]) if trial["policy"] == "adaptive" else trial["first"]
    require(row["first"] == first and set(first) == set(WEIGHTS), f"Wrong initial policy at {c}/{name}")
    attempts = row["sends"]
    if trial["policy"] == "calibration":
        require(
            {(p["signer"], p["route"]) for p in attempts} == {(s, r) for s in WEIGHTS for r in RELAYS}
            and len(attempts) == 2 * len(WEIGHTS)
            and not row["retry_checked_ms"],
            "Missing or extra paired calibration dispatch",
        )
        return
    initial, retries = attempts[: len(WEIGHTS)], attempts[len(WEIGHTS) :]
    require({p["signer"]: p["route"] for p in initial} == first, "Incorrect initial dispatch")
    checks = row["retry_checked_ms"]
    require(set(checks) == set(row["retry"]), "Incomplete timer evidence")
    require(
        all(p["signer"] in checks and p["route"] == other(first[p["signer"]]) for p in retries),
        "Unscheduled alternate path",
    )
    for s, wait in row["retry"].items():
        check = checks[s]
        answered = any(p["signer"] == s and p["ms"] <= check for p in row["replies"])
        sent = [p for p in retries if p["signer"] == s]
        require(
            elapsed(check)
            and check >= wait
            and bool(sent) != answered
            and all(p["ms"] >= check for p in sent),
            "Retry differs from observed local feedback",
        )


def check_plan(trial, plan):
    policy = trial["policy"]
    require(policy in POLICIES and trial["condition"] in CONDITIONS, "Unexpected trial policy or condition")
    first = (
        plan["fixed"]
        if policy in ("adaptive", "fixed")
        else plan["selective_first"]
        if policy == "selective"
        else BASE
    )
    retry = (
        plan["retry"]
        if policy == "selective"
        else dict.fromkeys(WEIGHTS, 35)
        if policy == "retry-all"
        else {}
    )
    require(trial["first"] == first and trial["retry"] == retry, "Schedule differs from fitted plan")


def step_points(rounds):
    """Finite empirical CDF with missed and late observations in its denominator."""
    window_ms = round(HORIZON * 1000)
    require(
        window_ms == 650 and bool(rounds),
        "Missing rounds or different observation window",
    )
    counts = Counter(t for t in rounds if t is not None and t <= window_ms)
    points = [(0.0, 0.0)]
    arrivals = 0
    for time_ms, count in sorted(counts.items()):
        arrivals += count
        points.append((time_ms, 100.0 * arrivals / len(rounds)))
    points.append((window_ms, 100.0 * arrivals / len(rounds)))
    return points


def aggregate(samples):
    times = [r["ms"] for r in samples if r["timely"]]
    return dict(
        rounds=len(samples),
        timely=len(times),
        timely_weight_mean=mean(r["weight"] for r in samples),
        quorum_ms_median_among_timely=median(times) if times else None,
        retries=sum(r["retries"] for r in samples),
        max_observed_transit_weight_mean=mean(r["exposure"] for r in samples),
    )


def verify(archive, partial=False):
    folder = Path(archive)
    meta = read_json(folder / "manifest.json", partial, {})
    if not meta:
        return dict(partial=True, scored_rounds=0, calibration_rounds=0)
    keys = {s: Ed25519PublicKey.from_public_bytes(bytes.fromhex(pk)) for s, pk in meta["public"].items()}
    require(set(keys) == set(WEIGHTS), "Missing verification keys")
    actual = border_contacts(folder, partial)
    paths = endpoint_paths(folder, partial)
    signer_evidence = signer_receipts(folder, partial)
    cals = read_json(folder / "calibration.json", partial, {})
    scores = read_json(folder / "schedule.json", partial, {})
    plans = meta.get("plans", {})
    sent, votes, nonces = set(), set(), set()
    scored_count, cal_count = 0, 0
    data = defaultdict(list)
    hourly = defaultdict(list)
    transitions = defaultdict(list)
    for collector in COLLECTORS:
        cal = cals.get(collector, [])
        score = scores.get(collector, [])
        trials = cal + score
        pos = {trial["round"]: i for i, trial in enumerate(trials)}
        require(len(pos) == len(trials), "Duplicate scheduled round")
        episode_conditions = {t["episode"]: t["condition"] for t in score}
        seen_policy = set()
        if not partial:
            require(
                len(cal) == 18 and Counter(t["condition"] for t in cal) == dict.fromkeys(CONDITIONS, 6),
                f"Incomplete calibration schedule for {collector}",
            )
            n = meta.get("planned_episodes", 24)
            require(len(score) == n * 25, "Incomplete scoring schedule")
            for e in range(n):
                episode = score[e * 25 : (e + 1) * 25]
                require(
                    all(t["episode"] == e for t in episode)
                    and Counter(t["policy"] for t in episode) == dict.fromkeys(POLICIES, 5),
                    "Incomplete policy balance",
                )
        last, history, cal_rows = -1, None, []
        for row in records(folder / f"{collector}.jsonl", partial):
            i = pos.get(row["round"], -1)
            require(i > last and (partial or i == last + 1), "Unscheduled, repeated or skipped record")
            last = i
            trial = trials[i]
            check_dispatch(row, trial, history)
            first, reached, attempts = signed_round(row, collector, keys, nonces, sent)
            require(
                all(p[-1] in RELAYS for p in attempts)
                and all(p["route"] == p["actual_via"] for p in row["replies"]),
                "Workload escaped the selected native transit",
            )
            votes.update(identity(p) for p in row["replies"])
            if i < len(cal):
                cal_rows.append(row)
                cal_count += 1
                continue
            require(collector in plans, "Scheduled scoring without a calibration plan")
            check_plan(trial, plans[collector])
            if trial["policy"] == "adaptive":
                history = row
            weights = [sum(WEIGHTS[p[-2]] for p in attempts if p[-1] == r and p in actual) for r in RELAYS]
            sample = dict(
                ms=reached,
                timely=reached is not None and reached <= DEADLINE,
                weight=sum(WEIGHTS[s] for s, t in first.items() if t <= DEADLINE),
                retries=len(attempts) - len(WEIGHTS),
                exposure=max(weights),
            )
            for state in (row["condition"], "all"):
                data[collector, state, row["policy"]].append(sample)
            if meta.get("pacing") != "consecutive_rounds":
                hourly[collector, row["condition"], row["policy"], 1 + row["episode"] // 12].append(sample)
            episode = row["episode"]
            group = (episode, row["policy"])
            if episode > 0 and episode_conditions[episode] != episode_conditions[episode - 1]:
                phase = "later" if group in seen_policy else "first"
                transitions[collector, row["condition"], row["policy"], phase].append(sample)
            seen_policy.add(group)
            scored_count += 1
        if not partial:
            require(
                last == len(trials) - 1
                and len(cal_rows) == len(cal)
                and design(cal_rows) == plans[collector],
                "Incomplete run or unreproducible frozen plan",
            )
            through = {(p["signer"], p["route"]) for r in cal_rows for p in r["replies"]}
            require(
                through == {(s, r) for s in WEIGHTS for r in RELAYS},
                f"Calibration never received a signed reply on some paths at {collector}",
            )
    incoming = set(actual)
    audit = dict(
        attempts=len(sent),
        requests_written=len(paths["tx", False] & sent),
        transit_ingress=len(incoming & sent),
        missing_capture=len(sent - incoming),
        capture_duplicates=sum(actual[k] - 1 for k in incoming & sent),
        signer_path_rx=len(paths["rx", False] & sent),
        signer_application=len(signer_evidence & sent),
        reply_path_tx=len(paths["tx", True] & sent),
        collector_path_rx=len(paths["rx", True] & sent),
        verified_reply_paths=len(votes),
        verified_without_capture=len(votes - incoming),
        missing_native_path=len(paths["missing-path", False] & sent),
        native_write_errors=len(paths["write-error", False] & sent),
    )
    if not partial:
        require(
            votes <= paths["rx", True]
            and votes <= paths["rx", False]
            and votes <= signer_evidence
            and votes <= paths["tx", False]
            and votes <= paths["tx", True],
            "Some verified signatures lack matching endpoint path evidence",
        )
    return dict(
        partial=partial,
        environment=meta.get("environment", "regional DigitalOcean"),
        scored_rounds=scored_count,
        calibration_rounds=cal_count,
        deadline_ms=DEADLINE,
        capture=audit,
        groups=[
            dict(collector=c, condition=k, policy=p, **aggregate(v))
            for (c, k, p), v in sorted(data.items())
        ],
        hourly_outcomes=[
            dict(collector=c, condition=k, policy=p, hour=h, **aggregate(v))
            for (c, k, p, h), v in sorted(hourly.items())
        ],
        outcomes_after_condition_change=[
            dict(collector=c, condition=k, policy=p, trial=phase, **aggregate(v))
            for (c, k, p, phase), v in sorted(transitions.items())
        ],
    )


def write_report(folder, result):
    local = result.get("environment") == "single-host local SCION"
    transport = (
        "Both collector namespaces and all seven other ASes ran on one host."
        if local
        else "The regional links used DigitalOcean’s underlay."
    )
    lines = [
        "# Local native SCION quorum collection" if local else "# Regional native SCION quorum collection",
        "",
        f"The two collectors completed {result['scored_rounds']} scored rounds and "
        f"{result['calibration_rounds']} calibration rounds. A quorum required verified "
        "responses from 67 of 100 voting units within 200 ms. Either designated transit AS "
        f"provided a path to every signer. {transport}",
        "",
        "During a slowdown, signers held responses for 240 ms on the selected return path. "
        "The hold began after the native receiver identified the inbound transit. "
        "The collector verified Ed25519 signatures and counted each signer once.",
        "",
        "| Collector | Condition | Policy | Timely rounds | Retries | Mean maximum observed weight |",
        "|---|---|---|---:|---:|---:|",
    ]
    for r in result["groups"]:
        if r["condition"] != "all":
            lines.append(
                f"| {r['collector']} | {r['condition']} | {r['policy']} | "
                f"{r['timely']}/{r['rounds']} | {r['retries']} | {r['max_observed_transit_weight_mean']:.2f} |"
            )
    a = result["capture"]
    lines += [
        "",
        f"Transit captures identified {a['transit_ingress']} of {a['attempts']} unique dispatches. "
        f"The collectors verified signed replies to {a['verified_reply_paths']} of those dispatches. "
        f"Verified replies lacking a corresponding transit capture numbered {a['verified_without_capture']}.",
        "",
        ("The archived JSON reports per-hour counts. Rates describe the measured time window."
         if result["hourly_outcomes"] else
         "Each collector ran consecutive trials. The counts describe this sample."),
    ]
    dest = Path(folder) / "report.md"
    dest.write_text("\n".join(lines) + "\n")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("archive", type=Path)
    p.add_argument("--partial", action="store_true")
    p.add_argument("--output", type=Path)
    a = p.parse_args()
    res = verify(a.archive, a.partial)
    body = json.dumps(res, indent=2, allow_nan=False) + "\n"
    if a.output:
        a.output.write_text(body)
    else:
        print(body, end="")
    if not a.partial:
        write_report(a.archive, res)
