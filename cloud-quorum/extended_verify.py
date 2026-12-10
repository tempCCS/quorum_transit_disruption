"""Replay signed regional collector trials and report hour-clustered uncertainty."""
import argparse
from collections import Counter, defaultdict
import json
import math
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
import numpy as np

from worker import DEADLINE, PRIMARY, WEIGHTS, signed_bytes

COLLECTORS = ("c1", "c2")
RELAYS = ("r1", "r2")
METRICS = ("timely_rate", "mean_timely_weight", "mean_retries",
           "mean_relay_contacts", "mean_max_relay_weight", "singapore_timely_rate",
           "mean_weight_from_s1_s4_s5")
BOOTSTRAP_SEED = 564093
BOOTSTRAP_DRAWS = 4000
MIN_BOOTSTRAP_HOURS = 6


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read_json(path, partial=False, default=None):
    if partial and not path.exists():
        return default
    return json.loads(path.read_text())


def records(path, partial):
    if partial and not path.exists():
        return
    with path.open() as stream:
        for number, line in enumerate(stream, 1):
            if partial and not line.endswith("\n"):
                break
            try:
                yield json.loads(line)
            except ValueError as exc:
                raise ValueError(f"Invalid record in {path.name} at line {number}") from exc


def identity(packet):
    return tuple(packet[k] for k in ("collector", "round", "nonce", "signer", "route"))


def elapsed(ms):
    return isinstance(ms, (int, float)) and math.isfinite(ms) and ms >= 0


def signed_round(row, collector, keys, nonce_seen, relay_sends):
    stem = {k: row[k] for k in ("collector", "round", "nonce")}
    where = f"{collector}/{row['round']}"
    require(stem["collector"] == collector, f"Unexpected collector at {where}")
    require(len(bytes.fromhex(stem["nonce"])) == 16 and stem["nonce"] not in nonce_seen,
            f"Invalid or reused challenge at {where}")
    nonce_seen.add(stem["nonce"])
    sent = {}
    for send in row["sends"]:
        source = identity(dict(stem, **send))
        require(source[:3] == (collector, row["round"], row["nonce"]) and
                source[-2] in WEIGHTS and source[-1] in ("direct", *RELAYS) and
                elapsed(send["ms"]) and source not in sent,
                f"Invalid or duplicate dispatch at {where}")
        sent[source] = send["ms"]
        if source[-1] in RELAYS:
            relay_sends.add(source)
    first = {}
    for reply in row["replies"]:
        packet = identity(reply)
        require(packet in sent and elapsed(reply["ms"]) and reply["ms"] >= sent[packet],
                f"Reply has no preceding matching request at {where}")
        signer = reply["signer"]
        keys[signer].verify(bytes.fromhex(reply["signature"]), signed_bytes(reply))
        first[signer] = min(first.get(signer, math.inf), reply["ms"])
    running, reached = 0, None
    for signer, duration in sorted(first.items(), key=lambda kv: kv[1]):
        running += WEIGHTS[signer]
        if running >= 67:
            reached = duration
            break
    require(row["quorum_ms"] == reached, f"Recorded quorum time differs at {where}")
    return first, reached, sent


def dispatch_check(row, first_routes, retry, calibration):
    where = f"{row['collector']}/{row['round']}"
    sends = row["sends"]
    if calibration:
        observed = {(s["signer"], s["route"]) for s in sends}
        intended = {(s, r) for s, p in first_routes.items() for r in (p, "r2")}
        require(observed == intended and len(sends) == len(intended), f"Calibration path missing at {where}")
        return
    initial, backups = sends[:len(WEIGHTS)], sends[len(WEIGHTS):]
    require(len(initial) == len(WEIGHTS) and {s["signer"]: s["route"] for s in initial} == first_routes,
            f"Initial dispatch differs from frozen policy at {where}")
    for send in backups:
        signer = send["signer"]
        other = PRIMARY[signer] if first_routes[signer] == "r2" else "r2"
        require(signer in retry and send["route"] == other and send["ms"] >= retry[signer],
                f"Unscheduled or early retry at {where}")
        require(all(r["signer"] != signer or r["ms"] >= send["ms"] for r in row["replies"]),
                f"Retry after a verified response at {where}")
    checks = row["retry_checked_ms"]
    require(set(checks) == set(retry),
            f"Missing or duplicate timer check at {where}")
    for signer, wait in retry.items():
        check = checks[signer]
        require(elapsed(check) and check >= wait, f"Premature retry check at {where}")
        answered = any(r["signer"] == signer and r["ms"] <= check for r in row["replies"])
        issued = [p for p in backups if p["signer"] == signer]
        require(bool(issued) != answered and all(p["ms"] >= check for p in issued), f"Retry decision disagrees with local feedback at {where}")


def block_summaries(stats, hours, partial):
    """Resample entire scoring hours together across all policies and both collectors."""
    if not hours:
        return [], []
    rng = np.random.default_rng(BOOTSTRAP_SEED)
    # Multiplicities are shared so every comparison retains paired temporal variation.
    draws = rng.multinomial(hours, np.full(hours, 1 / hours), size=BOOTSTRAP_DRAWS)
    aggregates, intervals = [], {}
    for group, by_hour in sorted(stats.items()):
        collector, state, policy, phase = group
        matrix = np.zeros((hours, len(METRICS)+1))
        for hour, values in by_hour.items():
            matrix[hour] = values
        total = matrix.sum(axis=0)
        est = total[1:] / total[0]
        row = dict(collector=collector, condition=state, policy=policy, phase=phase,
                   rounds=int(total[0]), timely=int(total[1]), retries=int(total[3]),
                   hours_observed=len(by_hour), **dict(zip(METRICS, est.tolist())))
        if not partial and len(by_hour) >= MIN_BOOTSTRAP_HOURS:
            # Missing cells can occur when a condition does not switch in a sampled hour.
            boot = draws @ matrix
            boot = np.divide(boot[:, 1:], boot[:, :1],
                             out=np.full_like(boot[:, 1:], np.nan), where=boot[:, :1] > 0)
            ci = np.nanquantile(boot, [0.025, 0.975], axis=0).T
            row["hour_bootstrap_95"] = dict(zip(METRICS, ci.tolist()))
            intervals[group] = (est, boot)
        aggregates.append(row)

    contrasts = []
    for (c, condition, policy, phase), (est, reps) in intervals.items():
        baseline = intervals.get((c, condition, "fixed", phase))
        if not baseline or policy == "fixed":
            continue
        base_est, base_reps = baseline
        ci = np.nanquantile(reps - base_reps, [.025, .975], axis=0).T
        contrasts.append(dict(collector=c, condition=condition, policy=policy, phase=phase,
                              baseline="fixed", difference=dict(zip(METRICS, (est-base_est).tolist())),
                              paired_hour_bootstrap_95=dict(zip(METRICS, ci.tolist()))))
    return aggregates, contrasts


def write_report(folder, result):
    lookup = {(g["collector"], g["condition"], g["policy"], g["phase"]): g
              for g in result["groups"]}
    duration_hours = result["planned_score_hours"]
    lines = [f"# Regional quorum collection over {duration_hours:g} scored hours", "",
             f"The two collectors completed {result['scored_rounds']:,} scored rounds after "
             f"{result['calibration_rounds']:,} calibration rounds. A round met its 200 ms deadline "
             "when verified replies reached 67 of 100 units. The experiment used application relays "
             "in London and Toronto and deliberately delayed return traffic during the scheduled "
             "slowdowns. Each policy used the same committee and deadline.", "",
             "## Outcomes by collector and network condition", "",
             "Each cell is the number of timely quorums divided by completed rounds. A delay was "
             "applied to one relay at a time. The fixed policy chose a route assignment for the "
             "whole committee during calibration.", ""]
    policies = result["policies"]
    lines += ["| Collector | Condition | " + " | ".join(policies) + " |",
              "|---|---|" + "---:|" * len(policies)]
    for c in COLLECTORS:
        for condition in result["conditions"]:
            cells = [lookup[c, condition, p, "all"] for p in policies]
            lines.append(f"| {result['regions'][c]} | {condition} | " +
                         " | ".join(f"{g['timely']:,}/{g['rounds']:,}" for g in cells) + " |")
    lines += ["", "## Fixed assignments and selective retries", ""]
    for c in COLLECTORS:
        fixed = lookup[c, "all", "fixed", "all"]
        sel = lookup[c, "all", "selective", "all"]
        lines.append(f"At {result['regions'][c]}, fixed assignments met {fixed['timely']:,} of "
                     f"{fixed['rounds']:,} deadlines. Selective retry met {sel['timely']:,} of "
                     f"{sel['rounds']:,} and issued {sel['retries']:,} retries. The largest voting "
                     "weight observed at either relay averaged "
                     f"{fixed['mean_max_relay_weight']:.2f} units for fixed assignments and "
                     f"{sel['mean_max_relay_weight']:.2f} for selective retry.")
        direct = lookup[c, "all", "primary", "all"]
        lines.append(f"With the primary routes, the Singapore signer replied in time in "
                     f"{100*direct['singapore_timely_rate']:.2f}% of rounds. The three signers "
                     "whose primary routes bypass London supplied "
                     f"{direct['mean_weight_from_s1_s4_s5']:.2f} voting units on average.")
        lines.append("")
    if duration_hours == 2:
        lines += ["## Comparing the two scored hours", "",
                  "Each hour contains four episodes of each condition. The entries count "
                  "timely quorums out of the scored rounds for a policy in that condition. "
                  "They show whether the observed comparison repeated in both hours.", "",
                  "| Collector | Condition | Fixed, hour 1 | Selective, hour 1 | Fixed, hour 2 | Selective, hour 2 |",
                  "|---|---|---:|---:|---:|---:|"]
        hourly = {(h["collector"], h["condition"], h["policy"], h["hour"]): h
                  for h in result["hourly_outcomes"]}
        for c in COLLECTORS:
            for state in result["conditions"]:
                cells = [hourly[c,state,p,h] for h in (1,2) for p in ("fixed","selective")]
                lines.append(f"| {result['regions'][c]} | {state} | " +
                             " | ".join(f"{x['timely']}/{x['rounds']}" for x in cells) + " |")
        lines.append("")
    lines += ["## Delivery after a change", "",
              "A first trial is each policy's first use in an episode whose condition differs "
              "from the preceding episode. Later trials come from those same episodes. Initial "
              "startup and repeated conditions are excluded from this comparison. The adaptive "
              "policy learns only from its own preceding trials.", "",
              "| Collector | Policy | First trial timely | Later trials timely |",
              "|---|---|---:|---:|"]
    for c in COLLECTORS:
        for p in policies:
            a = lookup.get((c, "all", p, "first_after_change"))
            b = lookup.get((c, "all", p, "later_after_change"))
            if a and b:
                lines.append(f"| {result['regions'][c]} | {p} | {a['timely']:,}/{a['rounds']:,} | "
                             f"{b['timely']:,}/{b['rounds']:,} |")
    lines += ["", "## Evidence and uncertainty", "",
              f"The relay logs matched {result['relay_receipts_matched']:,} of "
              f"{result['relay_sends']:,} distinct application dispatches that used a relay, "
              "including calibration. The verifier independently reconstructed each quorum "
              "and checked each recorded reply's Ed25519 signature.",
              ""]
    if result["bootstrap"]["reported"]:
        lines.append("The JSON summary gives intervals and paired differences from the fixed "
                     "policy by resampling whole scoring hours. Identical outcomes in every "
                     "sampled hour can yield a zero-width interval.")
    else:
        lines.append(f"The {duration_hours:g}-hour run provides too few hourly blocks for "
                     "an hour-based confidence interval. Rates and hourly differences describe "
                     "this measurement window only.")
    lines += ["", "The relay logs establish which of the two application relays received each "
              "request. Establishing transit-AS independence requires separate path evidence.", ""]
    path = folder/"report.md"
    tmp = path.with_suffix(".md.tmp")
    tmp.write_text("\n".join(lines))
    tmp.replace(path)


def add_observation(stats, collector, condition, policy, phases, hour, metrics):
    for state in ("all", condition):
        for phase in ("all", *phases):
            k = (collector, state, policy, phase)
            if hour not in stats[k]:
                stats[k][hour] = np.zeros(len(METRICS) + 1, dtype=float)
            stats[k][hour] += (1, *metrics)


def phase_names(episode, is_first, conditions):
    if episode == 0:
        return ("startup",)
    if conditions[episode] == conditions[episode-1]:
        return ("first_continued" if is_first else "later_continued",)
    return ("first_after_change" if is_first else "later_after_change",)


def time_span(values):
    if not values:
        return None
    return dict(first_utc=min(values), last_utc=max(values), elapsed_s=max(values)-min(values))


def grouped_evidence(row, sent, observed):
    keys = [p for p in sent if p in observed]
    weights = {r: 0 for r in RELAYS}
    for p in keys:
        weights[p[-1]] += WEIGHTS[p[-2]]
    return len(keys), max(weights.values())


def verify(folder, partial=False):
    from extended_design import POLICIES
    folder = Path(folder)
    meta = read_json(folder/"manifest.json", partial, {})
    if not meta and partial:
        return {"partial": True, "state": "awaiting manifest", "scored_rounds": 0}
    keys = {s: Ed25519PublicKey.from_public_bytes(bytes.fromhex(pk)) for s, pk in meta["public"].items()}
    require(set(keys) == set(WEIGHTS), "Missing or extra signer verification key")
    observed, relay_sends = Counter(), set()
    for relay in RELAYS:
        for packet in records(folder/(relay + ".jsonl"), partial):
            require(packet["route"] == relay, f"Wrong ingress log at {relay}")
            observed[identity(packet)] += 1

    cal_schedules = read_json(folder/"calibration.json", partial, {})
    schedules = read_json(folder/"schedule.json", partial, {})
    conditions = meta.get("scoring_conditions", [])
    if schedules and conditions:
        check_schedule_files(meta, schedules, cal_schedules)
    nonce_seen, episode_counts, stats = set(), Counter(), defaultdict(dict)
    calibration_n, scored_n, dispatch_utc = 0, 0, []
    score_hours = 0
    offsets = {c: [] for c in COLLECTORS}
    for collector in COLLECTORS:
        cal_rows, tested = [], 0
        trials = schedules.get(collector, [])
        calibration = cal_schedules.get(collector, [])
        cal_positions = {trial["round"]: k for k,trial in enumerate(calibration)}
        last_cal_slot = -1
        plan = meta.get("plans", {}).get(collector)
        positions = {trial["round"]: n for n, trial in enumerate(trials)}
        require(len(positions) == len(trials), "Scoring schedule contains duplicate round IDs")
        last_slot = -1
        history = None
        for row in records(folder/(collector + ".jsonl"), partial):
            first, reached, sent = signed_round(row, collector, keys, nonce_seen, relay_sends)
            if row["policy"] == "calibration":
                require(not tested and len(cal_rows) < len(calibration), "Extra or late calibration record")
                slot = cal_positions.get(row["round"], -1)
                require(slot > last_cal_slot and (partial or slot == len(cal_rows)), "Calibration schedule mismatch")
                last_cal_slot = slot
                expected = calibration[slot]
                require(row["condition"] == expected["condition"], "Calibration condition differs")
                dispatch_check(row, expected["first"], {}, True)
                cal_rows.append(row)
                calibration_n += 1
                continue
            if tested == 0:
                require(plan is not None and len(cal_rows) == len(calibration), "Scoring before plan freeze")
                refit_and_check(cal_rows, plan)
            require(tested < len(trials), f"Unscheduled extra score round for {collector}")
            slot = positions.get(row["round"], -1)
            require(slot > last_slot and (partial or slot == tested), f"Unscheduled, duplicate or reordered round at {collector}")
            last_slot = slot
            trial = trials[slot]
            require((trial["policy"], trial["round"]) == (row["policy"], row["round"]), "Schedule mismatch")
            episode, hour, condition, history = check_scored(trial, row, history, plan, conditions, meta)
            episode_start = episode * meta["scored_rounds_per_episode_per_collector"]
            depth = sum(t["policy"] == trial["policy"] for t in trials[episode_start:slot])
            episode_counts[collector, episode] += 1
            require(elapsed(row["utc"]), "Invalid actual dispatch UTC")
            offset = row["utc"] - trial["at_utc"]
            duration = meta["seconds_per_episode"]
            episode_start_utc = meta["score_start"] + episode * duration
            require(episode_start_utc - 1 <= row["utc"] < episode_start_utc + duration,
                    f"Scored round ran outside its assigned episode at {collector}/{row['round']}")
            offsets[collector].append(offset)
            dispatch_utc.append(row["utc"])
            score_hours = max(score_hours, hour + 1)
            relay_contacts, max_weight = grouped_evidence(row, sent, observed)
            elapsed_ok = reached is not None and reached <= DEADLINE
            values = (elapsed_ok, sum(WEIGHTS[s] for s, ms in first.items() if ms <= DEADLINE),
                      len(row["sends"])-len(WEIGHTS), relay_contacts, max_weight,
                      first.get("s5", math.inf) <= DEADLINE,
                      sum(WEIGHTS[s] for s in ("s1","s4","s5") if first.get(s, math.inf) <= DEADLINE))
            add_observation(stats, collector, condition, trial["policy"],
                            phase_names(episode, depth == 0, conditions), hour, values)
            tested += 1
            scored_n += 1
        if not partial:
            require(schedules and calibration and len(cal_rows) == len(calibration)
                    and tested == len(trials) and tested > 0, f"Incomplete dataset for {collector}")
    extras = set(observed) - relay_sends
    if not partial:
        require(not extras, f"{len(extras)} relay contacts cannot be matched to a scheduled dispatch")
    groups, contrasts = block_summaries(stats, score_hours, partial)
    hourly = []
    for (c, condition, policy, phase), by_hour in sorted(stats.items()):
        if phase != "all" or condition == "all":
            continue
        for hour, values in sorted(by_hour.items()):
            hourly.append(dict(collector=c, condition=condition, policy=policy, hour=hour+1,
                               rounds=int(values[0]), timely=int(values[1]), retries=int(values[3])))
    return dict(partial=partial, deadline_ms=DEADLINE, scored_rounds=scored_n, calibration_rounds=calibration_n,
                planned_score_hours=len(conditions) * meta.get("seconds_per_episode", 0) / 3600,
                hourly_outcomes=hourly,
                scored_time=time_span(dispatch_utc),
                dispatch_offset_s={c: dict(zip(("min", "median", "p99", "max"),
                                               np.quantile(v, (0, .5, .99, 1)).tolist()))
                                   for c, v in offsets.items() if v},
                regions=meta["regions"], policies=list(POLICIES),
                conditions=sorted(set(conditions)), relay_sends=len(relay_sends),
                relay_receipts_matched=len(set(observed) & relay_sends),
                relay_sends_without_receipt=len(relay_sends - set(observed)),
                relay_receipts_without_collector=len(extras),
                relay_duplicate_packets=sum(observed.values()) - len(observed),
                bootstrap=dict(unit="scoring hour", minimum_hours=MIN_BOOTSTRAP_HOURS,
                               reported=any("hour_bootstrap_95" in row for row in groups),
                               seed=BOOTSTRAP_SEED, replicates=BOOTSTRAP_DRAWS),
                groups=groups, contrasts_to_fixed=contrasts,
                episodes_observed_by_collector={c: sum(1 for k in episode_counts if k[0]==c) for c in COLLECTORS})


def check_scored(trial, row, previous_adaptive, plan, conditions, meta):
    episode = trial["episode"]
    require(0 <= episode < len(conditions) and
            all(row[k] == trial[k] for k in ("episode", "cycle", "condition")) and
            conditions[episode] == row["condition"], "Observed row and scheduled episode differ")
    first = dict(trial["first"])
    if trial["policy"] == "adaptive" and previous_adaptive is not None:
        first = dict(previous_adaptive["first"])
        for s in WEIGHTS:
            timely = any(r["signer"] == s and r["route"] == first[s] and r["ms"] <= DEADLINE
                         for r in previous_adaptive["replies"])
            if not timely:
                first[s] = PRIMARY[s] if first[s] == "r2" else "r2"
    require(row["first"] == first and row["retry"] == trial["retry"], "Collector deviated from frozen policy or adaptive feedback")
    dispatch_check(row, first, trial["retry"], False)
    if row["policy"] == "adaptive":
        previous_adaptive = row
    hour = int((trial["at_utc"] - meta["score_start"]) // 3600)
    return episode, hour, row["condition"], previous_adaptive


def refit_and_check(calibration, plan):
    from extended_design import design
    require(design(calibration) == plan, "Cannot reproduce frozen plan from its calibration rounds")


def cli():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--partial", action="store_true", help="report evidence from available logs")
    parser.add_argument("--output", type=Path, help="write computed JSON to this path")
    args = parser.parse_args()
    result = verify(args.archive, partial=args.partial)
    if not args.partial:
        write_report(args.archive, result)
    body = json.dumps(result, indent=2, allow_nan=False) + "\n"
    if args.output is None:
        print(body, end="")
    else:
        path = args.output.with_suffix(args.output.suffix + ".tmp")
        path.write_text(body)
        path.replace(args.output)


def check_schedule_files(meta, score_file, cal_file):
    from extended_design import calibration, conditions, episode
    settings = meta["scoring_conditions"]
    require(settings == conditions(519721, len(settings)), "Condition order differs from the seeded design")
    for c in COLLECTORS:
        n_cal = len(cal_file[c])
        expected_cal = calibration(18731, per_condition=n_cal//3)
        for i, t in enumerate(expected_cal):
            t["at_utc"] = meta["cal_start"] + 15*i
        require(expected_cal == cal_file[c], f"Calibration schedule differs at {c}")
        plan = meta["plans"][c]
        expected = []
        for i, condition in enumerate(settings):
            batch = episode(plan, 860+int(c[1]), i, condition, cycles=5)
            for j, t in enumerate(batch):
                t["at_utc"] = meta["score_start"] + i*300 + j*12
            expected.extend(batch)
        require(expected == score_file[c], f"Scored schedule differs at {c}")


if __name__ == "__main__":
    cli()
