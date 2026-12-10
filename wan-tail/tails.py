"""Replay paired WAN RTTs in a quorum with a decisive 40-unit signer."""

import argparse
import csv
import gzip
import hashlib
import io
import json
import math

import numpy as np
from atlas import BUCKET, DAY, DAYS, HERE, MEASUREMENTS, PROBES, START

DEADLINES = (65, 80, 100, 135, 200)
EPS = 0.05  # deadline misses tolerated within a day
DELTA = 0.05  # future days allowed to miss that SLA
MIN_SLOTS = 270  # a day must have both records in 75% of bins
TRAIN_DAYS = 28
ROUTES = ("c112", "c111")
POLICIES = ("single", "second-only", "median", "pooled", "day-bound", "immediate")


def paired_trace(directory=HERE, probes=PROBES, measurements=MEASUREMENTS):
    data = gzip.decompress((directory / "atlas.csv.gz").read_bytes())
    digest = json.loads((directory / "provenance.json").read_text())["csv_sha256"]
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError("Atlas extract differs from its manifest")
    observed = {}
    for row in csv.DictReader(io.StringIO(data.decode())):
        ts, prb, msm = (int(row[k]) for k in ("epoch_s", "probe", "measurement"))
        slot = (ts - START) // BUCKET
        key = (prb, slot, msm)
        candidate = (abs((ts - START) % BUCKET - BUCKET // 2), ts, row["first_packet_rtt_ms"])
        if key not in observed or candidate < observed[key]:
            observed[key] = candidate
    profiles = {}
    for probe in probes:
        rows = []
        for slot in range(DAYS * DAY // BUCKET):
            if not all((probe, slot, m) in observed for m in measurements):
                continue
            p, s = [observed[probe, slot, m] for m in measurements]
            rtts = [math.inf if burst[2] == "loss" else float(burst[2]) for burst in (p, s)]
            rows.append([slot, abs(p[1] - s[1]), *rtts])
        profiles[probe] = np.array(rows, dtype=float)
    return profiles


def route_floor():
    inventory = HERE.parent / "scion-switching/recorded/inventory.json"
    with inventory.open() as stream:
        paths = json.load(stream)
    return np.array([paths[route]["median_ms"] for route in ROUTES])


def daily(rows):
    day = (rows[:, 0] * BUCKET // DAY).astype(int)
    return {int(i): rows[day == i] for i in np.unique(day) if np.sum(day == i) >= MIN_SLOTS}


def tolerated_wait(rtt, deadline):
    # A primary success permits no retry (D); a double miss yields -infinity.
    return np.where(rtt[:, 0] <= deadline, deadline, np.floor(deadline - rtt[:, 1]))


def latest(waits):
    # At most floor(epsilon*n) cases may miss. Use integer arithmetic for epsilon=1/20.
    return np.sort(waits)[len(waits) // 20]


def fit(days, deadline, floors):
    samples = np.concatenate(list(days.values()))
    rtt = samples[:, 2:] + floors
    daily_limits = sorted(
        latest(tolerated_wait(rows[:, 2:] + floors, deadline)) for rows in days.values()
    )
    rank = (len(daily_limits) + 1) // 20
    policies = {
        "single": deadline,
        "second-only": deadline,
        "median": max(0, int(deadline - np.median(rtt[:, 1]))),
        "pooled": latest(tolerated_wait(rtt, deadline)),
        "immediate": 0,
        "day-bound": daily_limits[rank - 1] if rank >= 1 else -math.inf,
    }
    return {name: int(value) if value >= 0 else None for name, value in policies.items()}


def outcome(rtt, timer, deadline):
    is_backup = (timer < deadline) & (rtt[:, 0] > timer)
    primary_ok = rtt[:, 0] <= deadline
    timely = primary_ok | (is_backup & (timer + rtt[:, 1] <= deadline))
    return timely, is_backup, is_backup & primary_ok


def coupled_days(days):
    """Sensitivity analysis: preserve both marginals per day, synchronize their ranks."""
    result = {}
    for day, rows in days.items():
        paired = rows.copy()
        order = np.argsort(rows[:, 2], kind="stable")
        paired[order, 3] = np.sort(rows[:, 3])
        result[day] = paired
    return result


def score(days, deadline, timer, floors, name):
    if timer is None:
        return None
    by_date = np.zeros((TRAIN_DAYS, 4), dtype=int)
    bad_days = 0
    for i, rows in days.items():
        rtt = rows[:, 2:] + floors
        if name == "second-only":
            rtt = rtt[:, ::-1]
        obs = outcome(rtt, timer, deadline)
        summed = np.array([x.sum() for x in obs])
        by_date[i % TRAIN_DAYS] = [len(rows), *summed]
        bad_days += len(rows) - summed[0] > len(rows) // 20
    total, timely, second, unnecessary = by_date.sum(axis=0)
    # Circular seven-calendar-day bootstrap, with missing days given zero denominator.
    # Descriptive uncertainty assuming local stationarity of the observed segment.
    rng = np.random.default_rng(912771)
    starts = rng.integers(TRAIN_DAYS, size=(2000, 4, 1))
    indices = ((starts + np.arange(7)) % TRAIN_DAYS).reshape(2000, TRAIN_DAYS)
    bs = by_date[indices].sum(axis=1)
    bs = bs[bs[:, 0] > 0]
    return dict(
        n=int(total),
        timely=int(timely),
        backup=int(second),
        redundant=int(unnecessary),
        eligible_days=len(days),
        days_below_sla=int(bad_days),
        success_interval=np.quantile(bs[:, 1] / bs[:, 0], [0.025, 0.975]).tolist(),
        double_contact_interval=np.quantile(bs[:, 2] / bs[:, 0], [0.025, 0.975]).tolist(),
    )


def rank_average(x):
    _, inv, freq = np.unique(x, return_inverse=True, return_counts=True)
    return (np.cumsum(freq) - 0.5 * (freq - 1))[inv]


def summarize_trace(rows):
    all_rtt = rows[:, 2:]
    rtt = all_rtt[np.isfinite(all_rtt).all(axis=1)]
    cuts = np.quantile(rtt, [0.5, 0.95, 0.99, 0.999], axis=0)
    spikes = rtt > cuts[1]
    return dict(
        paired_bins=len(rows),
        available_fraction=len(rows) / (DAYS * DAY // BUCKET),
        losses_per_lane=np.isinf(all_rtt).sum(axis=0).tolist(),
        finite_paired=len(rtt),
        timestamp_skew_p95_s=float(np.quantile(rows[:, 1], 0.95)),
        quantiles_ms=cuts.tolist(),
        spearman=float(np.corrcoef(rank_average(rtt[:, 0]), rank_average(rtt[:, 1]))[0, 1]),
        joint_top5_percent=float(np.mean(spikes.all(axis=1))),
        independent_joint_top5_percent=float(np.prod(np.mean(spikes, axis=0))),
    )


def run():
    rows_by_probe = paired_trace()
    floors = route_floor()
    output = {"fixed_route_floor_ms": list(floors), "traces": {}, "cases": []}
    for probe, rows in rows_by_probe.items():
        output["traces"][probe] = summarize_trace(rows)
        observed = daily(rows)
        cal = {i: x for i, x in observed.items() if i < TRAIN_DAYS}
        test = {i: x for i, x in observed.items() if i >= TRAIN_DAYS}
        if not cal or not test:
            raise ValueError(f"Calibration/holdout unavailable for probe {probe}")
        stress = coupled_days(test)
        for deadline in DEADLINES:
            options = fit(cal, deadline, floors)
            for name in POLICIES:
                timer = options[name]
                output["cases"].append(
                    dict(
                        probe=probe,
                        deadline=deadline,
                        policy=name,
                        wait=timer,
                        calibration=score(cal, deadline, timer, floors, name),
                        heldout=score(test, deadline, timer, floors, name),
                        coupled_stress=score(stress, deadline, timer, floors, name),
                    )
                )
    return output


def native_case(report):
    # Choose a case using only calibration. Largest trained delivery gain from the
    # block rule versus median reserve, breaking ties in probe/deadline order.
    pairs = []
    for row in report["cases"]:
        if row["policy"] != "day-bound" or row["wait"] is None:
            continue
        group = {
            r["policy"]: r
            for r in report["cases"]
            if r["probe"] == row["probe"] and r["deadline"] == row["deadline"]
        }
        gain = row["calibration"]["timely"] - group["median"]["calibration"]["timely"]
        pairs.append((gain / row["calibration"]["n"], row["probe"], row["deadline"], group))
    if not pairs:
        raise ValueError("No SLA-certified timer on the calibration partition")
    return max(pairs, key=lambda x: (x[0], -x[1], -x[2]))


def check_timer_rule():
    # Ties at the deadline, explicit losses, and a single tolerated miss
    # exercise the rank convention and the separate "omit" action.
    deadline = 10
    for hard in (0, 1, 2, 20):
        paths = np.array([[11.0, 7.0]] * (20 - hard) + [[np.inf, np.inf]] * hard)
        admissible = [
            t
            for t in range(deadline + 1)
            if np.sum(~outcome(paths, t, deadline)[0]) <= len(paths) // 20
        ]
        bound = latest(tolerated_wait(paths, deadline))
        if (not admissible and bound >= 0) or (admissible and max(admissible) != bound):
            raise AssertionError("Order statistic and explicit chance constraint differ")
    paths = np.array([[10.0, np.inf], [15.0, 4.0], [np.inf, np.inf], [1.0, 0.0], [3.0, 15.0]])
    for t in range(deadline + 1):
        direct = outcome(paths, t, deadline)[0]
        if not np.array_equal(direct, t <= tolerated_wait(paths, deadline)):
            raise AssertionError("Per-scenario slack or deadline tie differs")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    report = run()
    body = json.dumps(report, indent=2, allow_nan=False) + "\n"
    file = HERE / "analysis.json"
    if args.check:
        check_timer_rule()
        if json.loads(body) != json.loads(file.read_text()):
            raise SystemExit("Stored scores differ")
    else:
        file.write_text(body)
    gain, probe, cut, group = native_case(report)
    print(f"Native profile from calibration: probe {probe}, D={cut}ms, delivery gain {gain:.2%}")
    print({name: (row["wait"], row["heldout"]) for name, row in group.items()})
