"""Forecast one committee's vote collection from deployed forwarding rules."""

import argparse
from contextlib import ExitStack
from datetime import datetime, timezone
import fcntl
import hashlib
import json
from pathlib import Path
import secrets
from statistics import median
import sys
import tempfile

import policy
import verify

HERE = Path(__file__).resolve().parent
TRANSPORT = HERE.parent / "scion-grants"
FROZEN_FILES = ("committee.json", "schedule.json", "inventory.json", "policy.json",
                "network-evidence.json", "predictions.json")
sys.path.insert(0, str(TRANSPORT))
import lab
import pilot


def now():
    return datetime.now(timezone.utc).isoformat()


def load(directory, name):
    return json.loads((directory / name).read_text())


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"),
                                     allow_nan=False).encode()).hexdigest()


def inventory_from(config, calibration):
    catalog = {r["id"]: r for r in config["routes"]}
    results = {}
    for row in calibration:
        for attempt in row["attempts"]:
            rid = attempt["route"]
            route = catalog[rid]
            path = {key: attempt[key] for key in ("peer", "route", "via", "interfaces", "fingerprint")}
            if route["peer"] != path["peer"] or route["via"] != path["via"]:
                raise ValueError(f"unexpected calibration path selection for {rid}")
            if rid not in results:
                results[rid] = dict(path, samples_ms=[])
            if any(results[rid][key] != value for key, value in path.items()):
                raise ValueError(f"calibration selected different interfaces for {rid}")
        for receipt in row["receipts"]:
            results[receipt["route"]]["samples_ms"].append(receipt["elapsed_ms"])
    if results.keys() != catalog.keys():
        raise ValueError("calibration did not exercise the installed path catalogue")
    for route in results.values():
        if not route["samples_ms"]:
            raise ValueError("no healthy receipt for " + route["route"])
        route["median_ms"] = median(route["samples_ms"])
    return results


def predict(config, inventory, snapshot):
    """Estimate timing from calibration; carry uncertainty in classifier interpretation."""
    traces = {name: policy.trace(snapshot, row["interfaces"]) for name, row in inventory.items()}
    voters = {config["collector"]: dict(status="timely", earliest_ms=0, latest_ms=0)}
    low = high = config["weights"][config["collector"]]

    def arrival_status(t):
        if t is None or t > config["observe_ms"]:
            return "missing"
        return "timely" if t <= config["deadline_ms"] else "late"

    for peer, ordered in config["installed"].items():
        possible, permitted = [], []
        for i, route in enumerate(ordered):
            t = i * config["retry_ms"] + inventory[route]["median_ms"]
            status = traces[route]["status"]
            if status in ("permitted", "unknown"):
                possible.append(t)
            if status == "permitted":
                permitted.append(t)
        earliest = min(possible, default=None)
        latest = min(permitted, default=None)
        best, worst = arrival_status(earliest), arrival_status(latest)
        voters[peer] = dict(status=best if best == worst else "unknown",
                            earliest_ms=earliest, latest_ms=latest)
        if worst == "timely":
            low += config["weights"][peer]
        if best == "timely":
            high += config["weights"][peer]
    target = config["threshold"]
    outcome = "reached" if low >= target else "missed" if high < target else "indeterminate"
    return dict(routes=traces, voters=voters, timely_weight={"min": low, "max": high}, quorum=outcome)


def drop_counters(hosts, snapshot):
    by_ia = {host["ia"]: host["container"] for host in hosts.values()}
    counters = {}
    for interface, row in snapshot["interfaces"].items():
        if any(r["action"] == "drop" for r in row["filters"]):
            raw = pilot.docker("exec", by_ia[interface.split("#")[0]], "tc", "-s", "-j",
                               "filter", "show", "dev", row["device"], "egress")
            counters[interface] = sum(a["stats"]["drops"] for entry in json.loads(raw)
                                      for a in entry.get("options", {}).get("actions", [])
                                      if a.get("control_action", {}).get("type") == "drop")
    return counters


def append_rows(stream, rows, **tags):
    finished = now()
    tagged = [dict(row, batch_finished_utc=finished, **tags) for row in rows]
    for row in tagged:
        print(json.dumps(row, allow_nan=False), file=stream)
    stream.flush()
    return tagged


def capture(args):
    state, out = args.state, args.out
    hosts = lab.read_manifest(state)["hosts"]
    config = load(HERE, "committee.json")
    out.mkdir(parents=True, exist_ok=False)
    pilot.save(out / "committee.json", config)
    manifest = lab.read_manifest(state)
    if manifest["phase"] != "up" or manifest.get("event"):
        raise ValueError("start from the deployed healthy lab")
    raw = {"healthy": {}, "restricted": {}}
    healthy = policy.snapshot(hosts, raw["healthy"])
    try:
        # Read what the kernel actually installs in a traffic-free rehearsal.
        # No voter or collector is running yet and no receipts enter this step.
        lab.event(state, True)
        restricted = policy.snapshot(hosts, raw["restricted"])
    finally:
        lab.event(state, False)
    if healthy == restricted or policy.snapshot(hosts) != healthy:
        raise ValueError("cannot verify policy installation and restoration")
    snapshots = {"healthy": healthy, "restricted": restricted}
    pilot.save(out / "network-evidence.json", raw)
    pilot.save(out / "policy.json", snapshots)
    schedule = [{"block": block, "event": event, "rounds": args.rounds}
                for block in range(args.blocks) for event in ("healthy", "restricted", "restored")]
    pilot.save(out / "schedule.json", schedule)
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as workers:
        temp = Path(tmp)
        binary = "/tmp/assessment-vote-" + secrets.token_hex(8)
        services = {}
        for peer in config["weights"]:
            host = hosts[peer]
            pilot.docker("cp", args.binary, host["container"] + ":" + binary)
            if peer == config["collector"]:
                continue
            marker = binary + ".ready"
            cmd = ["serve", "-daemon", host["ip"] + ":30255", "-listen",
                   f"{host['ip']}:{pilot.PORT}", "-id", peer, "-ready-file", marker]
            proc, _, err = workers.enter_context(pilot.endpoint(host["container"], binary, cmd, temp, peer))
            pilot.wait_ready(host["container"], marker, proc, err)
            services[peer] = proc
        trial = pilot.Trial(config, hosts, state, temp, binary)
        calibration = []
        with (out / "calibration.jsonl").open("x") as stream:
            for i in range(max(map(len, config["installed"].values()))):
                single = {peer: [routes[min(i, len(routes) - 1)]] for peer, routes in config["installed"].items()}
                rows, _ = trial.collect(single, args.calibration_rounds, False)
                calibration.extend(append_rows(stream, rows, batch=i))
        inventory = inventory_from(config, calibration)
        pilot.save(out / "inventory.json", inventory)
        predictions = {event: predict(config, inventory, restricted if event == "restricted" else healthy)
                       for event in ("healthy", "restricted", "restored")}
        pilot.save(out / "predictions.json", predictions)
        inputs = {name: digest(load(out, name)) for name in FROZEN_FILES}
        frozen = dict(utc=now(), hashes=inputs, calibration_sha256=digest(calibration),
                      vote_binary_sha256=hashlib.sha256(args.binary.read_bytes()).hexdigest(),
                      calibration_rounds_per_batch=args.calibration_rounds,
                      node_image=manifest["node_image"], containerlab_image=manifest["clab_image"],
                      endpoint_ias={k: v["ia"] for k, v in hosts.items() if k in config["weights"]})
        pilot.save(out / "freeze.json", frozen)
        print("Frozen predictions:", {e: p["timely_weight"] for e, p in predictions.items()}, flush=True)
        evidence = []
        with (out / "rounds.jsonl").open("x") as stream:
            for case in schedule:
                block, event = case["block"], case["event"]
                print(f"Block {block+1}, {event}", flush=True)
                changed = event == "restricted"
                expected = restricted if changed else healthy
                try:
                    if changed:
                        lab.event(state, True)
                    before = policy.snapshot(hosts)
                    if before != expected:
                        raise ValueError(f"active policy differs from frozen {event} configuration")
                    running_before = sorted(peer for peer, proc in services.items() if proc.poll() is None)
                    start_drops = drop_counters(hosts, before)
                    start = now()
                    # Run the very same collector configuration in every condition.
                    # False disables the original pilot's embedded policy injection.
                    rows, _ = trial.collect(config["installed"], args.rounds, False)
                    append_rows(stream, rows, block=block, event=event)
                    stop = now()
                    after = policy.snapshot(hosts)
                    if after != before:
                        raise ValueError("policy changed during measurement")
                    stop_drops = drop_counters(hosts, after)
                    running_after = sorted(peer for peer, proc in services.items() if proc.poll() is None)
                    evidence.append(dict(block=block, event=event, start_utc=start, end_utc=stop,
                                         services_before=running_before, services_after=running_after,
                                         freeze_digest=digest(frozen), before=digest(before), after=digest(after),
                                         drop_deltas={k: stop_drops[k] - n for k, n in start_drops.items()}))
                    pilot.save(out / "enforcement.json", evidence)
                finally:
                    if changed:
                        lab.event(state, False)
    return check(out)


def check(directory):
    config = load(directory, "committee.json")
    snapshots = load(directory, "policy.json")
    frozen = load(directory, "freeze.json")
    raw = load(directory, "network-evidence.json")
    if {name: policy.from_evidence(value) for name, value in raw.items()} != snapshots:
        raise ValueError("policy inventory differs from the archived kernel and topology records")
    if set(frozen["hashes"]) != set(FROZEN_FILES):
        raise ValueError("unexpected or missing file in the freeze record")
    for name in FROZEN_FILES:
        if digest(load(directory, name)) != frozen["hashes"][name]:
            raise ValueError("frozen input changed: " + name)
    calibration = [json.loads(line) for line in (directory / "calibration.jsonl").read_text().splitlines()]
    if digest(calibration) != frozen["calibration_sha256"]:
        raise ValueError("calibration differs from the frozen input")
    inventory = inventory_from(config, calibration)
    if inventory != load(directory, "inventory.json"):
        raise ValueError("inventory differs from measured calibration paths")
    for row in inventory.values():
        hops = [entry.split("#")[0] for entry in row["interfaces"]]
        expected = [frozen["endpoint_ias"][config["collector"]], row["via"], row["via"],
                    frozen["endpoint_ias"][row["peer"]]]
        if hops != expected:
            raise ValueError(f"path does not connect the registered endpoints for {row['route']}")
    frozen_predictions = load(directory, "predictions.json")
    schedule = load(directory, "schedule.json")
    checks = load(directory, "enforcement.json")
    if len(checks) != len(schedule):
        raise ValueError("incomplete kernel observations")
    for item, evidence in zip(schedule, checks):
        event = item["event"]
        snap = snapshots["restricted" if event == "restricted" else "healthy"]
        if frozen_predictions[event] != predict(config, inventory, snap):
            raise ValueError(f"cannot reproduce {event} prediction from the path and filter evidence")
        active = sorted(config["installed"])
        if evidence["services_before"] != active or evidence["services_after"] != active:
            raise ValueError("voter service exited during a held-out batch")
        if (item["block"] != evidence["block"] or event != evidence["event"] or
                not frozen["utc"] < evidence["start_utc"] <= evidence["end_utc"] or
                evidence["freeze_digest"] != digest(frozen) or
                evidence["before"] != digest(snap) or evidence["after"] != digest(snap)):
            raise ValueError("held-out batch does not match its frozen policy and schedule")
        deltas = evidence["drop_deltas"]
        if any(n < 0 for n in deltas.values()) or (event == "restricted" and not any(deltas.values())):
            raise ValueError("missing evidence of enforcement during the restriction")
    return verify.read_archive(directory)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    run = sub.add_parser("run")
    run.add_argument("--state", required=True, type=Path)
    run.add_argument("--binary", required=True, type=Path)
    run.add_argument("--out", required=True, type=Path)
    run.add_argument("--blocks", type=int, default=3)
    run.add_argument("--rounds", type=int, default=5)
    run.add_argument("--calibration-rounds", type=int, default=6)
    replay = sub.add_parser("check")
    replay.add_argument("directory", type=Path)
    args = parser.parse_args()
    if args.action == "check":
        print(verify.report(check(args.directory)), end="")
        return
    if min(args.blocks, args.rounds, args.calibration_rounds) < 1:
        parser.error("block and round counts must be positive")
    with (args.state / "pilot.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        result = capture(args)
    (args.out / "report.md").write_text(verify.report(result))


if __name__ == "__main__":
    main()
