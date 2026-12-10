"""Choose an advance repair and measure it while the forwarding restriction stays active."""

import argparse
from collections import Counter
from contextlib import ExitStack
import fcntl
import hashlib
import json
from pathlib import Path
import random
import secrets
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ASSESSMENT = HERE.parent / "scion-assessment"
sys.path.insert(0, str(ASSESSMENT))
import assess
from assess import lab, pilot, policy
import planner
import repair_audit


FROZEN = ("committee.json", "study.json", "network-evidence.json", "inventory.json",
          "plans.json", "cases.json", "schedule.json")


def read_rows(path):
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def calibration_routes(config, study):
    paths = {p: list(routes) for p, routes in config["installed"].items()}
    for offer in study["offers"]:
        paths[offer["peer"]].append(offer["id"])
    return [{p: [routes[i % len(routes)]] for p, routes in paths.items()}
            for i in range(max(map(len, paths.values())))]


def plans_and_cases(config, study, inventory, snapshots):
    scopes = study["scenarios"]
    network = {name: scopes[name] for name in ("healthy", "restricted")}
    costs = {r["id"]: r["cost"] for r in study["offers"]}
    retry = study["retry_options_ms"]
    unit = dict.fromkeys(config["weights"], 1)
    tight = dict(config, deadline_ms=study["tight_deadline_ms"])

    def solve(conf, scenarios, **kwargs):
        return planner.solve(conf, inventory, snapshots, costs, scenarios, retry, **kwargs)

    plans = {
        "timed": solve(config, network),
        "connectivity": solve(tight, network, objective="connectivity"),
        "tight": solve(tight, network),
        "all_stake": solve(config, scopes),
        "all_count": solve(config, scopes, weights=unit, threshold=study["count_threshold"]),
    }
    baseline = dict(installed=config["installed"], retry_ms=config["retry_ms"], purchase=[])
    cases = {}

    def add(method, selected, conf, events):
        if selected is None:
            return  # an infeasible plan has no implementation to run
        for event in events:
            outcome = planner.evaluate(conf, inventory, snapshots, {event: scopes[event]},
                                       selected["installed"], selected["retry_ms"])[event]
            cases[f"{event}/{method}"] = dict(method=method, scenario=event,
                installed=selected["installed"], retry_ms=selected["retry_ms"], purchase=selected["purchase"],
                deadline_ms=conf["deadline_ms"], voters=outcome["voters"], **scopes[event])

    add("installed", baseline, config, scopes)
    add("timed", plans["timed"]["selected"], config, network)
    add("connectivity-80", plans["connectivity"]["selected"], tight, network)
    add("timed-80", plans["tight"]["selected"], tight, network)
    add("count-repair", plans["all_count"]["selected"], config, scopes)
    return plans, cases


def make_schedule(study, cases, blocks, rounds, seed):
    rng = random.Random(seed)
    schedule = []
    for block in range(blocks):
        for scenario in study["scenarios"]:
            labels = [key for key, case in cases.items() if case["scenario"] == scenario]
            rng.shuffle(labels)
            for label in labels:
                schedule.append(dict(block=block, case=label, rounds=rounds))
    return schedule


class Voters:
    """Stop only the signing process for the offline voter. Keep its AS running."""
    def __init__(self, config, hosts, binary, temp):
        self.peers = list(config["installed"])
        self.hosts, self.binary, self.temp = hosts, binary, temp
        self.servers = {}
        self.generation = 0

    def set_offline(self, offline):
        for p in self.peers:
            if p in offline and p in self.servers:
                self.servers.pop(p).close()
            if p not in offline and p not in self.servers:
                host = self.hosts[p]
                self.generation += 1
                name = f"{p}-{self.generation}"
                marker = self.binary + "." + name + ".ready"
                args = ["serve", "-daemon", host["ip"] + ":30255", "-listen",
                        f"{host['ip']}:{pilot.PORT}", "-id", p, "-ready-file", marker]
                stack = ExitStack()
                self.servers[p] = stack
                proc, _, err = stack.enter_context(pilot.endpoint(host["container"], self.binary,
                                                                  args, self.temp, name))
                pilot.wait_ready(host["container"], marker, proc, err)

    def listening(self):
        # Observe the actual vote-service port while leaving the SCION routers and daemons intact.
        result = []
        for p in self.peers:
            table = pilot.docker("exec", self.hosts[p]["container"], "cat", "/proc/net/udp", "/proc/net/udp6")
            if any(line.split()[1].endswith(f":{pilot.PORT:04X}")
                   for line in table.splitlines() if line.strip() and "local_address" not in line):
                result.append(p)
        return sorted(result)

    def close(self):
        for stack in self.servers.values():
            stack.close()


def capture(args):
    state, out = args.state, args.out
    manifest = lab.read_manifest(state)
    if manifest["phase"] != "up" or manifest.get("event"):
        raise ValueError("start from the deployed healthy lab")
    hosts = manifest["hosts"]
    config = assess.load(ASSESSMENT, "committee.json")
    study = assess.load(HERE, "study.json")
    config["routes"] += [{k: offer[k] for k in ("id", "peer", "via")} for offer in study["offers"]]
    out.mkdir(parents=True, exist_ok=False)
    pilot.save(out / "committee.json", config)
    pilot.save(out / "study.json", study)
    raw = {"healthy": {}, "restricted": {}}
    healthy = policy.snapshot(hosts, raw["healthy"])
    try:
        lab.event(state, True)
        restricted = policy.snapshot(hosts, raw["restricted"])
    finally:
        lab.event(state, False)
    if healthy == restricted or policy.snapshot(hosts) != healthy:
        raise ValueError("policy rehearsal or restoration failed")
    snapshots = {"healthy": healthy, "restricted": restricted}
    pilot.save(out / "network-evidence.json", raw)
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as running:
        binary = "/tmp/repair-vote-" + secrets.token_hex(8)
        for peer in config["weights"]:
            pilot.docker("cp", args.binary, hosts[peer]["container"] + ":" + binary)
        voters = Voters(config, hosts, binary, Path(tmp))
        running.callback(voters.close)
        voters.set_offline([])
        trial = pilot.Trial(config, hosts, state, Path(tmp), binary)
        calibration = []
        with (out / "calibration.jsonl").open("x") as stream:
            for i, single in enumerate(calibration_routes(config, study)):
                rows, _ = trial.collect(single, args.calibration_rounds, False)
                calibration += assess.append_rows(stream, rows, batch=i)
        inventory = assess.inventory_from(config, calibration)
        plans, cases = plans_and_cases(config, study, inventory, snapshots)
        schedule = make_schedule(study, cases, args.blocks, args.rounds, args.seed)
        for name, value in (("inventory", inventory), ("plans", plans), ("cases", cases), ("schedule", schedule)):
            pilot.save(out / (name + ".json"), value)
        frozen = dict(utc=assess.now(), sha256={n: assess.digest(assess.load(out, n)) for n in FROZEN},
                      votes_sha256=hashlib.sha256(args.binary.read_bytes()).hexdigest(),
                      calibration_digest=assess.digest(calibration), blocks=args.blocks, seed=args.seed,
                      rounds=args.rounds, calibration_rounds=args.calibration_rounds,
                      node_image=manifest["node_image"], containerlab_image=manifest["clab_image"],
                      endpoint_ias={p: hosts[p]["ia"] for p in config["weights"]})
        pilot.save(out / "freeze.json", frozen)
        print("Frozen plan costs:", {k: v["minimum_cost"] for k, v in plans.items()}, flush=True)
        evidence = []
        with (out / "rounds.jsonl").open("x") as stream:
            for block in range(args.blocks):
                for event, scenario in study["scenarios"].items():
                    print(f"Block {block+1}/{args.blocks}: {event}", flush=True)
                    voters.set_offline(scenario["offline"])
                    changed = scenario["policy"] == "restricted"
                    expected = snapshots[scenario["policy"]]
                    try:
                        if changed:
                            lab.event(state, True)
                        before = policy.snapshot(hosts)
                        if before != expected:
                            raise ValueError("active policy differs from pretrial snapshot")
                        online = sorted(set(config["installed"]) - set(scenario["offline"]))
                        services_before = voters.listening()
                        if services_before != online:
                            raise ValueError(f"{event}: listening voters {services_before}, expected {online}")
                        drops = assess.drop_counters(hosts, before)
                        start = assess.now()
                        for batch in schedule:
                            key = batch["case"]
                            case = cases[key]
                            if batch["block"] != block or case["scenario"] != event:
                                continue
                            trial.config = dict(config, deadline_ms=case["deadline_ms"], retry_ms=case["retry_ms"])
                            rows, _ = trial.collect(case["installed"], batch["rounds"], False)
                            assess.append_rows(stream, rows, case=key, block=block)
                        finish = assess.now()
                        after = policy.snapshot(hosts)
                        if after != before:
                            raise ValueError("policy changed between repair measurements")
                        last = assess.drop_counters(hosts, after)
                        services_after = voters.listening()
                        if services_after != online:
                            raise ValueError(f"{event}: listening voters changed during measurement")
                        evidence.append(dict(block=block, event=event, start=start, finish=finish,
                                             freeze=assess.digest(frozen), policy=assess.digest(after),
                                             services_before=services_before, services_after=services_after,
                                             drop_delta={k: n-drops[k] for k, n in last.items()}))
                        pilot.save(out / "enforcement.json", evidence)
                    finally:
                        if changed:
                            lab.event(state, False)
    return check(out)


def check(out):
    frozen = assess.load(out, "freeze.json")
    if frozen["sha256"] != {n: assess.digest(assess.load(out, n)) for n in FROZEN}:
        raise ValueError("frozen inputs or recommendations differ")
    config = assess.load(out, "committee.json")
    study = assess.load(out, "study.json")
    calibration = read_rows(out / "calibration.jsonl")
    waves = calibration_routes(config, study)
    if (Counter((r["batch"], r["round"]) for r in calibration) !=
            Counter((i, n) for i in range(len(waves)) for n in range(1, frozen["calibration_rounds"]+1))):
        raise ValueError("incomplete calibration schedule")
    for row in calibration:
        attempts = [(a["peer"], a["route"]) for a in row["attempts"]]
        if sorted(attempts) != sorted((p, paths[0]) for p, paths in waves[row["batch"]].items()):
            raise ValueError("calibration path selection differs from scheduled paths")
    inventory = assess.inventory_from(config, calibration)
    if inventory != assess.load(out, "inventory.json") or assess.digest(calibration) != frozen["calibration_digest"]:
        raise ValueError("calibrated path inventory differs from frozen input")
    for path in inventory.values():
        ias = [entry.split("#")[0] for entry in path["interfaces"]]
        if ias != [frozen["endpoint_ias"][config["collector"]], path["via"], path["via"],
                   frozen["endpoint_ias"][path["peer"]]]:
            raise ValueError("path does not connect registered endpoints")
    raw = assess.load(out, "network-evidence.json")
    snapshots = {k: policy.from_evidence(v) for k, v in raw.items()}
    plans, cases = plans_and_cases(config, study, inventory, snapshots)
    if plans != assess.load(out, "plans.json") or cases != assess.load(out, "cases.json"):
        raise ValueError("recommendations cannot be reproduced from the kernel rules and calibration")
    schedule = make_schedule(study, cases, frozen["blocks"], frozen["rounds"], frozen["seed"])
    if schedule != assess.load(out, "schedule.json"):
        raise ValueError("evaluation schedule changed")
    groups = [(block, event) for block in range(frozen["blocks"]) for event in study["scenarios"]]
    evidence = assess.load(out, "enforcement.json")
    if [(r["block"], r["event"]) for r in evidence] != groups:
        raise ValueError("incomplete live observations")
    rows = read_rows(out / "rounds.jsonl")
    for record in evidence:
        scenario = study["scenarios"][record["event"]]
        online = sorted(set(config["installed"])-set(scenario["offline"]))
        if record["services_before"] != online or record["services_after"] != online:
            raise ValueError("observed vote-service sockets differ from the declared failure")
        if (record["freeze"] != assess.digest(frozen) or record["policy"] != assess.digest(snapshots[scenario["policy"]])
                or not frozen["utc"] < record["start"] <= record["finish"]):
            raise ValueError("service or policy observation not bound to the frozen trial")
        if scenario["policy"] == "restricted" and sum(record["drop_delta"].values()) <= 0:
            raise ValueError("no observed packet drops during the held-out restriction")
        for row in rows:
            if row["block"] == record["block"] and cases[row["case"]]["scenario"] == record["event"]:
                if not record["start"] <= row["batch_finished_utc"] <= record["finish"]:
                    raise ValueError("rounds fall outside policy observation interval")
    result = repair_audit.compare(config, inventory, cases, schedule, rows, calibration, study["count_threshold"])
    result["plans"] = plans
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    run = sub.add_parser("run")
    for name in ("state", "binary", "out"):
        run.add_argument("--" + name, type=Path, required=True)
    run.add_argument("--blocks", type=int, default=3)
    run.add_argument("--rounds", type=int, default=5)
    run.add_argument("--calibration-rounds", type=int, default=8)
    run.add_argument("--seed", type=int, default=271828)
    sub.add_parser("check").add_argument("directory", type=Path)
    args = parser.parse_args()
    if args.action == "check":
        print(repair_audit.report(check(args.directory)), end="")
    else:
        if min(args.blocks, args.rounds, args.calibration_rounds) < 1:
            parser.error("round and block counts must be positive")
        with (args.state / "pilot.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            result = capture(args)
        (args.out / "report.md").write_text(repair_audit.report(result))


if __name__ == "__main__":
    main()
