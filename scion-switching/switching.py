"""Measure budgeted retry, early duplication and advance knowledge on native SCION."""

import argparse
from collections import Counter, defaultdict
from contextlib import ExitStack
import fcntl
import hashlib
import json
from pathlib import Path
import secrets
from statistics import median
import sys
import tempfile

from model import calibration_orders, choose, schedule

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "scion-repair"))
from repair import Voters, assess, lab, pilot, policy, read_rows
from verify import check_attempts, check_inventory, check_sender, public_keys
from audit import require, verify_round


def parse_delay(raw):
    root = [q for q in json.loads(raw) if q.get("root")]
    if len(root) != 1 or root[0]["kind"] != "netem":
        raise ValueError("Expected one netem root on the fixture data interface")
    fields = root[0]["options"]["delay"]
    if fields.get("jitter", 0) or fields.get("correlation", 0):
        raise ValueError("Expected fixed per-route delay on this fixture")
    return round(1000 * fields["delay"], 6)


def interfaces(study, inventory, kernel):
    result = {}
    for order in calibration_orders(study):
        route, = order["C"]
        path = inventory[route]["interfaces"]
        item = kernel["interfaces"][path[-1]]
        require(item["neighbor"] == path[-2] and not item["filters"], "Unexpected vote return interface")
        result[route] = item["device"]
    require(len(set(result.values())) == len(result), "Delays must be on distinct native return interfaces")
    return result


def read_delays(host, devices):
    return {route: pilot.docker("exec", host, "tc", "-j", "qdisc", "show", "dev", device)
            for route, device in devices.items()}


def apply_delays(host, devices, target):
    for route, device in devices.items():
        pilot.docker("exec", host, "tc", "qdisc", "change", "dev", device,
                     "root", "netem", "delay", f"{target[route]:g}ms")


def expected(study, base, event):
    return {r: ms + (study["extra_return_delay_ms"] if r in study["events"][event] else 0)
            for r, ms in base.items()}


def decoded(listings):
    return {key: parse_delay(raw) for key, raw in listings.items()}


def capture(args):
    manifest = lab.read_manifest(args.state)
    require(manifest["phase"] == "up" and not manifest.get("event"), "Expected a healthy test deployment")
    hosts = manifest["hosts"]
    out = args.out
    out.mkdir(parents=True, exist_ok=False)
    study = assess.load(HERE, "study.json")
    if args.figure6:
        study["measured_methods"] = ["c112-then-c111-10", "buy-single"]
        study["events"] = {e: routes for e, routes in study["events"].items() if len(routes) <= 1}
    pilot.save(out / "study.json", study)
    topology = {}
    kernel = policy.snapshot(hosts, topology)
    require(all(not item["filters"] for item in kernel["interfaces"].values()), "Start with healthy forwarding")
    pilot.save(out / "network.json", topology)
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        binary = "/tmp/vote-switch-" + secrets.token_hex(8)
        for p in study["weights"]:
            pilot.docker("cp", args.binary, hosts[p]["container"] + ":" + binary)
        voters = Voters(study, hosts, binary, Path(tmp))
        stack.callback(voters.close)
        voters.set_offline([])
        require(voters.listening() == sorted(study["installed"]), "Missing vote endpoint")
        trial = pilot.Trial(study, hosts, args.state, Path(tmp), binary)
        calibration = []
        with (out / "calibration.jsonl").open("x") as stream:
            for i, order in enumerate(calibration_orders(study)):
                rows, _ = trial.collect(order, study["calibration_rounds"], False)
                calibration.extend(assess.append_rows(stream, rows, batch=i))
        inventory = assess.inventory_from(study, calibration)
        devices = interfaces(study, inventory, kernel)
        host = hosts["C"]["container"]
        baseline = read_delays(host, devices)
        base = decoded(baseline)
        plan = choose(study, inventory)
        groups = schedule(study, plan["cases"])
        for key, obj in (("plans", plan), ("schedule", groups), ("inventory", inventory)):
            pilot.save(out / (key+".json"), obj)
        freeze = dict(utc=assess.now(), binary=hashlib.sha256(args.binary.read_bytes()).hexdigest(),
                      node_image=manifest["node_image"], testgen=manifest["testgen_sha256"],
                      baseline=baseline, devices=devices, calibration=assess.digest(calibration),
                      inputs={k: assess.digest(assess.load(out, k+".json"))
                              for k in ("study", "network", "plans", "schedule", "inventory")})
        pilot.save(out / "freeze.json", freeze)
        evidence = []
        with (out / "rounds.jsonl").open("x") as stream:
            try:
                for group in groups:
                    block, event = group["block"], group["event"]
                    target = expected(study, base, event)
                    apply_delays(host, devices, target)
                    before = read_delays(host, devices)
                    require(decoded(before) == target, "Incorrect applied delay")
                    start = assess.now()
                    print(f"Block {block+1}, {event}", flush=True)
                    for name in group["methods"]:
                        cell = plan["cases"][name][event]
                        trial.config = dict(study, retry_ms=cell["retry_ms"])
                        rows, _ = trial.collect(cell["installed"], study["rounds"], False)
                        assess.append_rows(stream, rows, block=block, event=event, method=name)
                    finish = assess.now()
                    after = read_delays(host, devices)
                    require(decoded(after) == target, "Delay changed during measurement")
                    evidence.append(dict(block=block, event=event, start=start, finish=finish,
                                         before=before, after=after, freeze=assess.digest(freeze)))
                    pilot.save(out / "enforcement.json", evidence)
            finally:
                apply_delays(host, devices, base)
                restored = read_delays(host, devices)
                require(decoded(restored) == base, "Could not restore fixture latency")
                pilot.save(out / "restored.json", restored)


def check(out):
    study, kernel_raw, frozen = (assess.load(out, k+".json") for k in ("study", "network", "freeze"))
    require(frozen["inputs"] == {k: assess.digest(assess.load(out, k+".json"))
                                for k in ("study", "network", "plans", "schedule", "inventory")}, "Frozen files differ")
    calibration = read_rows(out / "calibration.jsonl")
    require(assess.digest(calibration) == frozen["calibration"], "Calibration changed")
    inventory = assess.inventory_from(study, calibration)
    require(inventory == assess.load(out, "inventory.json"), "Calibration path or samples changed")
    require(interfaces(study, inventory, policy.from_evidence(kernel_raw)) == frozen["devices"],
            "Topology and configured test links disagree")
    keys, challenges = public_keys(study), set()
    route_peers = {k: r["peer"] for k, r in inventory.items()}
    counters = Counter()
    for row in calibration:
        i = row["batch"]
        order = calibration_orders(study)[i]
        require({(p, routes[0]) for p, routes in order.items()} ==
                {(a["peer"], a["route"]) for a in row["attempts"]}, "Calibration route mismatch")
        check_attempts(inventory, row)
        verify_round(study, row, keys, route_peers, challenges, order)
        counters[i, row["round"]] += 1
    require(counters == Counter((i,n) for i in range(len(calibration_orders(study)))
                                for n in range(1, study["calibration_rounds"]+1)), "Incomplete calibration")
    plan = choose(study, inventory)
    groups = schedule(study, plan["cases"])
    require(plan == assess.load(out, "plans.json") and groups == assess.load(out, "schedule.json"),
            "Frozen planning or schedule cannot be reproduced")
    records = assess.load(out, "enforcement.json")
    base = decoded(frozen["baseline"])
    for route, device in frozen["devices"].items():
        ia = inventory[route]["interfaces"][-1].split("#")[0]
        original = kernel_raw["hosts"][ia]["egress"][device]["qdisc_json"]
        require(parse_delay(original) == base[route], "Initial link reading and baseline disagree")
    require(decoded(assess.load(out, "restored.json")) == base, "Restoration evidence mismatch")
    require(len(groups) == len(records), "Incomplete event enforcement log")
    rows = read_rows(out / "rounds.jsonl")
    result = defaultdict(list)
    index = n_signatures = 0
    for group, evidence in zip(groups, records):
        block, event = group["block"], group["event"]
        target = expected(study, base, event)
        require(evidence["block"] == block and evidence["event"] == event
                and evidence["freeze"] == assess.digest(frozen)
                and decoded(evidence["before"]) == decoded(evidence["after"]) == target
                and frozen["utc"] < evidence["start"] <= evidence["finish"], "Incorrect live delay schedule")
        for method in group["methods"]:
            cell = plan["cases"][method][event]
            conf = dict(study, installed=cell["installed"], retry_ms=cell["retry_ms"])
            check_inventory(conf, inventory)
            for n in range(1, study["rounds"]+1):
                row = rows[index]
                index += 1
                require((row["block"],row["event"],row["method"],row["round"]) == (block,event,method,n)
                        and evidence["start"] <= row["batch_finished_utc"] <= evidence["finish"],
                        "Round does not match frozen event, order or interval")
                n_signatures += verify_round(conf, row, keys, route_peers, challenges, conf["installed"])
                check_attempts(inventory, row)
                check_sender(conf, row)
                for attempt in row["attempts"]:
                    request = {key: row[key] for key in ("phase", "nonce", "round")}
                    request.update(peer=attempt["peer"], route=attempt["route"])
                    require(attempt["bytes"] == len(json.dumps(request, separators=(",", ":")).encode()),
                            "Request payload length disagrees with the fixture wire format")
                result[method,event].append(row)
    require(index == len(rows), "Unexpected evaluation records")
    return study, plan, result, n_signatures


def report(out):
    study, plan, result, signatures = check(out)
    events = list(study["events"])
    lines = ["# When does advance knowledge or a faster retry avoid a purchase?", "",
             f"The collector needs {study['threshold']} of 100 units by {study['deadline_ms']} ms. "
             "Each column counts timely stake quorums on native signed SCION round trips. "
             "Rows with an ordered pair send the second request only if the first vote is still missing. "
             "The informed method receives the event label before sending. All other methods run the same configuration in every event.", "",
             "| Method | " + " | ".join(events) + " | Healthy median quorum (ms) | Healthy requests/round |",
             "|---|" + "---:|"*(len(events)+2)]
    missed_predictions = 0
    misses = []
    for method in plan["cases"]:
        counts = []
        for event in events:
            rows = result[method,event]
            ok = sum(r["timely_weight"] >= study["threshold"] for r in rows)
            predicted = plan["cases"][method][event]["predicted"]["weight"] >= study["threshold"]
            missed_predictions += len(rows)-ok if predicted else ok
            if ok != (len(rows) if predicted else 0):
                misses.append(f"{method}/{event} ({ok}/{len(rows)}, forecast {'pass' if predicted else 'miss'})")
            counts.append(f"{ok}/{len(rows)}")
        healthy = result[method,"healthy"]
        crossings = [r["quorum_ms"] for r in healthy if r["quorum_ms"] is not None]
        typical = f"{median(crossings):.2f}" if crossings else "—"
        lines.append(f"| {method} | " + " | ".join(counts) +
                     f" | {typical} | {sum(len(r['attempts']) for r in healthy)/len(healthy):.2f} |")
    lines.extend(["", "## Minimum modeled acquisition cost", "",
                  "A zero is backed by a fixed free configuration, or by separate first choices in the informed column. "
                  "A one means every eligible free configuration failed at least one forecast and the one-unit offer provided a witness. "
                  "The measured columns required every round in every named event to pass.", "",
                  "| Scope | Sender budget or rule | Predicted minimum | Lowest tested cost meeting every round |",
                  "|---|---|---:|---:|"])
    for scope, families in plan["minimum"].items():
        for family, record in families.items():
            def eligible(name):
                if name == "buy-single":
                    return True
                if family == "informed one request":
                    return name == "informed-single"
                if name.startswith("single-"):
                    return True
                return family.startswith("retry ") and "-then-" in name and name.split("-")[-1] == family.split()[1]
            winners = [name for name, by_event in plan["cases"].items() if eligible(name)
                       and all(all(r["timely_weight"] >= study["threshold"] for r in result[name,e])
                               for e in record["events"])]
            least = min((plan["cases"][n]["healthy"]["cost"] for n in winners), default="none")
            lines.append(f"| {scope} | {family} | {record['cost']} | {least} |")
    lines.extend(["", "## What each sender spent", "",
                  "Each cell gives the mean number of proposal requests and the mean outgoing application bytes per round. "
                  "Three requests contact B, C and D once each. A fourth request is a second attempt for C. "
                  "The price comparison above counts path acquisition separately from these sends.", "",
                  "| Method | " + " | ".join(events) + " |",
                  "|---|" + "---:|"*len(events)])
    for method in plan["cases"]:
        cells = []
        for event in events:
            sample = result[method,event]
            sends = [a for r in sample for a in r["attempts"]]
            cells.append(f"{len(sends)/len(sample):.2f} / {sum(a['bytes'] for a in sends)/len(sample):.0f}")
        lines.append(f"| {method} | " + " | ".join(cells) + " |")
    total = sum(map(len, result.values()))
    lines.extend(["", f"The audit rechecked {signatures} remote signatures in {total} evaluation rounds. "
                  f"The median-based model disagreed with {missed_predictions} measured quorum verdicts. "
                  "All route selections, timer dispatches, applied delays, restoration and evaluation order are checked against the archive."])
    if misses:
        lines.extend(["", "Cases with deviations included " + ", ".join(misses) + "."])
    return "\n".join(lines)+"\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run")
    for key in ("state", "binary", "out"):
        run.add_argument("--"+key, type=Path, required=True)
    run.add_argument("--figure6", action="store_true", help="Run the two contact policies in healthy and single-slowdown conditions")
    sub.add_parser("check").add_argument("out", type=Path)
    args = parser.parse_args()
    if args.command == "check":
        if assess.load(args.out, "study.json").get("measured_methods"):
            _, _, _, signatures = check(args.out)
            print(f"Verified contact-study rounds ({signatures} signatures).")
        else:
            print(report(args.out), end="")
        return
    with (args.state / "pilot.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        capture(args)
    if not args.figure6:
        (args.out / "report.md").write_text(report(args.out))


if __name__ == "__main__":
    main()
