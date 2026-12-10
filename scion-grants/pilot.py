"""Measure vote arrivals on the isolated four-voter SCION grant topology."""

import argparse
import fcntl
import hashlib
import itertools
import json
import random
import secrets
import subprocess
import tempfile
import time
from contextlib import ExitStack, contextmanager
from datetime import datetime, timezone
from pathlib import Path

import analysis
import lab


HERE = Path(__file__).resolve().parent
PORT = 31001


def save(path, data):
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, allow_nan=False) + "\n")
    tmp.replace(path)


def docker(*args):
    return subprocess.run(["docker", *map(str, args)], check=True,
                          capture_output=True, text=True, timeout=30).stdout


def wait_ready(container, marker, process, error_log, timeout=30):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if process.poll() is not None:
            raise RuntimeError(f"process stopped before becoming ready: {error_log.read_text()}")
        result = subprocess.run(["docker", "exec", container, "test", "-f", marker],
                                capture_output=True, timeout=5)
        if result.returncode == 0:
            return
        time.sleep(0.1)
    raise TimeoutError(f"SCION process did not become ready: {error_log.read_text()}")


@contextmanager
def endpoint(container, binary, args, temp, name):
    # Track only the PID of our own exec. Killing the host-side Docker CLI alone
    # would leave the voter running in the container on a failed run.
    pid_file = f"{binary}.{name}.pid"
    run = ['docker', 'exec', container, 'sh', '-c',
           'echo $$ > "$1"; shift; exec "$@"', 'sh', pid_file, binary, *args]
    stdout, stderr = temp / (name + ".out"), temp / (name + ".err")
    with stdout.open("w") as out, stderr.open("w") as err:
        proc = subprocess.Popen(run, stdout=out, stderr=err)
        try:
            yield proc, stdout, stderr
        finally:
            if proc.poll() is None:
                docker("exec", container, "sh", "-c",
                       'p=$(cat "$1") && [ "$(readlink /proc/$p/exe)" = "$2" ] && kill "$p"',
                       "sh", pid_file, binary)
                proc.wait(timeout=10)


class Trial:
    def __init__(self, config, hosts, state, temp, remote_bin):
        self.config, self.hosts = config, hosts
        self.state, self.temp, self.binary = state, temp, remote_bin
        self.routes = {r["id"]: r for r in config["routes"]}
        self.batch = 0

    def collect(self, ordered, rounds, withdrawn):
        conf, hosts = self.config, self.hosts
        collector = conf["collector"]
        host = hosts[collector]
        name = f"batch-{self.batch}"
        self.batch += 1
        gate = f"{self.binary}.{name}"
        peers = []
        for peer, route_ids in ordered.items():
            if peer == collector:
                continue
            target = hosts[peer]
            peers.append(dict(id=peer, weight=conf["weights"][peer],
                              remote=f"{target['ia']},{target['ip']}:{PORT}",
                              routes=[dict(id=r, via=self.routes[r]["via"]) for r in route_ids]))
        cfg = dict(daemon=host["ip"] + ":30255", listen=f"{host['ip']}:{PORT}",
                   self=collector, self_weight=conf["weights"][collector], peers=peers,
                   threshold=conf["threshold"], deadline_ms=conf["deadline_ms"],
                   retry_ms=conf["retry_ms"], observe_ms=conf["observe_ms"], rounds=rounds,
                   ready_file=gate + ".ready", start_file=gate + ".start")
        local_cfg = self.temp / (name + ".json")
        save(local_cfg, cfg)
        container = host["container"]
        docker("cp", local_cfg, container + ":" + gate + ".json")
        counters = None
        with endpoint(container, self.binary, ["collect", "-config", gate + ".json"],
                      self.temp, name) as (proc, stdout, stderr):
            wait_ready(container, cfg["ready_file"], proc, stderr)
            try:
                if withdrawn:
                    lab.event(self.state, True)
                # Every case starts through the same gate, after paths are cached.
                # The grant and event labels stay in the external experiment log.
                docker("exec", container, "touch", cfg["start_file"])
                if proc.wait(timeout=30 + rounds * conf["observe_ms"] / 1000) != 0:
                    raise RuntimeError(stderr.read_text())
                if withdrawn:
                    counters = lab.filter_stats(self.state)
            finally:
                if withdrawn:
                    lab.event(self.state, False)
        rows = [json.loads(line) for line in stdout.read_text().splitlines() if line.strip()]
        if len(rows) != rounds or len({r["round"] for r in rows}) != rounds:
            raise ValueError(f"{name} did not produce the requested distinct rounds")
        return rows, counters


def calibrate(trial, rounds, out, rng):
    conf = trial.config
    base = {trial.routes[r]["peer"]: [r] for r in conf["base"]}
    batches = [base]
    for grant in conf["grants"].values():
        route = grant["route"]
        batches.append({**base, trial.routes[route]["peer"]: [route]})
    rng.shuffle(batches)
    samples = {r: [] for r in trial.routes}
    with (out / "calibration-rounds.jsonl").open("x") as stream:
        for batch, ordered in enumerate(batches):
            results, _ = trial.collect(ordered, rounds, False)
            for record in results:
                print(json.dumps(dict(record, batch=batch)), file=stream)
                stream.flush()
                seen = set()
                for receipt in record["receipts"]:
                    peer = receipt["peer"]
                    if peer == conf["collector"]:
                        continue
                    route = receipt["route"]
                    if peer in seen or route not in ordered[peer]:
                        raise ValueError("unmatched calibration receipt")
                    seen.add(peer)
                    samples[route].append(receipt["elapsed_ms"])
                if seen != set(base):
                    raise RuntimeError("incomplete healthy calibration; see calibration-rounds.jsonl")
    return samples


def run(args):
    config = json.loads((HERE / "scenario.json").read_text())
    if args.retry_ms is not None:
        if not 0 < args.retry_ms < config["observe_ms"]:
            raise ValueError("The retry must fall inside the observation window")
        config["retry_ms"] = args.retry_ms
    manifest = lab.read_manifest(args.state)
    if manifest["phase"] != "up":
        raise ValueError("Deploy the lab before starting a measurement")
    if manifest.get("event"):
        lab.event(args.state, False)
    hosts = manifest["hosts"]
    out = args.out
    out.mkdir(parents=True, exist_ok=False)
    save(out / "scenario.json", config)
    rng = random.Random(args.seed)
    binary = "/tmp/grant-vote-" + secrets.token_hex(8)
    topology_record = {k: manifest[k] for k in
                       ("testgen_sha256", "node_image", "clab_image", "interfaces", "expected_rtt_ms")}
    topology_record["hosts"] = {label: host["ia"] for label, host in hosts.items()}
    save(out / "metadata.json", dict(started=datetime.now(timezone.utc).isoformat(),
         seed=args.seed, blocks=args.blocks, rounds_per_batch=args.rounds,
         calibration_rounds_per_batch=args.calibration_rounds,
         binary_sha256=hashlib.sha256(args.binary.read_bytes()).hexdigest(),
         source_sha256={str(p.relative_to(HERE)): hashlib.sha256(p.read_bytes()).hexdigest()
                        for p in [HERE / name for name in ("pilot.py", "lab.py", "analysis.py",
                                                            "scenario.json", "vote/main.go")]},
         lab=topology_record))
    with tempfile.TemporaryDirectory() as work, ExitStack() as processes:
        temp = Path(work)
        for peer in config["weights"]:
            host = hosts[peer]
            docker("cp", args.binary, host["container"] + ":" + binary)
            if peer != config["collector"]:
                ready = binary + ".ready"
                cmd = ["serve", "-daemon", host["ip"] + ":30255", "-listen",
                       f"{host['ip']}:{PORT}", "-id", peer, "-ready-file", ready]
                proc, _, err = processes.enter_context(endpoint(host["container"], binary, cmd, temp, peer))
                wait_ready(host["container"], ready, proc, err)
        trial = Trial(config, hosts, args.state, temp, binary)
        calibration = calibrate(trial, args.calibration_rounds, out, rng)
        save(out / "calibration.json", calibration)
        plan = analysis.plan(config, calibration)
        save(out / "plan.json", plan)
        print("Frozen choices:", plan["normal_choice"], plan["quorum_choice"], flush=True)
        rows = []
        with (out / "rounds.jsonl").open("x") as stream, (out / "filters.jsonl").open("x") as filters:
            for block in range(args.blocks):
                cases = list(itertools.product(config["events"], plan["routes"]))
                rng.shuffle(cases)
                for event, grant in cases:
                    print(f"Block {block+1}/{args.blocks}: {event}, {grant}", flush=True)
                    records, stats = trial.collect(plan["routes"][grant], args.rounds,
                                                   bool(config["events"][event]))
                    for record in records:
                        row = dict(record, event=event, grant=grant, block=block)
                        rows.append(row)
                        print(json.dumps(row), file=stream)
                    stream.flush()
                    if stats is not None:
                        print(json.dumps(dict(event=event, grant=grant, block=block, stats=stats)),
                              file=filters, flush=True)
    (out / "report.md").write_text(analysis.report(config, plan, rows))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", type=Path, required=True)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--seed", type=int, default=271828)
    parser.add_argument("--blocks", type=int, default=3)
    parser.add_argument("--rounds", type=int, default=5)
    parser.add_argument("--calibration-rounds", type=int, default=6)
    parser.add_argument("--retry-ms", type=int,
                        help="Override the sender's retry timer for the entire run")
    args = parser.parse_args()
    if min(args.blocks, args.rounds, args.calibration_rounds) < 1:
        parser.error("round and block counts must be positive")
    with (args.state / "pilot.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        run(args)


if __name__ == "__main__":
    main()
