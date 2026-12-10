"""Run or redraw the local delay and retry sweeps for Figure 5."""
import argparse
import csv
import hashlib
import json
import os
import random
import shutil
import subprocess
from pathlib import Path
from statistics import median

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from matplotlib.figure import Figure

from control_schedule import B, C, D, FIRST
from control_verify import audit, rows
from native_local import COLLECTORS, HERE, IMAGE, PREFIX, dump, parallel

HOLDS = (0, 120, 420, 670)
TIMERS = (10, 20, 25, 28, 29, 30, 55, 90)
BLOCKS = 4


def schedule():
    trials = []
    rng = random.Random(20261209)
    for block in range(BLOCKS):
        batch = []
        for family, values in (("delay", HOLDS), ("timer", TIMERS)):
            for value in values:
                standby = family == "timer"
                batch.append(dict(family=family, block=block, rule="weight",
                                  policy=str(value) if standby else "initial",
                                  event="restricted" if standby else str(value),
                                  first={**FIRST, C: "r1" if standby else "r2"},
                                  retry={C: [value, "r2"]} if standby else {},
                                  impair={C: {"r1": "silent", "r2": 120 if standby else value}}))
        rng.shuffle(batch)
        trials.extend(batch)
    for i, trial in enumerate(trials):
        trial["round"] = f"qc-{i:05}"
    return trials


def run(root):
    output = root / "results"
    output.mkdir(mode=0o700)
    jobs = schedule()
    dump(output / "control-schedule.json", jobs)
    keys = {r: Ed25519PrivateKey.generate() for r in (*COLLECTORS, B, C, D)}
    dump(output / "control-manifest.json", dict(
        environment="local", public={r: k.public_key().public_bytes_raw().hex() for r, k in keys.items()},
        weights={"local": 30, B: 10, C: 40, D: 20}, source_sha256={
            name: hashlib.sha256((HERE / name).read_bytes()).hexdigest()
            for name in ("control_worker.py", "worker.py")
        }))

    def start(role):
        work = root / "work" / role
        work.mkdir(mode=0o700, parents=True)
        dump(work / "cfg.json", dict(role=role, private=keys[role].private_bytes_raw().hex(),
                                     public={r: k.public_key().public_bytes_raw().hex() for r, k in keys.items()}))
        log = work / "control-records.jsonl"
        log.touch()
        os.link(log, output / (role + ".jsonl"))
        cmd = ["docker", "run", "-d", "--name", f"{PREFIX}-sweep-{role}",
               "--label", f"quorum.scion.workload={PREFIX}", "--network", f"container:{PREFIX}-{role}",
               "--cap-drop", "ALL", "--user", f"{os.getuid()}:{os.getgid()}",
               "-v", f"{work}:/work", "-v", f"{HERE}:/src:ro", "-w", "/work",
               "--entrypoint", "/usr/bin/python3", IMAGE, "-B", "/src/control_worker.py", "cfg.json"]
        if role in COLLECTORS:
            os.link(output / "control-schedule.json", work / "schedule.json")
            cmd.append("schedule.json")
        subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL)

    parallel((B, C, D), start)
    parallel(COLLECTORS, start)
    for role in COLLECTORS:
        status = subprocess.check_output(["docker", "wait", f"{PREFIX}-sweep-{role}"], text=True)
        if status.strip() != "0":
            raise RuntimeError(f"{role} stopped during collection")
    for name in [*(r + "-paths.jsonl" for r in keys), "r1.jsonl", "r2.jsonl"]:
        shutil.copyfile(root / "evidence" / name, output / name)
    return output


def render(folder):
    jobs = schedule()
    audit(folder, expected_jobs=jobs)
    samples = {}
    for c in COLLECTORS:
        for trial, row in zip(jobs, rows(folder / f"{c}.jsonl"), strict=True):
            # A + C reach 70; without C the surviving weight is at most 60.
            when = min((p["ms"] for p in row["replies"] if p["signer"] == C), default=float("inf"))
            value = int(trial["policy"] if trial["family"] == "timer" else trial["event"])
            samples.setdefault((trial["family"], value), []).append(when)
    fig = Figure(figsize=(7.8, 3.2), layout="constrained")
    left, right = fig.subplots(1, 2)
    with (folder / "timing.csv").open("w", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(["sweep", "setting_ms", "rounds", "timely_by_200_ms", "median_quorum_ms"])
        for (kind, x), times in sorted(samples.items()):
            writer.writerow([kind, x, len(times), sum(t <= 200 for t in times), median(times)])
    left.plot(HOLDS, [median(samples["delay", x]) for x in HOLDS], "o-", color="#126878")
    left.set(xlabel="Added return delay (ms)", ylabel="Median quorum time (ms)", xticks=HOLDS)
    right.plot(range(len(TIMERS)), [100 * sum(t <= 200 for t in samples["timer", w])
               / len(samples["timer", w]) for w in TIMERS], "o-", color="#975811")
    right.set(xlabel="Retry timer (ms), 120 ms added delay", ylabel="Quorums by 200 ms (%)",
              xticks=range(len(TIMERS)), xticklabels=TIMERS, ylim=(-5, 105))
    for ax in (left, right):
        ax.spines[["top", "right"]].set_visible(False)
        ax.grid(axis="y", alpha=.25)
    fig.supxlabel("Local quorum timing by return delay and retry timer.", fontsize=10)
    fig.savefig(folder / "timing.pdf")
    print(folder / "timing.pdf")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("run", "plot"))
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    render(run(args.directory.resolve()) if args.action == "run" else args.directory)
