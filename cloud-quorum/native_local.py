"""Run the native quorum workload in the nine qregion Docker network namespaces."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import fcntl
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

from extended_verify import COLLECTORS, records
from native_run import calibration, conditions, design, episode
from native_verify import verify, write_report
from worker import WEIGHTS

HERE = Path(__file__).resolve().parent
IMAGE = "qregion-workload:local"
ROLES = (*COLLECTORS, *WEIGHTS)
REGIONS = {r: "local Docker namespace" for r in (*ROLES, "r1", "r2")}
PREFIX = os.environ.get("SCION_RUN_PREFIX", "qregion")
DEFAULT_BLOCKS = 6


def dump(path, data):
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, allow_nan=False) + "\n")
    tmp.replace(path)


def load(path):
    return json.loads(path.read_text())


def parallel(roles, task):
    with ThreadPoolExecutor(max_workers=len(roles)) as pool:
        return list(pool.map(task, roles))


class Local:
    def __init__(self, args):
        self.blocks = args.blocks
        self.state = args.state.resolve()
        self.archive = args.archive.resolve()
        self.transport = args.transport.resolve()

    def start(self, role, stage):
        name = f"{PREFIX}-app-{role}-{stage}"
        args = [
            "docker",
            "run",
            "--detach",
            "--name",
            name,
            "--label",
            f"quorum.scion.workload={PREFIX}",
            "--cap-drop",
            "ALL",
            "--user",
            f"{os.getuid()}:{os.getgid()}",
            "--network",
            f"container:{PREFIX}-{role}",
            "--mount",
            f"type=bind,src={self.state / 'source'},dst=/source,readonly",
            "--mount",
            f"type=bind,src={self.state / role},dst=/work",
            "--workdir",
            "/work",
            "--env",
            "PYTHONDONTWRITEBYTECODE=1",
            "--entrypoint",
            "/usr/bin/python3",
            IMAGE,
            "/source/native_workload.py",
            "cfg.json",
        ]
        if role in COLLECTORS:
            args.append(stage + ".json")
        subprocess.run(args, check=True, stdout=subprocess.DEVNULL)

    def prepare(self):
        self.state.mkdir(parents=True, mode=0o700, exist_ok=False)
        self.archive.mkdir(parents=True, mode=0o700, exist_ok=False)
        source = self.state / "source"
        source.mkdir()
        for name in ("worker.py", "extended_design.py", "native_run.py", "native_workload.py"):
            shutil.copy2(HERE / name, source / name)
        keys = {s: Ed25519PrivateKey.generate() for s in WEIGHTS}
        pub = {
            s: k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex() for s, k in keys.items()
        }
        for r in ROLES:
            work = self.state / r
            work.mkdir(mode=0o700)
            cfg = dict(role=r, public=pub)
            if r in WEIGHTS:
                cfg["private"] = (
                    keys[r].private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()).hex()
                )
            dump(work / "cfg.json", cfg)
            log = "records.jsonl" if r in COLLECTORS else "signer-receipts.jsonl"
            (work / log).touch()
            dest = r + (".jsonl" if r in COLLECTORS else "-receipts.jsonl")
            os.link(work / log, self.archive / dest)
        dump(
            self.archive / "manifest.json",
            dict(
                public=pub,
                regions=REGIONS,
                environment="single-host local SCION",
                planned_episodes=self.blocks,
                pacing="consecutive_rounds",
                calibration_seed=18731,
                condition_seed=519721,
                scoring_order_seed={"c1": 861, "c2": 862},
                weights=WEIGHTS,
                quorum_weight=67,
                deadline_ms=200,
                delay_hold_ms=240,
            ),
        )
        parallel(tuple(WEIGHTS), lambda s: self.start(s, "sign"))

    def stage(self, stage, schedule):
        dump(self.archive / ("calibration.json" if stage == "calibration" else "schedule.json"), schedule)
        for c in COLLECTORS:
            dump(self.state / c / (stage + ".json"), schedule[c])
        parallel(COLLECTORS, lambda c: self.start(c, stage))

    def calibrate(self):
        meta = load(self.archive / "manifest.json")
        rows = calibration(meta["calibration_seed"])
        self.stage("calibration", {c: rows for c in COLLECTORS})

    def score(self):
        meta = load(self.archive / "manifest.json")
        plans = {}
        for c in COLLECTORS:
            rows = list(records(self.archive / (c + ".jsonl"), False))
            if len(rows) != 18 or any(r["policy"] != "calibration" for r in rows):
                raise ValueError("Calibration is incomplete")
            routes = {(r["signer"], r["route"]) for t in rows for r in t["replies"]}
            if routes != {(s, r) for s in WEIGHTS for r in ("r1", "r2")}:
                raise ValueError(f"Collector {c} lacks a successful native signer/route pair")
            plans[c] = design(rows)
        states = conditions(meta["condition_seed"], meta["planned_episodes"])
        schedule = {}
        for c in COLLECTORS:
            rows = []
            for e, condition in enumerate(states):
                batch = episode(plans[c], meta["scoring_order_seed"][c], e, condition)
                rows.extend(batch)
            schedule[c] = rows
        meta.update(plans=plans, scoring_conditions=states)
        dump(self.archive / "manifest.json", meta)
        self.stage("scoring", schedule)
        print(
            f"Scoring {len(states) * 25} rounds per collector across {len(states)} blocks.", flush=True
        )

    def collect(self):
        for name in [*(r + "-paths.jsonl" for r in ROLES), "r1.jsonl", "r2.jsonl"]:
            src = self.transport / name
            if src.exists():
                with tempfile.NamedTemporaryFile(
                    dir=self.archive, prefix=name, suffix=".tmp", delete=False
                ) as out:
                    tmp = Path(out.name)
                    try:
                        with src.open("rb") as stream:
                            shutil.copyfileobj(stream, out)
                    except BaseException:
                        tmp.unlink()
                        raise
                tmp.replace(self.archive / name)

    def finish(self):
        self.collect()
        result = verify(self.archive)
        dump(self.archive / "verification.json", result)
        write_report(self.archive, result)
        parallel(
            tuple(WEIGHTS),
            lambda s: subprocess.run(
                ["docker", "stop", "--time", "1", f"{PREFIX}-app-{s}-sign"],
                check=True,
                stdout=subprocess.DEVNULL,
            ),
        )
        print(
            "Verified",
            result["calibration_rounds"],
            "calibration,",
            result["scored_rounds"],
            "scored",
            flush=True,
        )

    def wait_for_collectors(self, stage):
        names = [f"{PREFIX}-app-{c}-{stage}" for c in COLLECTORS]
        with subprocess.Popen(["docker", "wait", *names], stdout=subprocess.PIPE, text=True) as process:
            while True:
                try:
                    statuses, _ = process.communicate(timeout=15)
                    break
                except subprocess.TimeoutExpired:
                    if stage == "scoring":
                        counts = {}
                        for c in COLLECTORS:
                            with (self.archive / f"{c}.jsonl").open() as stream:
                                counts[c] = sum(line.endswith("\n") for line in stream) - 18
                        dump(self.archive / "status.json", dict(scored_by_collector=counts))
            if process.returncode or statuses.split() != ["0"] * len(names):
                raise RuntimeError(f"Collector failure during {stage}: {statuses.strip()}")

    def monitor(self):
        """Fit after calibration, checkpoint independently, and audit before teardown."""
        with (self.state / "monitor.lock").open("w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            meta = load(self.archive / "manifest.json")
            if "plans" not in meta:
                self.wait_for_collectors("calibration")
                self.score()
            self.wait_for_collectors("scoring")
            # A fresh interpreter verifies the sealed archive with the same source
            # used by independent offline replay, even after a long experiment.
            subprocess.run(
                [
                    sys.executable,
                    str(Path(__file__).resolve()),
                    "finish",
                    "--archive",
                    str(self.archive),
                    "--state",
                    str(self.state),
                    "--transport",
                    str(self.transport),
                ],
                check=True,
            )
            self.cleanup()
            dump(
                self.archive / "status.json",
                dict(
                    scored_by_collector=dict.fromkeys(COLLECTORS, meta["planned_episodes"] * 25),
                    checked_utc=datetime.now(timezone.utc).isoformat(),
                    verified=True,
                    local_testbed_removed=True,
                ),
            )

    def cleanup(self):
        """Remove only this study's local names after preserving verified results."""
        if not (self.archive / "verification.json").exists():
            raise ValueError("No completed archive to preserve before removing the testbed")
        remove_containers(PREFIX)
        print("Verified local archive retained and the testbed removed.", flush=True)


def remove_containers(prefix):
    apps = subprocess.check_output(
        ["docker", "ps", "-aq", "--filter", f"label=quorum.scion.workload={prefix}"], text=True
    ).split()
    if apps:
        subprocess.run(["docker", "rm", "-f", *apps], check=True)
    for directory, option in (("native-transport", "--prefix"), ("native-topology", "--name")):
        subprocess.run([sys.executable, str(HERE / directory / "local.py"), option, prefix, "down"], check=True)



if __name__ == "__main__":
    os.umask(0o077)
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument(
        "stage", choices=("prepare", "calibrate", "score", "collect", "finish", "monitor", "cleanup", "teardown")
    )
    p.add_argument("--blocks", type=int, default=DEFAULT_BLOCKS)
    p.add_argument("--archive", type=Path, default=HERE / "native-local-2026-12-08")
    p.add_argument(
        "--state", type=Path, default=Path.home() / ".local/state/quorum-wan/native-local-2026-12-08"
    )
    p.add_argument("--transport", type=Path, default=Path("/tmp/quorum-native-matched-transport"))
    args = p.parse_args()
    if args.blocks < 3 or args.blocks % 3:
        p.error("--blocks must be a positive multiple of 3")
    local = Local(args)
    if args.stage == "teardown":
        remove_containers(PREFIX)
    else:
        getattr(local, args.stage)()
