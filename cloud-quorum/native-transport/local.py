"""Start endpoint transports and independent transit captures on the existing local twin."""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import time

PARENT = Path(__file__).resolve().parents[1]
COLLECTORS = ("c1", "c2")
SIGNERS = tuple(f"s{i}" for i in range(1, 6))
TRANSITS = ("r1", "r2")


def docker(*args):
    return subprocess.check_output(["docker", *args], text=True).strip()


def instrument_label(prefix):
    return "quorum.scion.instrument=" + prefix


def start(args):
    output = args.output.resolve()
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    addresses = json.loads(args.hosts.read_text())
    created = []
    try:
        for role in (*COLLECTORS, *SIGNERS, *TRANSITS):
            name = f"{args.prefix}-instrument-{role}"
            base = ["run", "-d", "--label", instrument_label(args.prefix), "--name", name,
                    "--network", "container:" + args.prefix + "-" + role,
                    "--mount", f"type=bind,src={output},dst=/work", "--workdir", "/work"]
            if role in TRANSITS:
                # tcpdump selects eth0 ingress and requires CAP_NET_RAW in the AS namespace.
                cmd = [*base, "--mount", f"type=bind,src={PARENT / 'native_ingress.py'},dst=/capture.py,readonly",
                       "--entrypoint", "/bin/sh", args.image, "-c",
                       'exec /usr/bin/python3 /capture.py "$1" "$2" "$3" > "$1.jsonl"',
                       "capture", role, addresses["c1"], addresses["c2"]]
            else:
                peers = SIGNERS if role in COLLECTORS else COLLECTORS
                config = dict(role=role, peers={
                    p: f"1-ff00:0:{'30' if p in COLLECTORS else '20'}{p[1]},127.0.0.1:31023"
                    for p in peers
                })
                if role in COLLECTORS:
                    config["routes"] = {p: TRANSITS for p in SIGNERS}
                (output / f"{role}-config.json").write_text(json.dumps(config))
                cmd = [*base, "--cap-drop", "ALL", "--user", f"{os.getuid()}:{os.getgid()}",
                       "--mount", f"type=bind,src={args.binary.resolve()},dst=/transport,readonly",
                       "--entrypoint", "/transport", args.image, "-config", f"{role}-config.json",
                       "-log", f"{role}-paths.jsonl", "-ready-file", f"{role}.ready"]
            docker(*cmd)
            created.append(name)
        deadline = time.monotonic() + 180
        while time.monotonic() < deadline:
            ready = all((output / f"{r}.ready").exists() for r in (*COLLECTORS, *SIGNERS))
            captures = all("listening on eth0" in subprocess.check_output(
                ["docker", "logs", f"{args.prefix}-instrument-{r}"],
                stderr=subprocess.STDOUT, text=True) for r in TRANSITS)
            if ready and captures:
                print(f"Seven endpoint transports and two transit captures are ready. Evidence: {output}")
                return
            for name in created:
                if docker("inspect", "--format", "{{.State.Running}}", name) != "true":
                    raise RuntimeError("Instrument stopped. Inspect local logs for " + name)
            time.sleep(1)
        raise TimeoutError("Endpoint routes or transit captures did not become ready")
    except BaseException:
        for name in created:
            subprocess.run(["docker", "rm", "-f", name], stdout=subprocess.DEVNULL)
        raise


def stop(args):
    names = docker("ps", "-aq", "--filter", "label=" + instrument_label(args.prefix)).splitlines()
    for name in names:
        docker("rm", "-f", name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prefix", default="qregion", help="Container prefix used by the SCION twin")
    sub = parser.add_subparsers(dest="action", required=True)
    create = sub.add_parser("up")
    create.add_argument("--hosts", type=Path, required=True, help="Local twin hosts.json")
    create.add_argument("--output", type=Path, required=True, help="Fresh path for evidence and public configs")
    create.add_argument("--binary", type=Path, required=True, help="Binary produced by build.sh")
    create.add_argument("--image", default="qregion-workload:local")
    sub.add_parser("down")
    args = parser.parse_args()
    if not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", args.prefix):
        parser.error("Provide a lower-case Docker prefix")
    (start if args.action == "up" else stop)(args)
