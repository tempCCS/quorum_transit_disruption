"""Run a private Docker twin of the regional topology and verify its SCION paths."""

import argparse
import ipaddress
import json
import re
import subprocess
from concurrent.futures import ThreadPoolExecutor
from itertools import product
from pathlib import Path

from build import COLLECTORS, IMAGE, ROLES, SIGNERS, TRANSITS, IAs, build


def docker(*args, capture_output=False):
    return subprocess.run(
        ["docker", *args], check=True, text=True, capture_output=capture_output
    )


def up(args):
    network = ipaddress.IPv4Network(args.subnet)
    if network.num_addresses < 12:
        raise ValueError(
            "Provide a subnet with space for nine roles and the Docker gateway"
        )
    state = args.state.resolve()
    state.mkdir(parents=True, mode=0o700, exist_ok=False)
    gateway = network.network_address + 1
    hosts = {role: str(gateway + n) for n, role in enumerate(ROLES, 1)}
    host_file = state / "hosts.json"
    host_file.write_text(json.dumps(hosts, indent=2))
    out = state / "topology"
    build(
        argparse.Namespace(
            hosts=host_file, out=out, testgen=args.testgen, image=args.image
        )
    )
    image = json.loads((out / "paths.json").read_text())["image_id"]
    bridge = args.name + "-net"
    label = "quorum.scion.twin=" + args.name
    # A valid but already used name or subnet will be rejected by Docker.
    docker("network", "create", "--label", label, "--subnet", str(network), bridge)
    created = []
    launcher = (
        "for service in dispatcher router control daemon; do "
        'GOMAXPROCS=1 /app/"$service" --config /opt/quorum-scion/etc/"$service".toml '
        '> /tmp/"$service".log 2>&1 & done; wait'
    )
    try:
        for role, host in hosts.items():
            name = f"{args.name}-{role}"
            docker(
                "run",
                "-d",
                "--name",
                name,
                "--label",
                label,
                "--network",
                bridge,
                "--ip",
                host,
                "-v",
                f"{out}/roles/{role}:/opt/quorum-scion",
                "--entrypoint",
                "/bin/sh",
                image,
                "-c",
                launcher,
            )
            created.append(name)
    except BaseException:
        for name in created:
            docker("rm", "-f", name)
        docker("network", "rm", bridge)
        raise


def verify(args):
    paths = [
        (c, s, transit)
        for c, s in product(COLLECTORS, SIGNERS)
        for transit in (("direct",) + TRANSITS if s in ("s1", "s4", "s5") else TRANSITS)
    ]

    def ping(path):
        collector, signer, transit = path
        roles = (
            [collector, signer] if transit == "direct" else [collector, transit, signer]
        )
        sequence = " ".join(IAs[r] for r in roles)
        result = subprocess.run(
            [
                "docker",
                "exec",
                f"{args.name}-{collector}",
                "/app/scion",
                "ping",
                "--sciond",
                "default",
                "--local",
                "127.0.0.1",
                "--sequence",
                sequence,
                "-c",
                "1",
                IAs[signer] + ",127.0.0.1",
            ],
            text=True,
            check=False,
            capture_output=True,
        )
        return {
            "collector": collector,
            "signer": signer,
            "route": transit,
            "received": result.returncode == 0 and "1 received" in result.stdout,
            "cli_output": result.stdout + result.stderr,
        }

    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(ping, paths))
    args.output.write_text(json.dumps(results, indent=2) + "\n")
    successful = sum(r["received"] for r in results)
    print(f"SCMP echo replies on {successful}/{len(paths)} designated paths")
    if successful != len(paths):
        raise SystemExit(1)


def down(args):
    label = "label=quorum.scion.twin=" + args.name
    for name in docker(
        "ps", "-aq", "--filter", label, capture_output=True
    ).stdout.split():
        docker("rm", "-f", name)
    for network in docker(
        "network", "ls", "-q", "--filter", label, capture_output=True
    ).stdout.split():
        docker("network", "rm", network)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--name", default="qregion", help="Docker resource name prefix")
    sub = parser.add_subparsers(dest="action", required=True)
    create = sub.add_parser("up")
    create.add_argument("--state", required=True, type=Path)
    create.add_argument("--subnet", default="172.31.154.0/24")
    create.add_argument("--testgen", type=Path)
    create.add_argument("--image", default=IMAGE)
    check = sub.add_parser("verify")
    check.add_argument("--output", required=True, type=Path)
    sub.add_parser("down")
    a = parser.parse_args()
    if not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", a.name):
        parser.error("Use lowercase Docker names separated by hyphens")
    {"up": up, "verify": verify, "down": down}[a.action](a)
