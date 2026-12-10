"""Create a disposable, seven-AS SCION grant experiment on a Docker host."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
from itertools import combinations, product
import json
from pathlib import Path
import re
import subprocess
import uuid


CLAB_IMAGE = "ghcr.io/srl-labs/clab@sha256:402d4b75a5217aa3fde1d944f2b14745c83b151556cc41589517885760ead01d"
AS_NUMBERS = {"A": "301", "B": "201", "C": "202", "D": "203",
              "110": "110", "111": "111", "112": "112"}
CORES = ("110", "111", "112")
ENDS = ("A", "B", "C", "D")
EXPECTED_RTT_MS = {"B/111": 12, "C/110": 36, "D/110": 36, "C/112": 12, "C/111": 48}


def run(*args, timeout=150):
    result = subprocess.run([str(arg) for arg in args], capture_output=True, text=True,
                            timeout=timeout, check=False)
    if result.returncode:
        raise RuntimeError(f"{args[0]} exited {result.returncode}: {result.stderr or result.stdout}")
    return result.stdout


def ia(label):
    return "1-ff00:0:" + AS_NUMBERS[label]


def topology():
    ases = {ia(c): dict(core=True, voting=True, authoritative=True, issuing=True) for c in CORES}
    ases.update({ia(e): dict(cert_issuer=ia("110")) for e in ENDS})
    interfaces = dict.fromkeys(AS_NUMBERS, 0)
    links = []
    for a, b in list(combinations(CORES, 2)) + list(product(CORES, ENDS)):
        interfaces[a] += 1
        interfaces[b] += 1
        links.append(dict(a=f"{ia(a)}-A#{interfaces[a]}", b=f"{ia(b)}-A#{interfaces[b]}",
                          linkAtoB="CORE" if b in CORES else "CHILD"))
    return {"ASes": ases, "links": links}


def delay_ms(a, b):
    # Each SCION path traverses two symmetric links. The nominal RTT is twice
    # the sum of their one-way delays, before scheduling and processing.
    delay = {frozenset(("C", "111")): 21, frozenset(("A", "110")): 9,
             frozenset(("C", "110")): 9, frozenset(("D", "110")): 9}
    return delay.get(frozenset((a, b)), 3)


def read_manifest(state):
    return json.loads((Path(state) / "manifest.json").read_text())


def write_json(file, value):
    temp = file.with_suffix(".tmp")
    temp.write_text(json.dumps(value, indent=2) + "\n")
    temp.replace(file)


def containerlab(state, manifest, action):
    state = Path(state).resolve()
    name = manifest["name"]
    return run("docker", "run", "--rm", "--privileged", "--network", "host", "--pid", "host",
               "--entrypoint", "containerlab", "-v", "/var/run/docker.sock:/var/run/docker.sock",
               "-v", "/var/run/netns:/var/run/netns", "-v", "/var/lib/docker/containers:/var/lib/docker/containers",
               "-v", f"{state}:{state}", "-w", state / "gen", manifest["clab_image"], action,
               "-t", state / "gen" / f"{name}.clab.yml")


def configure_host(item, hosts):
    label, host = item
    filepath = Path(host["config"]) / "topology.json"
    routers = json.loads(filepath.read_text())["border_routers"]
    router, = routers.values()
    container = host["container"]
    addresses = json.loads(run("docker", "exec", container, "ip", "-j", "addr"))
    interfaces = {ip["local"]: row["ifname"] for row in addresses for ip in row["addr_info"]}
    by_ia = {row["ia"]: key for key, row in hosts.items()}
    result = []
    for info in router["interfaces"].values():
        neighbor = by_ia[info["isd_as"]]
        device = interfaces[info["underlay"]["local"].rsplit(":", 1)[0]]
        if not re.fullmatch(r"eth[1-9][0-9]*", device):
            raise ValueError(f"Unexpected data interface {label} {device}")
        delay = delay_ms(label, neighbor)
        run("docker", "exec", container, "tc", "qdisc", "replace", "dev", device, "root",
            "netem", "delay", f"{delay}ms")
        result.append({"source": label, "target": neighbor, "device": device, "delay_ms": delay})
    return result


def up(state, testgen, clab_image=CLAB_IMAGE, network="10.68.0.0/16", network_v6="fd00:221::/48", short_path_cache=False):
    state = Path(state).resolve()
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    if any(state.iterdir()):
        raise ValueError(f"State directory must be empty: {state}")
    name = "qgrant-" + uuid.uuid4().hex[:10]
    spec = state / "topology.json"
    write_json(spec, topology())
    run(Path(testgen).resolve(), "--topo", spec, "--out", state / "gen", "--name", name,
        "--network", network, "--network-v6", network_v6)
    if short_path_cache:
        # A fresh daemon can cache a partial set while the other cores are still starting.
        for sd in (state / "gen").glob("AS*/host-*/sd.toml"):
            sd.write_text(sd.read_text().replace("[sd]\n", "[sd]\nquery_interval = '5s'\n"))
            for cs in sd.parent.glob("cs*.toml"):
                with cs.open("a") as stream:
                    stream.write("\n[path]\nquery_interval = '5s'\n")
    addresses = json.loads((state / "gen" / "sciond_addresses.json").read_text())
    hosts = {}
    for label in AS_NUMBERS:
        as_name = ia(label)
        config, = (state / "gen" / ("ASff00_0_" + AS_NUMBERS[label])).glob("host-*/topology.json")
        hosts[label] = {"ia": as_name, "ip": addresses[as_name], "config": str(config.parent),
                        "container": f"clab-{name}-{as_name.replace(':', '_')}-{config.parent.name}"}
    node_image = run("docker", "image", "inspect", "--format", "{{.Id}}", "scion/clab-node:latest").strip()
    manifest = {"name": name, "hosts": hosts, "clab_image": clab_image, "node_image": node_image,
                "testgen_sha256": hashlib.sha256(Path(testgen).read_bytes()).hexdigest(),
                "expected_rtt_ms": EXPECTED_RTT_MS, "phase": "deploying"}
    write_json(state / "manifest.json", manifest)
    try:
        (state / "deployment.log").write_text(containerlab(state, manifest, "deploy"))
        with ThreadPoolExecutor(max_workers=len(hosts)) as pool:
            groups = pool.map(lambda row: configure_host(row, hosts), hosts.items())
            manifest["interfaces"] = [link for group in groups for link in group]
        manifest["phase"] = "up"
        write_json(state / "manifest.json", manifest)
    except BaseException:
        down(state)
        raise
    return manifest


def down(state):
    state = Path(state).resolve()
    manifest = read_manifest(state)
    if manifest["phase"] == "down":
        return
    (state / "teardown.log").write_text(containerlab(state, manifest, "destroy"))
    manifest["phase"] = "down"
    write_json(state / "manifest.json", manifest)


def affected(link):
    ends = {link["source"], link["target"]}
    return "A" in ends and bool(ends.intersection(("110", "112")))


def filter_stats(state):
    """Snapshot the kernel's counters on each experimental policy interface."""
    manifest = read_manifest(state)
    stats = []
    for link in filter(affected, manifest["interfaces"]):
        container = manifest["hosts"][link["source"]]["container"]
        device = link["device"]
        counters = run("docker", "exec", container, "tc", "-s", "-j", "filter", "show",
                       "dev", device, "egress")
        stats.append({**link, "filters": json.loads(counters)})
    return stats


def event(state, enabled):
    """Filter SCION/UDP to and from A on A's links with 110 and 112."""
    state = Path(state).resolve()
    manifest = read_manifest(state)
    if manifest["phase"] != "up":
        raise ValueError("The lab must be running")
    for link in filter(affected, manifest["interfaces"]):
        a, b = link["source"], link["target"]
        container = manifest["hosts"][a]["container"]
        device = link["device"]
        # clsact is independent of the delay on the root qdisc. Inspect the
        # installed state so a repeated request or a partial update is safe.
        qdiscs = json.loads(run("docker", "exec", container, "tc", "-j", "qdisc", "show", "dev", device))
        active = any(q["kind"] == "clsact" for q in qdiscs)
        if not enabled:
            if active:
                run("docker", "exec", container, "tc", "qdisc", "del", "dev", device, "clsact")
            continue
        if not active:
            run("docker", "exec", container, "tc", "qdisc", "add", "dev", device, "clsact")
        filters = json.loads(run("docker", "exec", container, "tc", "-j", "filter", "show",
                                 "dev", device, "egress"))
        if not any(f.get("options", {}).get("actions") for f in filters):
            # IPv4 (20 bytes) + UDP (8 bytes), then native SCION common and
            # address headers. Filter just unextended SCION/UDP from/to the
            # collector IA. BFD and SCMP path probes remain available.
            offset = 48 if a == "A" else 40  # source IA / destination IA
            run("docker", "exec", container, "tc", "filter", "add", "dev", device, "egress",
                "protocol", "ip", "pref", "1", "u32",
                "match", "u8", "0x45", "0xff", "at", "0",
                "match", "ip", "protocol", "17", "0xff",
                "match", "u8", "17", "0xff", "at", "32",
                "match", "u32", "0x0001ff00", "0xffffffff", "at", str(offset),
                "match", "u32", "0x00000301", "0xffffffff", "at", str(offset + 4),
                "action", "drop")
    manifest["event"] = bool(enabled)
    write_json(state / "manifest.json", manifest)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    deploy = commands.add_parser("up")
    deploy.add_argument("--state", type=Path, required=True)
    deploy.add_argument("--testgen", type=Path, required=True)
    deploy.add_argument("--network", default="10.68.0.0/16")
    deploy.add_argument("--network-v6", default="fd00:221::/48")
    deploy.add_argument("--short-path-cache", action="store_true")
    withdraw = commands.add_parser("event")
    withdraw.add_argument("--state", type=Path, required=True)
    switch = withdraw.add_mutually_exclusive_group(required=True)
    switch.add_argument("--enabled", dest="enabled", action="store_true")
    switch.add_argument("--disabled", dest="enabled", action="store_false")
    teardown = commands.add_parser("down")
    teardown.add_argument("--state", type=Path, required=True)
    args = parser.parse_args()
    if args.command == "up":
        up(args.state, args.testgen, network=args.network, network_v6=args.network_v6, short_path_cache=args.short_path_cache)
    elif args.command == "down":
        down(args.state)
    else:
        event(args.state, args.enabled)


if __name__ == "__main__":
    main()
