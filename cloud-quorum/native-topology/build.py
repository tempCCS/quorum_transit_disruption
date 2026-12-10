"""Build private per-VM bundles with official SCION topology generation and binaries."""

import argparse
import hashlib
import ipaddress
import json
import os
import shutil
import subprocess
import tarfile
from itertools import product
from pathlib import Path

ROLES = {
    "r1": 110,
    "r2": 111,
    "c1": 301,
    "c2": 302,
    "s1": 201,
    "s2": 202,
    "s3": 203,
    "s4": 204,
    "s5": 205,
}
IAs = {r: f"1-ff00:0:{n}" for r, n in ROLES.items()}
TRANSITS = ("r1", "r2")
SIGNERS = ("s1", "s2", "s3", "s4", "s5")
COLLECTORS = ("c1", "c2")
ROOT = "/opt/quorum-scion"
IMAGE = "scion/clab-node:latest"


def spec():
    ases = {
        IAs[r]: (
            {"core": True, "voting": True, "issuing": True, "authoritative": True}
            if r in TRANSITS
            else {"cert_issuer": IAs["r1"]}
        )
        for r in ROLES
    }
    links = [("r1", "r2", "CORE")]
    links += [(r, e, "CHILD") for r, e in product(TRANSITS, COLLECTORS + SIGNERS)]
    links += [(c, s, "PEER") for c, s in product(COLLECTORS, ("s1", "s4", "s5"))]
    interface = dict.fromkeys(ROLES, 0)
    result = []
    for a, b, link in links:
        interface[a] += 1
        interface[b] += 1
        result.append(
            {
                "a": f"{IAs[a]}-A#{interface[a]}",
                "b": f"{IAs[b]}-A#{interface[b]}",
                "linkAtoB": link,
            }
        )
    return {"ASes": ases, "links": result}


def tomls(cfg, topology):
    (rid,) = topology["border_routers"]
    (cid,) = topology["control_service"]
    ia = topology["isd_as"]
    for role, sid in (("router", rid), ("control", cid), ("daemon", "sd")):
        base = f'[general]\nid = "{sid}"\nconfig_dir = "{ROOT}/etc"\n[log.console]\nlevel = "info"\n'
        if role == "router":
            base += "[router]\nnum_processors = 1\nnum_slow_processors = 1\n"
        if role == "control":
            base += (
                '[beaconing]\norigination_interval = "5s"\npropagation_interval = "5s"\n'
                'registration_interval = "5s"\n[path]\nquery_interval = "5s"\n[ca]\nmode = "disabled"\n'
            )
        if role == "daemon":
            base += '[sd]\naddress = "127.0.0.1:30255"\nquery_interval = "5s"\n'
        for db in {
            "control": ["beacon", "trust", "path"],
            "daemon": ["trust", "path"],
            "router": [],
        }[role]:
            base += f'[{db}_db]\nconnection = "{ROOT}/db/{role}-{db}.db"\n'
        (cfg / f"{role}.toml").write_text(base)
    (cfg / "dispatcher.toml").write_text(
        f'[dispatcher]\nid = "disp"\nunderlay_addr = "127.0.0.1"\n[dispatcher.service_addresses]\n'
        f'"{ia},CS" = "127.0.0.1:40000"\n"{ia},DS" = "127.0.0.1:40000"\n'
    )


def build(args):
    os.umask(0o077)
    hosts = json.loads(args.hosts.read_text())
    if set(hosts) != set(ROLES) or len(set(hosts.values())) != 9:
        raise ValueError("Expected nine distinct role IPs")
    hosts = {r: str(ipaddress.IPv4Address(v)) for r, v in hosts.items()}
    out = args.out.resolve()
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    generator = args.testgen or os.getenv("TESTGEN")
    if not generator or not Path(generator).is_file():
        raise SystemExit(
            "Provide the official SCION testgen executable via --testgen or TESTGEN"
        )
    (out / "spec.json").write_text(json.dumps(spec()))
    gen = out / "gen"
    subprocess.run(
        [
            str(generator),
            "--topo",
            str(out / "spec.json"),
            "--out",
            str(gen),
            "--name",
            "qregion",
            "--network",
            "10.68.0.0/16",
            "--network-v6",
            "fd00:221::/48",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
    )
    bindir = out / "bin"
    bindir.mkdir()
    imageid = subprocess.check_output(
        ["docker", "image", "inspect", "-f", "{{.Id}}", args.image], text=True
    ).strip()
    cid = subprocess.check_output(["docker", "create", imageid], text=True).strip()
    try:
        for b in ("router", "control", "daemon", "dispatcher", "scion"):
            subprocess.run(
                ["docker", "cp", f"{cid}:/app/{b}", str(bindir / b)], check=True
            )
    finally:
        subprocess.run(["docker", "rm", cid], check=True, stdout=subprocess.DEVNULL)
    with tarfile.open(out / "native-bin.tar.gz", "w:gz", compresslevel=1) as t:
        t.add(bindir, "opt/quorum-scion/bin")
    byia = {ia: r for r, ia in IAs.items()}
    manifest = {
        "image_id": imageid,
        "testgen_sha256": hashlib.sha256(Path(generator).read_bytes()).hexdigest(),
        "ases": {},
    }
    for r, ia in IAs.items():
        src = gen / ("AS" + ia.split("-")[1].replace(":", "_"))
        root = out / "roles" / r
        cfg = root / "etc"
        cfg.mkdir(parents=True)
        topo = json.loads((src / "host-A/topology.json").read_text())
        (br,) = topo["border_routers"].values()
        br["internal_addr"] = "127.0.0.1:30100"
        for group in ("control_service", "discovery_service"):
            for service in topo[group].values():
                service["addr"] = "127.0.0.1:40000"
        links = {}
        rules = []
        for ifid, iface in br["interfaces"].items():
            neighbor = byia[iface["isd_as"]]
            localport = 51000 + int(ifid)
            remoteport = 51000 + iface["remote_interface_id"]
            iface["underlay"] = {
                "local": f"{hosts[r]}:{localport}",
                "remote": f"{hosts[neighbor]}:{remoteport}",
            }
            # Keep the intercontinental liveness window above normal WAN jitter.
            iface["bfd"] = {
                "desired_min_tx_interval": "500ms",
                "required_min_rx_interval": "500ms",
                "detect_mult": 5,
            }
            links[ifid] = {
                "peer": neighbor,
                "local_port": localport,
                "remote_port": remoteport,
            }
            rules.append(
                f"-A QSCION-IN -p udp -s {hosts[neighbor]}/32 --sport {remoteport} --dport {localport} -j ACCEPT"
            )
        manifest["ases"][r] = {"ia": ia, "interfaces": links}
        (cfg / "topology.json").write_text(json.dumps(topo, indent=2))
        shutil.copytree(src / "crypto" / "as", cfg / "crypto" / "as")
        shutil.copytree(src / "keys", cfg / "keys")
        (cfg / "certs").mkdir()
        shutil.copy2(gen / "trcs" / "ISD1-B1-S1.trc", cfg / "certs")
        tomls(cfg, topo)
        (root / "iptables.rules").write_text(
            "*filter\n:QSCION-IN - [0:0]\n-F QSCION-IN\n"
            + "\n".join(rules)
            + "\n-A QSCION-IN -j DROP\nCOMMIT\n"
        )
        shutil.copy2(Path(__file__).with_name("install.sh"), root / "install.sh")
        (root / "db").mkdir()
        with tarfile.open(out / f"{r}.tar.gz", "w:gz") as t:
            t.add(root, "opt/quorum-scion")
    (out / "paths.json").write_text(json.dumps(manifest, indent=2))
    print(f"Generated SCION services and per-AS bundles in private directory {out}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--hosts", type=Path, required=True)
    parser.add_argument("--testgen", type=Path)
    parser.add_argument(
        "--image",
        default=IMAGE,
        help="Matching locally built upstream SCION node image or its immutable ID",
    )
    build(parser.parse_args())
