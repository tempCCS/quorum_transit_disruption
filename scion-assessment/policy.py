"""Trace pinned SCION round trips against the lab's IPv4 clsact egress filters."""

from concurrent.futures import ThreadPoolExecutor
from ipaddress import IPv4Address
import json
from pathlib import Path
import re
import subprocess


def collect_matches(pairs):
    # iproute2 emits an object member named "match" for *each* u32 selector.
    # A normal JSON dictionary retains only the last one.
    result = {}
    for key, value in pairs:
        if key == "match":
            result.setdefault("matches", []).append(value)
        elif key in result:
            raise ValueError(f"Unexpected duplicate tc JSON key {key}")
        else:
            result[key] = value
    return result


def normalize_filters(raw, plain):
    """Keep stable classifier semantics, omitting allocation IDs and counters."""
    rows = json.loads(raw, object_pairs_hook=collect_matches)
    rules, seen_keys = [], []
    for row in rows:
        proto, kind = row["protocol"], row["kind"]
        opt = row.get("options", {})
        if kind == "u32" and (not opt or opt == {"fh": "800:", "ht_divisor": 1}):
            continue  # Header and single-bucket root, separately emitted by tc.
        rule = {"priority": row.get("pref"), "protocol": proto, "kind": kind}
        rules.append(rule)
        rule["action"] = "unknown"
        allowed = {"fh", "order", "bkt", "key_ht", "not_in_hw", "matches", "actions"}
        if (kind != "u32" or row.get("chain", 0) != 0 or set(opt) - allowed or
                opt.get("key_ht") != "800" or opt.get("bkt") != "0" or
                not opt.get("matches")):
            rule["reason"] = "unsupported classifier, table or chain"
            continue
        keys = []
        for key in opt["matches"]:
            if set(key) - {"off", "offmask", "value", "mask"} or key.get("offmask") not in ("", 0):
                break
            keys.append([int(key["off"]), int(key["value"], 16), int(key["mask"], 16)])
        if len(keys) != len(opt["matches"]):
            rule["reason"] = "unsupported variable-offset selector"
            continue
        rule["keys"] = keys
        seen_keys.extend(keys)
        actions = opt.get("actions", [])
        if len(actions) == 1:
            action = actions[0]
            if (action.get("kind") == "gact" and
                    action.get("control_action", {}).get("type") == "drop" and
                    action.get("prob", {}).get("random_type", "none") == "none"):
                rule["action"] = "drop"
        if rule["action"] == "unknown":
            rule["reason"] = "unsupported action"

    # Check the complete selector list independently against tc's text output.
    # This also catches versions that discard all but the last JSON selector.
    printed = [[int(offset), int(value, 16), int(mask, 16)] for value, mask, offset in
               re.findall(r"^\s*match\s+([a-fA-F0-9]+)/([a-fA-F0-9]+) at (\d+)\s*$",
                          plain, flags=re.MULTILINE)]
    if seen_keys != printed:
        return [{"action": "unknown", "reason": "tc JSON and text selector lists disagree"}]
    return rules


def container_output(container, *args):
    return subprocess.check_output(["docker", "exec", container, *args], text=True, timeout=15)


def linked_interfaces(topo, addresses):
    """Associate each deployed SCION interface with its owning Linux device."""
    devices = {}
    for address in addresses:
        devices.setdefault(address["local"], []).append(address["ifname"])
    for router in topo["border_routers"].values():
        for ifid, info in router["interfaces"].items():
            local = info["underlay"]["local"]
            ip = str(IPv4Address(local.rsplit(":", 1)[0]))
            if len(devices.get(ip, [])) != 1:
                raise ValueError(f"Missing or ambiguous device binding for {local}")
            yield f"{topo['isd_as']}#{ifid}", devices[ip][0], info


def from_evidence(evidence):
    """Replay the topology/interface join and classifier decoder entirely offline."""
    if evidence.get("format") != 1 or not evidence.get("hosts"):
        raise ValueError("Unsupported or empty policy evidence")
    interfaces = {}
    for ia, host in evidence["hosts"].items():
        topo = host["topology"]
        if ia != topo["isd_as"]:
            raise ValueError(f"Host inventory disagrees with topology for {ia}")
        used = set()
        for name, device, info in linked_interfaces(topo, host["ipv4_addresses"]):
            if name in interfaces:
                raise ValueError(f"Repeated SCION interface {name}")
            used.add(device)
            hook = host["egress"][device]
            qdiscs = json.loads(hook["qdisc_json"])
            active = any(q["kind"] == "clsact" for q in qdiscs)
            if active:
                rules = normalize_filters(hook["filter_json"], hook["filter_text"])
            else:
                if "filter_json" in hook or "filter_text" in hook:
                    raise ValueError(f"Classifier evidence without a clsact hook on {name}")
                rules = []
            interfaces[name] = {
                "device": device, "local_underlay": info["underlay"]["local"],
                "remote_underlay": info["underlay"]["remote"],
                "neighbor": f"{info['isd_as']}#{info['remote_interface_id']}", "filters": rules,
            }
        if used != set(host["egress"]):
            raise ValueError(f"Classifier inventory disagrees with SCION devices for {ia}")
    return {"interfaces": interfaces}


def snapshot(hosts, evidence=None):
    """Read every SCION link and retain replayable source evidence when requested."""
    def inspect(host):
        container = host["container"]
        full = json.loads((Path(host["config"]) / "topology.json").read_text())
        ia = full["isd_as"]
        if ia != host["ia"]:
            raise ValueError(f"Host inventory disagrees with topology for {ia}")
        # Preserve the SCION interface records, their IDs and their parent router.
        topo = {"isd_as": ia, "border_routers": {
            name: {"interfaces": router["interfaces"]} for name, router in full["border_routers"].items()
        }}
        addresses = [
            {"ifname": dev["ifname"], "local": address["local"]}
            for dev in json.loads(container_output(container, "ip", "-j", "addr"))
            for address in dev["addr_info"] if address["family"] == "inet"
        ]
        hooks = {}
        for _, device, _ in linked_interfaces(topo, addresses):
            if device in hooks:
                continue
            qdiscs = container_output(container, "tc", "-j", "qdisc", "show", "dev", device)
            hook = {"qdisc_json": qdiscs}
            if any(q["kind"] == "clsact" for q in json.loads(qdiscs)):
                args = ["filter", "show", "dev", device, "egress"]
                hook["filter_json"] = container_output(container, "tc", "-j", *args)
                hook["filter_text"] = container_output(container, "tc", *args)
            hooks[device] = hook
        return ia, {"topology": topo, "ipv4_addresses": addresses, "egress": hooks}

    with ThreadPoolExecutor(max_workers=4) as pool:
        records = dict(pool.map(inspect, hosts.values()))
    if len(records) != len(hosts):
        raise ValueError("Repeated SCION AS in host inventory")
    captured = {"format": 1, "hosts": records}
    normalized = from_evidence(captured)
    if evidence is not None:
        evidence.update(captured)
    return normalized


def ia_bytes(ia):
    isd, asn = ia.split("-")
    parts = asn.split(":")
    if len(parts) == 1:
        as_bytes = int(asn).to_bytes(6, "big")
    else:
        if len(parts) != 3:
            raise ValueError(f"Invalid IA {ia}")
        as_bytes = b"".join(int(p, 16).to_bytes(2, "big") for p in parts)
    return int(isd).to_bytes(2, "big") + as_bytes


def classify(rules, src, dst):
    # Offsets measured from the underlay IPv4 header (20 bytes), then UDP
    # (8 bytes), then SCION common header (12 bytes) followed by the two IAs.
    known = {0: 0x45, 9: 17, 32: 17}
    known.update(enumerate(ia_bytes(dst) + ia_bytes(src), 40))
    for rule in rules:
        if rule.get("protocol") in ("ipv6", "arp"):
            continue
        if rule.get("protocol") != "ip" or rule["action"] != "drop":
            return "unknown", rule
        unknown, mismatch = False, False
        for offset, value, mask in rule["keys"]:
            for i in range(4):
                shift = 8 * (3 - i)
                bits = (mask >> shift) & 255
                if bits:
                    byte = known.get(offset + i)
                    if byte is None:
                        unknown = True
                    elif ((byte ^ (value >> shift)) & bits) != 0:
                        mismatch = True
        if not mismatch:
            return ("unknown" if unknown else "blocked"), rule
    return "permitted", None


def trace(snapshot, interfaces):
    """Evaluate request and reverse-path reply independently on the recorded hops."""
    inventory = snapshot["interfaces"]

    def direction(ids):
        hops = []
        if len(ids) < 2 or len(ids) % 2:
            return {"status": "unknown", "reason": "incomplete path interface sequence", "hops": hops}
        src, dst = (point.split("#")[0] for point in (ids[0], ids[-1]))
        previous = None
        for egress, ingress in zip(ids[::2], ids[1::2]):
            link, opposite = inventory.get(egress), inventory.get(ingress)
            if (not link or not opposite or link["neighbor"] != ingress or
                    opposite["neighbor"] != egress or
                    link["local_underlay"] != opposite["remote_underlay"] or
                    link["remote_underlay"] != opposite["local_underlay"] or
                    (previous and previous != egress.split("#")[0])):
                return {"status": "unknown", "reason": f"unverified adjacency {egress} to {ingress}",
                        "hops": hops}
            previous = ingress.split("#")[0]
            status, matching = classify(link["filters"], src, dst)
            hops.append({"egress": egress, "ingress": ingress, "device": link["device"],
                         "status": status, "matches": [] if matching is None else [matching]})
        states = {h["status"] for h in hops}
        status = "unknown" if "unknown" in states else "blocked" if "blocked" in states else "permitted"
        return {"status": status, "hops": hops}

    outward, back = direction(interfaces), direction(list(reversed(interfaces)))
    states = {outward["status"], back["status"]}
    status = "unknown" if "unknown" in states else "blocked" if "blocked" in states else "permitted"
    return {"status": status, "outward": outward, "return": back}
