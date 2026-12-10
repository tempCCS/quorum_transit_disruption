"""Verify signed rounds, paths and independent transit captures; score each frozen policy."""

import argparse
import base64
import csv
import gzip
import json
from collections import Counter, defaultdict
from pathlib import Path
from statistics import median
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from control_schedule import B, C, D, DEADLINES, schedule
from extended_verify import identity
from native_verify import AS
from worker import signed_bytes


def rows(path):
    raw = path if path.exists() else path.with_suffix(path.suffix + ".gz")
    op = gzip.open if raw.suffix == ".gz" else open
    with op(raw, "rt") as inp:
        for line in inp:
            yield json.loads(line)


def check(condition, message):
    if not condition:
        raise ValueError(message)


def audit(folder, partial=False, *, expected_jobs=None):
    manifest = json.loads((folder / "control-manifest.json").read_text())
    jobs = json.loads((folder / "control-schedule.json").read_text())
    check(jobs == (schedule() if expected_jobs is None else expected_jobs), "Schedule differs from frozen workload")
    import hashlib

    for name, digest in manifest["source_sha256"].items():
        check(
            hashlib.sha256((Path(__file__).parent / name).read_bytes()).hexdigest()
            == digest,
            "Workload source hash mismatch",
        )
    keys = {
        s: Ed25519PublicKey.from_public_bytes(bytes.fromhex(k))
        for s, k in manifest["public"].items()
    }
    tx = set()
    pathrx = set()
    rx = set()
    ingress = set()
    for role in keys:
        for p in rows(folder / (role + "-paths.jsonl")):
            if not p.get("round", "").startswith("qc-"):
                continue
            k = identity(p)
            if p["event"] == "tx" and not p["reply"]:
                via = p["route"]
                hops = (
                    [AS[p["collector"]], AS[p["signer"]]]
                    if via == "direct"
                    else [AS[p["collector"]], AS[via], AS[via], AS[p["signer"]]]
                )
                check(
                    [v.split("#")[0] for v in p["interfaces"]] == hops
                    and p["fingerprint"],
                    "Unexpected outbound AS sequence",
                )
                tx.add(k)
            if p["event"] == "rx" and p["reply"]:
                check(
                    p["via"] == p["route"] and p["ingress_if"] > 0,
                    "Incorrect reply path",
                )
                pathrx.add(k)
    for s in (B, C, D):
        for p in rows(folder / (s + ".jsonl")):
            check(
                p["event"] == "received" and p["signer"] == s,
                "Unexpected signer receipt",
            )
            rx.add(identity(p))
    for r in ("r1", "r2"):
        for p in rows(folder / (r + ".jsonl")):
            wire = base64.b64decode(p["scion_datagram"], validate=True)
            h = 4 * wire[5]
            check(wire[4] == 17 and h >= 28, "Invalid captured SCION/UDP datagram")
            actual = json.loads(wire[h + 8 :])
            check(
                all(v == p.get(k) for k, v in actual.items())
                and "signature" not in actual
                and actual["route"] == r
                and p["underlay_dst_port"]
                == {"c1": 51002, "c2": 51003}[p["collector"]],
                "Transit decoded a different request",
            )
            ingress.add(identity(p))
    stats = defaultdict(list)
    counts = Counter()
    sent = set()
    nonces = set()
    for c in ("c1", "c2"):
        records = list(rows(folder / (c + ".jsonl")))
        check(
            len(records) == len(jobs) or partial and len(records) <= len(jobs),
            "Incomplete collector " + c,
        )
        for row, t in zip(records, jobs):
            check(
                row["round"] == t["round"]
                and row["collector"] == c
                and row["nonce"] not in nonces,
                "Wrong or repeated round",
            )
            nonces.add(row["nonce"])
            local = row["local_vote"]
            check(
                identity(local) == (c, t["round"], row["nonce"], c, "local"),
                "Wrong self-vote",
            )
            keys[c].verify(bytes.fromhex(local["signature"]), signed_bytes(local))
            first = row["sends"][: len(t["first"])]
            check(
                {p["signer"]: p["route"] for p in first} == t["first"],
                "Initial route differs from schedule",
            )
            for p in row["sends"][len(first) :]:
                when, route = t["retry"][p["signer"]]
                check(p["route"] == route and p["ms"] + 0.01 >= when, "Invalid retry")
                check(
                    not any(
                        q["signer"] == p["signer"] and q["ms"] < p["ms"]
                        for q in row["replies"]
                    ),
                    "Retry after verified reply",
                )
            retried = {p["signer"] for p in row["sends"][len(first) :]}
            for s in t["retry"]:
                check(
                    s in retried or any(p["signer"] == s for p in row["replies"]),
                    "Unanswered signer received no scheduled retry",
                )
            rowkeys = {identity(p) for p in row["sends"]}
            check(
                len(rowkeys) == len(row["sends"]),
                "Repeated attempt to same signer and route",
            )
            observed = defaultdict(set)
            for p in row["sends"]:
                k = identity(p)
                sent.add(k)
                act = t["impair"].get(p["signer"], {}).get(p["route"], 0)
                check(
                    k[:3] == (c, t["round"], row["nonce"]) and p["action"] == act,
                    "Unexpected impairment or identity",
                )
                if k in ingress:
                    observed[p["route"]].add(p["signer"])
                if not partial:
                    check(k in tx, "Missing SCION write evidence")
                    if act == "access":
                        check(k not in ingress and k not in rx, "Access filter leaked")
                    if act == "transit":
                        check(k not in rx, "Transit filter leaked")
                if act in ("access", "transit"):
                    counts[act + "_sends"] += 1
                    counts[act + "_at_transit"] += int(k in ingress)
                    counts[act + "_at_signer"] += int(k in rx)
            votes = {}
            for p in row["replies"]:
                k = identity(p)
                check(
                    k in rowkeys and p["action"] not in ("access", "transit", "silent"),
                    "Reply without permitted request",
                )
                keys[p["signer"]].verify(bytes.fromhex(p["signature"]), signed_bytes(p))
                if not partial:
                    check(
                        k in pathrx and k in rx, "Reply lacks path or signer evidence"
                    )
                    check(
                        k[-1] == "direct" or k in ingress,
                        "Transit receipt missing for verified reply",
                    )
                votes.setdefault(p["signer"], p["ms"])
            extra = len(row["sends"]) - len(first)
            peak = max(
                (
                    sum(manifest["weights"][s] for s in signers)
                    for signers in observed.values()
                ),
                default=0,
            )
            both = sum(C in signers for signers in observed.values()) == 2
            for rule in (
                ("weight", "count") if t["family"] == "purchase" else (t["rule"],)
            ):
                weight = 1 if rule == "count" else 30
                required = 3 if rule == "count" else 67
                qt = None
                members = []
                for signer, ms in sorted(votes.items(), key=lambda v: v[1]):
                    members.append(signer)
                    weight += 1 if rule == "count" else manifest["weights"][signer]
                    if weight >= required:
                        qt = ms
                        break
                stats[t["family"], t["event"], t["policy"], rule, c].append(
                    (
                        qt,
                        extra,
                        peak,
                        both,
                        tuple(sorted(members)) if qt is not None else (),
                    )
                )
        counts[c] = len(records)
    if not partial:
        check(
            ingress <= sent and rx <= sent and tx == sent,
            "Evidence has unexpected or missing attempts",
        )
        check(
            expected_jobs is not None or counts["transit_at_transit"] > 0,
            "Transit filter received no marked requests",
        )
    out = []
    for (family, event, policy, rule, c), v in sorted(stats.items()):
        for deadline in DEADLINES + ([100] if family == "wan-challenge" else []):
            timely = [
                (qt, pair)
                for qt, _, _, _, pair in v
                if qt is not None and qt <= deadline
            ]
            pairs = Counter("+".join(p) for qt, p in timely)
            out.append(
                dict(
                    family=family,
                    event=event,
                    policy=policy,
                    rule=rule,
                    collector=c,
                    deadline_ms=deadline,
                    n=len(v),
                    timely=len(timely),
                    median_timely_ms=round(median(q for q, _ in timely), 2)
                    if timely
                    else "",
                    retries=sum(x[1] for x in v),
                    sum_peak_weight=sum(x[2] for x in v),
                    both_contacts=sum(x[3] for x in v),
                    completing_sets=json.dumps(
                        pairs, sort_keys=True, separators=(",", ":")
                    ),
                )
            )
    return dict(counts), out


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("folder", type=Path)
    p.add_argument("--partial", action="store_true")
    a = p.parse_args()
    counts, data = audit(a.folder, a.partial)
    print(json.dumps(counts, sort_keys=True))
    if not a.partial:
        with (a.folder / "outcomes.csv").open("w") as f:
            w = csv.DictWriter(f, fieldnames=data[0], lineterminator="\n")
            w.writeheader()
            w.writerows(data)
        (a.folder / "verified.json").write_text(
            json.dumps(counts, sort_keys=True, indent=2) + "\n"
        )
