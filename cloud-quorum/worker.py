"""Signed, low-rate UDP confirmation pilot on a single provider's regional VMs."""
import argparse
import asyncio
import json
import os
import secrets
import time
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

WEIGHTS = {"s1": 30, "s2": 25, "s3": 20, "s4": 15, "s5": 10}
PRIMARY = {s: ("r1" if s in ("s2", "s3") else "direct") for s in WEIGHTS}
DEADLINE = 200
PORT = 24731
HORIZON = 0.65


def signed_bytes(packet):
    return json.dumps([packet[k] for k in ("collector", "round", "nonce", "signer", "route")],
                      separators=(",", ":")).encode()


def quorum(replies):
    weight, seen = 0, set()
    for reply in sorted(replies, key=lambda r: r["ms"]):
        signer = reply["signer"]
        if signer not in seen:
            seen.add(signer)
            weight += WEIGHTS[signer]
            if weight >= 67:
                return reply["ms"]
    return None


class Node(asyncio.DatagramProtocol):
    def __init__(self, cfg):
        self.role = cfg["role"]
        self.hosts = cfg["hosts"]
        self.public = {s: Ed25519PublicKey.from_public_bytes(bytes.fromhex(k))
                       for s, k in cfg["public"].items()}
        self.private = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(cfg["private"])) if "private" in cfg else None
        self.token = cfg["token"]
        self.active = None
        self.log = open("records.jsonl", "a", buffering=1)

    def connection_made(self, transport):
        self.transport = transport

    def record(self, data):
        self.log.write(json.dumps(data, separators=(",", ":")) + "\n")

    def emit(self, packet, dest):
        body = dict(packet, token=self.token)
        self.transport.sendto(json.dumps(body, separators=(",", ":")).encode(), (self.hosts[dest], PORT))

    def datagram_received(self, body, src):
        if len(body) > 1500 or src[0] not in self.hosts.values() or src[1] != PORT:
            return
        try:
            p = json.loads(body)
            if p.pop("token") != self.token:
                return
            c, s, r = p["collector"], p["signer"], p["route"]
            if c not in ("c1","c2") or s not in WEIGHTS or r not in ("r1","r2","direct"):
                return
            reply = "signature" in p
            peer = self.hosts
            if self.role == s and not reply and src[0] == peer[c if r == "direct" else r]:
                p["signature"] = self.private.sign(signed_bytes(p)).hex()
                self.emit(p, c if r == "direct" else r)
            elif self.role == r and src[0] == peer[s if reply else c]:
                if not reply:
                    self.record(p)
                if reply and r == "r1" and p["round"].endswith("-slow"):
                    asyncio.get_running_loop().call_later(.240, self.emit, p, c)
                else:
                    self.emit(p, c if reply else s)
            elif self.role == c and reply and src[0] == peer[s if r == "direct" else r]:
                if self.active and (self.active["round"], self.active["nonce"]) == (p["round"], p["nonce"]):
                    self.public[s].verify(bytes.fromhex(p["signature"]), signed_bytes(p))
                    self.active["replies"].append(dict(p, ms=(time.monotonic_ns()-self.start)/1e6))
        except (ValueError, KeyError, TypeError):
            return

    def send_request(self, row, signer, route):
        packet = {k: row[k] for k in ("collector","round","nonce")}
        packet.update(signer=signer, route=route)
        row["sends"].append(dict(signer=signer, route=route, ms=(time.monotonic_ns()-self.start)/1e6))
        self.emit(packet, signer if route == "direct" else route)

    async def run_round(self, trial):
        row = dict(collector=self.role, round=trial["round"], policy=trial["policy"],
                   nonce=secrets.token_hex(16), utc=time.time(), sends=[], replies=[])
        self.start = time.monotonic_ns()
        self.active = row
        for s in WEIGHTS:
            self.send_request(row,s,trial["first"][s])
            if trial["policy"] == "calibration":
                self.send_request(row,s,"r2")
        for wait in sorted(set(trial["retry"].values())):
            await asyncio.sleep(max(0,wait/1000-(time.monotonic_ns()-self.start)/1e9))
            for s, t in trial["retry"].items():
                if t == wait and not any(r["signer"] == s for r in row["replies"]):
                    self.send_request(row,s,"r2")
        await asyncio.sleep(max(0,HORIZON-(time.monotonic_ns()-self.start)/1e9))
        self.active = None
        row["quorum_ms"] = quorum(row["replies"])
        self.record(row)


async def main(cfg, schedule):
    node = Node(cfg)
    loop = asyncio.get_running_loop()
    transport, _ = await loop.create_datagram_endpoint(lambda: node, local_addr=("0.0.0.0",PORT))
    try:
        if schedule:
            for trial in schedule:
                await node.run_round(trial)
        else:
            await asyncio.Future()
    finally:
        transport.close()
        node.log.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("config", type=Path)
    parser.add_argument("schedule", type=Path, nargs="?")
    args = parser.parse_args()
    asyncio.run(main(json.loads(args.config.read_text()), json.loads(args.schedule.read_text()) if args.schedule else None))
