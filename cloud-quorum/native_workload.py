"""Signed quorum application for the loopback IPC endpoint of the native Go sidecar."""

import argparse
import asyncio
import json
import secrets
import time
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from native_run import TRANSITS, adaptive, other
from worker import HORIZON, WEIGHTS, quorum, signed_bytes

IPC_IN = ("127.0.0.1", 24902)
IPC_OUT = ("127.0.0.1", 24901)
HOLD_SECONDS = 0.240


class Application(asyncio.DatagramProtocol):
    def __init__(self, cfg):
        self.role = cfg["role"]
        self.public = {
            s: Ed25519PublicKey.from_public_bytes(bytes.fromhex(k)) for s, k in cfg["public"].items()
        }
        self.key = (
            Ed25519PrivateKey.from_private_bytes(bytes.fromhex(cfg["private"]))
            if self.role in WEIGHTS
            else None
        )
        name = "signer-receipts.jsonl" if self.key else "records.jsonl"
        self.log = open(name, "a", buffering=1)
        self.active = None
        self.previous = None

    def connection_made(self, transport):
        self.transport = transport

    def emit(self, dest, via, packet):
        msg = dict(dst=dest, via=via, packet=packet)
        self.transport.sendto(json.dumps(msg, separators=(",", ":")).encode(), IPC_OUT)

    def record(self, row):
        print(json.dumps(row, separators=(",", ":")), file=self.log)

    def datagram_received(self, data, addr):
        if addr != IPC_OUT:
            return
        try:
            env = json.loads(data)
            packet, via, source = env["packet"], env["via"], env["src"]
            c, s = packet["collector"], packet["signer"]
            # The sidecar derives via from the inbound SCION hop interfaces.
            if via != packet["route"] or via not in TRANSITS or c not in ("c1", "c2") or s not in WEIGHTS:
                return
            if self.role == s and source == c and "signature" not in packet:
                start = time.monotonic_ns()
                hold = HOLD_SECONDS if packet["round"].endswith("-" + TRANSITS[via]) else 0
                signed = dict(packet, signature=self.key.sign(signed_bytes(packet)).hex())

                def respond():
                    self.emit(c, via, signed)
                    self.record(
                        dict(
                            packet,
                            actual_via=via,
                            hold_ms=int(1000 * hold),
                            signer_elapsed_ms=(time.monotonic_ns() - start) / 1e6,
                        )
                    )

                if hold:
                    asyncio.get_running_loop().call_later(hold, respond)
                else:
                    respond()
            elif self.role == c and source == s and self.active:
                if (self.active["nonce"], self.active["round"]) != (packet["nonce"], packet["round"]):
                    return
                self.public[s].verify(bytes.fromhex(packet["signature"]), signed_bytes(packet))
                self.active["replies"].append(dict(packet, ms=self.ms(), actual_via=via))
        except (InvalidSignature, KeyError, TypeError, ValueError):
            return

    def ms(self):
        return (time.monotonic_ns() - self.start) / 1e6

    async def run_round(self, t):
        first = adaptive(self.previous, t["first"]) if t["policy"] == "adaptive" else t["first"]
        row = dict(
            t,
            collector=self.role,
            first=first,
            utc=time.time(),
            nonce=secrets.token_hex(16),
            sends=[],
            replies=[],
            retry_checked_ms={},
        )
        self.active = row
        self.start = time.monotonic_ns()

        def send(s, r):
            payload = dict(collector=self.role, round=t["round"], nonce=row["nonce"], signer=s, route=r)
            row["sends"].append(dict(signer=s, route=r, ms=self.ms()))
            self.emit(s, r, payload)

        for s in WEIGHTS:
            send(s, first[s])
            if t["policy"] == "calibration":
                send(s, other(first[s]))
        for wait in sorted(set(t["retry"].values())):
            await asyncio.sleep(max(0, (wait - self.ms()) / 1000))
            for s, delay in t["retry"].items():
                if delay == wait:
                    row["retry_checked_ms"][s] = self.ms()
                    if not any(p["signer"] == s for p in row["replies"]):
                        send(s, other(first[s]))
        await asyncio.sleep(max(0, HORIZON - self.ms() / 1000))
        self.active = None
        row["quorum_ms"] = quorum(row["replies"])
        self.record(row)
        if t["policy"] == "adaptive":
            self.previous = row


async def main(cfg, schedule):
    node = Application(cfg)
    loop = asyncio.get_running_loop()
    transport, _ = await loop.create_datagram_endpoint(lambda: node, local_addr=IPC_IN)
    try:
        if schedule is None:
            await asyncio.Future()
        seen = set()
        for path in (Path("records.jsonl"), Path("skipped.jsonl")):
            if path.exists():
                for line in path.open():
                    row = json.loads(line)
                    seen.add(row["round"])
                    if row.get("policy") == "adaptive" and "sends" in row:
                        node.previous = row
        for trial in schedule:
            if trial["round"] in seen:
                continue
            if "at_utc" in trial:
                await asyncio.sleep(max(0, trial["at_utc"] - time.time()))
                if time.time() - trial["at_utc"] > 1:
                    with open("skipped.jsonl", "a") as out:
                        print(
                            json.dumps(dict(round=trial["round"], utc=time.time(), at_utc=trial["at_utc"])),
                            file=out,
                        )
                    continue
            await node.run_round(trial)
    finally:
        transport.close()
        node.log.close()


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("config", type=Path)
    p.add_argument("schedule", type=Path, nargs="?")
    args = p.parse_args()
    asyncio.run(
        main(
            json.loads(args.config.read_text()),
            json.loads(args.schedule.read_text()) if args.schedule else None,
        )
    )
