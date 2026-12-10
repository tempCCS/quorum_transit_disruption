"""Signed collection over the upstream SCION sidecar with test-specific return holds."""
import argparse
import asyncio
import json
import secrets
import time
from pathlib import Path
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from worker import signed_bytes

APP=("127.0.0.1",24902)
SIDECAR=("127.0.0.1",24901)


class Workload(asyncio.DatagramProtocol):
    def __init__(self, cfg):
        self.role=cfg["role"]
        self.key=Ed25519PrivateKey.from_private_bytes(bytes.fromhex(cfg["private"]))
        self.public={s:Ed25519PublicKey.from_public_bytes(bytes.fromhex(k)) for s,k in cfg["public"].items()}
        self.rows={}
        self.log=open("control-records.jsonl","a",buffering=1)
    def connection_made(self,transport):
        self.transport=transport
    def emit(self,dest,route,packet):
        data=json.dumps(dict(dst=dest,via=route,packet=packet),separators=(",",":")).encode()
        self.transport.sendto(data,SIDECAR)
    def record(self,row):
        print(json.dumps(row,separators=(",",":")),file=self.log)
    def datagram_received(self,raw,source):
        if source!=SIDECAR: return
        env=json.loads(raw)
        p=env["packet"]
        if env["via"]!=p["route"]: return
        if self.role==p["signer"] and env["src"]==p["collector"] and "signature" not in p:
            self.record(dict(event="received",utc=time.time(),**p))
            if p["action"]=="silent": return
            hold=p["action"] if isinstance(p["action"],(int,float)) else 0
            signed=dict(p,signature=self.key.sign(signed_bytes(p)).hex())
            asyncio.get_running_loop().call_later(hold/1000,self.emit,p["collector"],p["route"],signed)
        elif self.role==p["collector"] and env["src"]==p["signer"] and p["nonce"] in self.rows:
            try: self.public[p["signer"]].verify(bytes.fromhex(p["signature"]),signed_bytes(p))
            except (KeyError,InvalidSignature): return
            row,start=self.rows[p["nonce"]]
            row["replies"].append(dict(ms=(time.monotonic_ns()-start)/1e6,**p))
    async def collect(self,trial):
        nonce=secrets.token_hex(16)
        row=dict(round=trial["round"],collector=self.role,nonce=nonce,
                 utc=time.time(),sends=[],replies=[])
        start=time.monotonic_ns()
        self.rows[nonce]=(row,start)
        local_vote=dict(round=trial["round"],collector=self.role,signer=self.role,route="local",nonce=nonce)
        signature=self.key.sign(signed_bytes(local_vote))
        self.public[self.role].verify(signature,signed_bytes(local_vote))
        row["local_vote"]=dict(local_vote,signature=signature.hex())
        def send(s,r):
            action=trial["impair"].get(s,{}).get(r,0)
            p=dict(collector=self.role,round=trial["round"],nonce=nonce,signer=s,route=r,
                   action=action,mark="qctrl-"+str(action) if action in ("access","transit") else "pass")
            row["sends"].append(dict(ms=(time.monotonic_ns()-start)/1e6,**p))
            self.emit(s,r,p)
        for s,r in trial["first"].items(): send(s,r)
        for s,(wait,r) in sorted(trial["retry"].items(),key=lambda v:v[1][0]):
            await asyncio.sleep(max(0,wait/1000-(time.monotonic_ns()-start)/1e9))
            if not any(p["signer"]==s for p in row["replies"]): send(s,r)
        await asyncio.sleep(max(0,.95-(time.monotonic_ns()-start)/1e9))
        del self.rows[nonce]
        self.record(row)

async def main(cfg, jobs):
    node=Workload(cfg)
    loop=asyncio.get_running_loop()
    tr,_=await loop.create_datagram_endpoint(lambda:node,local_addr=APP)
    try:
        if jobs is None: await asyncio.Future()
        # Each collector runs one collection at a time, using fresh nonces.
        for trial in jobs: await node.collect(trial)
    finally:
        tr.close()
        node.log.close()

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("config",type=Path)
    p.add_argument("schedule",nargs="?",type=Path)
    a=p.parse_args()
    asyncio.run(main(json.loads(a.config.read_text()),json.loads(a.schedule.read_text()) if a.schedule else None))
