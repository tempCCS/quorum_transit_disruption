"""Log signed-quorum request datagrams captured on a native SCION transit router."""
import argparse
import base64
import json
import struct
import subprocess
import sys
from ipaddress import IPv4Address


def extract(frame):
    if len(frame) < 42 or frame[12:14] != b"\x08\x00":
        return
    ip = frame[14:]
    offset = 4 * (ip[0] & 15)
    if ip[9] != 17 or len(ip) < offset + 8 or int.from_bytes(ip[6:8],"big") & 0x3fff:
        return
    segment = ip[offset:]
    port, size = struct.unpack("!HH", segment[2:6])
    body = segment[8:size]
    if len(body) < 36 or body[0] >> 4 or body[4] != 17:
        return
    header = 4 * body[5]
    if header < 28 or len(body) < header+8:
        return
    try:
        packet = json.loads(body[header+8:])
    except (ValueError, UnicodeError):
        return
    if isinstance(packet,dict) and not "signature" in packet and {"collector","signer","route","nonce","round"} <= packet.keys():
        return port, packet, body


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("role",choices=["r1","r2"])
    parser.add_argument("c1",type=IPv4Address)
    parser.add_argument("c2",type=IPv4Address)
    args=parser.parse_args()
    capture_filter=f"udp and ((src host {args.c1} and dst port 51002) or (src host {args.c2} and dst port 51003))"
    cmd=["tcpdump","-p","-nn","-i","eth0","-Q","in","-y","EN10MB","-U","-s","2048","-w","-",capture_filter]
    with subprocess.Popen(cmd,stdout=subprocess.PIPE) as process:
        stream=process.stdout
        global_header=stream.read(24)
        magic=global_header[:4]
        endian={b'\xd4\xc3\xb2\xa1': '<', b'\xa1\xb2\xc3\xd4':'>'}[magic]
        if struct.unpack_from(endian+"I",global_header,20)[0]!=1:
            raise ValueError("Ethernet capture required")
        for hdr in iter(lambda:stream.read(16),b""):
            sec,micro,n,_=struct.unpack(endian+"4I",hdr)
            if n>2048:
                raise ValueError("Unexpected capture snap length")
            record=extract(stream.read(n))
            if record is None: continue
            port,p,wire=record
            expected = 'c1' if port==51002 else 'c2'
            if p['collector']!=expected or p['route']!=args.role:
                raise ValueError("Packet names a different source or transit than observed on the wire")
            p.update(captured_us=sec*1000000+micro, underlay_dst_port=port,
                     scion_datagram=base64.b64encode(wire).decode("ascii"))
            print(json.dumps(p,separators=(",",":")),flush=True)
        raise RuntimeError("Capture process exited")


if __name__=="__main__":main()
