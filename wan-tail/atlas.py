"""Fetch archived public RIPE Atlas pings. No measurements are scheduled."""

import argparse
import csv
import gzip
import hashlib
import io
import json
import time
from functools import partial
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlencode
from urllib.request import urlopen

HERE = Path(__file__).resolve().parent
PROBES = (28, 80, 385, 619)
MEASUREMENTS = (1001, 1004)
START = int(datetime(2025, 1, 6, tzinfo=timezone.utc).timestamp())
DAY = 86400
DAYS = 56
BUCKET = 240


def download(job, probes=PROBES, endpoints=None):
    measurement, start = job
    end = start + 7 * DAY
    query = urlencode(dict(start=start, stop=end - 1, probe_ids=",".join(map(str, probes))))
    url = f"https://atlas.ripe.net/api/v2/measurements/{measurement}/results/?{query}"
    for attempt in range(4):
        try:
            with urlopen(url, timeout=110) as response:
                raw = response.read()
            rows = json.loads(raw)
            break
        except (OSError, ValueError):
            if attempt == 3:
                raise
            time.sleep(2**attempt)
    samples = []
    for row in rows:
        probe, stamp = row["prb_id"], row["timestamp"]
        if row["msm_id"] != measurement or probe not in probes or not start <= stamp < end:
            raise ValueError(f"Unexpected measurement record in {url}")
        # An absent burst or a malformed result does not establish packet loss.
        burst = row.get("result") or []
        if not burst:
            continue
        if endpoints and (row.get("src_addr"), row.get("dst_addr")) != endpoints[measurement]:
            raise ValueError(f"Unexpected source or destination address in {url}")
        packet = burst[0]
        if "rtt" in packet and packet["rtt"] >= 0:
            value = packet["rtt"]
        elif "x" in packet or "error" in packet:
            value = "loss"
        else:
            continue
        samples.append((stamp, probe, measurement, value))
    return samples, dict(
        url=url,
        api_rows=len(rows),
        retained=len(samples),
        raw_sha256=hashlib.sha256(raw).hexdigest(),
    )


def fetch(output, probes, measurements, endpoints=None):
    output.mkdir(parents=True, exist_ok=True)
    jobs = [(m, START + d * DAY) for m in measurements for d in range(0, DAYS, 7)]
    with ThreadPoolExecutor(max_workers=2) as pool:
        chunks = list(pool.map(partial(download, probes=probes, endpoints=endpoints), jobs))
    samples = sorted(row for segment, _ in chunks for row in segment)
    content = io.StringIO()
    writer = csv.writer(content, lineterminator="\n")
    writer.writerow(["epoch_s", "probe", "measurement", "first_packet_rtt_ms"])
    writer.writerows(samples)
    data = content.getvalue().encode()
    (output / "atlas.csv.gz").write_bytes(gzip.compress(data, mtime=0))
    manifest = dict(
        start=START,
        days=DAYS,
        probes=probes,
        measurements=list(measurements),
        csv_sha256=hashlib.sha256(data).hexdigest(),
        chunks=[m for _, m in chunks],
    )
    (output / "provenance.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(len(samples), manifest["csv_sha256"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=HERE)
    args = parser.parse_args()
    fetch(args.output, PROBES, MEASUREMENTS)
