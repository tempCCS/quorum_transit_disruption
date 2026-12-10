"""Count historical public traceroute definitions covering the dated endpoint snapshot."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
from pathlib import Path
from time import sleep
from urllib.parse import urlencode
from urllib.request import urlopen

ATLAS = "https://atlas.ripe.net/api/v2/measurements/"


def fetch(url):
    for attempt in range(3):
        try:
            with urlopen(url, timeout=20) as response:
                return json.load(response)
        except OSError:
            if attempt == 2:
                raise
            sleep(1 + attempt)


def intervals(address):
    url = ATLAS + "?" + urlencode({"type": "traceroute", "target_ip": address, "page_size": 100})
    windows = []
    while url:
        page = fetch(url)
        for r in page["results"]:
            if r["target_ip"] != address or r["type"] != "traceroute":
                raise ValueError("RIPE Atlas returned a different target or measurement type")
            windows.append((r["start_time"], r["stop_time"]))
        url = page["next"]
    return windows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("origins", type=Path, help="Dated RouteViews IP-to-origin mapping")
    args = parser.parse_args()
    addresses = sorted(json.loads(args.origins.read_text()))
    start = datetime(2026, 12, 9, tzinfo=timezone.utc).timestamp()
    end = start + 86400
    with ThreadPoolExecutor(max_workers=4) as workers:
        windows = list(workers.map(intervals, addresses))
    closed = [b for rows in windows for _, b in rows if b is not None]
    print(json.dumps({"queried_utc": datetime.now(timezone.utc).isoformat(),
                      "observation_day_utc": "2026-12-09", "unique_destinations": len(addresses),
                      "destinations_with_any_definition": sum(bool(a) for a in windows),
                      "definitions": sum(map(len, windows)),
                      "destinations_with_overlap": sum(any(a < end and (b is None or b >= start)
                                                           for a, b in rows) for rows in windows),
                      "latest_stop_utc": datetime.fromtimestamp(max(closed), timezone.utc).isoformat() if closed else None},
                     indent=2))


if __name__ == "__main__":
    main()
