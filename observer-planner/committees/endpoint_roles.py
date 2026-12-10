"""Classify public-facing Sui endpoints using passive records and aggregate the evidence."""

import argparse
from collections import Counter, defaultdict
from hashlib import sha256
from ipaddress import ip_address, ip_network
import json
from pathlib import Path

from provider_null import hosting_industry

HERE = Path(__file__).resolve().parent
# Service-controlled aliases; arbitrary customer-owned proxy names are unobservable.
EDGE_NAMES = ("cloudfront.net", "azurefd.net", "fastly.net", "edgekey.net", "edgesuite.net")


def managed_alias(name):
    labels = name.lower().strip(".").split(".")
    candidate = ".".join(labels)
    return any(candidate == s or candidate.endswith("." + s) for s in EDGE_NAMES) or (
        labels[-2:] == ["amazonaws", "com"] and "elb" in labels[:-2])


def analyze(dns, origins, industry, prefixes):
    entities, hosting, flagged = set(), defaultdict(Counter), Counter()
    for row in dns["rows"]:
        weight = row["voting_power"]
        if not row["complete"] or not row["ips"]:
            hosting["unresolved"].update(voters=1, weight=weight)
            continue
        asn, = {origins[ip] for ip in row["ips"]}
        entities.add(asn)
        role = "hosting" if industry[asn] else "other_classified"
        hosting[role].update(voters=1, weight=weight)
        names = [row["net_address"].split("/")[2]]
        for family in row.get("dns", {}).values():
            names.extend(answer["data"] for answer in family.get("response", {}).get("Answer", [])
                         if answer["type"] == 5)
        if any(map(managed_alias, names)) or any(ip_address(ip) in net for ip in row["ips"] for net in prefixes):
            flagged.update(voters=1, weight=weight)
    for asn in entities:
        hosting["hosting" if industry[asn] else "other_classified"]["ases"] += 1
    if len(entities) != 40 or sum(row["weight"] for row in hosting.values()) != 10000:
        raise ValueError("Incomplete classification of epoch 1336")
    return {"roles": hosting, "explicit_frontend_voters": flagged["voters"],
            "explicit_frontend_weight": flagged["weight"]}


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    for filename in ("dns", "origins", "asdb", "cloudflare_v4", "cloudflare_v6"):
        cli.add_argument(filename, type=Path)
    a = cli.parse_args()
    study = json.loads((HERE / "sui-providers.json").read_text())
    if sha256(a.dns.read_bytes()).hexdigest() != study["evidence_sha256"]:
        raise ValueError("Expected the original epoch 1336 DNS records")
    paths = (a.dns, a.origins, a.asdb, a.cloudflare_v4, a.cloudflare_v6)
    prefixes = [ip_network(v) for path in paths[-2:] for v in path.read_text().split()]
    result = analyze(json.loads(a.dns.read_text()), json.loads(a.origins.read_text()), hosting_industry(a.asdb), prefixes)
    result["input_sha256"] = {k: sha256(p.read_bytes()).hexdigest() for k, p in vars(a).items()}
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
