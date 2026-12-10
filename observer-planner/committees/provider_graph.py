"""Optimize a counterfactual pull service over anonymous CAIDA host/provider edges."""
import argparse
import bz2
from collections import Counter, defaultdict, deque
from hashlib import sha256
import json
from pathlib import Path
import random
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from hosting_overlap import SNAPSHOT_SHA256
from integer_planner import Instance, Offer, Policy, solve
from scale import TARIFF, capacity


def derive(graph, hosts):
    if sha256(graph.read_bytes()).hexdigest() != SNAPSHOT_SHA256:
        raise ValueError('Unexpected CAIDA snapshot')
    records = json.loads(hosts.read_text())['rows']
    dist = [(r['validators'], r['displayed_active_stake_sol']) for r in records]
    stored = json.loads((HERE / 'solana.json').read_text())
    archived = list(map(tuple, stored['groups']))
    if Counter(dist) != Counter(archived):
        raise ValueError("Host counts and stake differ from archived rows")
    row_numbers = defaultdict(deque)
    for i, key in enumerate(archived):
        row_numbers[key].append(i)
    rows = {}
    for record, key in zip(records, dist):
        i = row_numbers[key].popleft()
        if record['asn']:
            rows[record['asn']] = i
    incidences = {}
    with bz2.open(graph, 'rt') as fh:
        for line in fh:
            if line.startswith('#'):
                continue
            parent, child, relation, *_ = line.rstrip().split('|')
            if relation == '-1' and int(child) in rows:
                incidences.setdefault(int(parent), set()).add(rows[int(child)])
    # Preserve exact incidence up to provider relabeling. Providers with the
    # same customer set are interchangeable here and remain separate choices.
    columns = sorted(tuple(sorted(customers)) for customers in incidences.values())
    providers = [[] for _ in records]
    for p, customers in enumerate(columns):
        for i in customers:
            providers[i].append(p)
    return providers


def population(chain, groups, placement_seed):
    if chain == 'Solana':
        return groups, json.loads((HERE / 'solana.json').read_text())['total']
    archive = json.loads((HERE.parents[1] / 'committee-weights/epoch1259.json').read_text())
    weights = [w for w, count in archive['histogram'] for _ in range(count)]
    rng = random.Random(placement_seed)
    slots = [i for i, (count, _) in enumerate(groups) for _ in range(count)]
    rng.shuffle(weights)
    allocated, signers = Counter(), Counter()
    for weight, group in zip(weights, rng.sample(slots, len(weights))):
        allocated[group] += weight
        signers[group] += 1
    return [(signers[i], allocated[i]) for i in range(len(groups))], sum(weights)


def common_provider(providers, host_counts):
    return max(providers, key=lambda p: (host_counts[p], -p))


def concentration(graph, groups, total):
    """Count single-provider cuts before any purchase, using the full committee threshold."""
    neighbors = defaultdict(list)
    for host, providers in enumerate(graph):
        for provider in providers:
            neighbors[provider].append(host)
    host_counts = {p: len(hosts) for p, hosts in neighbors.items()}
    quorum = 2 * total // 3 + 1
    covered = 0
    initial_weights = Counter()
    for providers, (_, weight) in zip(graph, groups, strict=True):
        if providers:
            covered += weight
            initial_weights[common_provider(providers, host_counts)] += weight

    # Each candidate's maximum is a separate feasible assignment of initial routes.
    eligible_weights = {p: sum(groups[h][1] for h in hosts) for p, hosts in neighbors.items()}
    top = common_provider(neighbors, host_counts)
    return {
        "providers": len(neighbors),
        "committee_weight": total,
        "committee_validators": sum(n for n, _ in groups),
        "quorum": quorum,
        "weight_with_provider_data": covered,
        "most_shared_provider_hosts": host_counts[top],
        "most_shared_provider_validators": sum(groups[h][0] for h in neighbors[top]),
        "most_shared_provider_weight": eligible_weights[top],
        "maximum_single_provider_weight": max(eligible_weights.values()),
        "blocking_in_common_assignment": sum(covered - initial_weights[p] < quorum for p in neighbors),
        "blocking_in_provider_specific_assignments": sum(covered - w < quorum for w in eligible_weights.values()),
        "blocking_if_unmapped_weight_replies": sum(total - w < quorum for w in eligible_weights.values()),
    }


def committee_concentration():
    sui = json.loads((HERE / 'sui-providers.json').read_text())
    rows = sui['groups']
    solana = json.loads((HERE / 'solana.json').read_text())
    graph = json.loads((HERE / 'provider-incidence.json').read_text())
    return {
        f"Sui epoch {sui['epoch']}": concentration([r['providers'] for r in rows],
                                                  [(r['validators'], r['weight']) for r in rows],
                                                  sum(r['weight'] for r in rows)),
        "Solana": concentration(graph, solana['groups'], solana['total']),
    }


def planner(graph, groups, total, cap, incumbent, incumbent_seed, rate=0):
    if rate < 0 or rate % 100:
        raise ValueError('The workload uses whole batches of transactions every 10 ms')
    counts = Counter(p for providers in graph for p in providers)
    upstreams = sorted(counts)
    events = [None, *upstreams]
    failure_index = {provider: e for e, provider in enumerate(events) if provider is not None}
    menus, installed = {}, {}
    rng = random.Random(incumbent_seed)
    for i, providers in enumerate(graph):
        signers, weight = groups[i]
        if not providers:
            continue
        if incumbent == 'common':
            primary = common_provider(providers, counts)
        else:
            primary = rng.choice(providers)
        if weight == 0:
            continue
        if rate:
            installed[str(primary)] = capacity(200)
        policies = []
        for route in providers:
            # One included incumbent handoff per group. Other handoffs
            # require a shared provider contract. A standby only fires on
            # loss of the primary response (20 ms when healthy, timer 30).
            for standby in ([False] if route == primary else [False, True]):
                first = primary if standby else route
                support = tuple(weight if (first != outage or standby) else 0 for outage in events)
                seen = {(e, str(first)):weight for e in range(len(events))} if cap < 100 else {}
                if standby and cap < 100:
                    seen[failure_index[first], str(route)] = weight
                paid = frozenset() if route == primary else frozenset([str(route)])
                traffic = {}
                if rate:
                    # One arrival batch every 10 ms. In steady state each
                    # fixed RTT or retry offset only shifts a batch in time.
                    batch_size = signers * (rate // 100)
                    for e, outage in enumerate(events):
                        traffic[e, str(first), 'forward', 0] = 512 * batch_size
                        if first != outage:
                            traffic[e, str(first), 'reverse', 0] = 1024 * batch_size
                        elif standby:
                            traffic[e, str(route), 'forward', 0] = 512 * batch_size
                            traffic[e, str(route), 'reverse', 0] = 1024 * batch_size
                policies.append(Policy('standby' if standby else 'single', paid, support,
                                       traffic=traffic, exposure=seen))
        menus[str(i)] = policies
    # Assign each indexed price its matching illustrative port size. A
    # contract extends the eligible hosts and adds one shared capacity pool.
    offers = [Offer(str(p), TARIFF[p % 3][1], capacity(TARIFF[p % 3][0]) if rate else 0)
              for p in upstreams]
    limits = {(e, str(p)): total * cap // 100 for e in range(len(events))
              for p in upstreams} if cap < 100 else {}
    return Instance(menus, offers, (2 * total // 3 + 1,) * len(events), installed, limits)


def evaluate(graph, *, plotted_only=False):
    groups = json.loads((HERE / 'solana.json').read_text())['groups']
    provider_count = len({p for row in graph for p in row})
    if (len(graph), sum(bool(row) for row in graph), sum(map(len, graph)), provider_count) != (86, 82, 559, 194):
        raise ValueError('Unexpected graph dimensions')
    designs = [(chain, incumbent, cap, 1259, 5901)
               for chain in ('Sui', 'Solana') for incumbent in ('common', 'uniform')
               for cap in (100, 40, 30)]
    # Vary one assumption at a time at the 40% cap.
    designs.extend(('Sui', incumbent, 40, seed, 5901)
                   for seed in range(1260, 1264) for incumbent in ('common', 'uniform'))
    designs.extend((chain, 'uniform', 40, 1259, seed)
                   for seed in range(5902, 5906) for chain in ('Sui', 'Solana'))
    if plotted_only:
        designs = [("Solana", "common", cap, 1259, 5901) for cap in (100, 40)]
    rows = []
    for chain, incumbent, cap, placement_seed, incumbent_seed in designs:
        distribution, total = population(chain, groups, placement_seed)
        uncovered = sum(w for (_, w), providers in zip(distribution, graph) if not providers)
        model = planner(graph, distribution, total, cap, incumbent, incumbent_seed)
        result = solve(model, 60)
        if result['status'] not in ('Optimal', 'Infeasible'):
            raise ValueError(f"Unresolved provider solve: {chain} {incumbent} {cap} {result['status']}")
        rows.append(dict(chain=chain, incumbent=incumbent, cap=cap,
                         sui_placement_seed=placement_seed if chain == 'Sui' else None,
                         uniform_incumbent_seed=incumbent_seed if incumbent == 'uniform' else None,
                         weight_without_provider=uncovered, total=total,
                         status=result['status'], cost=result['cost']))
    return rows


def evaluate_load(graph):
    groups = json.loads((HERE / 'solana.json').read_text())['groups']
    rows = []
    for chain in ('Sui', 'Solana'):
        distribution, total = population(chain, groups, 1259)
        for rate in (500, 1000):
            model = planner(graph, distribution, total, 40, 'common', 5901, rate=rate)
            result = solve(model, 120)
            if result['status'] not in ('Optimal', 'Infeasible'):
                raise ValueError(f"Unresolved throughput solve: {chain} {rate} {result['status']}")
            rows.append(dict(chain=chain, collections_per_second=rate, cap_percent=40,
                             status=result['status'], cost=result['cost']))
    return rows


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--derive', type=Path, nargs=2, metavar=('CAIDA_BZ2', 'HOST_ROWS_JSON'))
    cli.add_argument('--check', action='store_true')
    cli.add_argument('--load', action='store_true', help='evaluate concurrent collection rates')
    cli.add_argument('--concentration', action='store_true', help='report aggregate single-provider exposure before purchases')
    args = cli.parse_args()
    if args.derive:
        print(json.dumps(derive(*args.derive), separators=(',', ':')))
    elif args.concentration:
        results = committee_concentration()
        if args.check and results != json.loads((HERE / 'provider-concentration.json').read_text()):
            raise ValueError("Single-provider concentration differs from the archive")
        print(json.dumps(results, indent=2))
    else:
        graph = json.loads((HERE / 'provider-incidence.json').read_text())
        results = evaluate_load(graph) if args.load else evaluate(graph)
        if args.check:
            archive = 'provider-load.json' if args.load else 'provider-results.json'
            if results != json.loads((HERE / archive).read_text()):
                raise ValueError("Provider graph optima differ from the archive")
            print("Reproduced both weight profiles on the 559-edge provider graph.")
        else:
            print(json.dumps(results, indent=2))
