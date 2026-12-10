"""Exact multiple-choice formulation for event-blind pull schedules and shared contracts."""
from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from math import isfinite
from time import perf_counter


@dataclass(frozen=True)
class Offer:
    pool: str
    price: int
    slot_bytes: int = 0


@dataclass
class Policy:
    name: str
    # A pool in this set must be activated even if its standby never fires.
    requires: frozenset[str]
    weight: tuple[int, ...]
    # (event index, transit pool, direction, time bin) -> admitted bytes
    traffic: dict[tuple, int] = field(default_factory=dict)
    # (event index, observer) -> weight of this distinct signer if contacted
    exposure: dict[tuple, int] = field(default_factory=dict)


@dataclass
class Instance:
    menus: dict[str, list[Policy]]
    offers: list[Offer]
    # Residual required weight after accounting for any eligible local vote.
    required: tuple[int, ...]
    installed_bytes: dict[str, int] = field(default_factory=dict)
    exposure_limit: dict[tuple, int] = field(default_factory=dict)
    # Positive scenario multiplicities and the permitted mass of quorum misses.
    # An empty vector requests robust feasibility in every scenario.
    scenario_mass: tuple[int, ...] = ()
    miss_budget: int = 0

    def __post_init__(self):
        if self.scenario_mass:
            if (len(self.scenario_mass) != len(self.required)
                or any(type(m) is not int or m <= 0 for m in self.scenario_mass)
                or type(self.miss_budget) is not int
                or not 0 <= self.miss_budget <= sum(self.scenario_mass)):
                raise ValueError("Invalid empirical scenario masses or miss budget")
        elif self.miss_budget:
            raise ValueError("A miss budget requires scenario masses")


def verify(instance, selected, purchased):
    """Evaluate a returned assignment independently of the solver matrix."""
    if set(selected) != set(instance.menus):
        raise ValueError("A schedule is needed for each signer")
    provisioned = {}
    for j in purchased:
        offer = instance.offers[j]
        if offer.pool in provisioned:
            raise ValueError("Mutually exclusive offers purchased together")
        provisioned[offer.pool] = offer.slot_bytes
    weight = [0] * len(instance.required)
    load, seen = Counter(), Counter()
    for voter, choice in selected.items():
        plan = instance.menus[voter][choice]
        if not plan.requires.issubset(provisioned):
            raise ValueError("Unpurchased route in configured schedule")
        for event, contribution in enumerate(plan.weight):
            weight[event] += contribution
        load.update(plan.traffic)
        seen.update(plan.exposure)
    missing = [e for e, (w, q) in enumerate(zip(weight, instance.required)) if w < q]
    if missing:
        if not instance.scenario_mass or sum(instance.scenario_mass[e] for e in missing) > instance.miss_budget:
            raise ValueError("Untimely quorum exceeds configured miss budget")
    for key, used in load.items():
        pool = key[1]
        if used > instance.installed_bytes.get(pool, 0) + provisioned.get(pool, 0):
            raise ValueError("Transit admission capacity exceeded")
    if any(seen[key] > limit for key, limit in instance.exposure_limit.items()):
        raise ValueError("Observer budget exceeded")
    return sum(instance.offers[j].price for j in purchased)


def solve(instance, time_limit=60):
    import highspy as hs

    started = perf_counter()
    costs = [offer.price for offer in instance.offers]
    tiers = defaultdict(list)
    for j, offer in enumerate(instance.offers):
        tiers[offer.pool].append(j)
    lower, upper, starts, indices, values = [], [], [0], [], []
    def row(lb, ub, entries):
        lower.append(lb)
        upper.append(ub)
        for col, coeff in entries:
            if coeff:
                indices.append(col)
                values.append(coeff)
        starts.append(len(indices))

    inf = hs.kHighsInf
    for cols in tiers.values():
        row(-inf, 1, ((j, 1) for j in cols))
    quorum = [[] for _ in instance.required]
    if instance.scenario_mass:
        miss = []
        for e, mass in enumerate(instance.scenario_mass):
            col = len(costs)
            costs.append(0)
            quorum[e].append((col, max(0, instance.required[e])))
            miss.append((col, mass))
        row(-inf, instance.miss_budget, miss)
    traffic, exposure = defaultdict(list), defaultdict(list)
    columns = {}
    for voter, plans in instance.menus.items():
        if not plans:
            return {"status": "Infeasible", "reason": "empty voter menu"}
        per_pool = defaultdict(list)
        first = len(costs)
        for plan in plans:
            col = len(costs)
            costs.append(0)
            for pool in plan.requires:
                per_pool[pool].append((col, 1))
            for e, weight in enumerate(plan.weight):
                quorum[e].append((col, weight))
            for key, amount in plan.traffic.items():
                traffic[key].append((col, amount))
            for key, amount in plan.exposure.items():
                if key in instance.exposure_limit:
                    exposure[key].append((col, amount))
        columns[voter] = range(first, len(costs))
        row(1, 1, ((j, 1) for j in columns[voter]))
        # Exactly one choice per voter lets us group all requiring one pool.
        for pool, entries in per_pool.items():
            row(-inf, 0, entries + [(j, -1) for j in tiers[pool]])
    for e, entries in enumerate(quorum):
        row(instance.required[e], inf, entries)
    for key, entries in traffic.items():
        pool = key[1]
        available = instance.installed_bytes.get(pool, 0)
        row(-inf, available, entries + [(j, -instance.offers[j].slot_bytes) for j in tiers[pool]])
    for key, entries in exposure.items():
        row(-inf, instance.exposure_limit[key], entries)

    model = hs.HighsLp()
    model.num_col_, model.num_row_ = len(costs), len(lower)
    model.col_cost_, model.col_lower_, model.col_upper_ = costs, [0] * len(costs), [1] * len(costs)
    model.row_lower_, model.row_upper_ = lower, upper
    model.integrality_ = [hs.HighsVarType.kInteger] * len(costs)
    matrix = model.a_matrix_
    matrix.format_, matrix.start_, matrix.index_, matrix.value_ = hs.MatrixFormat.kRowwise, starts, indices, values
    solver = hs.Highs()
    for key, value in (("output_flag", False), ("threads", 1), ("random_seed", 19),
                       ("time_limit", float(time_limit)), ("mip_rel_gap", 0.0), ("mip_abs_gap", 0.0)):
        if solver.setOptionValue(key, value) != hs.HighsStatus.kOk:
            raise ValueError(f"Bad solver option {key}")
    if solver.passModel(model) != hs.HighsStatus.kOk:
        raise ValueError("HiGHS rejected the constraint matrix")
    ready = perf_counter()
    solver.run()
    done = perf_counter()
    status = solver.getModelStatus()
    info, sol = solver.getInfo(), solver.getSolution()
    bound = info.mip_dual_bound
    out = dict(status=solver.modelStatusToString(status), columns=len(costs), rows=len(lower),
               nodes=info.mip_node_count, build_s=ready-started, solve_s=done-ready,
               dual=bound if isfinite(bound) else None, cost=None)
    if sol.value_valid and info.primal_solution_status == hs.SolutionStatus.kSolutionStatusFeasible:
        selected = {}
        for voter, cols in columns.items():
            chosen = [col - cols.start for col in cols if sol.col_value[col] > .5]
            if len(chosen) != 1:
                raise ValueError("Invalid integer incumbent")
            selected[voter] = chosen[0]
        purchased = [j for j in range(len(instance.offers)) if sol.col_value[j] > .5]
        price = verify(instance, selected, purchased)
        if abs(info.objective_function_value - price) > 1.e-5:
            raise ValueError("Incumbent does not reproduce objective")
        if status == hs.HighsModelStatus.kOptimal and abs(bound - price) > 1.e-5:
            raise ValueError("Optimality bound mismatch")
        out.update(cost=price, selected=selected, purchased=purchased)
    return out
