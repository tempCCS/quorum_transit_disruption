"""Plot time to quorum from one completed local SCION run using the Figure 2 estimator."""

import argparse
from pathlib import Path

from matplotlib.figure import Figure

from extended_verify import COLLECTORS, records
from native_verify import step_points, verify
from worker import HORIZON


def plot(results):
    audit = verify(results)
    deadline = audit["deadline_ms"]
    samples = {"primary": [], "retry-all": []}
    for collector in COLLECTORS:
        for row in records(results / f"{collector}.jsonl", partial=False):
            if row["policy"] in samples:
                samples[row["policy"]].append(row["quorum_ms"])

    fig = Figure(figsize=(6.8, 3.7), layout="constrained")
    ax = fig.subplots()
    for policy, label, color, style in (
        ("primary", "Primary routes only", "#975811", "--"),
        ("retry-all", "Retry after 35 ms", "#126878", "-"),
    ):
        times = samples[policy]
        timely = sum(t is not None and t <= deadline for t in times)
        groups = [g for g in audit["groups"] if g["condition"] == "all" and g["policy"] == policy]
        if (len(times), timely) != (sum(g["rounds"] for g in groups), sum(g["timely"] for g in groups)):
            raise ValueError(f"Deadline count for {policy} disagrees with signed-round verification")
        x, y = zip(*step_points(times))
        ax.step(x, y, where="post", color=color, linestyle=style, linewidth=2,
                label=f"{label}  ({timely}/{len(times)} by deadline)")
    ax.axvline(deadline, color="#444444", linestyle=":", label=f"{deadline} ms deadline")
    ax.set(xlim=(0, HORIZON * 1000), ylim=(0, 103), xticks=[0, 100, 200, 300, 400, 500, 650],
           yticks=[0, 25, 50, 75, 100], xlabel="Elapsed time (ms)",
           ylabel="Rounds reaching quorum (%)")
    ax.grid(axis="y", color="#dddddd", linewidth=0.6)
    ax.spines[["top", "right"]].set_visible(False)
    ax.legend(loc="lower right", fontsize=9, framealpha=1)
    fig.supxlabel("Time to quorum on local SCION paths, pooled across both collectors and all three conditions.",
                  fontsize=9)
    output = results / "quorum-time.pdf"
    fig.savefig(output)
    print(output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("results", type=Path)
    args = parser.parse_args()
    if not (args.results / "schedule.json").is_file():
        parser.error("Choose the results directory of a scored SCION run.")
    plot(args.results)
