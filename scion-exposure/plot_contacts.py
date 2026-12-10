"""Plot Figure 6 from signed rounds and the AS paths of dispatched requests."""
import argparse
import csv
from pathlib import Path

from matplotlib.figure import Figure

from exposure import round_metrics, verify_archive


def render(folder):
    study, _, cells, _ = verify_archive(folder)
    methods = [("c112-then-c111-10", "Installed routes, 10 ms retry"), ("buy-single", "Purchased route to C")]
    signers = ("B", "C", "D")
    providers = sorted({r["via"] for r in study["routes"]})
    events = [e for e, impaired in study["events"].items() if len(impaired) <= 1]
    canvas = Figure(figsize=(8.1, 2.25), layout="constrained")
    axes = canvas.subplots(1, 2)
    with (folder / "contacts.csv").open("w", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(["policy", "transit", "rounds", *signers, "mean_contacted_weight"])
        for ax, (method, title) in zip(axes, methods):
            rounds = [round_metrics(study, row) for e in events for row in cells[method, e]]
            rows = []
            for transit in providers:
                counts = [sum(transit in r.full_window[s] for r in rounds) for s in signers]
                weight = sum(n * study["weights"][s] for s, n in zip(signers, counts)) / len(rounds)
                writer.writerow([method, transit, len(rounds), *counts, weight])
                rows.append([transit.split(":")[-1], *(f"{n}/{len(rounds)}" for n in counts), f"{weight:g}"])
            ax.axis("off")
            ax.set_title(title, fontsize=11)
            table = ax.table(cellText=rows, colLabels=["Transit", *signers, "Weight"],
                             loc="center", cellLoc="center")
            table.scale(1, 1.4)
            for cell in table.get_celld().values():
                cell.set_linewidth(0.65)
    canvas.supxlabel("Signer contacts per round and mean voting weight on each transit.", fontsize=10)
    canvas.savefig(folder / "contacts.pdf")
    print(folder / "contacts.pdf")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("results", type=Path)
    render(parser.parse_args().results)
