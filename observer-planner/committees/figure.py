"""Draw the two contract-planning panels from the validator-level CAIDA study."""
import argparse
import json
from pathlib import Path
from statistics import median

import matplotlib.pyplot as plt

HERE = Path(__file__).resolve().parent


def draw(output, directory=HERE):
    rows = json.loads((directory / "contract-results.json").read_text())
    conditions = [(assignment, cap) for assignment in ("common", "random") for cap in (100, 40)]
    with plt.rc_context({"font.size": 9, "pdf.fonttype": 42}):
        fig, axes = plt.subplots(1, 2, figsize=(7, 2.6), layout="constrained")
        for panel, ax in enumerate(axes):
            for chain, label, offset, color, marker in (
                ("Sui", "Sui", -.12, "#006777", "o"),
                ("Solana", "Solana-weighted counterfactual", .12, "#a43b19", "s"),
            ):
                for i, (assignment, cap) in enumerate(conditions):
                    values = []
                    for r in rows:
                        if (r["chain"], r["assignment"], r["cap"], r["reach"]) != (chain, assignment, cap, 1):
                            continue
                        if r["events"] != {"Sui": 156, "Solana": 194}[chain]:
                            continue
                        values.append(len(r["contracts"]) if panel == 0 else sum(r["peak_mbps"].values()))
                    assert len(values) == (1 if assignment == "common" else 5)
                    center = median(values)
                    ax.errorbar(i + offset, center,
                                yerr=[[center - min(values)], [max(values) - center]],
                                marker=marker, color=color, capsize=4, linestyle="none",
                                label=label if i == 0 else None)
            ax.set_xticks(range(4), ["Shared\nuncapped", "Shared\n40%", "Random\nuncapped", "Random\n40%"])
            ax.set_xlim(-.5,3.5)
            ax.spines[["right", "top"]].set_visible(False)
            ax.grid(axis="y", linewidth=.5, alpha=.4)
            ax.tick_params(labelsize=8)
        axes[0].set(title="(a) Additional provider contracts", ylabel="Minimum contract count", yticks=[0,1,2], ylim=(-.15,2.55))
        axes[1].set(title="(b) Aggregate purchased capacity", ylabel="Reserved capacity (Mb/s)")
        handles, labels = axes[0].get_legend_handles_labels()
        fig.legend(handles, labels, loc="outside lower center", ncols=2, fontsize=8, frameon=False)
        fig.savefig(output, metadata={"CreationDate": None, "ModDate": None})
        plt.close(fig)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("output", type=Path)
    cli.add_argument("--recompute", action="store_true")
    args = cli.parse_args()
    directory = HERE
    if args.recompute:
        from contracts import main
        directory = args.output.resolve().parent
        main(directory)
    draw(args.output, directory)
