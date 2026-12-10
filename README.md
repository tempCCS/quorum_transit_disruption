# Can You Hear Two Thirds of Us? Reaching Quorum under Transit Disruptions

## Run the local SCION experiment

On a Linux x86-64 machine with Docker Engine, Git, Go and Python 3.12, run this command from the repository root.

```sh
bash run-local-scion.sh
```

Two collectors request signed votes from five validators. Each collector tries five routing policies with both paths healthy and with each transit delayed in turn. Ten trials per combination give 300 scored rounds. On the test machine, the run took 2 min 22 s with SCION already built.

To run 1,200 scored rounds, use `bash run-local-scion.sh --blocks 24`. The first build takes extra time. [Testbed setup and experiment details](cloud-quorum/native-local-method.md)

## Plot time to quorum

The launcher prints the plot command with your results directory filled in.

```sh
make plot RESULTS=/path/to/run/results
```

Open `quorum-time.pdf` in the results directory. As in Figure 2, the curves show how many rounds reached quorum using the primary route alone or retrying after 35 ms. Read each curve at 200 ms to find the percentage that met the deadline.

## Run the other local figures

| Paper figure | Command | Output in the printed results directory |
| --- | --- | --- |
| Figure 5. How long can the collector wait before retrying? | `make figure5` | `timing.pdf`, `timing.csv` |
| Figure 6. Which signers does each transit carry? | `make figure6` | `contacts.pdf`, `contacts.csv` |

Each command starts a fresh local SCION network, collects signed replies and draws its figure. Figure 5 shows local timing. The regional curves use the archived VM measurements. Use `make figure3` after installing the Python dependencies below to rerun the offline contract and capacity study.

## Run the offline analyses

Install the Python dependencies once, then run any command in the table.

```sh
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
```

| Command | What it measures | Output |
| --- | --- | --- |
| `make figure3` | Computes the minimum number of contracts and the purchased bandwidth for both committee snapshots. | `build/figure3/costs.pdf` and the underlying JSON files |
| `make planner` | Finds the cheapest backup plan for 10 and 100 simulated voters. Reports its hourly cost and how long the search took. | `build/scale.json` |
| `make providers` | Computes contract counts, purchased bandwidth, and provider concentration for both graphs. | `build/figure3/contract-results.json`, `build/concentration.json` |
| `make wan` | Optional archived timer comparison using RIPE Atlas anycast measurements. | `build/timers.json` |

For cumulative transit exposure, run `cd observer-planner/committees`, then `python provider_history.py contract-plans.json`. Compare the output with `provider-history.json`.

The provider analysis uses the committee and network snapshots included here. The optional timer comparison downloads RIPE Atlas measurements for an earlier replay.
