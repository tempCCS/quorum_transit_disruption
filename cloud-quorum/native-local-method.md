# Matched local SCION control

The local control uses the regional test's SCION topology, official protocol binaries, quorum workload, deadline, and retry policies. All nine ASes run in separate network namespaces on one machine. Each of two collectors polls five signers whose weights are 30, 25, 20, 15 and 10. It counts a signer once per challenge and requires 67 units within 200 ms. A signer can receive a request through either of two transit ASes. The initial assignment divides 45 units onto the London-designated transit and 55 onto the Toronto-designated transit. These names identify local ASes in this control. The regional run assigns those ASes to the actual cities.

Each collector sends a calibration challenge on both routes to all five signers in 18 rounds, six per condition. A healthy condition uses normal forwarding. During a designated transit's slowdown, the signer holds its signed reply for 240 ms after identifying the received path from its SCION header. It then uses the reverse of that path. Both the regional and local runs place this controlled hold at the application. The background SCION control traffic continues normally.

The default reviewer run uses six blocks per collector. Each group of three blocks covers all three network conditions. Within a block, the collector tests each of five policies five times in randomized order. This gives ten trials per policy and condition per collector, or 300 scored trials across both collectors. Each round keeps its 200 ms quorum deadline and 650 ms observation window. The next round starts as soon as that window closes.

The paper’s archived regional and local deployments spaced rounds 12 seconds apart over two hours. Set `--blocks 24` to reproduce their trial count and seeded condition order with consecutive rounds. The shorter sample exercises the comparison. The archive also captures time variation over the original two-hour window.

## Setup and outputs

Use a Linux x86-64 host with Bash, flock (util-linux), Git, Python 3.12 with `venv`, Go with toolchain downloads enabled (the pinned SCION checkout declares Go 1.26.4), and a local Docker Engine that your account can access. The first build needs internet access. The launcher uses Bazelisk or Bazel 9.1.1 if installed and otherwise installs Bazelisk into the shared build cache. It builds the SCION node image and topology generator from revision `2c6b1976644970af8ab003d54c288c08595cddc3`, builds the Go transport, and installs the Python dependencies in an isolated environment. The workload image contains the packet-capture tools.

Run `bash run-local-scion.sh` from the repository root. Use `--blocks N` for any positive multiple of three. Each additional three blocks adds five trials per policy and condition at each collector. To check just the live setup, use `--calibration-only`. Both modes run 18 calibration rounds at each collector.

Each invocation prints its own directory under `~/quorum-scion-runs/`. For a scored run, open `results/report.md` for the outcome and `results/verification.json` for the audit. For calibration alone, open `results/calibration-check.json`. The launcher removes its containers and Docker bridge when it finishes. Generated keys and per-run files stay in the run directory. Future runs reuse the pinned SCION checkout in `${XDG_CACHE_HOME:-~/.cache}/quorum-scion/`, the Bazel build cache and Docker images.

Set `SCION_RUNS_DIR` to choose another output location or `SCION_SUBNET` to select a free Docker subnet (default `172.31.154.0/24`). To reuse a prepared build, set `SCION_SDK` to the matching upstream checkout with its Bazel-built `testgen` and matching `scion/clab-node:latest` image already loaded. [Topology generator](native-topology/build.py) · [SCION transport](native-transport/main.go)

## Figure 5. Return delays and retry timers

Run `make figure5`. Two collectors each run four randomized blocks. Each block tests four added return delays and eight retry timers, giving eight rounds per setting. The collector holds 30 voting units and needs 67. Signer C holds 40, so its first valid reply completes quorum. In the delay sweep the collector uses the delayed route first. In the timer sweep C receives the primary request but withholds its reply, and the backup adds 120 ms. The regional experiment blocked the primary request before it reached C. Both cases force the collector to wait for the backup. The local sweep adds a 90 ms timer to show where the backup misses the 200 ms deadline on a short local path. Open `results/timing.csv` for the median and the number of timely rounds at each setting.

## Figure 6. Signer contacts at each transit

Run `make figure6`. This run uses the paper’s separate three-transit topology. Docker starts Containerlab in privileged mode. The topology uses `10.68.0.0/16` and `fd00:221::/48`. After calibration, the collector tests two policies in 36 rounds each. One retries C through transit 111 after 10 ms. The other contacts C directly through transit 110 using the additional route. The CSV counts the rounds in which each signer’s outgoing request used each transit, based on the selected SCION path. A signer counts once per transit per round, including when the collector retries. These counts describe the collector’s dispatched contacts. Transit ingress under filtering is a separate measurement in the paper.

## Episode intervals and policy replay

In the full replay bundle, run `python cloud-quorum/episode_analysis.py estimates.json --tex tables.tex` from the root. This computes the five-minute episode intervals, compares the common routing baselines and refits the selective plan while holding out one episode at a time. The JSON also includes optimistic and pessimistic bounds when a tested route was unobserved.
