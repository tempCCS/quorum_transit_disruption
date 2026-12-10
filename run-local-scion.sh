#!/usr/bin/env bash
set -euo pipefail

usage() { echo 'Usage: bash run-local-scion.sh [--blocks N | --calibration-only | --figure5 | --figure6]'; }
mode=score
blocks=6
case "$#:${1:-}" in
    0:) ;;
    1:--help) usage; exit 0 ;;
    1:--calibration-only) mode=--calibration-only ;;
    1:--figure5|1:--figure6) mode=$1 ;;
    2:--blocks)
        blocks=$2
        if [[ ! $blocks =~ ^[1-9][0-9]*$ ]] || (( blocks % 3 != 0 )); then
            echo '--blocks must be a positive multiple of 3.' >&2; exit 2
        fi ;;
    *) usage >&2; exit 2 ;;
esac

fail() { echo "$*" >&2; exit 1; }
[[ $(uname -sm) == 'Linux x86_64' ]] || fail 'Use a Linux x86-64 host.'
for tool in docker python3.12 git go flock; do
    command -v "$tool" >/dev/null || fail "Install $tool before running the local experiment."
done
docker info >/dev/null || fail 'Start Docker Engine and give your user Docker access.'
repo=$(cd "$(dirname "$0")" && pwd)
mkdir -p "${SCION_RUNS_DIR:=$HOME/quorum-scion-runs}"
run=$(mktemp -d "$(realpath "$SCION_RUNS_DIR")/run-XXXXXXXX")
export SCION_RUN_PREFIX="qreview-$(cat /proc/sys/kernel/random/uuid)"
echo "Run directory: $run"
python3.12 -m venv "$run/venv"
python="$run/venv/bin/python"
"$python" -m pip install -r "$repo/requirements.txt"

revision=2c6b1976644970af8ab003d54c288c08595cddc3
cache="${XDG_CACHE_HOME:-$HOME/.cache}/quorum-scion/$revision"
mkdir -p "$cache"
exec 9>"$cache/build.lock"
flock 9
if [[ -n ${SCION_SDK:-} ]]; then
    sdk=$(realpath "$SCION_SDK")
else
    sdk="$cache/scion"
    git init -q "$sdk"
    if ! git -C "$sdk" rev-parse --verify -q HEAD >/dev/null; then
        git -C "$sdk" fetch -q --depth 1 https://github.com/scionproto/scion.git "$revision"
        git -C "$sdk" checkout -q --detach FETCH_HEAD
    fi
fi
[[ $(git -C "$sdk" rev-parse HEAD) == "$revision" ]] || fail "SCION checkout must be at $revision."
testgen="$sdk/bazel-bin/testing/clab/cmd/testgen/testgen_/testgen"
image_id=$(docker image inspect -f '{{.Id}}' scion/clab-node:latest 2>/dev/null || true)
if [[ ! -x $testgen || -z $image_id || ( -z ${SCION_SDK:-} && $image_id != "$(cat "$cache/node-image" 2>/dev/null || true)" ) ]]; then
    if command -v bazelisk >/dev/null; then bazel=bazelisk
    elif command -v bazel >/dev/null; then bazel=bazel
    else
        GOBIN="$cache/bin" go install github.com/bazelbuild/bazelisk@v1.27.0
        bazel="$cache/bin/bazelisk"
    fi
    # Upstream config points at a developer-local Bazel cache.
    bazel_flags=(--remote_cache= --experimental_remote_downloader=)
    (
        cd "$sdk"
        "$bazel" --max_idle_secs=30 run "${bazel_flags[@]}" //testing/clab:clab_node.load
        "$bazel" --max_idle_secs=30 build "${bazel_flags[@]}" //testing/clab/cmd/testgen
    )
    if [[ -z ${SCION_SDK:-} ]]; then
        docker image inspect -f '{{.Id}}' scion/clab-node:latest > "$cache/node-image"
    fi
fi
exec 9>&-
if [[ $mode == --figure6 ]]; then
    state="$run/contact-topology"
    sh "$repo/scion-grants/vote/build.sh" "$sdk" "$run/vote"
    "$python" -m pip install -r "$repo/cloud-quorum/requirements-plot.txt"
    cleanup_contacts() {
        if [[ -f "$state/manifest.json" ]]; then "$python" "$repo/scion-grants/lab.py" down --state "$state"; fi
    }
    trap cleanup_contacts EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    "$python" "$repo/scion-grants/lab.py" up --state "$state" --testgen "$testgen" --short-path-cache
    "$python" "$repo/scion-switching/switching.py" run --figure6 --state "$state" --binary "$run/vote" --out "$run/results"
    "$python" "$repo/scion-exposure/plot_contacts.py" "$run/results"
    echo "Results: $run/results"
    exit 0
fi
cd "$repo/cloud-quorum"
sh native-transport/build.sh "$sdk" "$run/transport"
docker build -t qregion-workload:local -f native-topology/workload.Dockerfile native-topology

workload() {
    "$python" native_local.py "$1" --blocks "$blocks" --state "$run/work" --archive "$run/results" --transport "$run/evidence"
}
trap 'workload teardown >&2' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
"$python" native-topology/local.py --name "$SCION_RUN_PREFIX" up --state "$run/topology" \
    --testgen "$testgen" --subnet "${SCION_SUBNET:-172.31.154.0/24}"
"$python" native-transport/local.py --prefix "$SCION_RUN_PREFIX" up --hosts "$run/topology/hosts.json" \
    --output "$run/evidence" --binary "$run/transport"
if [[ $mode == --figure5 ]]; then
    "$python" -m pip install -r "$repo/cloud-quorum/requirements-plot.txt"
    "$python" local_sweep.py run "$run"
    echo "Results: $run/results"
    exit 0
fi
workload prepare
workload calibrate
if [[ $mode == --calibration-only ]]; then
    for collector in c1 c2; do
        [[ $(docker wait "$SCION_RUN_PREFIX-app-$collector-calibration") == 0 ]] || fail "$collector calibration failed."
    done
    workload collect
    "$python" native_verify.py "$run/results" --partial --output "$run/results/calibration-check.json"
    "$python" - "$run/results/calibration-check.json" <<'PY'
import json
import sys

with open(sys.argv[1]) as source:
    result = json.load(source)
capture = result["capture"]
if result["calibration_rounds"] != 36 or not capture["transit_ingress"] or not capture["verified_reply_paths"]:
    sys.exit("Incomplete local calibration. Inspect the run directory.")
print(f"36 calibration rounds, {capture['transit_ingress']} captured requests, "
      f"{capture['verified_reply_paths']} verified replies.")
PY
else
    workload monitor
    trap - EXIT
fi
echo "Results: $run/results"
if [[ $mode != --calibration-only ]]; then
    printf 'Plot from the repository root: make plot RESULTS=%q\n' "$run/results"
fi
