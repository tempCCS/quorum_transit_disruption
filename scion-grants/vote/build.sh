#!/bin/sh
# Build against the same SCION revision as the localnet node image.
set -eu
if [ "$#" -ne 2 ]; then
    echo 'usage: sh build.sh /path/to/scion /path/to/output-binary' >&2
    exit 2
fi
source_dir=$(realpath "$1")
binary=$(realpath -m "$2")
program=$(realpath "$(dirname "$0")/main.go")
expected=2c6b1976644970af8ab003d54c288c08595cddc3
test "$(git -C "$source_dir" rev-parse HEAD)" = "$expected" || {
    echo "SCION checkout must use commit $expected" >&2
    exit 1
}
git -C "$source_dir" diff --quiet HEAD -- || {
    echo 'SCION checkout has modified tracked files' >&2
    exit 1
}
cd "$source_dir"
CGO_ENABLED=0 go build -trimpath -mod=readonly -o "$binary" "$program"
