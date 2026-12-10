#!/bin/sh
set -eu
if [ "$#" -ne 2 ]; then
    echo "usage: sh build.sh /path/to/scion-checkout /path/to/output" >&2
    exit 2
fi
sdk=$(realpath "$1")
out=$(realpath -m "$2")
src=$(realpath "$(dirname "$0")/main.go")
test "$(git -C "$sdk" rev-parse HEAD)" = "2c6b1976644970af8ab003d54c288c08595cddc3"
git -C "$sdk" diff --quiet HEAD --
cd "$sdk"
CGO_ENABLED=0 go test -mod=readonly "$src" "$(dirname "$src")/main_test.go"
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -mod=readonly -o "$out" "$src"
