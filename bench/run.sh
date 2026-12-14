#!/usr/bin/env bash
# Microbenchmarks pinned to one CPU, inside the golang image of the Dockerfile.
#
#   ./bench/run.sh CPU        (COUNT, BENCH, BENCHTIME override the defaults)
set -euo pipefail

CPU="${1:?usage: $0 CPU}"
REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"
OUT_DIR="$REPO_DIR/results/bench"
OUT_FILE="$OUT_DIR/$(date -u +%Y%m%dT%H%M%SZ).txt"
IMAGE="$(sed -n 's/^FROM \(golang@sha256:[0-9a-f]*\).*/\1/p' "$REPO_DIR/Dockerfile" | head -1)"
mkdir -p "$OUT_DIR"

docker run --rm --cpuset-cpus="$CPU" \
  -v "$REPO_DIR":/src:ro -w /src \
  -v zt-bench-gocache:/gocache -v zt-bench-gomod:/go/pkg/mod \
  -e GOCACHE=/gocache -e GOFLAGS=-buildvcs=false -e GOTOOLCHAIN=local \
  "$IMAGE" go test -run '^$' -bench "${BENCH:-.}" -benchmem \
  -benchtime "${BENCHTIME:-1s}" -count "${COUNT:-20}" -cpu 1 ./bench/ | tee "$OUT_FILE"
