#!/usr/bin/env bash
# Host preparation for measurements (Linux). Nothing here survives a reboot.
#
#   sudo ./deploy/host-setup.sh --apply 0-3   # interrupts on CPUs 0-3, performance governor, swap off
#   ./deploy/host-setup.sh --k6               # extract the pinned k6 binary to bin/k6
set -euo pipefail

REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"

case "${1:-}" in
  --apply)
    cpus="${2:?usage: $0 --apply SYSTEM_CPUS}"
    systemctl stop irqbalance 2>/dev/null || true
    moved=0
    for f in /proc/irq/[0-9]*/smp_affinity_list; do
      # per-CPU and managed interrupts cannot be moved
      echo "$cpus" > "$f" 2>/dev/null && moved=$((moved + 1)) || true
    done
    echo "interrupts moved to CPUs $cpus: $moved"
    for f in /sys/devices/system/cpu/cpu[0-9]*/cpufreq/scaling_governor; do
      [[ -w "$f" ]] && echo performance > "$f" || true
    done
    swapoff -a
    ;;
  --k6)
    image="$(cat "$REPO_DIR/load/K6_IMAGE")"
    mkdir -p "$REPO_DIR/bin"
    id="$(docker create "$image")"
    docker cp "$id:/usr/bin/k6" "$REPO_DIR/bin/k6"
    docker rm "$id" >/dev/null
    ;;
  *)
    echo "usage: $0 --apply SYSTEM_CPUS | --k6" >&2
    exit 1
    ;;
esac
