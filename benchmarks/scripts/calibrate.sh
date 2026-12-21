#!/bin/sh
# Calibration: the empty endpoint of the baseline app (no Tasselli) over
# keep-alive HTTP. Five sequential RTT runs on one connection, then five
# open-loop runs at each rate. Reports the network and generator floor, the
# run-to-run variation, the generator's CPU and steal, and the app host's idle
# state before each run.
#   calibrate.sh [results-dir]
set -eu
here=$(CDPATH= cd "$(dirname "$0")" && pwd)
. "$(dirname "$0")/hosts.sh"
CPUS=${CPUS:-0-5,12-17}
RATES=${RATES:-500 1000 2000 4000}
RUNS=${RUNS:-5}
DURATION=${DURATION:-30}
dir=${1:-calibration-$(date -u +%Y%m%dT%H%MZ)}

ssh "$MINI" "mkdir -p tasselli-bench/results/$dir && cd tasselli-bench && sh src/scripts/mini.sh start baseline > results/$dir/start-baseline.json"
i=1
while [ $i -le "$RUNS" ]; do
    "$here/run.sh" "$dir" "rtt-r$i" --scenario empty --mode rtt --count 2000
    i=$((i + 1))
done
for rate in $RATES; do
    i=1
    while [ $i -le "$RUNS" ]; do
        "$here/run.sh" "$dir" "empty-$rate-r$i" --scenario empty --rate "$rate" \
            --duration "$DURATION" --warmup 5 --conns 64 --workers 256
        i=$((i + 1))
    done
done
ssh "$MINI" "cd tasselli-bench && sh src/scripts/mini.sh stop"
ssh "$NODE" "cd tasselli-bench && DOTNET_ROOT=\$HOME/.dotnet taskset -c $CPUS \$HOME/.dotnet/dotnet loadgen/loadgen.dll summarize results/$dir/*-r[0-9].json > results/$dir/summary.txt"
"$here/fetch.sh" "$dir"
cat "$here/../results/$dir/summary.txt"
