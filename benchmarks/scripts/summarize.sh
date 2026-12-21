#!/bin/sh
# Fetches a results directory from both hosts, then summarizes it on the app
# host, where the per-second samples live next to the generator results:
# median and CV of the latency percentiles, error rate, generator CPU and
# steal, and the app's CPU, allocations and database commands per request.
#   summarize.sh <results-dir>
set -eu
. "$(dirname "$0")/hosts.sh"
here=$(CDPATH= cd "$(dirname "$0")/.." && pwd)
"$here/scripts/fetch.sh" "$1"
rsync -a "$here/results/$1/" "$MINI:tasselli-bench/results/$1/"
# sh on the remote side: its globs stay literal when nothing matches, and
# summarize skips names that are not files.
ssh "$MINI" "sh -c 'cd tasselli-bench && DOTNET_ROOT=\$HOME/.dotnet \$HOME/.dotnet/dotnet loadgen/loadgen.dll summarize results/$1/*-r[0-9].json results/$1/*-r[0-9][0-9].json'" \
    > "$here/results/$1/summary.txt" || true
cat "$here/results/$1/summary.txt"
