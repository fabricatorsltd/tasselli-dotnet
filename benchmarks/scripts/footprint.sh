#!/bin/sh
# Startup time and idle RSS: starts each app RUNS times on an idle host and
# keeps the start record (time to the first answered request, RSS 10 s later).
#   footprint.sh [results-dir]
set -eu
. "$(dirname "$0")/hosts.sh"
RUNS=${RUNS:-5}
APPS=${APPS:-baseline minimal full}
dir=${1:-footprint-$(date -u +%Y%m%dT%H%MZ)}
here=$(CDPATH= cd "$(dirname "$0")" && pwd)
for app in $APPS; do
    i=1
    while [ $i -le "$RUNS" ]; do
        ssh "$MINI" "mkdir -p tasselli-bench/results/$dir && cd tasselli-bench &&
            sh src/scripts/mini.sh idle results/$dir/$app-r$i.idle.txt 300 85 >/dev/null &&
            sh src/scripts/mini.sh start $app > results/$dir/start-$app-r$i.json &&
            sh src/scripts/mini.sh metrics results/$dir/idle-$app-r$i.json &&
            sh src/scripts/mini.sh stop"
        i=$((i + 1))
    done
done
"$here/fetch.sh" "$dir"
