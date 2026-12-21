#!/bin/sh
# One measured run, driven from a controller that only needs ssh. It records
# the app host's idle state, resets the app's run state, snapshots the app's
# counters, samples its CPU and RSS every second, runs the generator pinned to
# its CPU set, then snapshots the counters again.
#   run.sh <results-dir> <label> [loadgen options...]
# Environment: MINI, NODE (ssh targets), CPUS (generator CPU list),
# IDLE_WAIT (seconds to wait for an idle host), IDLE_MIN (idle percent).
# KEEP_STATE=1 skips the reset, so the run starts with the limiter rows and
# sessions the run before it left.
set -eu
. "$(dirname "$0")/hosts.sh"
CPUS=${CPUS:-0-5,12-17}
IDLE_WAIT=${IDLE_WAIT:-300}
IDLE_MIN=${IDLE_MIN:-85}
dir=$1; label=$2; shift 2

# Stop the sampler and take the after snapshot even when the generator fails.
finish() {
    # Let the sampler write one more line after the last answer.
    sleep 2
    ssh "$MINI" "cd tasselli-bench && kill \$(cat results/$dir/.sampler 2>/dev/null) 2>/dev/null; rm -f results/$dir/.sampler;
        if curl -sf -o /dev/null http://127.0.0.1:5081/bench/metrics; then sh src/scripts/mini.sh metrics results/$dir/$label.after.json; fi"
}
trap finish EXIT

ssh "$MINI" "mkdir -p tasselli-bench/results/$dir && cd tasselli-bench &&
    sh src/scripts/mini.sh idle results/$dir/$label.idle.txt $IDLE_WAIT $IDLE_MIN >/dev/null &&
    if curl -sf -o /dev/null http://127.0.0.1:5081/bench/metrics; then
        if [ \"${KEEP_STATE:-0}\" != 1 ]; then sh src/scripts/mini.sh reset results/$dir/$label.reset.json; fi &&
        sh src/scripts/mini.sh metrics results/$dir/$label.before.json; fi &&
    (nohup sh src/scripts/mini.sh sample 7200 results/$dir/$label.samples.jsonl </dev/null >/dev/null 2>&1 & echo \$! > results/$dir/.sampler)"

ssh "$NODE" "mkdir -p tasselli-bench/results/$dir && cd tasselli-bench &&
    DOTNET_ROOT=\$HOME/.dotnet taskset -c $CPUS \$HOME/.dotnet/dotnet loadgen/loadgen.dll \
    --url $APP_URL --cpus $CPUS --label $label --out results/$dir/$label.json $*"

