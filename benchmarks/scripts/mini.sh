#!/bin/sh
# Runs on the app host (the Mini). Starts and stops the benchmark apps,
# records the host's idle state and samples the app process.
#   mini.sh start <baseline|minimal|full> [shipped|raised]
#   mini.sh stop
#   mini.sh seed <minimal|full> <accounts>
#   mini.sh idle <out.txt> [max-wait-seconds] [min-idle-percent]
#   mini.sh metrics <out.json>
#   mini.sh reset <out.json>
#   mini.sh sample <seconds> <out.csv>
set -eu
BENCH=${BENCH:-$HOME/tasselli-bench}
DOTNET=${DOTNET:-$HOME/.dotnet/dotnet}
export DOTNET_ROOT=${DOTNET_ROOT:-$HOME/.dotnet}
export BENCH_HOME=$BENCH
# The generator address, for example 192.0.2.10/32; loopback when unset.
[ -f "$BENCH/trusted-proxies" ] && BENCH_TRUSTED_PROXIES=${BENCH_TRUSTED_PROXIES:-$(cat "$BENCH/trusted-proxies")}
export BENCH_TRUSTED_PROXIES=${BENCH_TRUSTED_PROXIES:-127.0.0.1/32}
export DOTNET_CLI_TELEMETRY_OPTOUT=1
PATH=$HOME/.dotnet:/usr/local/bin:/opt/homebrew/bin:$PATH
cd "$BENCH"

ms() { perl -MTime::HiRes=time -e 'printf "%d\n", time()*1000'; }

# Stops the app this script started and waits until it has exited.
stop_app() {
    [ -f app.pid ] || return 0
    pid=$(cat app.pid)
    # After a crash or a reboot the number can belong to another process.
    case "$(ps -o command= -p "$pid" 2>/dev/null)" in
    *bench-*.dll*) ;;
    *) rm -f app.pid; return 0 ;;
    esac
    kill "$pid" 2>/dev/null || true
    n=0
    while kill -0 "$pid" 2>/dev/null && [ $n -lt 300 ]; do sleep 0.1; n=$((n + 1)); done
    rm -f app.pid
}

case "$1" in
start)
    app=$2
    export BENCH_LIMITS=${3:-raised}
    stop_app
    t0=$(ms)
    # Run through the shared dotnet host, not the apphost, so no new binary
    # path meets the application firewall.
    nohup "$DOTNET" "$app/bench-$app.dll" > "$app.log" 2>&1 &
    echo $! > app.pid
    until curl -sf -o /dev/null http://127.0.0.1:5080/bench/empty; do
        sleep 0.02
        if ! kill -0 "$(cat app.pid)" 2>/dev/null; then tail -20 "$app.log"; exit 1; fi
    done
    t1=$(ms)
    sleep 10
    rss=$(ps -o rss= -p "$(cat app.pid)" | tr -d ' ')
    printf '{"app":"%s","limits":"%s","pid":%s,"startupMs":%s,"idleRssKbAfter10s":%s}\n' \
        "$app" "$BENCH_LIMITS" "$(cat app.pid)" $((t1 - t0)) "$rss" | tee "start-$app.json"
    ;;
stop)
    stop_app
    ;;
seed)
    "$DOTNET" "$2/bench-$2.dll" seed "$3"
    ;;
idle)
    out=$2; wait=${3:-0}; want=${4:-85}
    end=$(( $(date +%s) + wait ))
    while :; do
        idle=$(top -l 2 -n 0 -s 2 | grep "CPU usage" | tail -1 | sed -E 's/.* ([0-9.]+)% idle.*/\1/')
        ok=$(echo "$idle >= $want" | bc)
        [ "$ok" = 1 ] && break
        [ "$(date +%s)" -ge "$end" ] && break
        sleep 10
    done
    {
        echo "time: $(date -u +%FT%TZ)"
        echo "cpu idle percent (2 s sample): $idle (wanted >= $want)"
        echo "load average: $(sysctl -n vm.loadavg)"
        echo "top processes:"
        ps -Ao pcpu,rss,comm -r | head -8
        echo "containers:"
        docker stats --no-stream --format '{{.Name}} {{.CPUPerc}} {{.MemUsage}}' 2>/dev/null || true
    } > "$out"
    cat "$out"
    ;;
metrics)
    curl -sf http://127.0.0.1:5081/bench/metrics > "$2"
    ;;
reset)
    curl -sf -X POST http://127.0.0.1:5081/bench/reset > "$2" || echo '{}' > "$2"
    curl -sf -X POST http://127.0.0.1:5081/bench/reset-detection >> "$2" || true
    # Vacuum the bench database after the mass delete, so autovacuum does not
    # start in the middle of the next run. Only the bench database.
    if [ -f "$BENCH/pg-container" ]; then
        docker exec "$(cat "$BENCH/pg-container")" psql -q -U postgres -d tasselli_bench -c 'VACUUM (ANALYZE)' >/dev/null
    fi
    ;;
sample)
    # Every second: wall clock in ms, the app's RSS, and its metrics snapshot
    # (CPU seconds, allocations, GC, database commands), one JSON line each,
    # so the measured window can be cut out and growth over a soak is visible.
    secs=$2; out=$3; pid=$(cat app.pid)
    : > "$out"
    # The database runs apart from the app; its container's CPU and memory
    # go to a side file every 2 s (one short docker stats call each).
    pg=
    [ -f "$BENCH/pg-container" ] && pg=$(cat "$BENCH/pg-container")
    i=0
    while [ $i -lt "$secs" ] && kill -0 "$pid" 2>/dev/null; do
        rss=$(ps -o rss= -p "$pid" | tr -d ' ')
        m=$(curl -sf http://127.0.0.1:5081/bench/metrics || echo null)
        echo "{\"epochMs\":$(ms),\"rssKb\":${rss:-0},\"metrics\":$m}" >> "$out"
        if [ -n "$pg" ] && [ $((i % 2)) -eq 0 ]; then
            (line=$(docker stats --no-stream --format '{{.CPUPerc}} {{.MemUsage}}' "$pg" 2>/dev/null) &&
                echo "$(ms) $line" >> "${out%.jsonl}.db.txt") &
        fi
        sleep 1
        i=$((i + 1))
    done
    ;;
*)
    echo "unknown command $1" >&2
    exit 2
    ;;
esac
