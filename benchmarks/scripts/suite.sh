#!/bin/sh
# The full benchmark suite for one app. Not part of calibration: run it only
# in an agreed window. Each step resets the app's run state first.
#   suite.sh <minimal|full> <load|saturation|shipped|soak> [results-dir]
#
# load        low, medium and high rates per scenario, RUNS runs each
# saturation  rising rates until errors or the latency knee, one run each
# shipped     the shipped limits from one client address: the login path a
#             single-address flood gets (429 after the network limit)
# soak        SOAK_SCENARIO at SOAK_RATE for SOAK_SECONDS (default 30 min)
# knee        login between 50 and 100 per second, where the baseline started
#             to time out, RUNS runs each
# warm        login at 50 per second right after a run of wrong passwords,
#             without a reset, so the limiter rows already exist
#
# The padded routes (reset, email-link) answer after their 400 ms minimum
# duration by design; report them separately from the work routes.
set -eu
here=$(CDPATH= cd "$(dirname "$0")" && pwd)
. "$(dirname "$0")/hosts.sh"
RUNS=${RUNS:-5}
DURATION=${DURATION:-60}
ACCOUNTS=${ACCOUNTS:-20000}
XFF=${XFF:-4096}
app=$1; set=$2
dir=${3:-$app-$set-$(date -u +%Y%m%dT%H%MZ)}

# scenario: low medium high | saturation ladder | workers conns
ladder() {
    case "$1" in
    empty) echo "500 2000 4000|2000 4000 6000 8000 10000|256 64" ;;
    me | state) echo "200 1000 3000|1000 2000 3000 4000 6000 8000|512 128" ;;
    honeypot) echo "200 1000 3000|1000 2000 4000 6000|256 64" ;;
    login | login-wrong | login-unknown) echo "10 50 100|50 100 150 200 250 300 400|1024 256" ;;
    reset | email-link) echo "10 50 200|200 400 800 1200 1600|2048 1024" ;;
    esac
}
scenarios="empty me state login login-wrong login-unknown"
[ "$app" = full ] && scenarios="$scenarios reset email-link honeypot"

start() {
    ssh "$MINI" "mkdir -p tasselli-bench/results/$dir && cd tasselli-bench && sh src/scripts/mini.sh start $app $1 > results/$dir/start-$app-$1.json"
}
run() {
    label=$1; scenario=$2; rate=$3; workers=$4; conns=$5; shift 5
    "$here/run.sh" "$dir" "$label" --scenario "$scenario" --rate "$rate" \
        --duration "$DURATION" --warmup 10 --workers "$workers" --conns "$conns" \
        --accounts "$ACCOUNTS" --xff "$XFF" "$@" ||
        echo "== run $label failed, continuing" >&2
}

case "$set" in
load)
    start raised
    for s in $scenarios; do
        l=$(ladder "$s"); rates=${l%%|*}; wc=${l##*|}
        for rate in $rates; do
            i=1
            while [ $i -le "$RUNS" ]; do
                # shellcheck disable=SC2086
                run "$s-$rate-r$i" "$s" "$rate" $wc
                i=$((i + 1))
            done
        done
    done
    ;;
saturation)
    start raised
    for s in $scenarios; do
        l=$(ladder "$s"); rest=${l#*|}; rates=${rest%%|*}; wc=${l##*|}
        for rate in $rates; do
            # shellcheck disable=SC2086
            run "sat-$s-$rate-r1" "$s" "$rate" $wc
        done
    done
    ;;
shipped)
    start shipped
    # One address, shipped limits: password.network admits 300 per 15
    # minutes, then 429.
    XFF=0 DURATION=300 run "shipped-login-r1" login 2 64 16
    ;;
knee)
    start raised
    for rate in 60 70 80 90; do
        i=1
        while [ $i -le "$RUNS" ]; do
            run "knee-login-$rate-r$i" login "$rate" 1024 256
            i=$((i + 1))
        done
    done
    ;;
warm)
    start raised
    i=1
    while [ $i -le "$RUNS" ]; do
        export KEEP_STATE=0
        run "warm-fill-r$i" login-wrong 50 1024 256
        export KEEP_STATE=1
        run "warm-login-50-r$i" login 50 1024 256
        i=$((i + 1))
    done
    export KEEP_STATE=0
    ;;
soak)
    start raised
    SOAK_SCENARIO=${SOAK_SCENARIO:-login}
    SOAK_RATE=${SOAK_RATE:-50}
    DURATION=${SOAK_SECONDS:-1800}
    l=$(ladder "$SOAK_SCENARIO"); wc=${l##*|}
    # shellcheck disable=SC2086
    run "soak-$SOAK_SCENARIO-$SOAK_RATE-r1" "$SOAK_SCENARIO" "$SOAK_RATE" $wc
    ;;
*)
    echo "unknown set $set" >&2
    exit 2
    ;;
esac
ssh "$MINI" "cd tasselli-bench && sh src/scripts/mini.sh stop"
"$here/summarize.sh" "$dir"
