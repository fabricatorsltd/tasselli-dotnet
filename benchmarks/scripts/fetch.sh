#!/bin/sh
# Copies a results directory from both hosts into benchmarks/results/.
#   fetch.sh <results-dir>
set -eu
. "$(dirname "$0")/hosts.sh"
here=$(CDPATH= cd "$(dirname "$0")/.." && pwd)
mkdir -p "$here/results/$1"
rsync -a "$MINI:tasselli-bench/results/$1/" "$here/results/$1/"
rsync -a "$NODE:tasselli-bench/results/$1/" "$here/results/$1/"
