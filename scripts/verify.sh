#!/bin/sh
set -eu
script_dir=$(CDPATH= cd "$(dirname "$0")" && pwd)
tasselli_dotnet=${DOTNET_HOST_PATH:-dotnet}
exec "$tasselli_dotnet" run --project "$script_dir/../build/Tasselli.Build" \
    -p:RestoreLockedMode=true -- "$@"
