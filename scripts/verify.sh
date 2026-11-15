#!/bin/sh
set -eu
script_dir=$(CDPATH= cd "$(dirname "$0")" && pwd)
foundation_dotnet=${DOTNET_HOST_PATH:-dotnet}
exec "$foundation_dotnet" run --project "$script_dir/../build/Fabricators.Build" \
    -p:RestoreLockedMode=true -- "$@"
