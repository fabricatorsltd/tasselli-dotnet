# Sourced by the controller scripts. Set MINI (app host), NODE (generator)
# and APP_URL in the environment or in benchmarks/hosts.env, which is not
# committed:
#   MINI=user@app-host
#   NODE=user@generator
#   APP_URL=http://app-host:5080
here_hosts=$(CDPATH= cd "$(dirname "$0")/.." && pwd)
# shellcheck disable=SC1091
[ -f "$here_hosts/hosts.env" ] && . "$here_hosts/hosts.env"
: "${MINI:?set MINI to the app host (user@host)}"
: "${NODE:?set NODE to the generator (user@host)}"
: "${APP_URL:=http://${MINI#*@}:5080}"
