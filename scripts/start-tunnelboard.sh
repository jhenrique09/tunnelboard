#!/bin/sh

set -eu

foreground=false
case "${1-}" in
    --foreground)
        foreground=true
        shift
        ;;
    -h|--help)
        foreground=true
        ;;
esac

script_directory=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
project_root=$(CDPATH= cd -- "$script_directory/.." && pwd)
python="$project_root/.venv/bin/python"
compiled_index="$project_root/web/build/index.html"

if [ ! -x "$python" ]; then
    echo "Error: project virtual environment not found at $python." >&2
    echo "Create it and install the project dependencies before starting TunnelBoard." >&2
    exit 1
fi

if [ ! -f "$compiled_index" ]; then
    echo "Error: compiled web UI not found at $compiled_index." >&2
    echo "Run scripts/build-web.sh before starting TunnelBoard." >&2
    exit 1
fi

cd "$project_root"

if [ "$(uname -s)" = "Darwin" ] && [ "$foreground" = false ]; then
    log_directory="$project_root/data/logs"
    log_file="$log_directory/tray.log"
    umask 077
    mkdir -p "$log_directory"
    nohup "$python" -m tunnelboard.tray "$@" </dev/null >>"$log_file" 2>&1 &
    exit 0
fi

exec "$python" -m tunnelboard.tray "$@"
