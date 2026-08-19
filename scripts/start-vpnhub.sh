#!/bin/sh

set -eu

script_directory=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
project_root=$(CDPATH= cd -- "$script_directory/.." && pwd)
python="$project_root/.venv/bin/python"
compiled_index="$project_root/web/build/index.html"

if [ ! -x "$python" ]; then
    echo "Error: project virtual environment not found at $python." >&2
    echo "Create it and install the project dependencies before starting VPN Hub." >&2
    exit 1
fi

if [ ! -f "$compiled_index" ]; then
    echo "Error: compiled web UI not found at $compiled_index." >&2
    echo "Run scripts/build-web.sh before starting VPN Hub." >&2
    exit 1
fi

cd "$project_root"
exec "$python" -m vpnhub.tray "$@"
