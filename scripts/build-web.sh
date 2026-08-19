#!/bin/sh

set -eu

script_directory=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
project_root=$(CDPATH= cd -- "$script_directory/.." && pwd)
web_directory="$project_root/web"

if ! command -v npm >/dev/null 2>&1; then
    echo "Error: npm is required to build the web UI." >&2
    exit 1
fi

if [ ! -d "$web_directory/node_modules" ]; then
    echo "Error: frontend dependencies are missing; run 'npm --prefix web ci' first." >&2
    exit 1
fi

npm --prefix "$web_directory" run build

if [ ! -f "$web_directory/build/index.html" ]; then
    echo "Error: the frontend build completed without web/build/index.html." >&2
    exit 1
fi

echo "Compiled web UI written to $web_directory/build"
