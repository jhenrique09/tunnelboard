#!/usr/bin/env bash
set -euo pipefail

npm --prefix web ci
npm --prefix web run check
npm --prefix web test
npm --prefix web run build
