#!/usr/bin/env bash
set -euo pipefail

cd routing-service
go test -race ./...
