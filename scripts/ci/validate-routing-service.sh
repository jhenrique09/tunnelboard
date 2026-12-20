#!/usr/bin/env bash
set -euo pipefail

cd routing-service
go test -race ./...
for goos in linux windows darwin; do
  GOOS="$goos" go vet ./...
done
