#!/usr/bin/env bash
set -euo pipefail

go_series="${GO_VERSION_SERIES:-1.27}"
if ! [[ "$go_series" =~ ^[0-9]+[.][0-9]+$ ]]; then
  echo "GO_VERSION_SERIES must be a major.minor version" >&2
  exit 1
fi
if command -v go >/dev/null 2>&1; then
  case "$(go version)" in
    *" go${go_series}."*) exit 0 ;;
    *) echo "The installed Go version does not match ${go_series}.x" >&2; exit 1 ;;
  esac
fi

case "$(uname -m)" in
  x86_64) go_arch="amd64" ;;
  aarch64|arm64) go_arch="arm64" ;;
  *) echo "Unsupported Go architecture: $(uname -m)" >&2; exit 1 ;;
esac

temporary="$(mktemp -d "${TMPDIR:-/tmp}/tunnelboard-go.XXXXXX")"
cleanup() {
  rm -rf -- "$temporary"
}
trap cleanup EXIT

curl --fail --silent --show-error --location \
  "https://go.dev/dl/?mode=json&include=all" \
  --output "$temporary/releases.json"
selection="$(python3 - "$temporary/releases.json" "$go_series" "$go_arch" <<'PY'
import json
import sys

path, series, architecture = sys.argv[1:]
with open(path, encoding="utf-8") as stream:
    releases = json.load(stream)
for release in releases:
    if not release.get("stable") or not release.get("version", "").startswith(f"go{series}."):
        continue
    for candidate in release.get("files", []):
        if (
            candidate.get("os") == "linux"
            and candidate.get("arch") == architecture
            and candidate.get("kind") == "archive"
        ):
            print(candidate["filename"], candidate["sha256"])
            raise SystemExit(0)
raise SystemExit("could not select one official Go archive")
PY
)"
read -r archive expected_sha256 <<<"$selection"
if [ -z "$archive" ] || [ -z "$expected_sha256" ]; then
  echo "Could not select one official Go archive" >&2
  exit 1
fi
curl --fail --silent --show-error --location \
  "https://go.dev/dl/$archive" \
  --output "$temporary/$archive"
printf '%s  %s\n' "$expected_sha256" "$temporary/$archive" | sha256sum --check
if [ -e /usr/local/go ]; then
  echo "/usr/local/go already exists" >&2
  exit 1
fi
tar --extract --gzip --file "$temporary/$archive" --directory /usr/local
ln --symbolic /usr/local/go/bin/go /usr/local/bin/go
ln --symbolic /usr/local/go/bin/gofmt /usr/local/bin/gofmt
go version
