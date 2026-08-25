#!/usr/bin/env bash
set -euo pipefail

node_major="${NODE_VERSION_MAJOR:-24}"
if ! [[ "$node_major" =~ ^[0-9]+$ ]]; then
  echo "NODE_VERSION_MAJOR must be numeric" >&2
  exit 1
fi
if command -v node >/dev/null 2>&1; then
  case "$(node --version)" in
    "v${node_major}."*) exit 0 ;;
    *) echo "The installed Node.js version does not match v${node_major}.x" >&2; exit 1 ;;
  esac
fi

case "$(uname -m)" in
  x86_64) node_arch="x64" ;;
  aarch64|arm64) node_arch="arm64" ;;
  *) echo "Unsupported Node.js architecture: $(uname -m)" >&2; exit 1 ;;
esac

temporary="$(mktemp -d "${TMPDIR:-/tmp}/tunnelboard-node.XXXXXX")"
cleanup() {
  rm -rf -- "$temporary"
}
trap cleanup EXIT

base_url="https://nodejs.org/dist/latest-v${node_major}.x"
curl --fail --silent --show-error --location \
  "$base_url/SHASUMS256.txt" \
  --output "$temporary/SHASUMS256.txt"
archive="$(awk -v suffix="linux-${node_arch}.tar.xz" '$2 ~ suffix "$" {print $2}' "$temporary/SHASUMS256.txt")"
if [ -z "$archive" ] || [ "$(printf '%s\n' "$archive" | wc -l)" -ne 1 ]; then
  echo "Could not select one official Node.js archive" >&2
  exit 1
fi
curl --fail --silent --show-error --location \
  "$base_url/$archive" \
  --output "$temporary/$archive"
grep "  ${archive}$" "$temporary/SHASUMS256.txt" >"$temporary/selected.sha256"
(
  cd "$temporary"
  sha256sum --check selected.sha256
)
tar --extract --xz --file "$temporary/$archive" --directory /usr/local --strip-components 1
node --version
npm --version
