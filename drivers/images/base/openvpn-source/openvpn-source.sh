#!/bin/sh
# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Builder-stage recipe for OpenVPN 2 from released source, shared by the driver
# images that compile it. It runs only inside a `docker build` builder stage and is
# never copied into the base image or a runtime stage.
#
#   openvpn-source.sh fetch <version> <sha256> <directory>
#       Download the release tarball and its detached signature from the project's
#       own update host, require the SHA-256, require a good signature from the
#       OpenVPN security key, and unpack the source into <directory>.
#
#   openvpn-source.sh build <directory> <prefix> [configure arguments...]
#       Configure, compile and install the unpacked source under <prefix>, with the
#       executable stripped: a runtime image has no debugger to read the symbols.
#
# The two steps are separate so that an image can patch the source and verify the
# patch between them.
#
# Both checks are mandatory. The checksum pins one exact tarball; the signature
# proves the release came from the OpenVPN project, so overriding the version in
# `digests.lock` still cannot build a tarball the project did not sign. The key file
# beside this script is the one published at
# https://swupdate.openvpn.net/community/keys/security.key.asc. Its primary key
# expires on 2027-02-07 and must be refreshed from that location before then.

set -eu

# "OpenVPN - Security Mailing List", the key that signs community releases. gpgv
# reports it as the last field of the VALIDSIG status line, whichever subkey signed.
OPENVPN_SIGNING_KEY=F554A3687412CFFEBDEFE0A312F5F7B42F2B01E7
RELEASES=https://swupdate.openvpn.net/community/releases

here="$(cd "$(dirname "$0")" && pwd)"

fail() {
    echo "openvpn-source: $*" >&2
    exit 1
}

fetch() {
    [ "$#" -eq 3 ] || fail "usage: fetch <version> <sha256> <directory>"
    version=$1
    sha256=$2
    directory=$3
    printf '%s\n' "${version}" | grep -Eqx '[0-9]+\.[0-9]+\.[0-9]+' \
        || fail "not a release version: ${version}"
    printf '%s\n' "${sha256}" | grep -Eqx '[0-9a-f]{64}' \
        || fail "OPENVPN_SHA256 must be the 64-digit SHA-256 of openvpn-${version}.tar.gz"

    work="$(mktemp -d)"
    tarball="${work}/openvpn-${version}.tar.gz"
    curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 \
        -o "${tarball}" "${RELEASES}/openvpn-${version}.tar.gz"
    curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 \
        -o "${tarball}.asc" "${RELEASES}/openvpn-${version}.tar.gz.asc"

    echo "${sha256}  ${tarball}" | sha256sum --check --strict -

    # gpgv needs no agent and no trust database: the keyring holds exactly one key.
    gpg --batch --dearmor < "${here}/openvpn-security-key.asc" > "${work}/openvpn.gpg"
    gpgv --status-fd 3 --keyring "${work}/openvpn.gpg" "${tarball}.asc" "${tarball}" \
        3> "${work}/status" \
        || fail "the signature of openvpn-${version}.tar.gz did not verify"
    grep -Eq "^\[GNUPG:\] VALIDSIG .* ${OPENVPN_SIGNING_KEY}\$" "${work}/status" \
        || fail "openvpn-${version}.tar.gz is not signed by the OpenVPN security key"

    mkdir -p "${directory}"
    tar --extract --gzip --file "${tarball}" --directory "${directory}" \
        --strip-components=1 --no-same-owner
    rm -rf "${work}"
    echo "openvpn-source: verified openvpn-${version} (SHA-256 and signature)"
}

build() {
    [ "$#" -ge 2 ] || fail "usage: build <directory> <prefix> [configure arguments...]"
    directory=$1
    prefix=$2
    shift 2
    cd "${directory}"
    ./configure --prefix="${prefix}" "$@"
    make -j"$(nproc)"
    make install-strip
}

[ "$#" -ge 1 ] || fail "usage: openvpn-source.sh fetch|build ..."
command=$1
shift
case "${command}" in
    fetch) fetch "$@" ;;
    build) build "$@" ;;
    *) fail "unknown command: ${command}" ;;
esac
