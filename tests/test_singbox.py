# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

import hashlib
import io
import tarfile
import unittest

from tunnelboard.errors import TunnelBoardError
from tunnelboard.singbox import (
    ReleaseAsset,
    extract_binary,
    platform_asset_name,
    release_asset,
)


def tar_archive(binary: bytes) -> bytes:
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w:gz") as bundle:
        info = tarfile.TarInfo("sing-box-test/sing-box")
        info.size = len(binary)
        info.mode = 0o755
        bundle.addfile(info, io.BytesIO(binary))
    return output.getvalue()


class SingBoxReleaseTestCase(unittest.TestCase):
    def test_platform_asset_names_are_explicit(self):
        self.assertEqual(
            platform_asset_name("1.14.10", "Darwin", "arm64"),
            "sing-box-1.14.10-darwin-arm64.tar.gz",
        )
        self.assertEqual(
            platform_asset_name("1.14.10", "Darwin", "x86_64"),
            "sing-box-1.14.10-darwin-amd64.tar.gz",
        )
        self.assertEqual(
            platform_asset_name("1.14.10", "Linux", "aarch64"),
            "sing-box-1.14.10-linux-arm64.tar.gz",
        )
        self.assertEqual(
            platform_asset_name("1.14.10", "Windows", "AMD64"),
            "sing-box-1.14.10-windows-amd64.zip",
        )
        self.assertEqual(
            platform_asset_name("1.14.10", "Windows", "ARM64"),
            "sing-box-1.14.10-windows-arm64.zip",
        )
        with self.assertRaisesRegex(TunnelBoardError, "unsupported"):
            platform_asset_name("1.14.10", "FreeBSD", "amd64")

    def test_extract_verifies_the_official_archive_before_returning_the_binary(self):
        binary = b"#!/bin/sh\necho sing-box version 1.14.10\n"
        archive = tar_archive(binary)
        asset = ReleaseAsset(
            "sing-box-1.14.10-darwin-arm64.tar.gz",
            "https://example.invalid/archive",
            hashlib.sha256(archive).hexdigest(),
            len(archive),
        )
        self.assertEqual(extract_binary(asset, archive), binary)

    def test_pinned_release_assets_do_not_require_github_api_metadata(self):
        asset = release_asset("1.14.10", "Linux", "aarch64")

        self.assertEqual(asset.name, "sing-box-1.14.10-linux-arm64.tar.gz")
        self.assertEqual(asset.size, 27_877_054)
        self.assertEqual(
            asset.sha256,
            "93eb704158172adbc85b44670a3dc547db43efd4613a99400e84fdc079de7578",
        )
        self.assertEqual(
            asset.url,
            "https://github.com/SagerNet/sing-box/releases/download/"
            "v1.14.10/sing-box-1.14.10-linux-arm64.tar.gz",
        )

        windows_arm64 = release_asset("1.14.10", "Windows", "ARM64")
        self.assertEqual(windows_arm64.size, 28_082_355)
        self.assertEqual(
            windows_arm64.sha256,
            "d222b986517aaf285e3ded7caa957dadf6f2a5b589ccad853b02fcf33025e2b4",
        )

        with self.assertRaisesRegex(TunnelBoardError, "not pinned"):
            release_asset("1.13.15", "Linux", "aarch64")

    def test_checksum_mismatch_is_rejected(self):
        archive = tar_archive(b"binary")
        asset = ReleaseAsset(
            "sing-box-1.14.10-linux-amd64.tar.gz",
            "https://example.invalid/archive",
            "0" * 64,
            len(archive),
        )
        with self.assertRaisesRegex(TunnelBoardError, "checksum mismatch"):
            extract_binary(asset, archive)


if __name__ == "__main__":
    unittest.main()
