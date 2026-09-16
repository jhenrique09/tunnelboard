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
            platform_asset_name("1.13.14", "Darwin", "arm64"),
            "sing-box-1.13.14-darwin-arm64.tar.gz",
        )
        self.assertEqual(
            platform_asset_name("1.13.14", "Darwin", "x86_64"),
            "sing-box-1.13.14-darwin-amd64.tar.gz",
        )
        self.assertEqual(
            platform_asset_name("1.13.14", "Linux", "aarch64"),
            "sing-box-1.13.14-linux-arm64.tar.gz",
        )
        self.assertEqual(
            platform_asset_name("1.13.14", "Windows", "AMD64"),
            "sing-box-1.13.14-windows-amd64.zip",
        )
        self.assertEqual(
            platform_asset_name("1.13.14", "Windows", "ARM64"),
            "sing-box-1.13.14-windows-arm64.zip",
        )
        with self.assertRaisesRegex(TunnelBoardError, "unsupported"):
            platform_asset_name("1.13.14", "FreeBSD", "amd64")

    def test_extract_verifies_the_official_archive_before_returning_the_binary(self):
        binary = b"#!/bin/sh\necho sing-box version 1.13.14\n"
        archive = tar_archive(binary)
        asset = ReleaseAsset(
            "sing-box-1.13.14-darwin-arm64.tar.gz",
            "https://example.invalid/archive",
            hashlib.sha256(archive).hexdigest(),
            len(archive),
        )
        self.assertEqual(extract_binary(asset, archive), binary)

    def test_pinned_release_assets_do_not_require_github_api_metadata(self):
        asset = release_asset("1.13.14", "Linux", "aarch64")

        self.assertEqual(asset.name, "sing-box-1.13.14-linux-arm64.tar.gz")
        self.assertEqual(asset.size, 22_028_804)
        self.assertEqual(
            asset.sha256,
            "4742df6a4314e8ecc41736849fca6d73b8f9e91b6e8b06ee794ff17ba180579e",
        )
        self.assertEqual(
            asset.url,
            "https://github.com/SagerNet/sing-box/releases/download/"
            "v1.13.14/sing-box-1.13.14-linux-arm64.tar.gz",
        )

        windows_arm64 = release_asset("1.13.14", "Windows", "ARM64")
        self.assertEqual(windows_arm64.size, 18_760_915)
        self.assertEqual(
            windows_arm64.sha256,
            "b22b597063ccb0e2e4fff53f677fe896e882ec5560d74d8db4fca5a0fed0a7b6",
        )

        with self.assertRaisesRegex(TunnelBoardError, "not pinned"):
            release_asset("1.13.15", "Linux", "aarch64")

    def test_checksum_mismatch_is_rejected(self):
        archive = tar_archive(b"binary")
        asset = ReleaseAsset(
            "sing-box-1.13.14-linux-amd64.tar.gz",
            "https://example.invalid/archive",
            "0" * 64,
            len(archive),
        )
        with self.assertRaisesRegex(TunnelBoardError, "checksum mismatch"):
            extract_binary(asset, archive)


if __name__ == "__main__":
    unittest.main()
