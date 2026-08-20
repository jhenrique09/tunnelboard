import hashlib
import io
import json
import tarfile
import tempfile
import unittest
from pathlib import Path

from tunnelboard.errors import TunnelBoardError
from tunnelboard.singbox import (
    ReleaseAsset,
    extract_binary,
    install_sing_box,
    platform_asset_name,
)


def tar_archive(binary: bytes) -> bytes:
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w:gz") as bundle:
        info = tarfile.TarInfo("sing-box-test/sing-box")
        info.size = len(binary)
        info.mode = 0o755
        bundle.addfile(info, io.BytesIO(binary))
    return output.getvalue()


class SingBoxInstallerTestCase(unittest.TestCase):
    def test_platform_asset_names_are_explicit(self):
        self.assertEqual(
            platform_asset_name("1.13.14", "Darwin", "arm64"),
            "sing-box-1.13.14-darwin-arm64.tar.gz",
        )
        self.assertEqual(
            platform_asset_name("1.13.14", "Windows", "AMD64"),
            "sing-box-1.13.14-windows-amd64.zip",
        )
        with self.assertRaisesRegex(TunnelBoardError, "unsupported"):
            platform_asset_name("1.13.14", "FreeBSD", "amd64")

    def test_install_verifies_before_replacing_destination(self):
        version = "1.13.14"
        binary = b"#!/bin/sh\necho sing-box version 1.13.14\n"
        archive = tar_archive(binary)
        digest = hashlib.sha256(archive).hexdigest()
        asset_name = platform_asset_name(version, "Darwin", "arm64")
        asset_url = (
            "https://github.com/SagerNet/sing-box/releases/download/"
            f"v{version}/{asset_name}"
        )
        metadata = json.dumps(
            {
                "tag_name": f"v{version}",
                "prerelease": False,
                "assets": [
                    {
                        "name": asset_name,
                        "digest": f"sha256:{digest}",
                        "size": len(archive),
                        "browser_download_url": asset_url,
                    }
                ],
            }
        ).encode()

        def fetcher(url):
            return archive if url == asset_url else metadata

        verified = []
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            result = install_sing_box(
                root,
                version,
                fetcher=fetcher,
                system="Darwin",
                machine="arm64",
                verifier=lambda candidate: verified.append(candidate.read_bytes()),
            )
            self.assertEqual(result.binary.read_bytes(), binary)
            self.assertEqual(verified, [binary])
            self.assertTrue(result.binary.stat().st_mode & 0o100)

    def test_failed_verifier_preserves_existing_binary(self):
        version = "1.13.14"
        binary = b"new binary"
        archive = tar_archive(binary)
        digest = hashlib.sha256(archive).hexdigest()
        asset_name = platform_asset_name(version, "Darwin", "arm64")
        asset_url = (
            "https://github.com/SagerNet/sing-box/releases/download/"
            f"v{version}/{asset_name}"
        )
        metadata = json.dumps(
            {
                "tag_name": f"v{version}",
                "prerelease": False,
                "assets": [
                    {
                        "name": asset_name,
                        "digest": f"sha256:{digest}",
                        "size": len(archive),
                        "browser_download_url": asset_url,
                    }
                ],
            }
        ).encode()

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            destination = root / "data/runtime/sing-box" / version / "sing-box"
            destination.parent.mkdir(parents=True)
            destination.write_bytes(b"old binary")

            def reject(_candidate):
                raise TunnelBoardError("verification failed")

            with self.assertRaisesRegex(TunnelBoardError, "verification failed"):
                install_sing_box(
                    root,
                    version,
                    fetcher=lambda url: archive if url == asset_url else metadata,
                    system="Darwin",
                    machine="arm64",
                    verifier=reject,
                )
            self.assertEqual(destination.read_bytes(), b"old binary")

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
