# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

import json
import ssl
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import patch

from tunnelboard import updates
from tunnelboard.errors import TunnelBoardError


ASSETS = (
    "tunnelboard-{v}-windows-x86_64-setup.exe",
    "tunnelboard-{v}-windows-x86_64.msi",
    "tunnelboard-{v}-windows-x86_64.zip",
    "tunnelboard-{v}-windows-x86_64.build-manifest.json",
    "tunnelboard-{v}-windows-arm64-setup.exe",
    "tunnelboard-{v}-windows-arm64.zip",
    "tunnelboard-{v}-macos-arm64.dmg",
    "tunnelboard-{v}-macos-x86_64.dmg",
    "tunnelboard_{v}_amd64.deb",
    "tunnelboard_{v}_arm64.deb",
    "tunnelboard-{v}-1.x86_64.rpm",
    "tunnelboard-{v}-1.aarch64.rpm",
    "tunnelboard-{v}-linux-x86_64.tar.gz",
    "tunnelboard-{v}-linux-arm64.tar.gz",
)


def release(version, *, prerelease=False, draft=False, assets=ASSETS):
    tag = f"v{version}"
    return {
        "tag_name": tag,
        "draft": draft,
        "prerelease": prerelease,
        "published_at": "2026-12-28T12:00:00Z",
        "assets": [
            {
                "name": name.format(v=version),
                "browser_download_url": (
                    f"{updates.RELEASES_URL}/download/{tag}/{name.format(v=version)}"
                ),
            }
            for name in assets
        ],
    }


def build(version="1.0.0", target="linux-x86_64", package_format="deb", channel="release"):
    return {
        "application_version": version,
        "build_channel": channel,
        "build_target": target,
        "package_format": package_format,
    }


def check(releases, running=None):
    return updates.check_for_updates(
        running or build(), lambda: json.dumps(releases).encode()
    )


class UpdateCheckTestCase(unittest.TestCase):
    def test_offers_the_highest_stable_version_whatever_the_list_order(self):
        result = check([
            release("1.0.9"),
            release("1.10.0"),
            release("1.9.0"),
            release("2.0.0-rc.1", prerelease=True),
            release("3.0.0", draft=True),
            {**release("9.0.0"), "tag_name": "nightly"},
        ])
        self.assertEqual(result["status"], "available")
        self.assertEqual(result["latest_version"], "1.10.0")
        self.assertEqual(result["release_url"], f"{updates.RELEASES_URL}/tag/v1.10.0")
        self.assertEqual(result["published_at"], "2026-12-28T12:00:00Z")

    def test_the_same_or_an_older_release_is_not_an_update(self):
        for published in ("1.0.0", "0.9.9"):
            with self.subTest(published=published):
                result = check([release(published)])
                self.assertEqual(result["status"], "current")
                self.assertIsNone(result["download_url"])
        self.assertEqual(check([])["status"], "current")
        self.assertIsNone(check([])["latest_version"])

    def test_a_prerelease_build_is_superseded_by_its_stable_version(self):
        running = build("1.1.0-rc.1")
        self.assertEqual(check([release("1.1.0")], running)["status"], "available")
        self.assertEqual(check([release("1.0.0")], running)["status"], "current")

    def test_a_development_build_has_nothing_to_compare(self):
        for version in ("dev", "0.0.0-ci.12"):
            with self.subTest(version=version):
                result = check([release("1.0.0")], build(version, channel="development"))
                self.assertEqual(result["status"], "development")
                self.assertEqual(result["latest_version"], "1.0.0")
                self.assertIsNone(result["download_url"])

    def test_the_download_matches_the_installed_target_and_format(self):
        expected = {
            ("windows-x86_64", "msi"): "tunnelboard-1.1.0-windows-x86_64-setup.exe",
            ("windows-arm64", "portable"): "tunnelboard-1.1.0-windows-arm64.zip",
            ("macos-arm64", "portable"): "tunnelboard-1.1.0-macos-arm64.dmg",
            ("macos-x86_64", "portable"): "tunnelboard-1.1.0-macos-x86_64.dmg",
            ("linux-x86_64", "deb"): "tunnelboard_1.1.0_amd64.deb",
            ("linux-arm64", "deb"): "tunnelboard_1.1.0_arm64.deb",
            ("linux-x86_64", "rpm"): "tunnelboard-1.1.0-1.x86_64.rpm",
            ("linux-arm64", "rpm"): "tunnelboard-1.1.0-1.aarch64.rpm",
            ("linux-arm64", "portable"): "tunnelboard-1.1.0-linux-arm64.tar.gz",
        }
        for (target, package_format), name in expected.items():
            with self.subTest(target=target, package_format=package_format):
                result = check(
                    [release("1.1.0")], build(target=target, package_format=package_format)
                )
                self.assertEqual(
                    result["download_url"], f"{updates.RELEASES_URL}/download/v1.1.0/{name}"
                )

    def test_a_missing_or_foreign_asset_leaves_only_the_release_page(self):
        partial = release("1.1.0", assets=ASSETS[6:8])
        foreign = release("1.1.0")
        for asset in foreign["assets"]:
            asset["browser_download_url"] = "https://downloads.example.com/" + asset["name"]
        for candidate in (partial, foreign, {**release("1.1.0"), "assets": None}):
            with self.subTest(assets=candidate["assets"]):
                result = check([candidate])
                self.assertEqual(result["status"], "available")
                self.assertIsNone(result["download_url"])
                self.assertEqual(result["release_url"], f"{updates.RELEASES_URL}/tag/v1.1.0")

    def test_an_invalid_answer_is_reported_to_the_operator(self):
        for content in (b"<html>", b'{"message": "rate limited"}', b"\xff"):
            with self.subTest(content=content), self.assertRaises(TunnelBoardError) as raised:
                updates.check_for_updates(build(), lambda content=content: content)
            self.assertEqual(
                raised.exception.operator_message.code, "error.update_check_failed"
            )


class ReleaseFetchTestCase(unittest.TestCase):
    def test_a_network_failure_is_reported_to_the_operator(self):
        for error in (
            urllib.error.URLError("offline"),
            urllib.error.HTTPError(updates.RELEASES_API_URL, 403, "limit", {}, None),
            TimeoutError("slow"),
        ):
            with (
                self.subTest(error=error),
                patch("urllib.request.urlopen", side_effect=error),
                self.assertRaises(TunnelBoardError) as raised,
            ):
                updates.fetch_releases()
            self.assertEqual(
                raised.exception.operator_message.code, "error.update_check_failed"
            )

    def test_the_request_verifies_certificates_and_identifies_nobody(self):
        with patch("urllib.request.urlopen") as urlopen:
            urlopen.return_value.__enter__.return_value.read.return_value = b"[]"
            self.assertEqual(updates.fetch_releases(), b"[]")
        request = urlopen.call_args.args[0]
        self.assertEqual(request.full_url, updates.RELEASES_API_URL)
        self.assertEqual(request.get_header("User-agent"), "TunnelBoard")
        self.assertIsNone(request.data)
        context = urlopen.call_args.kwargs["context"]
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(context.check_hostname)

    def test_a_packaged_interpreter_falls_back_to_the_system_authorities(self):
        class Context:
            def __init__(self, authorities):
                self.authorities = authorities
                self.loaded = []

            def cert_store_stats(self):
                return {"x509_ca": self.authorities}

            def load_verify_locations(self, cafile):
                if not Path(cafile).is_file():
                    raise FileNotFoundError(cafile)
                self.loaded.append(cafile)

        with tempfile.TemporaryDirectory() as directory:
            missing = Path(directory) / "missing.pem"
            first, second = Path(directory) / "first.pem", Path(directory) / "second.pem"
            first.touch()
            second.touch()
            for authorities, loaded in ((0, [str(first)]), (12, [])):
                context = Context(authorities)
                with (
                    self.subTest(authorities=authorities),
                    patch("ssl.create_default_context", return_value=context),
                ):
                    self.assertIs(updates.trusted_context((missing, first, second)), context)
                    self.assertEqual(context.loaded, loaded)


if __name__ == "__main__":
    unittest.main()
