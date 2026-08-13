import argparse
import json
import os
import plistlib
import socket
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from vpnhub.core import build_sing_box_config, load_settings
from vpnhub import macos_privileged_helper as HELPER
from vpnhub.macos_helper import install_macos_privileged_helper


CONFIG = {
    "sing_box": {
        "version": "1.13.12",
        "tun_address": "172.19.0.1/30",
        "tun_mtu": 1500,
        "public_dns": "https://1.1.1.1/dns-query",
        "clash_api": "127.0.0.1:9090",
        "block_quic": True,
    },
    "gluetun": {"image": "qmcgaw/gluetun:v3.41.3"},
    "container_runtime": "auto",
    "clients": [],
}


class MacOSPrivilegedHelperTestCase(unittest.TestCase):
    def generated_config(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        path = Path(temporary.name) / "clients.json"
        path.write_text(json.dumps(CONFIG), encoding="utf-8")
        return build_sing_box_config(load_settings(path), system="Darwin")

    def test_generated_configuration_is_accepted(self):
        config = self.generated_config()

        validated = HELPER.validate_config_document(config)

        self.assertEqual(validated["inbounds"][0]["type"], "tun")

    def test_non_loopback_socks_outbound_is_rejected(self):
        config = self.generated_config()
        config["outbounds"].append(
            {
                "type": "socks",
                "tag": "unsafe",
                "server": "vpn.example.com",
                "server_port": 1080,
                "version": "5",
                "network": "tcp",
            }
        )

        with self.assertRaisesRegex(HELPER.HelperError, "must use loopback"):
            HELPER.validate_config_document(config)

    def test_process_and_file_outbounds_are_rejected(self):
        for outbound_type in ("ssh", "direct-tls"):
            with self.subTest(outbound_type=outbound_type):
                config = self.generated_config()
                config["outbounds"].append(
                    {"type": outbound_type, "tag": "unsafe"}
                )
                with self.assertRaisesRegex(
                    HELPER.HelperError, "unsupported privileged outbound type"
                ):
                    HELPER.validate_config_document(config)

    def test_external_local_api_binding_is_rejected(self):
        config = self.generated_config()
        config["experimental"]["clash_api"]["external_controller"] = (
            "0.0.0.0:9090"
        )

        with self.assertRaisesRegex(HELPER.HelperError, "must bind to loopback"):
            HELPER.validate_config_document(config)

    @unittest.skipUnless(hasattr(socket, "LOCAL_PEERCRED"), "requires macOS credentials")
    def test_peer_uid_is_read_from_the_unix_socket(self):
        left, right = socket.socketpair()
        self.addCleanup(left.close)
        self.addCleanup(right.close)

        self.assertEqual(HELPER.peer_effective_uid(left), os.getuid())

    def test_unprivileged_installer_uses_the_native_admin_prompt(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config_path = root / "clients.json"
            config_path.write_text(json.dumps(CONFIG), encoding="utf-8")
            settings = load_settings(config_path)
            helper_source = root / "macos_privileged_helper.py"
            helper_source.write_text("print('helper')\n", encoding="utf-8")
            binary = root / "data/runtime/sing-box/1.13.12/sing-box"
            binary.parent.mkdir(parents=True)
            binary.write_bytes(b"binary")
            binary.chmod(0o755)
            interpreter = root / "python3"
            interpreter.write_bytes(b"python")
            interpreter.chmod(0o755)
            runner_calls = []

            class Client:
                checks = 0

                def available(self):
                    self.checks += 1
                    return self.checks > 1

            client = Client()

            def runner(arguments):
                runner_calls.append(list(arguments))
                return subprocess.CompletedProcess(arguments, 0, "", "")

            with (
                patch("vpnhub.macos_helper.MacOSHelperClient", return_value=client),
                patch(
                    "vpnhub.macos_helper.trusted_system_python",
                    return_value=interpreter,
                ),
            ):
                installed = install_macos_privileged_helper(
                    settings,
                    runner=runner,
                    uid=501,
                    home=root / "home",
                    python_path=interpreter,
                    helper_source=helper_source,
                    wait_timeout=0.1,
                )

            self.assertIs(installed, client)
            self.assertEqual(runner_calls[0][0], "/usr/bin/osascript")
            self.assertIn("with administrator privileges", runner_calls[0][2])
            marker = root / "data/runtime/sing-box/privileged-helper.json"
            self.assertEqual(json.loads(marker.read_text())["helper_version"], "1")

    def test_root_installer_creates_an_isolated_launch_daemon(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source_helper = root / "source-helper.py"
            source_helper.write_text("print('helper')\n", encoding="utf-8")
            source_binary = root / "source-sing-box"
            source_binary.write_bytes(b"sing-box")
            python_path = root / "python3"
            python_path.write_bytes(b"python")
            install_root = root / "Library/Application Support/VPNHub"
            helper_path = root / "Library/PrivilegedHelperTools/io.vpnhub.helper.py"
            plist_path = root / "Library/LaunchDaemons/io.vpnhub.helper.plist"
            log_directory = root / "Library/Logs/VPNHub"
            calls = []

            def run(arguments, **_kwargs):
                arguments = list(arguments)
                calls.append(arguments)
                if arguments[-1:] == ["version"]:
                    return subprocess.CompletedProcess(
                        arguments, 0, "sing-box version 1.13.12\n", ""
                    )
                if arguments[:2] == ["launchctl", "print"]:
                    return subprocess.CompletedProcess(arguments, 1, "", "not loaded")
                return subprocess.CompletedProcess(arguments, 0, "", "")

            options = argparse.Namespace(
                source_helper=str(source_helper),
                source_binary=str(source_binary),
                python=str(python_path),
                version="1.13.12",
                uid=501,
            )
            with (
                patch.object(HELPER, "INSTALL_ROOT", install_root),
                patch.object(HELPER, "HELPER_PATH", helper_path),
                patch.object(HELPER, "PLIST_PATH", plist_path),
                patch.object(HELPER, "BINARY_PATH", install_root / "bin/sing-box"),
                patch.object(HELPER, "CONFIG_PATH", install_root / "config/config.json"),
                patch.object(HELPER, "RUNTIME_DIRECTORY", install_root / "runtime"),
                patch.object(HELPER, "LOG_DIRECTORY", log_directory),
                patch.object(HELPER, "HELPER_STDOUT_PATH", log_directory / "helper.log"),
                patch.object(HELPER, "HELPER_STDERR_PATH", log_directory / "helper.error.log"),
                patch.object(
                    HELPER,
                    "helper_socket_path",
                    return_value=root / "vpnhub-helper.sock",
                ),
                patch.object(HELPER.os, "geteuid", return_value=0),
                patch.object(HELPER, "_require_trusted_root_executable"),
                patch.object(HELPER.subprocess, "run", side_effect=run),
            ):
                HELPER.install_helper(options)

            self.assertEqual(helper_path.read_text(), "print('helper')\n")
            self.assertEqual((install_root / "bin/sing-box").read_bytes(), b"sing-box")
            self.assertEqual(helper_path.stat().st_mode & 0o777, 0o700)
            self.assertEqual(log_directory.stat().st_mode & 0o777, 0o750)
            self.assertEqual((install_root / "config").stat().st_mode & 0o777, 0o700)
            plist = plistlib.loads(plist_path.read_bytes())
            self.assertEqual(plist["Label"], "io.vpnhub.helper")
            self.assertEqual(plist["ProgramArguments"][1], "-I")
            self.assertEqual(plist["EnvironmentVariables"]["PYTHONNOUSERSITE"], "1")
            self.assertTrue(any(call[:2] == ["launchctl", "bootstrap"] for call in calls))

    def test_root_installer_refuses_a_symlinked_source(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            target = root / "target"
            target.write_bytes(b"content")
            link = root / "link"
            link.symlink_to(target)

            with self.assertRaises(HELPER.HelperError):
                HELPER._read_untrusted_regular_file(link, "test source", 1024)


if __name__ == "__main__":
    unittest.main()
