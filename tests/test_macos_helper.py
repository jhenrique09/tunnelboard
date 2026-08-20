import argparse
import contextlib
import json
import os
import plistlib
import socket
import struct
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from tunnelboard import macos_helper as MACOS
from tunnelboard import macos_privileged_helper as HELPER
from tunnelboard.core import build_sing_box_config, load_settings
from tunnelboard.errors import TunnelBoardError
from tunnelboard.macos_helper import install_macos_privileged_helper


CONFIG = {
    "sing_box": {
        "version": "1.13.14",
        "tun_address": "172.19.0.1/30",
        "tun_mtu": 1500,
        "public_dns": "https://1.1.1.1/dns-query",
        "clash_api": "127.0.0.1:9090",
        "block_quic": True,
    },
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

    def test_fakeip_cache_must_stay_in_the_protected_runtime_directory(self):
        config = self.generated_config()
        config["experimental"]["cache_file"]["path"] = "/tmp/cache.db"

        with self.assertRaisesRegex(HELPER.HelperError, "FakeIP cache is invalid"):
            HELPER.validate_config_document(config)

    def test_alias_override_must_target_an_ip_owned_by_the_same_socks_outbound(self):
        config = self.generated_config()
        config["outbounds"].append(
            {
                "type": "socks",
                "tag": "vpn-alpha",
                "server": "127.0.0.1",
                "server_port": 1081,
                "version": "5",
                "network": "tcp",
            }
        )
        config["route"]["rules"].extend(
            [
                {
                    "ip_cidr": ["10.20.0.8/32"],
                    "action": "route",
                    "outbound": "vpn-alpha",
                },
                {
                    "domain": ["database.internal"],
                    "action": "route",
                    "outbound": "vpn-alpha",
                    "override_address": "10.20.0.8",
                },
            ]
        )

        self.assertIs(HELPER.validate_config_document(config), config)

        config["route"]["rules"][-1]["override_address"] = "10.20.0.9"
        with self.assertRaisesRegex(HELPER.HelperError, "not owned"):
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
            binary = root / "data/runtime/sing-box/1.13.14/sing-box"
            binary.parent.mkdir(parents=True)
            binary.write_bytes(b"binary")
            binary.chmod(0o755)
            interpreter = root / "python3"
            interpreter.write_bytes(b"python")
            interpreter.chmod(0o755)
            staging_root = root / "private-tmp"
            staging_root.mkdir()
            runner_calls = []
            staged_content = {}

            class Client:
                checks = 0

                def available(self):
                    self.checks += 1
                    return self.checks > 1

            client = Client()

            def runner(arguments):
                runner_calls.append(list(arguments))
                staged_helper = Path(arguments[4])
                staged_binary = Path(arguments[5])
                staged_content["helper"] = staged_helper.read_text(encoding="utf-8")
                staged_content["binary"] = staged_binary.read_bytes()
                self.assertEqual(staged_helper.parent.parent, staging_root)
                self.assertNotEqual(staged_helper, helper_source)
                self.assertNotEqual(staged_binary, binary)
                return subprocess.CompletedProcess(arguments, 0, "", "")

            with (
                patch("tunnelboard.macos_helper.MacOSHelperClient", return_value=client),
                patch(
                    "tunnelboard.macos_helper.trusted_system_python",
                    return_value=interpreter,
                ),
                patch("tunnelboard.macos_helper.INSTALL_STAGING_ROOT", staging_root),
            ):
                installed = install_macos_privileged_helper(
                    settings,
                    runner=runner,
                    uid=501,
                    python_path=interpreter,
                    helper_source=helper_source,
                    wait_timeout=0.1,
                )

            self.assertIs(installed, client)
            self.assertEqual(runner_calls[0][0], "/usr/bin/osascript")
            self.assertIn("with administrator privileges", runner_calls[0][2])
            self.assertEqual(staged_content["helper"], "print('helper')\n")
            self.assertEqual(staged_content["binary"], b"binary")
            self.assertEqual(list(staging_root.iterdir()), [])
            marker = root / "data/runtime/sing-box/privileged-helper.json"
            self.assertEqual(
                json.loads(marker.read_text())["helper_version"], MACOS.HELPER_VERSION
            )

    def test_unprivileged_staging_refuses_a_symlinked_source(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            target = root / "target"
            target.write_bytes(b"content")
            source = root / "source"
            source.symlink_to(target)

            with self.assertRaises(TunnelBoardError):
                MACOS._stage_install_file(
                    source,
                    root / "staged",
                    label="test source",
                    max_bytes=1024,
                )

    def test_root_installer_creates_an_isolated_launch_daemon(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source_helper = root / "source-helper.py"
            source_helper.write_text("print('helper')\n", encoding="utf-8")
            source_binary = root / "source-sing-box"
            source_binary.write_bytes(b"sing-box")
            python_path = root / "python3"
            python_path.write_bytes(b"python")
            install_root = root / "Library/Application Support/TunnelBoard"
            helper_path = root / "Library/PrivilegedHelperTools/com.tunnelboard.helper.py"
            plist_path = root / "Library/LaunchDaemons/com.tunnelboard.helper.plist"
            log_directory = root / "Library/Logs/TunnelBoard"
            calls = []

            def run(arguments, **_kwargs):
                arguments = list(arguments)
                calls.append(arguments)
                if arguments[-1:] == ["version"]:
                    return subprocess.CompletedProcess(
                        arguments, 0, "sing-box version 1.13.14\n", ""
                    )
                if arguments[:2] == ["launchctl", "print"]:
                    return subprocess.CompletedProcess(arguments, 1, "", "not loaded")
                return subprocess.CompletedProcess(arguments, 0, "", "")

            options = argparse.Namespace(
                source_helper=str(source_helper),
                source_binary=str(source_binary),
                python=str(python_path),
                version="1.13.14",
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
                    return_value=root / "tunnelboard-helper.sock",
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
            self.assertEqual(plist["Label"], "com.tunnelboard.helper")
            self.assertEqual(plist["ProgramArguments"][1], "-I")
            self.assertEqual(plist["EnvironmentVariables"]["PYTHONNOUSERSITE"], "1")
            self.assertTrue(any(call[:2] == ["launchctl", "bootstrap"] for call in calls))
            self.assertEqual(plist["ExitTimeOut"], HELPER.EXIT_TIMEOUT_SECONDS)

    def test_reinstall_waits_for_the_previous_job_to_leave_the_domain(self):
        # launchctl bootout returns while the label is still registered, and
        # bootstrapping into that window fails with EIO.
        prints = 0

        def run(arguments, **_kwargs):
            nonlocal prints
            arguments = list(arguments)
            if arguments[:2] == ["launchctl", "print"]:
                prints += 1
                return subprocess.CompletedProcess(
                    arguments, 0 if prints <= 3 else 1, "", ""
                )
            return subprocess.CompletedProcess(arguments, 0, "", "")

        with (
            patch.object(HELPER.subprocess, "run", side_effect=run),
            patch.object(HELPER, "LAUNCHCTL_POLL_SECONDS", 0),
        ):
            HELPER._wait_until_unloaded("system/com.tunnelboard.helper")

        self.assertEqual(prints, 4)

    def test_reinstall_gives_up_if_the_previous_job_never_unloads(self):
        def always_loaded(arguments, **_kwargs):
            return subprocess.CompletedProcess(list(arguments), 0, "", "")

        with (
            patch.object(HELPER.subprocess, "run", side_effect=always_loaded),
            patch.object(HELPER, "LAUNCHCTL_POLL_SECONDS", 0),
            patch.object(HELPER, "LAUNCHCTL_TIMEOUT_SECONDS", 0.05),
        ):
            with self.assertRaisesRegex(HELPER.HelperError, "did not unload"):
                HELPER._wait_until_unloaded("system/com.tunnelboard.helper")

    def test_bootstrap_retries_a_transient_input_output_error(self):
        attempts = 0

        def run(arguments, **_kwargs):
            nonlocal attempts
            attempts += 1
            if attempts < 3:
                return subprocess.CompletedProcess(
                    list(arguments), 5, "", "Bootstrap failed: 5: Input/output error"
                )
            return subprocess.CompletedProcess(list(arguments), 0, "", "")

        with (
            patch.object(HELPER.subprocess, "run", side_effect=run),
            patch.object(HELPER, "LAUNCHCTL_POLL_SECONDS", 0),
        ):
            HELPER._bootstrap_helper()

        self.assertEqual(attempts, 3)

    def test_bootstrap_reports_a_persistent_failure(self):
        def failing(arguments, **_kwargs):
            return subprocess.CompletedProcess(
                list(arguments), 5, "", "Bootstrap failed: 5: Input/output error"
            )

        with (
            patch.object(HELPER.subprocess, "run", side_effect=failing),
            patch.object(HELPER, "LAUNCHCTL_POLL_SECONDS", 0),
            patch.object(HELPER, "LAUNCHCTL_TIMEOUT_SECONDS", 0.05),
        ):
            with self.assertRaisesRegex(HELPER.HelperError, "Input/output error"):
                HELPER._bootstrap_helper()

    def test_root_installer_refuses_a_symlinked_source(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            target = root / "target"
            target.write_bytes(b"content")
            link = root / "link"
            link.symlink_to(target)

            with self.assertRaises(HELPER.HelperError):
                HELPER._read_untrusted_regular_file(link, "test source", 1024)


RESOLVER_CONFIG = {
    **CONFIG,
    "clients": [
        {
            "name": "customer-a",
            "index": 1,
            "driver": "openvpn",
            "config": "customer-a.ovpn",
            "routes": [
                {"type": "domain", "value": "corp.example.com"},
                {
                    "type": "ip",
                    "value": "192.168.5.64",
                    "alias": "service.internal",
                },
            ],
            "internal_dns": "10.0.0.53",
            "test_hosts": [],
            "databases": [],
        }
    ],
}


class ResolverDomainsTestCase(unittest.TestCase):
    """macOS only reaches the tunnel resolver through /etc/resolver files."""

    def generated_config(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        (root / "customer-a.ovpn").write_text("client\n", encoding="utf-8")
        path = root / "clients.json"
        path.write_text(json.dumps(RESOLVER_CONFIG), encoding="utf-8")
        return build_sing_box_config(load_settings(path), system="Darwin")

    def test_alias_and_internal_domains_are_collected(self):
        config = self.generated_config()

        self.assertEqual(
            HELPER.routed_resolver_domains(config),
            ("corp.example.com", "service.internal"),
        )

    def test_nameserver_is_the_tun_address(self):
        config = self.generated_config()

        self.assertEqual(HELPER.tun_resolver_address(config), "172.19.0.1")

    def test_unsafe_domains_are_refused(self):
        for value in ("../../etc/passwd", "a/b", "", ".", "a..b", 7, "-lead.internal"):
            with self.subTest(value=value), self.assertRaises(HELPER.HelperError):
                HELPER.resolver_domain(value)

    def test_a_traversing_domain_is_refused_before_anything_is_written(self):
        config = self.generated_config()
        config["dns"]["rules"][0]["domain"] = ["../../../etc/resolver/evil"]

        with self.assertRaises(HELPER.HelperError):
            HELPER.validate_config_document(config)

    def test_suffix_rules_drop_the_leading_dot(self):
        self.assertEqual(HELPER.resolver_domain(".corp.example.com"), "corp.example.com")

    def test_fakeip_server_for_container_side_dns_is_accepted(self):
        config = self.generated_config()
        fakeip = next(
            server
            for server in config["dns"]["servers"]
            if server["tag"] == "dns-vpn-domains"
        )

        self.assertEqual(fakeip["type"], "fakeip")
        HELPER.validate_config_document(config)


class ResolverFilesTestCase(unittest.TestCase):
    def make_server(self, stack):
        directory = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        stack.enter_context(patch.object(HELPER, "STATE_PATH", directory / "state.json"))
        stack.enter_context(
            patch.object(HELPER, "RESOLVER_DIRECTORY", directory / "resolver")
        )
        stack.enter_context(patch.object(HELPER, "DNS_FLUSH_COMMANDS", ()))
        return HELPER.HelperServer(1000), directory / "resolver"

    def test_files_are_written_and_stale_ones_removed(self):
        with contextlib.ExitStack() as stack:
            server, resolver = self.make_server(stack)

            server._reconcile_resolvers(("a.internal", "b.internal"), "172.19.0.1")
            self.assertEqual(
                (resolver / "a.internal").read_text(encoding="utf-8"),
                f"{HELPER.RESOLVER_MARKER}\nnameserver 172.19.0.1\n",
            )

            server._reconcile_resolvers(("a.internal",), "172.19.0.1")
            self.assertTrue((resolver / "a.internal").is_file())
            self.assertFalse((resolver / "b.internal").exists())

            server._clear_resolvers()
            self.assertFalse((resolver / "a.internal").exists())
            self.assertEqual(server.resolver_domains, ())

    def test_files_written_by_other_tools_are_never_deleted(self):
        with contextlib.ExitStack() as stack:
            server, resolver = self.make_server(stack)
            resolver.mkdir(parents=True)
            foreign = resolver / "docker.test"
            foreign.write_text("nameserver 127.0.0.11\n", encoding="utf-8")
            server.resolver_domains = ("docker.test",)

            server._clear_resolvers()

            self.assertEqual(
                foreign.read_text(encoding="utf-8"), "nameserver 127.0.0.11\n"
            )

    def test_managed_domains_survive_a_daemon_restart(self):
        with contextlib.ExitStack() as stack:
            server, _resolver = self.make_server(stack)
            server._reconcile_resolvers(("a.internal",), "172.19.0.1")

            restarted = HELPER.HelperServer(1000)

            self.assertEqual(restarted.resolver_domains, ("a.internal",))

    def test_unchanged_domains_still_flush_stale_fakeip_answers(self):
        with contextlib.ExitStack() as stack:
            server, _resolver = self.make_server(stack)
            flush = stack.enter_context(patch.object(server, "_flush_dns_cache"))

            server._reconcile_resolvers(("a.internal",), "172.19.0.1")
            server._reconcile_resolvers(("a.internal",), "172.19.0.1")

            self.assertEqual(flush.call_count, 2)


class ServiceLogsTestCase(unittest.TestCase):
    def test_healthy_info_output_is_not_reported_as_an_error(self):
        with contextlib.ExitStack() as stack:
            directory = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            log = directory / "sing-box.log"
            log.write_text(
                "INFO inbound/tun[tun-in]: started at utun6\n"
                "INFO sing-box started (0.01s)\n",
                encoding="utf-8",
            )
            stack.enter_context(patch.object(HELPER, "SERVICE_LOG_PATH", log))
            server = HELPER.HelperServer.__new__(HELPER.HelperServer)

            logs = server._logs({"tail": 50})

        self.assertIsNone(logs["last_error"])
        self.assertIn("sing-box started", logs["output"])

    def test_a_real_error_is_still_reported(self):
        with contextlib.ExitStack() as stack:
            directory = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            log = directory / "sing-box.log"
            log.write_text(
                "INFO sing-box started (0.01s)\n"
                "ERROR connection: open connection to 10.255.7.139:1451 failed\n"
                "INFO inbound/tun[tun-in]: started at utun6\n",
                encoding="utf-8",
            )
            stack.enter_context(patch.object(HELPER, "SERVICE_LOG_PATH", log))
            server = HELPER.HelperServer.__new__(HELPER.HelperServer)

            logs = server._logs({"tail": 50})

        self.assertIn("open connection to 10.255.7.139:1451", logs["last_error"])


class ServiceActivationTestCase(unittest.TestCase):
    class Process:
        pid = 1234

        def __init__(self, *, returncode=None, signal_error=None):
            self.returncode = returncode
            self.signal_error = signal_error
            self.signals = []

        def poll(self):
            return self.returncode

        def send_signal(self, value):
            if self.signal_error is not None:
                raise self.signal_error
            self.signals.append(value)

    def test_running_service_is_reloaded_without_a_process_restart(self):
        server = HELPER.HelperServer.__new__(HELPER.HelperServer)
        process = self.Process()
        server.process = process

        with (
            patch.object(server, "_stop") as stop,
            patch.object(server, "_start") as start,
        ):
            server._reload_or_start()

        self.assertEqual(process.signals, [HELPER.signal.SIGHUP])
        stop.assert_not_called()
        start.assert_not_called()

    def test_stopped_service_uses_the_normal_startup_path(self):
        server = HELPER.HelperServer.__new__(HELPER.HelperServer)
        server.process = self.Process(returncode=1)

        with (
            patch.object(server, "_stop") as stop,
            patch.object(server, "_start") as start,
        ):
            server._reload_or_start()

        stop.assert_called_once_with()
        start.assert_called_once_with()

    def test_reload_race_falls_back_to_a_process_restart(self):
        server = HELPER.HelperServer.__new__(HELPER.HelperServer)
        server.process = self.Process(signal_error=ProcessLookupError())

        with (
            patch.object(server, "_stop") as stop,
            patch.object(server, "_start") as start,
        ):
            server._reload_or_start()

        stop.assert_called_once_with()
        start.assert_called_once_with()


class UninstallTestCase(unittest.TestCase):
    def test_unprivileged_removal_stops_first_then_prompts(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config_path = root / "clients.json"
            config_path.write_text(json.dumps(CONFIG), encoding="utf-8")
            settings = load_settings(config_path)
            helper_source = root / "macos_privileged_helper.py"
            helper_source.write_text("print('helper')\n", encoding="utf-8")
            interpreter = root / "python3"
            interpreter.write_bytes(b"python")
            interpreter.chmod(0o755)
            staging_root = root / "private-tmp"
            staging_root.mkdir()
            marker = root / "data/runtime/sing-box/privileged-helper.json"
            marker.parent.mkdir(parents=True)
            marker.write_text("{}", encoding="utf-8")
            order: list[str] = []

            class Client:
                def __init__(self, *_args, **_kwargs):
                    pass

                def stop(self):
                    order.append("stop")
                    return {}

            def runner(arguments):
                order.append("prompt")
                self.assertEqual(arguments[0], "/usr/bin/osascript")
                self.assertIn("uninstall --uid", arguments[2])
                staged = Path(arguments[4])
                self.assertEqual(staged.read_text(encoding="utf-8"), "print('helper')\n")
                return subprocess.CompletedProcess(arguments, 0, stdout="", stderr="")

            with patch.object(MACOS, "MacOSHelperClient", Client), patch.object(
                MACOS, "INSTALL_STAGING_ROOT", staging_root
            ), patch.object(MACOS, "trusted_system_python", lambda *_a: interpreter):
                MACOS.uninstall_macos_privileged_helper(
                    settings,
                    runner=runner,
                    uid=501,
                    helper_source=helper_source,
                )

            self.assertEqual(order, ["stop", "prompt"])
            self.assertFalse(marker.exists())
            self.assertEqual(list(staging_root.iterdir()), [])

    def test_removal_continues_when_the_daemon_is_already_dead(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config_path = root / "clients.json"
            config_path.write_text(json.dumps(CONFIG), encoding="utf-8")
            settings = load_settings(config_path)
            helper_source = root / "macos_privileged_helper.py"
            helper_source.write_text("print('helper')\n", encoding="utf-8")
            interpreter = root / "python3"
            interpreter.write_bytes(b"python")
            interpreter.chmod(0o755)
            staging_root = root / "private-tmp"
            staging_root.mkdir()
            prompted = []

            class DeadClient:
                def __init__(self, *_args, **_kwargs):
                    pass

                def stop(self):
                    raise TunnelBoardError("the macOS privileged routing helper is not available")

            def runner(arguments):
                prompted.append(arguments)
                return subprocess.CompletedProcess(arguments, 0, stdout="", stderr="")

            with patch.object(MACOS, "MacOSHelperClient", DeadClient), patch.object(
                MACOS, "INSTALL_STAGING_ROOT", staging_root
            ), patch.object(MACOS, "trusted_system_python", lambda *_a: interpreter):
                MACOS.uninstall_macos_privileged_helper(
                    settings, runner=runner, uid=501, helper_source=helper_source
                )

            self.assertEqual(len(prompted), 1)

    def test_cancelled_authorization_is_reported(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config_path = root / "clients.json"
            config_path.write_text(json.dumps(CONFIG), encoding="utf-8")
            settings = load_settings(config_path)
            helper_source = root / "macos_privileged_helper.py"
            helper_source.write_text("print('helper')\n", encoding="utf-8")
            interpreter = root / "python3"
            interpreter.write_bytes(b"python")
            interpreter.chmod(0o755)
            staging_root = root / "private-tmp"
            staging_root.mkdir()

            class Client:
                def __init__(self, *_args, **_kwargs):
                    pass

                def stop(self):
                    return {}

            def runner(arguments):
                return subprocess.CompletedProcess(
                    arguments, 1, stdout="", stderr="User canceled."
                )

            with patch.object(MACOS, "MacOSHelperClient", Client), patch.object(
                MACOS, "INSTALL_STAGING_ROOT", staging_root
            ), patch.object(MACOS, "trusted_system_python", lambda *_a: interpreter):
                with self.assertRaisesRegex(TunnelBoardError, "User canceled"):
                    MACOS.uninstall_macos_privileged_helper(
                        settings, runner=runner, uid=501, helper_source=helper_source
                    )

    def test_root_removal_sweeps_resolvers_and_deletes_the_install(self):
        with contextlib.ExitStack() as stack:
            root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            install_root = root / "TunnelBoard"
            resolver = root / "resolver"
            logs = root / "Logs"
            for directory in (install_root, resolver, logs):
                directory.mkdir()
            state = install_root / "state.json"
            state.write_text(
                json.dumps({"enabled": True, "resolver_domains": ["a.internal"]}),
                encoding="utf-8",
            )
            (resolver / "a.internal").write_text(
                f"{HELPER.RESOLVER_MARKER}\nnameserver 172.19.0.1\n", encoding="utf-8"
            )
            foreign = resolver / "docker.test"
            foreign.write_text("nameserver 127.0.0.11\n", encoding="utf-8")
            plist = root / "com.tunnelboard.helper.plist"
            plist.write_text("<plist/>", encoding="utf-8")
            helper_file = root / "com.tunnelboard.helper.py"
            helper_file.write_text("# helper", encoding="utf-8")
            calls: list[list[str]] = []

            def fake_run(arguments, **_kwargs):
                arguments = list(arguments)
                calls.append(arguments)
                if arguments[:2] == ["launchctl", "print"]:
                    # Loaded until bootout runs, then gone from the domain.
                    loaded = ["launchctl", "bootout"] not in [
                        call[:2] for call in calls
                    ]
                    return subprocess.CompletedProcess(
                        arguments, 0 if loaded else 1, stdout="", stderr=""
                    )
                return subprocess.CompletedProcess(arguments, 0, stdout="", stderr="")

            stack.enter_context(patch.object(HELPER, "STATE_PATH", state))
            stack.enter_context(patch.object(HELPER, "RESOLVER_DIRECTORY", resolver))
            stack.enter_context(patch.object(HELPER, "INSTALL_ROOT", install_root))
            stack.enter_context(patch.object(HELPER, "LOG_DIRECTORY", logs))
            stack.enter_context(patch.object(HELPER, "PLIST_PATH", plist))
            stack.enter_context(patch.object(HELPER, "HELPER_PATH", helper_file))
            stack.enter_context(patch.object(HELPER, "DNS_FLUSH_COMMANDS", ()))
            stack.enter_context(patch.object(HELPER.subprocess, "run", fake_run))
            stack.enter_context(patch("os.geteuid", return_value=0))

            HELPER.uninstall_helper(argparse.Namespace(uid=4242))

            self.assertFalse((resolver / "a.internal").exists())
            self.assertEqual(
                foreign.read_text(encoding="utf-8"), "nameserver 127.0.0.11\n"
            )
            self.assertFalse(install_root.exists())
            self.assertFalse(logs.exists())
            self.assertFalse(plist.exists())
            self.assertFalse(helper_file.exists())
            self.assertTrue(any(call[:2] == ["launchctl", "bootout"] for call in calls))

    def test_root_removal_requires_root(self):
        with patch("os.geteuid", return_value=501):
            with self.assertRaises(HELPER.HelperError):
                HELPER.uninstall_helper(argparse.Namespace(uid=501))


SERVE_LOOP_PROBE = """
import importlib.util, json, os, pathlib, socket, struct, sys, threading, time

source, workdir = sys.argv[1], pathlib.Path(sys.argv[2])
spec = importlib.util.spec_from_file_location("helper_under_test", source)
helper = importlib.util.module_from_spec(spec)
spec.loader.exec_module(helper)

helper.ACCEPT_TIMEOUT_SECONDS = 0.02
helper.STATE_PATH = workdir / "state.json"
helper.CONFIG_PATH = workdir / "config.json"
os.geteuid = lambda: 0

server = helper.HelperServer(os.getuid())
server.socket_path = workdir / "helper.sock"


def talk():
    try:
        time.sleep(0.3)
        connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        connection.settimeout(10)
        connection.connect(str(server.socket_path))
        request = json.dumps({"action": "ping"}).encode("utf-8")
        connection.sendall(struct.pack("!I", len(request)) + request)
        size = struct.unpack("!I", helper._read_exact(connection, 4))[0]
        sys.stdout.write(helper._read_exact(connection, size).decode("utf-8"))
        connection.close()
    finally:
        server.stopping = True


threading.Thread(target=talk).start()
server.serve()
"""


@unittest.skipUnless(hasattr(socket, "LOCAL_PEERCRED"), "requires macOS credentials")
class HelperServeLoopTestCase(unittest.TestCase):
    """The daemon must outlive idle accept() timeouts, or launchd crash-loops it."""

    def request(self, socket_path: Path, action: str) -> dict:
        connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        connection.settimeout(10)
        try:
            connection.connect(str(socket_path))
            request = json.dumps({"action": action}).encode("utf-8")
            connection.sendall(struct.pack("!I", len(request)) + request)
            size = struct.unpack("!I", HELPER._read_exact(connection, 4))[0]
            return json.loads(HELPER._read_exact(connection, size))
        finally:
            connection.close()

    def test_idle_loop_keeps_answering_requests(self):
        with contextlib.ExitStack() as stack:
            directory = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            stack.enter_context(patch("os.geteuid", return_value=0))
            stack.enter_context(patch.object(HELPER, "ACCEPT_TIMEOUT_SECONDS", 0.02))
            stack.enter_context(patch.object(HELPER, "STATE_PATH", directory / "state.json"))
            stack.enter_context(patch.object(HELPER, "CONFIG_PATH", directory / "config.json"))
            server = HELPER.HelperServer(os.getuid())
            server.socket_path = directory / "helper.sock"
            answers = []

            def talk():
                try:
                    time.sleep(0.3)  # outlast many accept() timeouts
                    answers.append(self.request(server.socket_path, "ping"))
                    answers.append(self.request(server.socket_path, "bogus"))
                finally:
                    server.stopping = True

            worker = threading.Thread(target=talk)
            worker.start()
            server.serve()
            worker.join(timeout=10)

        self.assertEqual(
            answers,
            [
                {"ok": True, "result": {"helper_version": HELPER.HELPER_VERSION}},
                {"ok": False, "error": "unsupported helper action"},
            ],
        )

    def test_idle_loop_survives_on_the_system_interpreter(self):
        try:
            interpreter = MACOS.trusted_system_python()
        except TunnelBoardError as error:  # pragma: no cover - depends on the host
            self.skipTest(str(error))
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            probe = directory / "probe.py"
            probe.write_text(SERVE_LOOP_PROBE, encoding="utf-8")
            result = subprocess.run(
                [
                    str(interpreter),
                    str(probe),
                    str(Path(HELPER.__file__).resolve()),
                    str(directory),
                ],
                check=False,
                text=True,
                timeout=60,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            json.loads(result.stdout),
            {"ok": True, "result": {"helper_version": HELPER.HELPER_VERSION}},
        )


if __name__ == "__main__":
    unittest.main()
