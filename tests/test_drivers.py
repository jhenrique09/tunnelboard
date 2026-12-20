# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""The host-side driver registry and the host TUN provider contract."""

from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tunnelboard import drivers
from tunnelboard.drivers import (
    trust,
    DEFAULT_DRIVER,
    DRIVERS,
    DRIVERS_BY_KIND,
    SUPPORTED_DRIVERS,
    availability,
    build_command,
    catalogue,
    driver_for,
    local_image_reference,
    parse_authentication,
    read_pins,
    resolve_driver_kind,
)
from tunnelboard.errors import TunnelBoardError
from tunnelboard.images import ImageRecordStore
from tunnelboard.host_tun import (
    HostTunCapabilities,
    RoutingServiceProvider,
    UnsupportedProvider,
    host_tun_provider,
)
from tunnelboard.runtime import RuntimeAdapter
from tunnelboard.services import NativeServiceInspection
from tunnelboard_tunnel_contract import CONTRACT_VERSION, AuthMethod


DIGEST = "sha256:" + "a" * 64
OTHER_DIGEST = "sha256:" + "b" * 64
BASE_DIGEST = "sha256:" + "c" * 64


class RegistryTest(unittest.TestCase):
    def test_no_legacy_value_is_mapped(self):
        # `openvpn3` was the kind while the driver ran OpenVPN 3 Linux. It resolves
        # to nothing now: aliasing it would silently start a different client than
        # the one the configuration names.
        with self.assertRaises(TunnelBoardError):
            resolve_driver_kind("openvpn3")

    def test_a_kind_resolves_to_itself(self):
        self.assertEqual(resolve_driver_kind("openvpn"), "openvpn")

    def test_an_absent_value_falls_back_to_the_default(self):
        self.assertEqual(resolve_driver_kind(None), DEFAULT_DRIVER)

    def test_an_unknown_kind_names_what_is_supported(self):
        with self.assertRaises(TunnelBoardError) as raised:
            resolve_driver_kind("wireguard")
        self.assertIn("openvpn", str(raised.exception))

    def test_every_registered_kind_is_listed_as_supported(self):
        self.assertEqual(SUPPORTED_DRIVERS, tuple(driver.kind for driver in DRIVERS))

    def test_a_gateway_driver_declares_no_profile(self):
        fortinet = DRIVERS_BY_KIND["fortinet"]
        self.assertIsNone(fortinet.profile_suffix)
        self.assertFalse(fortinet.needs_profile)
        self.assertEqual(fortinet.required_options, ("gateway",))

    def test_no_registered_image_is_published(self):
        # A packaging fact the host knows before it starts anything, so it belongs
        # here rather than in a driver's own declaration. Every driver builds
        # locally now that the Gluetun path is gone.
        for driver in DRIVERS:
            with self.subTest(kind=driver.kind):
                self.assertFalse(driver.publishable)
                self.assertIsNotNone(driver.image_directory)

    def test_every_driver_declares_the_current_contract_version(self):
        for driver in DRIVERS:
            with self.subTest(kind=driver.kind):
                self.assertEqual(driver.contract_version, CONTRACT_VERSION)

    def test_every_driver_defaults_to_a_method_it_declares(self):
        for driver in DRIVERS:
            with self.subTest(kind=driver.kind):
                self.assertIn(driver.default_auth, driver.auth_methods)

    def test_saml_is_offered_by_the_fortinet_driver_only(self):
        claiming = {
            driver.kind for driver in DRIVERS if AuthMethod.SAML in driver.auth_methods
        }
        self.assertEqual(claiming, {"fortinet"})

    def test_the_browser_oauth_method_belongs_to_the_azure_driver_only(self):
        claiming = {
            driver.kind for driver in DRIVERS if AuthMethod.OIDC in driver.auth_methods
        }
        self.assertEqual(claiming, {"azure"})

    def test_device_authorization_belongs_to_the_pangolin_driver_only(self):
        claiming = {
            driver.kind
            for driver in DRIVERS
            if AuthMethod.DEVICE in driver.auth_methods
        }
        self.assertEqual(claiming, {"pangolin"})
        pangolin = DRIVERS_BY_KIND["pangolin"]
        self.assertEqual(pangolin.required_options, ("endpoint",))
        self.assertTrue(pangolin.endpoint_is_url)
        self.assertEqual(pangolin.devices, ("/dev/net/tun:/dev/net/tun",))

    def test_only_pangolin_persists_reviewed_vendor_session_state(self):
        persistent = {
            driver.kind for driver in DRIVERS if driver.persistent_state
        }
        self.assertEqual(persistent, {"pangolin"})

    def test_the_azure_driver_imports_a_vendor_profile_it_converts_itself(self):
        azure = DRIVERS_BY_KIND["azure"]
        self.assertEqual(azure.profile_suffix, ".xml")
        self.assertEqual(azure.profile_format, "azure")
        # The host normalises .ovpn files; running that over vendor XML would be
        # nonsense, so the driver converts it inside the container instead.
        self.assertFalse(azure.normalises_openvpn_profile)

    def test_only_openvpn_profiles_are_normalised_by_the_host(self):
        normalising = {
            driver.kind for driver in DRIVERS if driver.normalises_openvpn_profile
        }
        self.assertEqual(normalising, {"openvpn"})

    def test_the_openvpn_driver_adds_only_tunnel_capabilities(self):
        # The whole reason this driver runs OpenVPN 2: the client needs a tunnel
        # device and the ability to configure it. A driver that needed broader
        # capabilities would not fit the template.
        openvpn = DRIVERS_BY_KIND["openvpn"]
        self.assertEqual(openvpn.capabilities_added, ("NET_ADMIN",))
        self.assertEqual(openvpn.devices, ("/dev/net/tun:/dev/net/tun",))
        self.assertEqual(openvpn.device_cgroup_rules, ())

    def test_the_azure_driver_needs_no_privileged_device_work(self):
        azure = DRIVERS_BY_KIND["azure"]
        self.assertEqual(azure.capabilities_added, ("NET_ADMIN",))
        self.assertEqual(azure.device_cgroup_rules, ())

    def test_every_driver_adds_only_its_reviewed_capabilities(self):
        expected = {
            "openvpn": ("NET_ADMIN",),
            "fortinet": ("NET_ADMIN", "MKNOD"),
            "pangolin": ("NET_ADMIN",),
            "azure": ("NET_ADMIN",),
        }
        self.assertEqual(
            {driver.kind: driver.capabilities_added for driver in DRIVERS}, expected
        )


class AuthenticationSelectionTest(unittest.TestCase):
    def test_the_driver_default_is_used_when_none_is_configured(self):
        self.assertIs(
            parse_authentication(None, "openvpn", "clients[0].authentication"),
            AuthMethod.PASSWORD,
        )

    def test_a_method_outside_the_declaration_is_rejected_even_without_the_ui(self):
        with self.assertRaises(TunnelBoardError) as raised:
            parse_authentication("saml", "openvpn", "clients[0].authentication")
        self.assertIn("openvpn", str(raised.exception))

    def test_an_unknown_method_is_rejected(self):
        with self.assertRaises(TunnelBoardError):
            parse_authentication("kerberos", "openvpn", "label")

    def test_a_declared_method_is_accepted(self):
        self.assertIs(
            parse_authentication("saml", "fortinet", "label"),
            AuthMethod.SAML,
        )


class ImagePinTest(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.driver = DRIVERS_BY_KIND["openvpn"]
        original = drivers.IMAGES_ROOT
        drivers.IMAGES_ROOT = self.directory
        self.addCleanup(setattr, drivers, "IMAGES_ROOT", original)
        self.lock = self.directory / "openvpn" / "digests.lock"
        self.lock.parent.mkdir(parents=True)
        self.write({"BASE_REF": "ubuntu:24.04@" + DIGEST, "OPENVPN3_VERSION": "3.1.0"}, None)

    def write(self, build_args: dict, digest=None) -> None:
        self.lock.write_text(
            json.dumps(
                {
                    "kind": "openvpn",
                    "platforms": ["linux/arm64"],
                    "build_args": build_args,
                }
            ),
            encoding="utf-8",
        )

    def test_pins_are_read_back(self):
        pins = read_pins(self.driver)
        self.assertEqual(pins.build_args["OPENVPN3_VERSION"], "3.1.0")
        self.assertEqual(pins.platforms, ("linux/arm64",))

    def test_an_override_that_was_set_is_reported_by_name(self):
        self.write({"BASE_REF": "", "OPENVPN3_VERSION": "3.1.0"}, None)
        self.assertEqual(read_pins(self.driver).overrides, ("OPENVPN3_VERSION",))

    def test_an_image_with_no_overrides_is_still_buildable(self):
        # Empty is the default and means "track upstream", which for an image
        # rebuilt on the machine that runs it picks up security fixes rather than
        # freezing a base that no longer has them.
        self.write({"BASE_REF": "", "OPENVPN3_VERSION": ""}, None)
        self.assertEqual(read_pins(self.driver).overrides, ())

    def test_a_build_argument_that_could_extend_the_command_is_rejected(self):
        self.write({"BASE_REF": "ubuntu:24.04 --network=host"}, None)
        with self.assertRaises(TunnelBoardError):
            read_pins(self.driver)


    def test_the_build_command_is_an_argument_array_with_the_pins(self):
        runtime = RuntimeAdapter("docker", "/usr/bin/docker", "orbstack")
        command = build_command(self.driver, runtime, read_pins(self.driver))
        self.assertEqual(command[:2], ["/usr/bin/docker", "build"])
        self.assertIn("--build-arg", command)
        self.assertIn("OPENVPN3_VERSION=3.1.0", command)
        self.assertIn(local_image_reference("openvpn"), command)

    def test_the_base_reference_cannot_be_overridden_from_a_lock(self):
        self.write({"TUNNELBOARD_BASE": "registry.example.com/base:1"}, None)
        with self.assertRaisesRegex(TunnelBoardError, "cannot be overridden"):
            read_pins(self.driver)

    def test_a_driver_build_names_the_verified_local_base(self):
        base = drivers.BaseImage("tunnelboard/base:1", BASE_DIGEST, (DIGEST,))
        docker = RuntimeAdapter("docker", "/usr/bin/docker", "orbstack")
        command = build_command(self.driver, docker, read_pins(self.driver), base=base)
        self.assertIn("TUNNELBOARD_BASE=tunnelboard/base:1", command)
        self.assertNotIn("--pull=never", command)
        # Podman can be told never to consult a registry, because every FROM in a
        # driver Dockerfile names the base.
        podman = RuntimeAdapter("podman", "/opt/podman", "podman")
        command = build_command(self.driver, podman, read_pins(self.driver), base=base)
        self.assertIn("--pull=never", command)
        self.assertEqual(command[-1], str(drivers.DRIVERS_ROOT))

    def test_every_driver_is_selectable_because_a_missing_image_is_built(self):
        for driver in DRIVERS:
            with self.subTest(kind=driver.kind):
                self.assertTrue(availability(driver).available)


class ImageTrustTest(unittest.TestCase):
    """A tag proves nothing; the recorded content id does."""

    def setUp(self) -> None:
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.store = ImageRecordStore(directory / "driver-images.json")
        self.driver = DRIVERS_BY_KIND["openvpn"]
        self.runtime = RuntimeAdapter("docker", "/usr/bin/docker", "orbstack")

    def runner(self, image_id: str | None):
        def run(arguments):
            if image_id is None:
                return subprocess.CompletedProcess(arguments, 1, "", "No such image")
            return subprocess.CompletedProcess(arguments, 0, image_id + "\n", "")

        return run

    def test_an_image_never_built_here_is_unbuilt(self):
        result = trust(self.driver, self.store, self.runtime, self.runner(None))
        self.assertEqual(result.state, "unbuilt")
        self.assertTrue(result.needs_build)

    def test_an_image_present_but_never_built_here_is_a_replacement(self):
        # The hijack: something else attached our tag. It is never started.
        result = trust(self.driver, self.store, self.runtime, self.runner(DIGEST))
        self.assertEqual(result.state, "replaced")
        self.assertIn("not the one TunnelBoard built", result.reason)

    def test_an_image_whose_content_differs_is_a_replacement(self):
        self.store.record("openvpn", DIGEST)
        result = trust(self.driver, self.store, self.runtime, self.runner(OTHER_DIGEST))
        self.assertEqual(result.state, "replaced")
        self.assertFalse(result.trusted)

    def test_an_image_that_vanished_says_so_distinctly(self):
        self.store.record("openvpn", DIGEST)
        result = trust(self.driver, self.store, self.runtime, self.runner(None))
        self.assertEqual(result.state, "absent")

    def test_matching_content_is_trusted(self):
        self.store.record("base", BASE_DIGEST, layers=BASE_DIGEST)
        self.store.record("openvpn", DIGEST, base_layers=BASE_DIGEST)
        result = trust(self.driver, self.store, self.runtime, self.runner(DIGEST))
        self.assertTrue(result.trusted)
        self.assertIsNone(result.reason)

    def test_podman_bare_content_ids_are_read_as_the_same_digest(self):
        from tunnelboard.images import identify_container, normalize_image_id

        self.store.record("base", BASE_DIGEST, layers=BASE_DIGEST)
        self.store.record("openvpn", DIGEST, base_layers=BASE_DIGEST)
        bare = DIGEST.removeprefix("sha256:")
        self.assertTrue(trust(self.driver, self.store, self.runtime, self.runner(bare)).trusted)
        self.assertEqual(normalize_image_id(bare), DIGEST)
        self.assertIsNone(normalize_image_id("sha256:" + "a" * 63))
        identity = identify_container(
            "tunnelboard-alpha",
            {"io.podman.compose.project": "tunnelboard-alpha"},
            bare,
            (DIGEST, OTHER_DIGEST),
        )
        self.assertTrue(identity.ours)

    def test_a_driver_built_on_another_base_is_not_trusted(self):
        # Its own content still matches, but the base under it is no longer the one
        # this machine trusts, so it is rebuilt rather than started.
        self.store.record("base", OTHER_DIGEST, layers=OTHER_DIGEST)
        self.store.record("openvpn", DIGEST, base_layers=BASE_DIGEST)
        for runtime, runner in ((self.runtime, self.runner(DIGEST)), (None, None)):
            with self.subTest(with_runtime=runtime is not None):
                result = trust(self.driver, self.store, runtime, runner)
                self.assertFalse(result.trusted)
                self.assertEqual(result.state, "replaced")
                self.assertTrue(result.stale_base)
                self.assertTrue(result.needs_build)
                self.assertIn("another base image", result.reason)

    def test_a_driver_recorded_without_its_base_is_not_trusted(self):
        # Every local build before the shared base existed is in this state.
        self.store.record("base", BASE_DIGEST, layers=BASE_DIGEST)
        self.store.record("openvpn", DIGEST)
        result = trust(self.driver, self.store, self.runtime, self.runner(DIGEST))
        self.assertFalse(result.trusted)
        self.assertTrue(result.stale_base)

    def test_a_driver_is_not_trusted_while_no_base_is_recorded(self):
        self.store.record("openvpn", DIGEST, base_layers=BASE_DIGEST)
        result = trust(self.driver, self.store, self.runtime, self.runner(DIGEST))
        self.assertFalse(result.trusted)

    def test_a_bundled_release_image_is_pinned_by_its_own_content(self):
        # The release catalogue ID covers the base layers already.
        self.store.record(
            "openvpn",
            DIGEST,
            origin="bundled_release",
            release_version="1.0",
            archive_sha256="f" * 64,
        )
        result = trust(self.driver, self.store, self.runtime, self.runner(DIGEST))
        self.assertTrue(result.trusted)

    def test_a_damaged_record_trusts_nothing(self):
        self.store.path.parent.mkdir(parents=True, exist_ok=True)
        self.store.path.write_text("{ not json", encoding="utf-8")
        self.assertFalse(trust(self.driver, self.store, self.runtime, self.runner(DIGEST)).trusted)

    def test_a_forged_id_is_refused_before_it_is_recorded(self):
        with self.assertRaises(TunnelBoardError):
            self.store.record("openvpn", "latest")



class FakeSettings:
    def __init__(self, root: Path) -> None:
        self.source = root / "clients.json"
        self.sing_box_version = "1.14.10"
        self.install_path = root / "config.json"


class FakeManager:
    def __init__(self, inspection: NativeServiceInspection) -> None:
        self.inspection = inspection
        self.restarted = False
        self.stopped = False

    def inspect(self) -> NativeServiceInspection:
        return self.inspection

    def restart(self) -> None:
        self.restarted = True

    def install(self) -> None:
        self.installed = True

    def stop(self) -> None:
        self.stopped = True

    def uninstall(self) -> None:
        self.uninstalled = True

    def state(self) -> str:
        return self.inspection.message


class HostTunProviderTest(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.settings = FakeSettings(self.root)

    def provider(self, system: str = "Darwin", status: str = "ready"):
        manager = FakeManager(
            NativeServiceInspection(status, "message", "remediation", {"kind": "x"})
        )
        with patch("tunnelboard.host_tun.native_service_manager", return_value=manager):
            return RoutingServiceProvider(self.settings, system=system)

    def test_native_resolver_capabilities_are_explicit(self):
        provider = self.provider("Darwin")
        self.assertEqual(
            provider.capabilities,
            HostTunCapabilities(
                manages_system_resolver=True,
                can_install=True,
                can_update=True,
                can_uninstall=True,
                requires_elevation=True,
                resolver_mode="darwin-resolver-files",
            ),
        )
        self.assertNotIn("resolver_warning_code", provider.inspect().details)

    def test_windows_declares_nrpt_resolver_management(self):
        provider = self.provider("Windows")
        self.assertTrue(provider.capabilities.manages_system_resolver)
        self.assertEqual(provider.capabilities.resolver_mode, "windows-nrpt")
        self.assertNotIn("resolver_warning_code", provider.inspect().details)

    def test_blocked_windows_nrpt_policy_is_visible(self):
        manager = FakeManager(
            NativeServiceInspection(
                "failed",
                "message",
                "remediation",
                {"resolver_policy_state": "blocked"},
            )
        )
        with patch("tunnelboard.host_tun.native_service_manager", return_value=manager):
            details = RoutingServiceProvider(
                self.settings, system="Windows"
            ).inspect().details
        self.assertEqual(
            details["resolver_warning_code"],
            "host_tun.resolver.windows_policy",
        )

    def test_unavailable_windows_nrpt_probe_is_not_reported_as_policy(self):
        manager = FakeManager(
            NativeServiceInspection(
                "failed",
                "message",
                "remediation",
                {
                    "resolver_policy_state": "unavailable",
                    "last_exit_category": "resolver_apply",
                },
            )
        )
        with patch("tunnelboard.host_tun.native_service_manager", return_value=manager):
            details = RoutingServiceProvider(
                self.settings, system="Windows"
            ).inspect().details
        self.assertNotIn("resolver_warning_code", details)

    def test_explicit_windows_nrpt_policy_failure_is_visible(self):
        manager = FakeManager(
            NativeServiceInspection(
                "failed",
                "message",
                "remediation",
                {
                    "resolver_policy_state": "unavailable",
                    "last_exit_category": "resolver_policy",
                },
            )
        )
        with patch("tunnelboard.host_tun.native_service_manager", return_value=manager):
            details = RoutingServiceProvider(
                self.settings, system="Windows"
            ).inspect().details
        self.assertEqual(
            details["resolver_warning_code"],
            "host_tun.resolver.windows_policy",
        )

    def test_every_real_provider_intercepts_host_applications(self):
        for system in ("Darwin", "Linux", "Windows"):
            with self.subTest(system=system):
                self.assertTrue(self.provider(system).intercepts_host_applications)

    def test_readiness_is_derived_from_the_service_state(self):
        self.assertTrue(self.provider(status="ready").inspect().ready)
        self.assertFalse(self.provider(status="stopped").inspect().ready)

    def test_a_failing_service_is_reported_rather_than_raised(self):
        provider = self.provider()

        def explode():
            raise TunnelBoardError("the service is unavailable")

        provider._manager.inspect = explode
        info = provider.inspect()
        self.assertEqual(info.state, "failed")
        self.assertIn("unavailable", info.message)

    def test_activation_and_deactivation_reach_the_service(self):
        provider = self.provider()
        provider.install()
        provider.activate()
        provider.deactivate()
        provider.uninstall()
        self.assertTrue(provider._manager.installed)
        self.assertTrue(provider._manager.restarted)
        self.assertTrue(provider._manager.stopped)
        self.assertTrue(provider._manager.uninstalled)

    def test_an_unsupported_platform_says_so_rather_than_pretending(self):
        provider = host_tun_provider(self.settings, system="Plan9")
        self.assertIsInstance(provider, UnsupportedProvider)
        info = provider.inspect()
        self.assertEqual(info.state, "unsupported")
        self.assertFalse(info.intercepts_host_applications)
        with self.assertRaises(TunnelBoardError):
            provider.activate()

    def test_the_rendered_payload_carries_what_the_ui_must_show(self):
        payload = self.provider().inspect().to_dict()
        for key in (
            "kind",
            "state",
            "ready",
            "intercepts_host_applications",
            "capabilities",
            "label_code",
            "message_code",
            "message_arguments",
        ):
            self.assertIn(key, payload)
        self.assertNotIn("label", payload)
        self.assertNotIn("message", payload)
        self.assertIn("manages_system_resolver", payload["capabilities"])


if __name__ == "__main__":
    unittest.main()
