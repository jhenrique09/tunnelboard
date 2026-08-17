"""The host-side driver registry and the host TUN provider contract."""

from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from vpnhub import drivers
from vpnhub.drivers import (
    DEFAULT_DRIVER,
    DRIVERS,
    DRIVERS_BY_KIND,
    SUPPORTED_VPN_TYPES,
    VPN_TYPE_PROFILE_SUFFIX,
    availability,
    build_command,
    catalogue,
    driver_for,
    image_probe,
    local_image_reference,
    parse_authentication,
    read_pins,
    record_local_build,
    resolve_driver_kind,
)
from vpnhub.errors import VpnHubError
from vpnhub.host_tun import (
    HostTunCapabilities,
    LinuxSystemdProvider,
    MacOSHelperProvider,
    UnsupportedProvider,
    host_tun_provider,
)
from vpnhub.runtime import RuntimeAdapter
from vpnhub.services import NativeServiceInspection
from vpnhub_tunnel_contract import CONTRACT_VERSION, AuthMethod


DIGEST = "sha256:" + "a" * 64
OTHER_DIGEST = "sha256:" + "b" * 64


class RegistryTest(unittest.TestCase):
    def test_the_legacy_type_still_resolves(self):
        # `type: "openvpn"` entries must keep working without a file rewrite. The
        # alias followed the driver that replaced Gluetun rather than being dropped.
        self.assertEqual(resolve_driver_kind("openvpn"), "openvpn3-linux")

    def test_a_kind_resolves_to_itself(self):
        self.assertEqual(resolve_driver_kind("openvpn3-linux"), "openvpn3-linux")

    def test_an_absent_value_falls_back_to_the_default(self):
        self.assertEqual(resolve_driver_kind(None), DEFAULT_DRIVER)

    def test_an_unknown_kind_names_what_is_supported(self):
        with self.assertRaises(VpnHubError) as raised:
            resolve_driver_kind("wireguard")
        self.assertIn("openvpn3-linux", str(raised.exception))

    def test_the_derived_suffix_map_still_answers_for_openvpn(self):
        self.assertEqual(VPN_TYPE_PROFILE_SUFFIX["openvpn3-linux"], ".ovpn")
        self.assertIn("openvpn3-linux", SUPPORTED_VPN_TYPES)

    def test_a_gateway_driver_declares_no_profile(self):
        fortinet = DRIVERS_BY_KIND["fortinet-openfortivpn"]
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
        self.assertEqual(claiming, {"fortinet-openfortivpn"})

    def test_the_browser_oauth_method_belongs_to_the_azure_driver_only(self):
        claiming = {
            driver.kind for driver in DRIVERS if AuthMethod.OIDC in driver.auth_methods
        }
        self.assertEqual(claiming, {"azure-openvpn"})

    def test_the_azure_driver_imports_a_vendor_profile_it_converts_itself(self):
        azure = DRIVERS_BY_KIND["azure-openvpn"]
        self.assertEqual(azure.profile_suffix, ".xml")
        self.assertEqual(azure.profile_format, "azure")
        # The host normalises .ovpn files; running that over vendor XML would be
        # nonsense, so the driver converts it inside the container instead.
        self.assertFalse(azure.normalises_openvpn_profile)

    def test_only_openvpn_profiles_are_normalised_by_the_host(self):
        normalising = {
            driver.kind for driver in DRIVERS if driver.normalises_openvpn_profile
        }
        self.assertEqual(normalising, {"openvpn3-linux"})

    def test_the_azure_driver_needs_no_privileged_device_work(self):
        azure = DRIVERS_BY_KIND["azure-openvpn"]
        self.assertEqual(azure.capabilities_added, ("NET_ADMIN",))
        self.assertEqual(azure.device_cgroup_rules, ())


class AuthenticationSelectionTest(unittest.TestCase):
    def test_the_driver_default_is_used_when_none_is_configured(self):
        self.assertIs(
            parse_authentication(None, "openvpn3-linux", "clients[0].authentication"),
            AuthMethod.PASSWORD,
        )

    def test_a_method_outside_the_declaration_is_rejected_even_without_the_ui(self):
        with self.assertRaises(VpnHubError) as raised:
            parse_authentication("saml", "openvpn3-linux", "clients[0].authentication")
        self.assertIn("openvpn3-linux", str(raised.exception))

    def test_an_unknown_method_is_rejected(self):
        with self.assertRaises(VpnHubError):
            parse_authentication("kerberos", "openvpn3-linux", "label")

    def test_a_declared_method_is_accepted(self):
        self.assertIs(
            parse_authentication("saml", "fortinet-openfortivpn", "label"),
            AuthMethod.SAML,
        )


class ImagePinTest(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.driver = DRIVERS_BY_KIND["openvpn3-linux"]
        original = drivers.IMAGES_ROOT
        drivers.IMAGES_ROOT = self.directory
        self.addCleanup(setattr, drivers, "IMAGES_ROOT", original)
        self.lock = self.directory / "openvpn3-linux" / "digests.lock"
        self.lock.parent.mkdir(parents=True)
        self.write({"BASE_REF": "ubuntu:24.04@" + DIGEST, "OPENVPN3_VERSION": "3.1.0"}, None)

    def write(self, build_args: dict, digest: str | None) -> None:
        self.lock.write_text(
            json.dumps(
                {
                    "kind": "openvpn3-linux",
                    "platforms": ["linux/arm64"],
                    "build_args": build_args,
                    "local_build": {"image_digest": digest, "built_at": None},
                }
            ),
            encoding="utf-8",
        )

    def test_pins_are_read_back(self):
        pins = read_pins(self.driver)
        self.assertEqual(pins.build_args["OPENVPN3_VERSION"], "3.1.0")
        self.assertEqual(pins.platforms, ("linux/arm64",))
        self.assertFalse(pins.built)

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
        with self.assertRaises(VpnHubError):
            read_pins(self.driver)

    def test_a_malformed_recorded_digest_is_rejected(self):
        self.write({"BASE_REF": "ubuntu:24.04"}, "not-a-digest")
        with self.assertRaises(VpnHubError):
            read_pins(self.driver)

    def test_recording_a_build_writes_the_digest_back(self):
        record_local_build(self.driver, DIGEST, now="2026-08-16T00:00:00+00:00")
        pins = read_pins(self.driver)
        self.assertEqual(pins.image_digest, DIGEST)
        self.assertEqual(pins.built_at, "2026-08-16T00:00:00+00:00")

    def test_an_invalid_digest_is_never_recorded(self):
        with self.assertRaises(VpnHubError):
            record_local_build(self.driver, "latest")

    def test_the_build_command_is_an_argument_array_with_the_pins(self):
        runtime = RuntimeAdapter("docker", "/usr/bin/docker", "orbstack")
        command = build_command(self.driver, runtime, read_pins(self.driver))
        self.assertEqual(command[:2], ["/usr/bin/docker", "build"])
        self.assertIn("--build-arg", command)
        self.assertIn("OPENVPN3_VERSION=3.1.0", command)
        self.assertIn(local_image_reference("openvpn3-linux"), command)

    def test_an_unbuilt_image_is_unavailable_with_the_command_that_fixes_it(self):
        result = availability(self.driver)
        self.assertFalse(result.available)
        self.assertIn("drivers build openvpn3-linux", result.reason)

    def test_an_image_without_overrides_is_available_once_it_is_built(self):
        self.write({"BASE_REF": "", "OPENVPN3_VERSION": ""}, None)
        record_local_build(self.driver, DIGEST)
        self.assertTrue(availability(self.driver).available)

    def test_a_recorded_build_is_available_without_a_runtime_probe(self):
        record_local_build(self.driver, DIGEST)
        self.assertTrue(availability(self.driver).available)

    def test_an_image_that_vanished_from_the_runtime_says_so_distinctly(self):
        # Gone after being built is a different problem from never built, and the
        # message should not send the operator looking in the wrong place.
        record_local_build(self.driver, DIGEST)
        result = availability(self.driver, probe=lambda _reference: None)
        self.assertFalse(result.available)
        self.assertIn("no longer present", result.reason)

    def test_an_image_never_built_says_that_instead(self):
        result = availability(self.driver, probe=lambda _reference: None)
        self.assertIn("has not been built", result.reason)

    def test_an_image_built_by_another_route_is_still_available(self):
        # Presence is what decides this. Refusing an image whose digest differs
        # from the recorded one would punish `docker build` run by hand, which is
        # a trap rather than a protection.
        record_local_build(self.driver, DIGEST)
        result = availability(self.driver, probe=lambda _reference: OTHER_DIGEST)
        self.assertTrue(result.available)
        self.assertEqual(result.image_digest, OTHER_DIGEST)

    def test_an_image_present_without_any_record_is_available(self):
        result = availability(self.driver, probe=lambda _reference: DIGEST)
        self.assertTrue(result.available)

    def test_a_matching_image_is_available(self):
        record_local_build(self.driver, DIGEST)
        self.assertTrue(availability(self.driver, probe=lambda _r: DIGEST).available)

    def test_a_build_records_when_it_happened(self):
        record_local_build(self.driver, DIGEST, now="2026-08-16T00:00:00+00:00")
        self.assertEqual(availability(self.driver).built_at, "2026-08-16T00:00:00+00:00")

    def test_the_catalogue_lists_unavailable_drivers_with_their_reason(self):
        entries = {entry["kind"]: entry for entry in catalogue()}
        # Listed and disabled, never hidden: the operator should learn why.
        self.assertIn("openvpn3-linux", entries)
        self.assertFalse(entries["openvpn3-linux"]["available"])
        self.assertTrue(entries["openvpn3-linux"]["unavailable_reason"])

    def test_the_catalogue_carries_capabilities_inline(self):
        entry = next(item for item in catalogue() if item["kind"] == "fortinet-openfortivpn")
        self.assertEqual(entry["auth_methods"], ["password", "otp", "saml"])
        self.assertFalse(entry["needs_profile"])


class ImageProbeTest(unittest.TestCase):
    def probe(self, returncode: int, stdout: str):
        runtime = RuntimeAdapter("docker", "/usr/bin/docker", "orbstack")
        self.commands: list[list[str]] = []

        def runner(arguments):
            self.commands.append(list(arguments))
            return subprocess.CompletedProcess(arguments, returncode, stdout, "")

        return image_probe(runtime, runner)

    def test_a_present_image_reports_its_digest(self):
        self.assertEqual(self.probe(0, DIGEST + "\n")("vpnhub/x:1"), DIGEST)
        self.assertEqual(self.commands[0][:3], ["/usr/bin/docker", "image", "inspect"])

    def test_an_absent_image_reports_nothing(self):
        self.assertIsNone(self.probe(1, "")("vpnhub/x:1"))

    def test_unexpected_output_is_not_mistaken_for_a_digest(self):
        self.assertIsNone(self.probe(0, "Error: No such image")("vpnhub/x:1"))


class FakeSettings:
    def __init__(self, root: Path) -> None:
        self.source = root / "clients.json"
        self.sing_box_version = "1.13.12"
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

    def stop(self) -> None:
        self.stopped = True

    def state(self) -> str:
        return self.inspection.message


class HostTunProviderTest(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.settings = FakeSettings(self.root)

    def provider(self, cls, status: str = "ready"):
        instance = cls.__new__(cls)
        instance.settings = self.settings
        instance._manager = FakeManager(
            NativeServiceInspection(status, "message", "remediation", {"kind": "x"})
        )
        return instance

    def test_the_macos_provider_declares_the_resolver_it_already_manages(self):
        provider = self.provider(MacOSHelperProvider)
        self.assertEqual(
            provider.capabilities,
            HostTunCapabilities(
                manages_system_resolver=True, requires_administrator_once=True
            ),
        )
        self.assertNotIn("resolver_warning", provider.inspect().details)

    def test_a_provider_without_resolver_management_warns_instead_of_failing_quietly(self):
        # Tunnel-only names would otherwise just not resolve, with nothing said.
        details = self.provider(LinuxSystemdProvider).inspect().details
        self.assertIn("resolver_warning", details)

    def test_every_real_provider_intercepts_host_applications(self):
        for cls in (MacOSHelperProvider, LinuxSystemdProvider):
            with self.subTest(provider=cls.__name__):
                self.assertTrue(self.provider(cls).intercepts_host_applications)

    def test_readiness_is_derived_from_the_service_state(self):
        self.assertTrue(self.provider(MacOSHelperProvider, "ready").inspect().ready)
        self.assertFalse(self.provider(MacOSHelperProvider, "stopped").inspect().ready)

    def test_a_failing_service_is_reported_rather_than_raised(self):
        provider = self.provider(MacOSHelperProvider)

        def explode():
            raise VpnHubError("the helper is unavailable")

        provider._manager.inspect = explode
        info = provider.inspect()
        self.assertEqual(info.state, "failed")
        self.assertIn("unavailable", info.message)

    def test_activation_and_deactivation_reach_the_service(self):
        provider = self.provider(MacOSHelperProvider)
        provider.activate()
        provider.deactivate()
        self.assertTrue(provider._manager.restarted)
        self.assertTrue(provider._manager.stopped)

    def test_an_unsupported_platform_says_so_rather_than_pretending(self):
        provider = host_tun_provider(self.settings, system="Plan9")
        self.assertIsInstance(provider, UnsupportedProvider)
        info = provider.inspect()
        self.assertEqual(info.state, "unsupported")
        self.assertFalse(info.intercepts_host_applications)
        with self.assertRaises(VpnHubError):
            provider.activate()

    def test_the_rendered_payload_carries_what_the_ui_must_show(self):
        payload = self.provider(MacOSHelperProvider).inspect().to_dict()
        for key in (
            "kind",
            "state",
            "ready",
            "intercepts_host_applications",
            "capabilities",
        ):
            self.assertIn(key, payload)
        self.assertIn("manages_system_resolver", payload["capabilities"])


if __name__ == "__main__":
    unittest.main()
