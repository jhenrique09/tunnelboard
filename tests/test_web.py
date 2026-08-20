import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from vpnhub.errors import VpnHubError
from vpnhub.web import compiled_web_directory, create_server, main


CONFIGURATION = {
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


class IntegratedWebServerTestCase(unittest.TestCase):
    def test_a_missing_compiled_entry_point_stops_the_integrated_server(self):
        with tempfile.TemporaryDirectory() as temporary:
            with self.assertRaisesRegex(VpnHubError, "scripts/build-web.sh"):
                compiled_web_directory(Path(temporary))

    def test_the_server_is_created_with_the_selected_compiled_directory(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config = root / "clients.json"
            config.write_text(json.dumps(CONFIGURATION), encoding="utf-8")
            build = root / "build"
            build.mkdir()
            (build / "index.html").write_text("<html>compiled</html>", encoding="utf-8")

            server = create_server(config, port=9000, static_directory=build)

            self.assertEqual(server.config.host, "127.0.0.1")
            self.assertEqual(server.config.port, 9000)
            static = next(route for route in server.config.app.routes if route.name == "web")
            self.assertEqual(Path(static.app.directory), build.resolve())

    def test_repository_launchers_are_executable_and_the_build_stays_ignored(self):
        root = Path(__file__).resolve().parent.parent
        for name in ("build-web.sh", "start-vpnhub.sh"):
            self.assertTrue(os.access(root / "scripts" / name, os.X_OK))
        self.assertIn("web/build/", (root / ".gitignore").read_text(encoding="utf-8"))

    def test_terminal_renderer_has_its_bounded_style_policy_and_control_key(self):
        root = Path(__file__).resolve().parent.parent
        svelte_config = (root / "web/svelte.config.js").read_text(encoding="utf-8")
        vite_config = (root / "web/vite.config.ts").read_text(encoding="utf-8")
        diagnostics = (
            root / "web/src/lib/components/DiagnosticsDialog.svelte"
        ).read_text(encoding="utf-8")
        shell_transport = (
            root / "web/src/lib/api/shellTransport.ts"
        ).read_text(encoding="utf-8")

        self.assertIn("'style-src': ['self', 'unsafe-inline']", svelte_config)
        self.assertIn(
            "process.env.VPNHUB_FRONTEND_MODE === 'desktop'", svelte_config
        )
        self.assertIn(
            "desktopFrontend ? ['self', 'unsafe-eval'] : ['self']", svelte_config
        )
        self.assertIn("attachCustomKeyEventHandler(handleTerminalKey)", diagnostics)
        self.assertIn("shell?.write(Uint8Array.of(3))", diagnostics)
        self.assertIn("shellConnectionPending", diagnostics)
        self.assertIn("if (shell !== nextShell) return", diagnostics)
        self.assertIn("class ShellWebSocketTransport", shell_transport)
        self.assertIn("class ShellBridgeTransport", shell_transport)
        self.assertIn("ws: true", vite_config)

    def test_application_dialogs_do_not_use_browser_confirm_or_backdrop_close(self):
        root = Path(__file__).resolve().parent.parent
        web_source = root / "web/src"
        components = list((web_source / "lib/components").glob("*.svelte"))
        sources = [web_source / "routes/+page.svelte", *components]
        combined = "\n".join(path.read_text(encoding="utf-8") for path in sources)

        self.assertNotIn("window.confirm", combined)
        self.assertNotIn('class="scrim" role="presentation" onclick=', combined)
        self.assertIn("ConfirmationDialog", combined)
        self.assertIn("{:else}\n                <button", (web_source / "routes/+page.svelte").read_text(encoding="utf-8"))

    def test_saved_profile_connections_expose_transactional_bundle_replacement(self):
        root = Path(__file__).resolve().parent.parent
        settings = (
            root / "web/src/lib/components/ConnectionSettingsDialog.svelte"
        ).read_text(encoding="utf-8")
        http_transport = (
            root / "web/src/lib/api/httpTransport.ts"
        ).read_text(encoding="utf-8")

        self.assertIn("Replacement profile", settings)
        self.assertIn("Replacement certificates and keys", settings)
        self.assertIn("value.set('profile', payload.profile)", http_transport)

    def test_browser_profiles_hide_credentials_and_cards_keep_routes_with_actions(self):
        root = Path(__file__).resolve().parent.parent
        settings = (
            root / "web/src/lib/components/ConnectionSettingsDialog.svelte"
        ).read_text(encoding="utf-8")
        card = (
            root / "web/src/lib/components/VpnCard.svelte"
        ).read_text(encoding="utf-8")

        self.assertIn("!isBrowserSignIn(authentication)", settings)
        self.assertIn("{#if showStoredCredentials}", settings)
        self.assertNotIn("<footer>", card)
        self.assertLess(card.index(">Manage routes</button>"), card.index(">Delete container</button>"))

    def test_gateway_certificate_confirmation_has_its_own_dialog(self):
        root = Path(__file__).resolve().parent.parent
        dialog = (
            root / "web/src/lib/components/GatewayCertificateDialog.svelte"
        ).read_text(encoding="utf-8")
        page = (root / "web/src/routes/+page.svelte").read_text(encoding="utf-8")

        self.assertIn("Confirm the new gateway certificate", dialog)
        self.assertIn("Trust certificate and continue", dialog)
        self.assertIn("Time remaining:", dialog)
        self.assertNotIn("The current SAML session remains paused", dialog)
        self.assertIn("grid-template-columns: 1rem minmax(0, 1fr)", dialog)
        self.assertIn("min-height: 1rem", dialog)
        self.assertIn("confirmGatewayCertificate", dialog)
        self.assertIn("GatewayCertificateDialog", page)
        self.assertNotIn("suggestedFingerprint", page)

    def test_gateway_certificate_pin_is_internal_and_preserved_by_connection_edits(self):
        root = Path(__file__).resolve().parent.parent
        types = (root / "web/src/lib/vpnTypes.ts").read_text(encoding="utf-8")
        settings = (
            root / "web/src/lib/components/ConnectionSettingsDialog.svelte"
        ).read_text(encoding="utf-8")

        self.assertNotIn("name: 'trusted_cert'", types)
        self.assertIn("config.trusted_cert = trustedCertificate", settings)

    def test_macos_launcher_detaches_without_holding_a_terminal(self):
        root = Path(__file__).resolve().parent.parent
        launcher = (root / "scripts/start-vpnhub.sh").read_text(encoding="utf-8")
        self.assertIn('\"$(uname -s)\" = \"Darwin\"', launcher)
        self.assertIn("nohup", launcher)
        self.assertIn("</dev/null", launcher)
        self.assertIn("--foreground", launcher)

    def test_keyboard_interrupt_is_a_clean_server_shutdown(self):
        server = SimpleNamespace(run=lambda: (_ for _ in ()).throw(KeyboardInterrupt()))
        with patch("vpnhub.web.create_server", return_value=server), patch.object(
            sys, "argv", ["vpnhub-web"]
        ):
            self.assertIsNone(main())


if __name__ == "__main__":
    unittest.main()
