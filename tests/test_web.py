# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from tunnelboard.errors import TunnelBoardError
from tunnelboard.web import compiled_web_directory, create_server, main


CONFIGURATION = {
    "sing_box": {
        "version": "1.14.10",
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
            with self.assertRaisesRegex(TunnelBoardError, "npm --prefix web run build"):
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
        self.assertTrue(
            os.access(root / "scripts/prepare-native-resources.py", os.X_OK)
        )
        self.assertIn("web/build/", (root / ".gitignore").read_text(encoding="utf-8"))

    def test_terminal_renderer_has_its_bounded_style_policy_and_control_key(self):
        root = Path(__file__).resolve().parent.parent
        # SvelteKit 3 reads its configuration from the Vite plugin options.
        vite_config = (root / "web/vite.config.ts").read_text(encoding="utf-8")
        self.assertFalse((root / "web/svelte.config.js").exists())
        diagnostics = (
            root / "web/src/lib/components/DiagnosticsDialog.svelte"
        ).read_text(encoding="utf-8")
        shell_transport = (
            root / "web/src/lib/api/shellTransport.ts"
        ).read_text(encoding="utf-8")

        self.assertIn("'style-src': ['self', 'unsafe-inline']", vite_config)
        self.assertIn(
            "process.env.TUNNELBOARD_FRONTEND_MODE === 'desktop'", vite_config
        )
        self.assertIn(
            "desktopFrontend ? ['self', 'unsafe-eval'] : ['self']", vite_config
        )
        self.assertIn("attachCustomKeyEventHandler(handleTerminalKey)", diagnostics)
        self.assertIn("shell?.write(Uint8Array.of(3))", diagnostics)
        self.assertIn("shellConnectionPending", diagnostics)
        self.assertIn("if (shell !== nextShell) return", diagnostics)
        self.assertIn("terminal.refresh(0, terminal.rows - 1)", diagnostics)
        self.assertIn("class ShellWebSocketTransport", shell_transport)
        self.assertIn("class ShellBridgeTransport", shell_transport)
        self.assertIn("for (const data of buffered.splice(0)) callback(data)", shell_transport)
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
        bar = (web_source / "lib/components/WorkspaceBar.svelte").read_text(encoding="utf-8")
        self.assertIn(
            "<span class=\"menu-label\"><RefreshCw size={15} /> {t('page_reapply_action')}</span>",
            bar,
        )
        self.assertIn("t('page_routing_setup_action')", bar)
        self.assertIn("activeTab = 'troubleshooting'", bar)

    def test_connection_archive_key_flow_prevents_duplicate_exports_and_supports_paste(self):
        root = Path(__file__).resolve().parent.parent
        dialog = (
            root / "web/src/lib/components/ConnectionTransferDialog.svelte"
        ).read_text(encoding="utf-8")

        self.assertIn("async function exportSelected() {\n    if (busy) return;", dialog)
        self.assertIn("if (busy || !archive) return;", dialog)
        self.assertIn("client.readClipboardText()", dialog)
        self.assertNotIn("navigator.clipboard.readText()", dialog)
        self.assertIn("<ClipboardPaste size={15} /> {t('transfer_key_paste')}", dialog)

    def test_saved_profile_connections_expose_transactional_bundle_replacement(self):
        root = Path(__file__).resolve().parent.parent
        settings = (
            root / "web/src/lib/components/ConnectionSettingsDialog.svelte"
        ).read_text(encoding="utf-8")
        http_transport = (
            root / "web/src/lib/api/httpTransport.ts"
        ).read_text(encoding="utf-8")

        self.assertIn("t('connection_settings_replacement_profile')", settings)
        self.assertIn("t('connection_settings_replacement_support')", settings)
        self.assertIn("value.set('profile', payload.profile)", http_transport)

    def test_service_log_refresh_keeps_visible_loading_feedback(self):
        root = Path(__file__).resolve().parent.parent
        dialog = (
            root / "web/src/lib/components/ServiceLogsDialog.svelte"
        ).read_text(encoding="utf-8")

        self.assertIn("MINIMUM_REFRESH_DURATION_MS = 1_000", dialog)
        self.assertIn("aria-busy={loading}", dialog)
        self.assertIn("class:spinning={loading}", dialog)
        self.assertIn("user-select: text", dialog)
        connection_logs = (
            root / "web/src/lib/components/ComposeLogsDialog.svelte"
        ).read_text(encoding="utf-8")
        self.assertIn("user-select: text", connection_logs)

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
        self.assertIn("t('card_settings_for', { name: vpn.name })", card)
        commands = (
            root / "web/src/lib/connectionCommands.ts"
        ).read_text(encoding="utf-8")
        self.assertIn("connectionCommands(vpn,", card)
        self.assertLess(commands.index("t('card_view_logs')"), commands.index("t('card_delete_container')"))
        self.assertLess(commands.index("t('card_debug')"), commands.index("t('card_delete_container')"))
        self.assertIn("canRestart(vpn)", commands)
        self.assertNotIn("card_manage_routes", commands)
        self.assertIn('class="route-action"', card)
        self.assertIn("aria-label={t('card_manage_routes')}", card)
        self.assertIn("<Play size={14} />", card)
        self.assertIn("<Square size={13} />", card)
        menu = card[card.index('<Menu bind:this={menu} class="settings-menu"'):]
        self.assertNotIn("t('card_manage_routes')", menu)
        self.assertNotIn("critical-actions", card)
        self.assertNotIn("Leak protection", card)
        self.assertNotIn("Tunnel <b", card)
        workspace = (
            root / "web/src/lib/components/ConnectionsWorkspace.svelte"
        ).read_text(encoding="utf-8")
        self.assertIn(":has(:global(.settings-menu.open))", workspace)

    def test_clicking_outside_a_connection_card_clears_its_details(self):
        root = Path(__file__).resolve().parent.parent
        page = (root / "web/src/routes/+page.svelte").read_text(encoding="utf-8")
        card = (root / "web/src/lib/components/VpnCard.svelte").read_text(
            encoding="utf-8"
        )
        details = (
            root / "web/src/lib/components/VpnDetailsPanel.svelte"
        ).read_text(encoding="utf-8")

        self.assertIn("onclick={clearFocusedVpnOutside}", page)
        self.assertIn("focusedVpnId = '';", page)
        self.assertIn("data-vpn-card", card)
        self.assertIn("data-vpn-details", details)

    def test_workspace_uses_tabs_without_a_sidebar_and_keeps_system_checks_focused(self):
        root = Path(__file__).resolve().parent.parent
        page = (root / "web/src/routes/+page.svelte").read_text(encoding="utf-8")
        checks = (
            root / "web/src/lib/components/PrerequisitePanel.svelte"
        ).read_text(encoding="utf-8")

        bar = (root / "web/src/lib/components/WorkspaceBar.svelte").read_text(
            encoding="utf-8"
        )

        self.assertNotIn("<aside>", page + bar)
        self.assertNotIn("Private routing workspace", page + bar)
        self.assertNotIn("Local only", page + bar)
        self.assertIn('class="brand"', bar)
        self.assertIn('role="tablist"', bar)
        self.assertIn("t('page_troubleshooting')", bar)
        self.assertIn("attentionCount", bar)
        self.assertIn("t('prerequisite_routing_service')", checks)
        for hidden in (
            "'platform'",
            "'python'",
            "'local_storage'",
            "'disk_space'",
            "'configuration'",
            "'local_ports'",
        ):
            self.assertIn(hidden, checks)

    def test_routing_setup_reconciles_status_before_showing_success(self):
        root = Path(__file__).resolve().parent.parent
        page = (root / "web/src/routes/+page.svelte").read_text(encoding="utf-8")
        routing = (
            root / "web/src/lib/dashboard/routingController.ts"
        ).read_text(encoding="utf-8")
        setup = routing[
            routing.index("private async performRoutingServiceSetup()") :
            routing.index("stopSingBoxService() {")
        ]

        self.assertIn("undefined,\n        false", setup)
        self.assertLess(
            setup.index("await this.statusSync.refreshRoutingState()"),
            setup.index("noticeTitle = updatedService"),
        )
        self.assertIn("completed && refreshedServiceState === 'running'", setup)
        self.assertIn(
            "{#if dashboard.activeTab === 'connections'}\n        {#if dashboard.containerRuntime",
            page,
        )

    def test_route_overlap_card_identifies_connections_and_opens_a_repair_flow(self):
        root = Path(__file__).resolve().parent.parent
        page = (root / "web/src/routes/+page.svelte").read_text(encoding="utf-8")
        checks = (
            root / "web/src/lib/components/PrerequisitePanel.svelte"
        ).read_text(encoding="utf-8")
        dialog = (
            root / "web/src/lib/components/RouteOverlapDialog.svelte"
        ).read_text(encoding="utf-8")

        bar = (root / "web/src/lib/components/WorkspaceBar.svelte").read_text(
            encoding="utf-8"
        )

        self.assertNotIn("page_review_changes", page + bar)
        self.assertIn("t('page_apply_route_changes')", bar)
        self.assertIn('class="button top-route-action"', bar)
        self.assertNotIn('class="review-routes"', page + bar)
        self.assertNotIn("lastVisibleVpnId", page)
        self.assertNotIn("Owned routes", page)
        self.assertIn("t('page_connections')", checks)
        self.assertIn("t('prerequisite_review_overlaps')", checks)
        self.assertIn("overlappingConnections", checks)
        self.assertIn("t('overlap_title')", dialog)
        self.assertIn("t('overlap_edit_routes')", dialog)
        self.assertIn("t('overlap_apply_routes')", dialog)
        self.assertIn("overlap.local_network", dialog)
        self.assertIn("client.prerequisites()", page)

    def test_application_menu_exposes_about_updates_and_persistent_settings(self):
        root = Path(__file__).resolve().parent.parent
        page = (root / "web/src/routes/+page.svelte").read_text(encoding="utf-8")
        settings = (
            root / "web/src/lib/components/ApplicationSettingsDialog.svelte"
        ).read_text(encoding="utf-8")

        bar = (root / "web/src/lib/components/WorkspaceBar.svelte").read_text(
            encoding="utf-8"
        )

        self.assertIn('class="application-menu"', bar)
        self.assertIn("t('about_title')", bar)
        about = (root / "web/src/lib/components/AboutDialog.svelte").read_text(
            encoding="utf-8"
        )
        self.assertIn("about_build_channel", about)
        self.assertIn("about_source_commit", about)
        self.assertIn("about_build_target", about)
        self.assertIn(
            "onclick={() => (dialogs.updatesOpen = true)}><span class=\"menu-label\">"
            "<RefreshCw size={15} /> {t('page_check_updates')}",
            bar,
        )
        self.assertNotIn("t('page_coming_soon')", bar)
        self.assertIn("t('settings_tray_label')", settings)
        self.assertIn("t('settings_login_label')", settings)
        application_settings = (
            root / "web/src/lib/dashboard/applicationSettings.svelte.ts"
        ).read_text(encoding="utf-8")
        self.assertIn("client.updateApplicationPreferences", application_settings)
        self.assertIn("onclick={onopensettings}", bar)
        self.assertIn("onopensettings={() => void settings.open()}", page)
        self.assertNotIn("disabled={!preferences}", bar)
        self.assertIn("class:empty-workspace", page)
        self.assertIn("vpns.length === 0", page)
        connections = (
            root / "web/src/lib/dashboard/connectionController.ts"
        ).read_text(encoding="utf-8")
        removal = connections[connections.index("async removeVpn("):]
        self.assertIn("prerequisites = await this.client.prerequisites()", removal)

    def test_operator_status_hides_transport_implementation_details(self):
        root = Path(__file__).resolve().parent.parent
        page = (root / "web/src/routes/+page.svelte").read_text(encoding="utf-8")
        desktop_transport = (
            root / "web/src/lib/api/pywebviewTransport.ts"
        ).read_text(encoding="utf-8")

        self.assertIn("userFacingError", page)
        self.assertNotIn("pywebview bridge did not become ready", desktop_transport.lower())
        self.assertIn("t('page_open_failed')", desktop_transport)
        self.assertNotIn("displayedOperation.step", page)

    def test_removed_page_copy_is_not_kept_in_source_or_catalogues(self):
        root = Path(__file__).resolve().parent.parent
        page = (root / "web/src/routes/+page.svelte").read_text(encoding="utf-8")
        catalogues = "\n".join(
            (root / f"web/messages/{locale}.json").read_text(encoding="utf-8")
            for locale in ("en", "pt-BR")
        )

        for message_id in ("page_destination_ownership", "page_empty_storage"):
            self.assertNotIn(message_id, page)
            self.assertNotIn(message_id, catalogues)

    def test_frontend_icons_use_the_pinned_licensed_lucide_package(self):
        root = Path(__file__).resolve().parent.parent
        package = json.loads((root / "web/package.json").read_text(encoding="utf-8"))
        sources = "\n".join(
            path.read_text(encoding="utf-8")
            for path in (root / "web/src").rglob("*.svelte")
        )
        notices = (
            root / "packaging/licenses/THIRD_PARTY_NOTICES.txt"
        ).read_text(encoding="utf-8")

        self.assertEqual(package["dependencies"]["@lucide/svelte"], "1.94.0")
        self.assertIn("from '@lucide/svelte'", sources)
        self.assertNotIn("<svg", sources)
        self.assertNotIn(">×</button>", sources)
        self.assertIn("Copyright (c) 2026 Lucide Icons and Contributors", notices)
        self.assertIn("Copyright (c) 2013-present Cole Bemis", notices)

    def test_gateway_certificate_confirmation_has_its_own_dialog(self):
        root = Path(__file__).resolve().parent.parent
        dialog = (
            root / "web/src/lib/components/GatewayCertificateDialog.svelte"
        ).read_text(encoding="utf-8")
        host = (root / "web/src/lib/components/DialogHost.svelte").read_text(
            encoding="utf-8"
        )

        self.assertIn("t('certificate_title', { name })", dialog)
        self.assertIn("t('certificate_trust')", dialog)
        self.assertIn("t('certificate_time_remaining'", dialog)
        self.assertNotIn("The current SAML session remains paused", dialog)
        self.assertIn("grid-template-columns: 1rem minmax(0, 1fr)", dialog)
        self.assertIn("min-height: 1rem", dialog)
        self.assertIn("confirmGatewayCertificate", dialog)
        self.assertIn("GatewayCertificateDialog", host)
        self.assertNotIn("suggestedFingerprint", host)

    def test_gateway_certificate_pin_is_internal_and_preserved_by_connection_edits(self):
        root = Path(__file__).resolve().parent.parent
        types = (root / "web/src/lib/vpnTypes.ts").read_text(encoding="utf-8")
        settings = (
            root / "web/src/lib/components/ConnectionSettingsDialog.svelte"
        ).read_text(encoding="utf-8")

        options = (root / "web/src/lib/gatewayOptions.ts").read_text(encoding="utf-8")
        options_test = (root / "web/src/lib/gatewayOptions.test.ts").read_text(
            encoding="utf-8"
        )

        self.assertNotIn("name: 'trusted_cert'", types)
        # Every saved option the form does not define, including the certificate
        # pin, is carried over by editedDriverConfig; the vitest proves the pin.
        self.assertIn(
            "editedDriverConfig(vpn.driver_config, gatewayFieldNames(driver), fields, options)",
            settings,
        )
        self.assertIn("!formFieldNames.includes(name)", options)
        self.assertIn("trusted_cert: 'pin'", options_test)

    def test_keyboard_interrupt_is_a_clean_server_shutdown(self):
        server = SimpleNamespace(run=lambda: (_ for _ in ()).throw(KeyboardInterrupt()))
        with patch("tunnelboard.web.create_server", return_value=server), patch.object(
            sys, "argv", ["tunnelboard-web"]
        ):
            self.assertIsNone(main())


if __name__ == "__main__":
    unittest.main()
