# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

import base64
import io
import importlib.util
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

from tunnelboard.desktop_bridge import DesktopBridge
from tunnelboard.desktop_security import DesktopSession, DesktopUploadStore
from tunnelboard.errors import ServiceSetupError, TunnelBoardError


class StubApplication:
    def __init__(self, root: Path):
        self.paths = SimpleNamespace(staging=root / "data/staging")
        self.created = None
        self.preference_update = None
        self.status_after = None
        self.destination_diagnostic = None
        self.destination_cancelled = None
        self.resource_setup_calls = []

    def system_info(self, *, transport):
        return {"transport": transport, "api_version": "v1"}

    def check_for_updates(self):
        return {"status": "current"}

    def prerequisites(self):
        raise TunnelBoardError("bounded failure")

    def application_preferences(self):
        return {"show_in_tray": True, "start_at_login": False, "locale": "system"}

    def update_application_preferences(self, **preferences):
        self.preference_update = preferences
        return preferences

    def wait_for_status_change(self, after):
        self.status_after = after
        return {"revision": after + 1}

    def create_vpn(self, input_value):
        self.created = input_value
        return {
            "name": input_value.name,
            "profile": input_value.profile.name if input_value.profile else None,
            "size": len(input_value.profile.content) if input_value.profile else 0,
        }

    def route_change_review(self):
        return {"saved_revision_id": "revision-123"}

    def transport_exclusion_report(self):
        return {"enabled": False, "connections": []}

    def routing_history_page(self, *, limit, offset):
        return {"items": [], "total": 0, "limit": limit, "offset": offset}

    def open_shell(self, _client):
        raise AssertionError("not used")

    def diagnose_destination(self, client, destination, port=None):
        self.destination_diagnostic = (client, destination, port)
        return {
            "selected_client": client,
            "destination": {"display_target": destination, "port": port},
            "outcome": "inconclusive",
            "stages": [],
            "primary_action": None,
        }

    def lookup_name(self, address):
        return {"host": address, "results": []}

    def cancel_destination_diagnostic(self, client):
        self.destination_cancelled = client
        return {"cancelled": True}

    def preview_first_resource(self, client, request):
        self.resource_setup_calls.append(("preview", client, request))
        return {"client": client, "routes": [{"kind": request.route.kind, "value": request.route.value}]}

    def save_first_resource(self, client, request):
        self.resource_setup_calls.append(("save", client, request))
        return {"client": client, "activation_pending": True}

    def test_update_check_is_a_declared_operation(self):
        response = self.bridge.invoke(
            self.session.token, "request_12345678", "check_for_updates", {}
        )
        self.assertTrue(response["ok"], response)
        self.assertEqual(response["result"], {"status": "current"})

    def test_first_resource(self, client, destination, port):
        self.resource_setup_calls.append(("test", client, destination, port))
        return {"current_revision": True}

    def submit_auth(self, client, challenge, fields, *, remember=False):
        self.submitted_auth = (client, challenge, dict(fields), remember)
        return {"accepted": True, "client": client, "remember_pending": remember}


class DesktopBridgeTestCase(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.application = StubApplication(self.root)
        self.session = DesktopSession("s" * 43)
        self.window_actions = []

        def window_action(action):
            self.window_actions.append(action)
            return {"action": action, "maximized": action == "toggle_maximize"}

        self.bridge = DesktopBridge(
            self.application,
            owner="window-a",
            session=self.session,
            window_action=window_action,
            window_platform="macos",
        )
        self.correlation = "request_12345678"

    def tearDown(self):
        self.bridge.close()
        self.temporary.cleanup()

    def test_sign_in_answer_carries_the_explicit_choice_to_save_it(self):
        fields = {"username": "ana", "password": "s3cret"}
        saved = self.bridge.invoke(
            self.session.token,
            self.correlation,
            "submit_auth",
            {"client": "customer-a", "challenge": "c" * 22, "fields": fields, "remember": True},
        )
        self.assertTrue(saved["ok"])
        self.assertEqual(self.application.submitted_auth[3], True)

        once = self.bridge.invoke(
            self.session.token,
            self.correlation,
            "submit_auth",
            {"client": "customer-a", "challenge": "c" * 22, "fields": fields},
        )
        self.assertTrue(once["ok"])
        self.assertEqual(self.application.submitted_auth[3], False)

        refused = self.bridge.invoke(
            self.session.token,
            self.correlation,
            "submit_auth",
            {"client": "customer-a", "challenge": "c" * 22, "fields": fields, "remember": "yes"},
        )
        self.assertFalse(refused["ok"])

    def test_a_known_driver_refusal_of_a_sign_in_answer_returns_its_code(self):
        from tunnelboard.localization import Message

        def refuse(*_arguments, **_options):
            raise TunnelBoardError(
                "control.auth.failed", operator_message=Message("control.auth.failed", {})
            )

        self.application.submit_auth = refuse
        with redirect_stderr(io.StringIO()):
            response = self.bridge.invoke(
                self.session.token,
                self.correlation,
                "submit_auth",
                {"client": "customer-a", "challenge": "c" * 22, "fields": {"password": "x"}},
            )
        self.assertFalse(response["ok"])
        self.assertEqual(response["error"]["status"], 400)
        self.assertEqual(response["error"]["code"], "control.auth.failed")

    def test_allowlisted_read_and_domain_error_use_one_envelope(self):
        success = self.bridge.invoke(
            self.session.token, self.correlation, "system", {}
        )
        failure = self.bridge.invoke(
            self.session.token, self.correlation, "prerequisites", {}
        )
        refused = self.bridge.invoke(
            self.session.token, self.correlation, "filesystem.read", {}
        )

        self.assertTrue(success["ok"])
        self.assertEqual(success["result"]["transport"], "pywebview")
        self.assertEqual(
            success["result"]["window_controls"],
            {"enabled": True, "platform": "macos"},
        )
        self.assertFalse(failure["ok"])
        self.assertEqual(failure["error"]["code"], "error.invalid_request")
        self.assertEqual(failure["error"]["arguments"], {})
        self.assertFalse(refused["ok"])
        self.assertNotIn("filesystem", str(refused))

    def test_clipboard_read_requires_valid_session_and_origin(self):
        reader = Mock(return_value="example-archive-key")
        self.bridge._clipboard_reader = reader
        with redirect_stderr(io.StringIO()):
            invalid_session = self.bridge.read_clipboard("invalid-token", self.correlation)
            self.bridge.origin_checker = lambda: False
            invalid_origin = self.bridge.read_clipboard(self.session.token, self.correlation)
        self.assertFalse(invalid_session["ok"])
        self.assertFalse(invalid_origin["ok"])
        reader.assert_not_called()
        self.bridge.origin_checker = lambda: True
        result = self.bridge.read_clipboard(self.session.token, self.correlation)
        self.assertEqual(result["result"], {"text": "example-archive-key"})
        reader.assert_called_once_with()

    def test_clipboard_write_requires_valid_session_origin_and_bounded_text(self):
        writer = Mock(return_value=True)
        self.bridge._clipboard_writer = writer
        with redirect_stderr(io.StringIO()):
            invalid_session = self.bridge.write_clipboard(
                "invalid-token", self.correlation, "example-archive-key"
            )
            self.bridge.origin_checker = lambda: False
            invalid_origin = self.bridge.write_clipboard(
                self.session.token, self.correlation, "example-archive-key"
            )
            self.bridge.origin_checker = lambda: True
            refused = [
                self.bridge.write_clipboard(self.session.token, self.correlation, value)
                for value in ("", "x" * 65537, None, 42, ["example-archive-key"])
            ]
        self.assertFalse(invalid_session["ok"])
        self.assertFalse(invalid_origin["ok"])
        self.assertTrue(all(not item["ok"] for item in refused))
        self.assertNotIn("x" * 64, str(refused))
        writer.assert_not_called()

        result = self.bridge.write_clipboard(
            self.session.token, self.correlation, "example-archive-key"
        )
        self.assertEqual(result["result"], {"written": True})
        writer.assert_called_once_with("example-archive-key")

    def test_clipboard_write_without_native_support_defers_to_the_browser(self):
        self.bridge._clipboard_writer = Mock(return_value=False)
        result = self.bridge.write_clipboard(
            self.session.token, self.correlation, "example-archive-key"
        )
        self.assertEqual(result["result"], {"written": False})

    def test_clipboard_without_native_reader_defers_to_the_browser(self):
        result = self.bridge.read_clipboard(self.session.token, self.correlation)
        self.assertEqual(result["result"], {"text": None})

    @unittest.skipUnless(importlib.util.find_spec("webview"), "pywebview is optional")
    def test_native_api_generation_exposes_only_authenticated_entry_points(self):
        import threading
        from webview.event import Event
        from webview.util import inject_pywebview

        scripts = []
        window = SimpleNamespace(
            _js_api=self.bridge.javascript_api(), _functions={},
            _expose_lock=threading.Lock(), run_js=scripts.append,
            uid="test-window", js_api_endpoint="", state={}, text_select=True,
            zoomable=False, draggable=False, easy_drag=False, frameless=True,
            _js_api_origins=set(), _js_api_token=None, _js_api_restricted=True,
            _js_api_document_url=None, _js_api_pending_html=False,
            _js_api_names=frozenset(), _protected_warned=set(),
        )
        window.events = SimpleNamespace(**{
            name: Event(window) for name in ("before_load", "loaded")
        })
        inject_pywebview("cocoa", window)
        self.assertTrue(window.events.loaded.wait(5))
        self.assertEqual(len(scripts), 2)
        declaration = scripts[1].split("JSON.parse('", 1)[1].split("')", 1)[0]
        functions = json.loads(declaration)
        self.assertEqual({item["func"] for item in functions}, {
            "handshake", "invoke", "open_external", "save_connection_archive", "read_clipboard",
            "write_clipboard", "upload_begin", "upload_chunk", "upload_cancel", "shell_open",
            "shell_read", "shell_write", "shell_resize", "shell_close",
        })
        api = window._js_api
        handshake = api.handshake(self.correlation)
        response = api.invoke(handshake["result"]["token"], self.correlation, "system", {})
        self.assertTrue(response["ok"])

    def test_expected_route_errors_are_logged_without_exposing_credentials(self):
        detail = "route preflight failed; token=private-token-value"

        def fail(**_arguments):
            raise TunnelBoardError(detail)

        self.application.apply_routes = fail
        output = io.StringIO()
        with redirect_stderr(output):
            response = self.bridge.invoke(
                self.session.token,
                self.correlation,
                "apply_routes",
                {
                    "force": False,
                    "expected_revision_id": "revision-123",
                    "acknowledged_connections": [],
                },
            )
        self.assertFalse(response["ok"])
        self.assertIn(self.correlation, output.getvalue())
        self.assertIn("route preflight failed", output.getvalue())
        self.assertNotIn("private-token-value", output.getvalue())
        self.assertNotIn(detail, str(response))

    def test_route_review_and_bounded_history_use_typed_bridge_operations(self):
        review = self.bridge.invoke(
            self.session.token, self.correlation, "route_change_review", {}
        )
        history = self.bridge.invoke(
            self.session.token,
            self.correlation,
            "routing_history",
            {"limit": 50, "offset": 100},
        )
        invalid = self.bridge.invoke(
            self.session.token,
            self.correlation,
            "routing_history",
            {"limit": 51, "offset": 0},
        )
        self.assertEqual(review["result"]["saved_revision_id"], "revision-123")
        self.assertEqual(history["result"], {"items": [], "total": 0, "limit": 50, "offset": 100})
        self.assertFalse(invalid["ok"])

    def test_transport_exclusion_report_uses_a_typed_bridge_operation(self):
        report = self.bridge.invoke(
            self.session.token, self.correlation, "transport_exclusion_report", {}
        )

        self.assertTrue(report["ok"])
        self.assertEqual(report["result"], {"enabled": False, "connections": []})

    def test_window_actions_are_allowlisted_and_payloads_are_exact(self):
        accepted = self.bridge.invoke(
            self.session.token,
            self.correlation,
            "window_action",
            {"action": "toggle_maximize"},
        )
        unknown = self.bridge.invoke(
            self.session.token,
            self.correlation,
            "window_action",
            {"action": "move"},
        )
        extra = self.bridge.invoke(
            self.session.token,
            self.correlation,
            "window_action",
            {"action": "close", "target": "other"},
        )

        self.assertTrue(accepted["ok"])
        self.assertTrue(accepted["result"]["maximized"])
        self.assertFalse(unknown["ok"])
        self.assertFalse(extra["ok"])
        self.assertEqual(self.window_actions, ["toggle_maximize"])

    def test_status_events_use_a_bounded_typed_bridge_operation(self):
        accepted = self.bridge.invoke(
            self.session.token,
            self.correlation,
            "wait_vpn_status",
            {"after": 7},
        )
        refused = self.bridge.invoke(
            self.session.token,
            self.correlation,
            "wait_vpn_status",
            {"after": 7, "timeout": 90},
        )

        self.assertEqual(accepted["result"], {"revision": 8})
        self.assertEqual(self.application.status_after, 7)
        self.assertFalse(refused["ok"])

    def test_name_lookup_is_allowlisted_and_strict(self):
        payload = {"address": "intranet.corp.example.com"}
        accepted = self.bridge.invoke(
            self.session.token, self.correlation, "lookup_name", payload
        )
        refused = self.bridge.invoke(
            self.session.token, self.correlation, "lookup_name", {**payload, "client": "customer-a"}
        )
        self.assertEqual(accepted["result"]["host"], "intranet.corp.example.com")
        self.assertFalse(refused["ok"])

    def test_destination_diagnostic_and_cancellation_are_allowlisted_and_strict(self):
        accepted = self.bridge.invoke(
            self.session.token,
            self.correlation,
            "destination_diagnostic",
            {"client": "customer-a", "destination": "service.example.com", "port": 443},
        )
        cancelled = self.bridge.invoke(
            self.session.token,
            self.correlation,
            "cancel_destination_diagnostic",
            {"client": "customer-a"},
        )
        refused = self.bridge.invoke(
            self.session.token,
            self.correlation,
            "destination_diagnostic",
            {"client": "customer-a", "destination": "service.example.com", "port": 443, "runtime": "docker"},
        )

        self.assertTrue(accepted["ok"])
        self.assertEqual(self.application.destination_diagnostic, ("customer-a", "service.example.com", 443))
        self.assertTrue(cancelled["result"]["cancelled"])
        self.assertEqual(self.application.destination_cancelled, "customer-a")
        self.assertFalse(refused["ok"])

    def test_resource_setup_operations_are_allowlisted_and_reject_extra_fields(self):
        payload = {
            "client": "customer-a",
            "route": {"kind": "domain", "value": "app.example.com", "transfer": False},
            "destination": "app.example.com",
            "destination_port": 443,
            "internal_dns": "192.0.2.53",
            "service": {
                "name": "Operations portal",
                "protocol": "https",
                "host": "app.example.com",
                "port": 443,
                "path": "/status",
                "action": "open",
                "probe_interval_seconds": None,
                "routing_pending": False,
            },
        }
        preview = self.bridge.invoke(
            self.session.token, self.correlation, "preview_first_resource", payload
        )
        saved = self.bridge.invoke(
            self.session.token, self.correlation, "save_first_resource", payload
        )
        tested = self.bridge.invoke(
            self.session.token,
            self.correlation,
            "test_first_resource",
            {"client": "customer-a", "destination": "app.example.com", "port": 443},
        )
        refused = self.bridge.invoke(
            self.session.token,
            self.correlation,
            "preview_first_resource",
            {**payload, "repository": "exposed"},
        )

        self.assertTrue(preview["ok"])
        self.assertTrue(saved["result"]["activation_pending"])
        self.assertTrue(tested["result"]["current_revision"])
        self.assertFalse(refused["ok"])
        self.assertEqual(
            self.application.resource_setup_calls[0][2].service.name,
            "Operations portal",
        )
        self.assertEqual([item[0] for item in self.application.resource_setup_calls], ["preview", "save", "test"])

    def test_a_failed_service_setup_points_to_the_log_instead_of_a_generic_failure(self):
        self.bridge._operations["setup_routing_service"] = lambda _payload: (_ for _ in ()).throw(
            ServiceSetupError("routing-service installation failed: installer marker")
        )
        output = io.StringIO()

        with redirect_stderr(output):
            response = self.bridge.invoke(
                self.session.token, self.correlation, "setup_routing_service", {}
            )

        self.assertFalse(response["ok"])
        self.assertEqual(response["error"]["code"], "error.service_setup_failed")
        self.assertEqual(response["error"]["arguments"], {})
        self.assertNotIn("installer marker", json.dumps(response))
        self.assertIn("installer marker", output.getvalue())

    def test_a_wrapped_operator_message_reaches_the_ui(self):
        from tunnelboard.localization import Message

        def fail(_payload):
            try:
                raise TunnelBoardError(
                    "cause", operator_message=Message("error.credential_store.not_found", {})
                )
            except TunnelBoardError as cause:
                raise TunnelBoardError("wrapper without its own message") from cause

        self.bridge._operations["system"] = fail
        with redirect_stderr(io.StringIO()):
            response = self.bridge.invoke(self.session.token, self.correlation, "system", {})

        self.assertFalse(response["ok"])
        self.assertEqual(response["error"]["status"], 400)
        self.assertEqual(response["error"]["code"], "error.credential_store.not_found")

    def test_unexpected_desktop_failure_is_generic_to_the_ui_and_keeps_a_stack_trace(self):
        self.bridge._operations["system"] = lambda _payload: (_ for _ in ()).throw(
            RuntimeError("unexpected marker")
        )
        output = io.StringIO()

        with redirect_stderr(output):
            response = self.bridge.invoke(
                self.session.token, self.correlation, "system", {}
            )

        self.assertFalse(response["ok"])
        self.assertEqual(response["error"]["code"], "error.internal")
        self.assertEqual(response["error"]["arguments"], {})
        self.assertIn("Traceback (most recent call last)", output.getvalue())
        self.assertIn("RuntimeError: unexpected marker", output.getvalue())

    def test_prerequisite_check_rejects_removed_deep_probe_fields(self):
        response = self.bridge.invoke(
            self.session.token,
            self.correlation,
            "check_prerequisites",
            {"deep": True},
        )

        self.assertFalse(response["ok"])
        self.assertEqual(response["error"]["code"], "error.invalid_request")

    def test_application_preferences_are_allowlisted_and_strictly_typed(self):
        current = self.bridge.invoke(
            self.session.token, self.correlation, "application_preferences", {}
        )
        updated = self.bridge.invoke(
            self.session.token,
            self.correlation,
            "update_application_preferences",
            {"show_in_tray": False, "start_at_login": True, "locale": "pt-BR"},
        )
        refused = self.bridge.invoke(
            self.session.token,
            self.correlation,
            "update_application_preferences",
            {"show_in_tray": "false", "start_at_login": True, "locale": "en"},
        )

        self.assertTrue(current["result"]["show_in_tray"])
        self.assertEqual(
            updated["result"],
            {"show_in_tray": False, "start_at_login": True, "locale": "pt-BR"},
        )
        self.assertFalse(refused["ok"])
        self.assertEqual(
            self.application.preference_update,
            {"show_in_tray": False, "start_at_login": True, "locale": "pt-BR"},
        )

    def test_default_system_locale_does_not_block_login_start_update(self):
        updated = self.bridge.invoke(
            self.session.token,
            self.correlation,
            "update_application_preferences",
            {"show_in_tray": True, "start_at_login": True, "locale": "system"},
        )

        self.assertTrue(updated["ok"])
        self.assertEqual(
            self.application.preference_update,
            {"show_in_tray": True, "start_at_login": True, "locale": "system"},
        )

    def test_missing_or_wrong_session_token_is_rejected(self):
        missing = self.bridge.invoke(None, self.correlation, "system", {})
        wrong = self.bridge.invoke("x" * 43, self.correlation, "system", {})

        self.assertFalse(missing["ok"])
        self.assertFalse(wrong["ok"])
        self.assertEqual(missing["error"]["code"], "error.invalid_request")

    def test_handshake_returns_the_in_memory_token_for_the_trusted_page(self):
        handshake = self.bridge.handshake(self.correlation)

        self.assertTrue(handshake["ok"])
        self.assertEqual(handshake["result"]["token"], self.session.token)

    def test_an_unexpected_handshake_failure_returns_a_structured_error(self):
        self.bridge.origin_checker = lambda: (_ for _ in ()).throw(RuntimeError("native"))

        with redirect_stderr(io.StringIO()):
            handshake = self.bridge.handshake(self.correlation)

        self.assertFalse(handshake["ok"])
        self.assertEqual(handshake["error"]["status"], 500)
        self.assertEqual(handshake["error"]["code"], "error.internal")

    def test_a_validation_failure_is_logged(self):
        self.bridge._operations["system"] = lambda _payload: int("not a number")
        output = io.StringIO()

        with redirect_stderr(output):
            result = self.bridge.invoke(self.session.token, self.correlation, "system", {})

        self.assertEqual(result["error"]["status"], 422)
        self.assertIn("ValueError", output.getvalue())

    def test_origin_is_checked_before_handshake_and_every_call(self):
        bridge = DesktopBridge(
            self.application,
            owner="window-b",
            origin_checker=lambda: False,
        )
        try:
            handshake = bridge.handshake(self.correlation)
            call = bridge.invoke(
                bridge._session.token, self.correlation, "system", {}
            )
        finally:
            bridge.close()

        self.assertFalse(handshake["ok"])
        self.assertFalse(call["ok"])
        self.assertEqual(call["error"]["code"], "error.invalid_request")

    def test_only_http_links_open_in_the_system_browser(self):
        opened = []
        bridge = DesktopBridge(
            self.application,
            owner="window-b",
            session=DesktopSession("t" * 43),
            external_opener=opened.append,
        )
        try:
            accepted = bridge.open_external(
                bridge._session.token,
                self.correlation,
                "https://login.example.com/authorize",
            )
            refused = bridge.open_external(
                bridge._session.token,
                self.correlation,
                "file:///private/path",
            )
        finally:
            bridge.close()

        self.assertTrue(accepted["ok"])
        self.assertFalse(refused["ok"])
        self.assertEqual(opened, ["https://login.example.com/authorize"])

    def test_connection_archive_uses_only_the_bounded_native_saver(self):
        saved = []

        def save_archive(filename, content):
            saved.append((filename, content))
            return True

        bridge = DesktopBridge(
            self.application,
            owner="window-b",
            session=DesktopSession("t" * 43),
            archive_saver=save_archive,
        )
        try:
            accepted = bridge.save_connection_archive(
                bridge._session.token,
                self.correlation,
                "tunnelboard-connections.json",
                '{"schema":"app.tunnelboard.connections"}\n',
            )
            refused = bridge.save_connection_archive(
                bridge._session.token,
                self.correlation,
                "another-file.json",
                "{}\n",
            )
        finally:
            bridge.close()

        self.assertTrue(accepted["ok"])
        self.assertTrue(accepted["result"]["saved"])
        self.assertFalse(refused["ok"])
        self.assertEqual(
            saved,
            [
                (
                    "tunnelboard-connections.json",
                    '{"schema":"app.tunnelboard.connections"}\n',
                )
            ],
        )

    def test_upload_is_staged_bounded_consumed_and_removed(self):
        started = self.bridge.upload_begin(
            self.session.token,
            self.correlation,
            "profile.conf",
            3,
            "profile",
        )
        upload_id = started["result"]["upload_id"]
        completed = self.bridge.upload_chunk(
            self.session.token,
            self.correlation,
            upload_id,
            base64.b64encode(b"abc").decode("ascii"),
            True,
        )

        result = self.bridge.invoke(
            self.session.token,
            self.correlation,
            "create_vpn",
            {
                "name": "customer-a",
                "driver": "openvpn",
                "profile": {"upload_id": upload_id},
            },
        )

        self.assertTrue(completed["result"]["complete"])
        self.assertTrue(result["ok"])
        self.assertEqual(result["result"]["size"], 3)
        self.assertEqual(list((self.root / "data/staging/desktop-uploads").iterdir()), [])

    def test_upload_rejects_paths_and_mismatched_sizes(self):
        traversal = self.bridge.upload_begin(
            self.session.token, self.correlation, "../profile.conf", 1, "profile"
        )
        started = self.bridge.upload_begin(
            self.session.token, self.correlation, "profile.conf", 2, "profile"
        )
        mismatch = self.bridge.upload_chunk(
            self.session.token,
            self.correlation,
            started["result"]["upload_id"],
            base64.b64encode(b"x").decode("ascii"),
            True,
        )

        self.assertFalse(traversal["ok"])
        self.assertFalse(mismatch["ok"])
        self.assertEqual(list((self.root / "data/staging/desktop-uploads").iterdir()), [])

    def test_bridge_preserves_the_shared_support_file_limit(self):
        references = []
        for index in range(32):
            started = self.bridge.upload_begin(
                self.session.token,
                self.correlation,
                f"support-{index}.pem",
                1,
                "support",
            )
            upload_id = started["result"]["upload_id"]
            completed = self.bridge.upload_chunk(
                self.session.token,
                self.correlation,
                upload_id,
                base64.b64encode(b"x").decode("ascii"),
                True,
            )
            self.assertTrue(completed["ok"])
            references.append({"upload_id": upload_id})

        result = self.bridge.invoke(
            self.session.token,
            self.correlation,
            "create_vpn",
            {
                "name": "customer-a",
                "driver": "pangolin",
                "support_files": references,
            },
        )

        self.assertTrue(result["ok"])
        self.assertEqual(len(self.application.created.support_files), 32)

    def test_importing_bridge_does_not_import_fastapi_or_uvicorn(self):
        result = subprocess.run(
            [
                sys.executable,
                "-c",
                (
                    "import sys; import tunnelboard.desktop_bridge; "
                    "assert 'fastapi' not in sys.modules; "
                    "assert 'uvicorn' not in sys.modules"
                ),
            ],
            check=False,
        )

        self.assertEqual(result.returncode, 0)


class DesktopUploadStoreTestCase(unittest.TestCase):
    def test_startup_removes_orphaned_staging(self):
        with tempfile.TemporaryDirectory() as temporary:
            staging = Path(temporary)
            old = staging / "desktop-uploads"
            old.mkdir()
            (old / "orphan").write_bytes(b"old")

            DesktopUploadStore(staging)

            self.assertEqual(list(old.iterdir()), [])

    def test_begin_recreates_a_staging_directory_removed_underneath_it(self):
        with tempfile.TemporaryDirectory() as temporary:
            store = DesktopUploadStore(Path(temporary))
            shutil.rmtree(store.root)

            identifier = store.begin("profile.ovpn", 3, "profile")
            store.append(identifier, base64.b64encode(b"abc").decode(), final=True)

            self.assertEqual(store.consume(identifier), ("profile.ovpn", b"abc"))

    def test_clear_tolerates_removed_staging_directory(self):
        with tempfile.TemporaryDirectory() as temporary:
            store = DesktopUploadStore(Path(temporary))
            shutil.rmtree(store.root)

            store.clear()
