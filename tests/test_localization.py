# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

import unittest
from unittest.mock import patch

from tunnelboard import localization
from tunnelboard.localization import (
    LocalizationError,
    LocalizationService,
    Message,
    clear_system_locale_cache,
    effective_locale,
    localize_text,
    message,
    normalize_locale,
    parse_accept_language,
    system_locale,
)


class SystemLocaleCacheTestCase(unittest.TestCase):
    def setUp(self):
        clear_system_locale_cache()
        self.addCleanup(clear_system_locale_cache)

    def test_the_host_locale_is_detected_once_per_cache_period(self):
        now = [1000.0]
        with patch.object(
            localization, "_detect_system_locale", side_effect=["pt-BR", "en"]
        ) as detect, patch.object(localization.time, "monotonic", lambda: now[0]):
            self.assertEqual(system_locale(), "pt-BR")
            now[0] += localization.SYSTEM_LOCALE_CACHE_SECONDS - 0.1
            self.assertEqual(system_locale(), "pt-BR")
            self.assertEqual(detect.call_count, 1)
            now[0] += 0.1
            self.assertEqual(system_locale(), "en")
            self.assertEqual(detect.call_count, 2)

    def test_an_explicit_system_is_never_answered_from_the_cache(self):
        with patch.object(localization, "_macos_locale", return_value="pt-BR") as macos:
            system_locale(system="Darwin")
            system_locale(system="Darwin")
        self.assertEqual(macos.call_count, 2)

    def test_clearing_the_cache_detects_the_locale_again(self):
        with patch.object(
            localization, "_detect_system_locale", side_effect=["pt-BR", "en"]
        ) as detect:
            self.assertEqual(system_locale(), "pt-BR")
            clear_system_locale_cache()
            self.assertEqual(system_locale(), "en")
        self.assertEqual(detect.call_count, 2)


class LocalizationTestCase(unittest.TestCase):
    def test_terminal_text_keeps_a_long_error_that_a_message_refuses(self):
        detail = "exec: executable file not found; " * 40
        with self.assertRaises(LocalizationError):
            message("cli.error", detail=detail)
        self.assertEqual(
            localize_text("cli.error", {"detail": detail}, "pt-BR"), f"Erro: {detail}"
        )

    def test_supported_locale_normalization_and_fallback_are_exact(self):
        self.assertEqual(normalize_locale("pt_BR.UTF-8"), "pt-BR")
        self.assertEqual(normalize_locale("en-US"), "en")
        self.assertIsNone(normalize_locale("pt"))
        self.assertIsNone(normalize_locale("../../pt-BR"))
        self.assertEqual(
            system_locale(system="Linux", environ={"LC_ALL": "fr_FR.UTF-8"}),
            "en",
        )

    def test_browser_hint_applies_only_to_system_preference(self):
        self.assertEqual(
            parse_accept_language("fr, pt-BR;q=0.9, en;q=0.8"),
            ("pt-BR", "en"),
        )
        self.assertEqual(
            effective_locale("system", accept_language="pt-BR"), "pt-BR"
        )
        self.assertEqual(effective_locale("en", accept_language="pt-BR"), "en")
        self.assertEqual(effective_locale("pt_BR"), "en")

    def test_catalogues_have_key_and_argument_parity(self):
        service = LocalizationService()
        value = message("operation.connection.validating", driver="OpenVPN")
        self.assertEqual(service.format(value, "en"), "Validating the OpenVPN connection")
        self.assertEqual(service.format(value, "pt-BR"), "Validando a conexão OpenVPN")
        with self.assertRaisesRegex(LocalizationError, "key parity"):
            LocalizationService({"en": {"app.name": "TunnelBoard"}, "pt-BR": {}})
        with self.assertRaisesRegex(LocalizationError, "argument parity"):
            LocalizationService(
                {
                    "en": {"message.value": "Value {value}"},
                    "pt-BR": {"message.value": "Valor {outro}"},
                }
            )

    def test_structured_messages_reject_nested_or_oversized_arguments(self):
        with self.assertRaises(LocalizationError):
            Message("Sentence as an id")
        with self.assertRaises(LocalizationError):
            Message("error.generic", {"secret": {"token": "value"}})
        with self.assertRaises(LocalizationError):
            Message("error.generic", {"detail": "x" * 161})

    def test_missing_or_malformed_format_fails_to_safe_english(self):
        service = LocalizationService()
        self.assertEqual(service.format(message("unknown.message"), "pt-BR"), "Something went wrong.")
        self.assertEqual(
            service.format(message("operation.connection.validating"), "pt-BR"),
            "Something went wrong.",
        )


if __name__ == "__main__":
    unittest.main()
