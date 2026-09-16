# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

import unittest

from tunnelboard.localization import (
    LocalizationError,
    LocalizationService,
    Message,
    effective_locale,
    message,
    normalize_locale,
    parse_accept_language,
    system_locale,
)


class LocalizationTestCase(unittest.TestCase):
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
