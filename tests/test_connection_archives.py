# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

import unittest

from tunnelboard.connection_archives import InvalidArchiveKeyError, decrypt_password


class ConnectionArchiveCryptographyTestCase(unittest.TestCase):
    def test_decrypts_the_established_aesgcm_archive_representation(self):
        password = decrypt_password(
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
            "alpha",
            {
                "algorithm": "AES-256-GCM",
                "nonce": "AAECAwQFBgcICQoL",
                "ciphertext": "N2OlaLKKsH-xEIsQi2J5-mPddz5Oo7fn",
            },
        )

        self.assertEqual(password, "password")

    def test_rejects_a_truncated_authentication_tag(self):
        with self.assertRaises(InvalidArchiveKeyError):
            decrypt_password(
                "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
                "alpha",
                {
                    "algorithm": "AES-256-GCM",
                    "nonce": "AAECAwQFBgcICQoL",
                    "ciphertext": "AA",
                },
            )


if __name__ == "__main__":
    unittest.main()
