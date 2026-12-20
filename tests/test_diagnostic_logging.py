# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import date
from pathlib import Path

from tunnelboard.desktop_logging import RedactingDailyLog
from tunnelboard.diagnostic_logging import (
    MAX_PRIVATE_BLOCK_LINES,
    DiagnosticRedactor,
)


class DiagnosticRedactorTestCase(unittest.TestCase):
    def test_an_unterminated_private_block_stops_suppressing_output(self):
        redactor = DiagnosticRedactor()
        lines = ["-----BEGIN PRIVATE KEY-----\n"]
        lines += [f"material-{index}\n" for index in range(MAX_PRIVATE_BLOCK_LINES)]
        lines += ["later diagnostic line\n"]

        output = redactor.redact("".join(lines))

        self.assertNotIn("material-", output)
        self.assertIn("later diagnostic line", output)

    def test_a_multi_word_passphrase_is_redacted_to_the_end_of_the_line(self):
        output = DiagnosticRedactor().redact(
            "passphrase: correct horse battery staple\nnext line\n"
        )

        self.assertNotIn("horse", output)
        self.assertNotIn("staple", output)
        self.assertIn("passphrase: [REDACTED]\nnext line\n", output)

    def test_quoted_values_keep_the_rest_of_the_line(self):
        output = DiagnosticRedactor().redact('password="a b" user=operator\n')

        self.assertEqual(output, 'password="[REDACTED]" user=operator\n')


class RedactingDailyLogTestCase(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.directory = Path(self.temporary.name)

    def tearDown(self):
        self.temporary.cleanup()

    def log_text(self):
        return (self.directory / "application-2026-08-20.log").read_text(encoding="utf-8")

    def test_print_arguments_split_across_writes_are_redacted_together(self):
        stream = RedactingDailyLog(self.directory, today=lambda: date(2026, 8, 20))
        with redirect_stdout(stream):
            print("password:", "split-secret")
            print("token =", "other-secret", "and more")
        stream.close()

        output = self.log_text()
        self.assertNotIn("split-secret", output)
        self.assertNotIn("other-secret", output)
        self.assertIn("password: [REDACTED]", output)

    def test_a_partial_line_is_written_when_the_log_closes(self):
        stream = RedactingDailyLog(self.directory, today=lambda: date(2026, 8, 20))
        stream.write("no newline at exit")
        stream.close()

        self.assertEqual(self.log_text(), "no newline at exit")

    def test_each_daily_log_has_a_size_cap(self):
        stream = RedactingDailyLog(
            self.directory, today=lambda: date(2026, 8, 20), max_bytes=1_000
        )
        for index in range(200):
            stream.write(f"diagnostic line {index:04d}\n")
        stream.close()

        output = self.log_text()
        self.assertLess(len(output.encode()), 1_200)
        self.assertIn("log size limit reached", output)
        self.assertNotIn("diagnostic line 0199", output)


if __name__ == "__main__":
    unittest.main()
