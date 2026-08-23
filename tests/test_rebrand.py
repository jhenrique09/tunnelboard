import subprocess
import unittest
from pathlib import Path

from tunnelboard.app_paths import APPLICATION_DIRECTORY, APPLICATION_NAME, ApplicationPaths
from tunnelboard.credentials import SERVICE_NAME
from tunnelboard.services import DARWIN_SERVICE_NAME


ROOT = Path(__file__).resolve().parents[1]


class RebrandContractTest(unittest.TestCase):
    def test_platform_identity_is_a_clean_break(self):
        old_root = Path("/Users/example/Library/Application Support") / ("VPN" + " Hub")
        current = ApplicationPaths.platform_data_root(
            system="Darwin", home=Path("/Users/example")
        )

        self.assertEqual(APPLICATION_NAME, "TunnelBoard")
        self.assertEqual(APPLICATION_DIRECTORY, "tunnelboard")
        self.assertNotEqual(current, old_root)
        self.assertEqual(current.name, "TunnelBoard")
        self.assertEqual(SERVICE_NAME, "com.tunnelboard.credentials")
        self.assertEqual(DARWIN_SERVICE_NAME, "com.tunnelboard.routing-service")

    def test_linux_tun_name_is_explicit_and_portable(self):
        template = (ROOT / "templates/sing-box.json.tmpl").read_text(encoding="utf-8")

        self.assertIn('"interface_name": "tunnelboard0"', template)
        self.assertLessEqual(len("tunnelboard0"), 15)

    def test_tracked_application_tree_passes_the_branding_gate(self):
        result = subprocess.run(
            ["python3", "scripts/check-branding.py", "--root", str(ROOT)],
            cwd=ROOT,
            check=False,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )

        self.assertEqual(result.returncode, 0, result.stdout)


if __name__ == "__main__":
    unittest.main()
