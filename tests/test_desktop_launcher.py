import importlib.util
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


ROOT = Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location(
    "vpnhub_run_desktop",
    ROOT / "scripts/run-desktop.py",
)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("could not load the desktop launcher")
LAUNCHER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(LAUNCHER)


class DesktopLauncherTestCase(unittest.TestCase):
    def test_explicit_launcher_builds_static_desktop_frontend(self):
        calls = []

        def runner(arguments, **options):
            calls.append((arguments, options))
            return subprocess.CompletedProcess(arguments, 0)

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            index = root / "web/build/index.html"
            index.parent.mkdir(parents=True)
            index.write_text("<!doctype html>", encoding="utf-8")
            with patch.object(
                LAUNCHER.shutil,
                "which",
                return_value="/usr/local/bin/npm",
            ):
                LAUNCHER.build_frontend(root=root, runner=runner)

        arguments, options = calls[0]
        self.assertEqual(
            arguments,
            ["/usr/local/bin/npm", "--prefix", "web", "run", "build"],
        )
        self.assertEqual(options["cwd"], root)
        self.assertEqual(options["env"]["VPNHUB_FRONTEND_MODE"], "desktop")
        self.assertNotIn("dev", arguments)

    def test_launcher_builds_before_starting_desktop(self):
        calls = []

        with patch.object(
            LAUNCHER,
            "build_frontend",
            side_effect=lambda: calls.append("build"),
        ), patch.object(
            LAUNCHER,
            "desktop_main",
            side_effect=lambda arguments: calls.append(("desktop", arguments)) or 0,
        ):
            result = LAUNCHER.main(["--tray-only"])

        self.assertEqual(result, 0)
        self.assertEqual(calls, ["build", ("desktop", ["--tray-only"])])


if __name__ == "__main__":
    unittest.main()
