import importlib.util
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class I18nSourceGateTest(unittest.TestCase):
    def test_catalogues_and_presentation_sources_pass_the_i18n_gate(self):
        path = ROOT / "scripts/check-i18n.py"
        spec = importlib.util.spec_from_file_location("check_i18n", path)
        module = importlib.util.module_from_spec(spec)
        assert spec.loader is not None
        spec.loader.exec_module(module)

        self.assertEqual(module.inspect(ROOT), [])


if __name__ == "__main__":
    unittest.main()
