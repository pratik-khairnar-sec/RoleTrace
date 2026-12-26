import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import verify_roletrace_static as vas


class RoleTraceWave2Tests(unittest.TestCase):
    def test_static_integrity(self):
        rep = vas.verify()
        self.assertGreaterEqual(rep["java_files"], 100)
        self.assertGreaterEqual(rep["main_java_files"], 80)
        self.assertGreaterEqual(rep["test_java_files"], 15)
        self.assertTrue(rep["manifest_present"])
        self.assertTrue(rep["gradle_present"])
        self.assertTrue(rep["versions_aligned"])
        self.assertTrue(rep["bapp_description_clean"])
        self.assertTrue(rep["no_lab_or_docker"])
        self.assertTrue(rep["no_old_presentations"])
        self.assertTrue(rep["theme_css_present"])
