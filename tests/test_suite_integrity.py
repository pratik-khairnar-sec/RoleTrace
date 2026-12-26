import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


class SuiteIntegrityTests(unittest.TestCase):
    def test_theme_and_governance_files_present(self):
        for rel in (
            "README.md",
            "LICENSE",
            "SECURITY.md",
            "CHANGELOG.md",
            "CONTRIBUTING.md",
            "BappManifest.bmf",
            "BappDescription.html",
            "assets/pratiksec-theme.css",
            ".gitattributes",
        ):
            self.assertTrue((ROOT / rel).is_file(), f"Missing {rel}")

    def test_pure_extension_public_readiness(self):
        rm = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertNotIn("Visibility-PRIVATE", rm)
        self.assertIn("pratikkhairnarsec", rm)
        self.assertIn("3.4.1", rm)
        self.assertFalse((ROOT / "lab").exists(), "lab/ must not be shipped in pure extension repo")
        self.assertFalse((ROOT / "docker-compose.yml").exists(), "docker-compose.yml must not be shipped")
        self.assertFalse((ROOT / "docs" / "presentation").exists(), "old HTML presentations must not be shipped")
        self.assertFalse((ROOT / "releases").exists(), "raw JAR binaries belong in GitHub Releases, not git")

    def test_gradle_and_java_sources_intact(self):
        self.assertTrue((ROOT / "build.gradle").is_file())
        self.assertGreaterEqual(len(list((ROOT / "src").rglob("*.java"))), 120)
        ent = list((ROOT / "src" / "main" / "java" / "com" / "roletrace" / "enterprise").glob("*.java"))
        self.assertGreaterEqual(len(ent), 20, "All 20 enterprise modules must be present")
