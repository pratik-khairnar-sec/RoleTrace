#!/usr/bin/env python3
"""Static manifest, Java source, SVG asset, and version-alignment verifier for RoleTrace."""
import json
import re
from pathlib import Path
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parent.parent


def _extract_gradle_version(text):
    m = re.search(r"^\s*version\s*=\s*['\"]([^'\"]+)['\"]", text, re.MULTILINE)
    return m.group(1) if m else ""


def _extract_manifest_field(text, field):
    m = re.search(rf"^{re.escape(field)}:\s*(.+?)\s*$", text, re.MULTILINE)
    return m.group(1) if m else ""


def _svgs_valid():
    required = ("banner.svg", "architecture.svg", "invariants-matrix.svg", "diff-idor.svg")
    for name in required:
        path = ROOT / "assets" / name
        if not path.is_file():
            return False
        try:
            ET.parse(path)
        except ET.ParseError:
            return False
    return True


def verify():
    main_java = list((ROOT / "src" / "main").rglob("*.java"))
    test_java = list((ROOT / "src" / "test").rglob("*.java"))
    gradle_text = (ROOT / "build.gradle").read_text(encoding="utf-8", errors="ignore") if (ROOT / "build.gradle").is_file() else ""
    manifest_text = (ROOT / "BappManifest.bmf").read_text(encoding="utf-8", errors="ignore") if (ROOT / "BappManifest.bmf").is_file() else ""
    bapp_desc = (ROOT / "BappDescription.html").read_text(encoding="utf-8", errors="ignore") if (ROOT / "BappDescription.html").is_file() else ""

    gradle_ver = _extract_gradle_version(gradle_text)
    manifest_ver = _extract_manifest_field(manifest_text, "ScreenVersion")
    entry_point = _extract_manifest_field(manifest_text, "EntryPoint")

    return {
        "java_files": len(main_java) + len(test_java),
        "main_java_files": len(main_java),
        "test_java_files": len(test_java),
        "manifest_present": bool(manifest_text),
        "gradle_present": bool(gradle_text),
        "gradle_version": gradle_ver,
        "manifest_version": manifest_ver,
        "versions_aligned": bool(gradle_ver) and gradle_ver == manifest_ver and entry_point.endswith(f"RoleTrace-{gradle_ver}.jar"),
        "bapp_description_clean": bool(bapp_desc) and "PRIVATE" not in bapp_desc and "<style" not in bapp_desc,
        "no_lab_or_docker": not (ROOT / "lab").exists() and not (ROOT / "docker-compose.yml").exists() and not (ROOT / "verify").exists(),
        "no_old_presentations": not (ROOT / "docs" / "presentation").exists() and not (ROOT / "docs" / "screenshots").exists(),
        "svgs_valid": _svgs_valid(),
        "theme_css_present": (ROOT / "assets" / "pratiksec-theme.css").is_file(),
    }


if __name__ == "__main__":
    report = verify()
    print(json.dumps(report, indent=2))
    if not (
        report["versions_aligned"]
        and report["bapp_description_clean"]
        and report["no_lab_or_docker"]
        and report["no_old_presentations"]
        and report["svgs_valid"]
    ):
        raise SystemExit(1)
