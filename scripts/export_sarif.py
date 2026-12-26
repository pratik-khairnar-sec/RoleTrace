#!/usr/bin/env python3
"""Convert RoleTrace JSON findings to SARIF 2.1.0 + HTML — RoleTrace v3.3.0 (Pratik Sanjay Khairnar (@pratikkhairnarsec))."""
import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import pratiksec_core as core


def run_merge(input_paths, out_dir):
    all_findings = []
    files_loaded = 0
    for inp in input_paths:
        p = Path(inp)
        targets = sorted(p.rglob("*.json")) + sorted(p.rglob("*.sarif")) if p.is_dir() else [p]
        for tf in targets:
            if not tf.is_file():
                continue
            try:
                loaded = core.load_findings_flexible(tf, default_engine="roletrace")
                all_findings.extend(loaded)
                files_loaded += 1
            except Exception:
                continue
    unique = core.dedup_findings(all_findings)
    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)
    jpath = od / "RoleTrace_Unified_Findings.json"
    spath = od / "RoleTrace_Findings.sarif"
    hpath = od / "RoleTrace_Report.html"
    payload = {
        "tool": "RoleTrace",
        "version": "3.3.0",
        "files_loaded": files_loaded,
        "raw_count": len(all_findings),
        "unique_count": len(unique),
        "findings": [f.to_dict() for f in unique],
    }
    jpath.write_text(json.dumps(payload, indent=2), encoding="utf-8", newline="\n")
    core.export_sarif(unique, "RoleTrace", "3.3.0", spath)
    core.export_obsidian_html(
        unique, "RoleTrace", "3.3.0", "RoleTrace — Burp Montoya Findings Report", hpath,
        extra_summary={"Inputs Loaded": files_loaded, "Raw Findings": len(all_findings), "Unique Deduplicated": len(unique)},
    )
    return payload, jpath, spath, hpath


def main():
    ap = argparse.ArgumentParser(description="Convert RoleTrace JSON findings to SARIF 2.1.0 + HTML")
    ap.add_argument("inputs", nargs="+", help="JSON/SARIF files or report directories")
    ap.add_argument("-o", "--out", default="unified_report", help="Output directory")
    args = ap.parse_args()
    payload, jp, sp, hp = run_merge(args.inputs, args.out)
    print(f"[OK] Loaded={payload['files_loaded']} Raw={payload['raw_count']} Unique={payload['unique_count']}")
    print(f"  JSON : {jp}")
    print(f"  SARIF: {sp}")
    print(f"  HTML : {hp}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
