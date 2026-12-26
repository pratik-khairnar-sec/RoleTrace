"""PratikSec Obsidian Pro — Shared Security Core Library (Pure Python 3.10+ Stdlib).

Provides production-grade building blocks used across all private PratikSec suites:
  - Structured Finding dataclass + SHA-256 fingerprint deduplication
  - Shannon entropy scoring & strict secret/token value redaction
  - ScopeGuard (exact host, wildcard *.domain, CIDR IP, allow/deny rules)
  - SARIF 2.1.0 report exporter (GitHub Code Scanning & DefectDojo ready)
  - Offline XSS-escaped Obsidian-Teal Pro HTML report generator (zero CDN deps)
  - Resilient HTTP GET helper with exponential backoff & jitter on 429/5xx
"""

from __future__ import annotations

import dataclasses
import datetime
import hashlib
import html
import ipaddress
import json
import math
import random
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Iterable, Sequence

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
SARIF_LEVEL = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "INFO": "note",
}

SENSITIVE_VALUE_PATTERNS = [
    re.compile(r"(AIza[0-9A-Za-z_-]{20,})"),
    re.compile(r"(gh[pousr]_[0-9A-Za-z]{20,})"),
    re.compile(r"(AKIA[0-9A-Z]{16})"),
    re.compile(r"(sk-[0-9A-Za-z_-]{20,})"),
    re.compile(r"(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})"),
    re.compile(r"(Bearer\s+[A-Za-z0-9._~+/=-]{16,})", re.IGNORECASE),
    re.compile(r"(\d{8,10}:AA[0-9A-Za-z_-]{25,})"),
]


def shannon_entropy(value: str | bytes) -> float:
    """Compute Shannon entropy in bits per symbol."""
    if not value:
        return 0.0
    data = value.encode("utf-8", errors="ignore") if isinstance(value, str) else value
    n = len(data)
    counts: dict[int, int] = {}
    for b in data:
        counts[b] = counts.get(b, 0) + 1
    return round(-sum((c / n) * math.log2(c / n) for c in counts.values()), 4)


def redact_secret(value: str) -> str:
    """Deterministically redact a secret while preserving length & short SHA-256 fingerprint."""
    s = str(value or "")
    if not s:
        return ""
    if s.startswith("<REDACTED sha256:"):
        return s
    digest = hashlib.sha256(s.encode("utf-8", errors="replace")).hexdigest()[:12]
    return f"<REDACTED sha256:{digest} len:{len(s)}>"


def redact_text(text: str) -> str:
    """Redact known API keys, JWTs, Bearer tokens, and bot tokens inside free-form text."""
    out = str(text or "")
    for pat in SENSITIVE_VALUE_PATTERNS:
        out = pat.sub(lambda m: redact_secret(m.group(1)), out)
    return out


def normalize_severity(raw: Any) -> str:
    s = str(raw or "INFO").strip().upper()
    if s in ("CRIT", "CRITICAL", "P0", "P1"):
        return "CRITICAL"
    if s in ("HIGH", "ERROR", "SEVERE", "P2"):
        return "HIGH"
    if s in ("MED", "MEDIUM", "MODERATE", "WARNING", "WARN", "P3"):
        return "MEDIUM"
    if s in ("LOW", "NOTE", "MINOR", "P4"):
        return "LOW"
    return "INFO"


@dataclasses.dataclass
class Finding:
    title: str
    severity: str = "INFO"
    source_engine: str = "pratiksec"
    target: str = ""
    category: str = "general"
    cwe: str = ""
    cvss: float | None = None
    evidence: str = ""
    remediation: str = ""
    raw_ref: str = ""
    metadata: dict[str, Any] = dataclasses.field(default_factory=dict)

    def __post_init__(self) -> None:
        self.severity = normalize_severity(self.severity)
        self.evidence = redact_text(self.evidence)

    def fingerprint(self) -> str:
        key = "|".join([
            self.target.strip().lower(),
            self.category.strip().lower(),
            self.cwe.strip().upper(),
            self.title.strip().lower(),
        ])
        return hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]

    def to_dict(self) -> dict[str, Any]:
        d = dataclasses.asdict(self)
        d["fingerprint"] = self.fingerprint()
        return d


def dedup_findings(findings: Iterable[Finding]) -> list[Finding]:
    """Deduplicate findings by fingerprint, upgrading severity if a duplicate scores higher."""
    by_fp: dict[str, Finding] = {}
    for f in findings:
        fp = f.fingerprint()
        if fp not in by_fp:
            by_fp[fp] = f
            continue
        prev = by_fp[fp]
        if SEVERITY_ORDER.get(f.severity, 9) < SEVERITY_ORDER.get(prev.severity, 9):
            prev.severity = f.severity
        if f.cvss is not None and (prev.cvss is None or f.cvss > prev.cvss):
            prev.cvss = f.cvss
        sources = set(prev.source_engine.split(",")) | set(f.source_engine.split(","))
        prev.source_engine = ",".join(sorted(s for s in sources if s))
        if not prev.evidence and f.evidence:
            prev.evidence = f.evidence
        if not prev.remediation and f.remediation:
            prev.remediation = f.remediation
    return sorted(by_fp.values(), key=lambda x: (SEVERITY_ORDER.get(x.severity, 9), x.title.lower()))


class ScopeGuard:
    """Authorized target scope matcher supporting exact hosts, *.wildcards, and IPv4/IPv6 CIDRs."""

    def __init__(self, allow: Sequence[str] = (), deny: Sequence[str] = ()) -> None:
        self.allow_hosts: set[str] = set()
        self.allow_wildcards: list[str] = []
        self.allow_nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        self.deny_hosts: set[str] = set()
        self.deny_wildcards: list[str] = []
        self.deny_nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        for item in allow:
            self._add(item, is_deny=False)
        for item in deny:
            self._add(item, is_deny=True)

    def _add(self, raw: str, is_deny: bool) -> None:
        s = str(raw or "").strip().lower()
        if not s or s.startswith("#"):
            return
        if "://" in s:
            s = urllib.parse.urlsplit(s).hostname or ""
        s = s.split("/")[0] if ("/" in s and not self._is_cidr(s)) else s
        if not s:
            return
        if self._is_cidr(s):
            net = ipaddress.ip_network(s, strict=False)
            (self.deny_nets if is_deny else self.allow_nets).append(net)
        elif s.startswith("*."):
            (self.deny_wildcards if is_deny else self.allow_wildcards).append(s[1:])  # .example.com
        else:
            (self.deny_hosts if is_deny else self.allow_hosts).add(s)

    @staticmethod
    def _is_cidr(val: str) -> bool:
        try:
            ipaddress.ip_network(val, strict=False)
            return "/" in val or ":" in val or bool(re.match(r"^\d{1,3}(\.\d{1,3}){3}$", val))
        except ValueError:
            return False

    @staticmethod
    def _extract_host(target: str) -> str:
        t = str(target or "").strip().lower()
        if "://" in t:
            return (urllib.parse.urlsplit(t).hostname or "").strip(".")
        if "/" in t and not ScopeGuard._is_cidr(t):
            t = t.split("/", 1)[0]
        if ":" in t and not ScopeGuard._is_cidr(t):
            t = t.split(":", 1)[0]
        return t.strip(".")

    def _matches(self, host: str, hosts: set[str], wildcards: list[str], nets: list[Any]) -> bool:
        if host in hosts:
            return True
        for suf in wildcards:
            if host.endswith(suf) or host == suf.lstrip("."):
                return True
        try:
            ip = ipaddress.ip_address(host)
            return any(ip in n for n in nets)
        except ValueError:
            return False

    def is_in_scope(self, target: str) -> bool:
        host = self._extract_host(target)
        if not host:
            return False
        if self._matches(host, self.deny_hosts, self.deny_wildcards, self.deny_nets):
            return False
        if not (self.allow_hosts or self.allow_wildcards or self.allow_nets):
            return False
        return self._matches(host, self.allow_hosts, self.allow_wildcards, self.allow_nets)


def http_get_with_backoff(url: str, headers: dict[str, str] | None = None, timeout: float = 10.0, retries: int = 3) -> tuple[int, bytes, dict[str, str]]:
    """Resilient HTTP GET with exponential backoff + jitter on HTTP 429/5xx."""
    last_err: Exception | None = None
    for attempt in range(max(1, retries)):
        req = urllib.request.Request(url, headers=headers or {"User-Agent": "PratikSec-Suite/2.0"})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return int(resp.status), resp.read(), dict(resp.headers)
        except urllib.error.HTTPError as e:
            if e.code in (429, 500, 502, 503, 504) and attempt + 1 < retries:
                time.sleep((2 ** attempt) * 0.5 + random.uniform(0.05, 0.25))
                last_err = e
                continue
            return int(e.code), (e.read() if e.fp else b""), dict(e.headers or {})
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            last_err = e
            if attempt + 1 < retries:
                time.sleep((2 ** attempt) * 0.5 + random.uniform(0.05, 0.25))
                continue
            raise
    if last_err:
        raise last_err
    return 0, b"", {}


def load_findings_flexible(path: str | Path, default_engine: str = "engine") -> list[Finding]:
    """Load findings from heterogeneous JSON arrays/dicts or SARIF 2.1.0 documents."""
    p = Path(path)
    data = json.loads(p.read_text(encoding="utf-8", errors="replace"))
    items: list[Finding] = []

    if isinstance(data, dict) and data.get("version") == "2.1.0" and "runs" in data:
        for run in data.get("runs", []):
            tool = ((run.get("tool") or {}).get("driver") or {}).get("name") or default_engine
            for res in run.get("results", []):
                locs = res.get("locations") or []
                uri = ""
                if locs:
                    uri = (((locs[0].get("physicalLocation") or {}).get("artifactLocation") or {}).get("uri")) or ""
                lvl = res.get("level", "note")
                sev = "HIGH" if lvl == "error" else ("MEDIUM" if lvl == "warning" else "INFO")
                items.append(Finding(
                    title=(res.get("message") or {}).get("text") or res.get("ruleId") or "Finding",
                    severity=sev,
                    source_engine=tool,
                    target=uri,
                    category=res.get("ruleId") or "sarif",
                    raw_ref=str(p.name),
                ))
        return items

    rows: list[Any] = []
    if isinstance(data, list):
        rows = data
    elif isinstance(data, dict):
        for k in ("findings", "results", "alerts", "records", "secrets", "items", "vulnerabilities", "exposures"):
            if isinstance(data.get(k), list):
                rows = data[k]
                break
        if not rows:
            rows = [data]

    for row in rows:
        if not isinstance(row, dict):
            continue
        title = str(row.get("title") or row.get("name") or row.get("type") or row.get("rule") or row.get("check") or "Security Finding")
        target = str(row.get("url") or row.get("target") or row.get("host") or row.get("endpoint") or row.get("file") or row.get("path") or "")
        cat = str(row.get("category") or row.get("service") or row.get("type") or row.get("provider") or default_engine)
        cwe = str(row.get("cwe") or row.get("cwe_id") or "")
        cvss_raw = row.get("cvss") or row.get("cvss_score")
        try:
            cvss = float(cvss_raw) if cvss_raw is not None else None
        except (TypeError, ValueError):
            cvss = None
        ev = str(row.get("evidence") or row.get("match") or row.get("value") or row.get("snippet") or row.get("secret") or "")
        rem = str(row.get("remediation") or row.get("fix") or row.get("recommendation") or "")
        sev = row.get("severity") or row.get("risk") or row.get("level") or "INFO"
        items.append(Finding(
            title=title, severity=sev, source_engine=str(row.get("engine") or default_engine),
            target=target, category=cat, cwe=cwe, cvss=cvss, evidence=ev, remediation=rem, raw_ref=str(p.name),
        ))
    return items


def export_sarif(findings: Sequence[Finding], tool_name: str, version: str, out_path: str | Path) -> dict[str, Any]:
    """Export findings to valid SARIF 2.1.0 JSON (all secrets redacted)."""
    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for f in findings:
        rid = re.sub(r"[^A-Za-z0-9._-]+", "-", f"{f.source_engine}.{f.cwe or f.category}").strip("-")[:64] or "PS-FINDING"
        if rid not in rules_map:
            rules_map[rid] = {
                "id": rid,
                "name": f.category or rid,
                "shortDescription": {"text": f.title[:140]},
                "help": {"text": f.remediation or "Review finding within authorized scope and apply least privilege."},
                "properties": {"tags": [t for t in [f.cwe, f.severity] if t]},
            }
        results.append({
            "ruleId": rid,
            "level": SARIF_LEVEL.get(f.severity, "note"),
            "message": {"text": f"{f.title}" + (f" | Evidence: {f.evidence[:240]}" if f.evidence else "")},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.target or "unknown"}}}],
            "fingerprints": {"pratiksec/v1": f.fingerprint()},
        })
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": tool_name,
                    "version": version,
                    "informationUri": "https://pratikkhairnarsec.web.app/",
                    "rules": list(rules_map.values()),
                }
            },
            "results": results,
        }],
    }
    op = Path(out_path)
    op.parent.mkdir(parents=True, exist_ok=True)
    op.write_text(json.dumps(sarif, indent=2), encoding="utf-8", newline="\n")
    return sarif


def export_obsidian_html(
    findings: Sequence[Finding],
    tool_name: str,
    version: str,
    title: str,
    out_path: str | Path,
    extra_summary: dict[str, Any] | None = None,
) -> Path:
    """Generate an offline, zero-CDN, XSS-escaped PratikSec Obsidian Pro HTML report."""
    counts = {k: 0 for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    now_utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    rows_html = []
    for f in findings:
        cvss_s = f"{f.cvss:.1f}" if f.cvss is not None else "—"
        rows_html.append(
            f'<tr data-sev="{html.escape(f.severity)}">'
            f'<td><span class="sev sev-{html.escape(f.severity)}">{html.escape(f.severity)}</span></td>'
            f'<td><strong>{html.escape(f.title)}</strong><div class="sub">{html.escape(f.cwe or f.category)}</div></td>'
            f'<td class="mono">{html.escape(f.target or "—")}</td>'
            f'<td>{html.escape(f.source_engine)}</td>'
            f'<td class="mono">{html.escape(cvss_s)}</td>'
            f'<td class="mono ev">{html.escape(f.evidence[:180] or "—")}</td>'
            f'</tr>'
        )
    extra_html = ""
    if extra_summary:
        items = "".join(
            f'<div class="meta-chip"><span>{html.escape(str(k))}</span>: <b>{html.escape(str(v))}</b></div>'
            for k, v in extra_summary.items()
        )
        extra_html = f'<div class="meta-row">{items}</div>'

    doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>{html.escape(title)} — {html.escape(tool_name)} v{html.escape(version)}</title>
<style>
:root{{--bg:#06090f;--surf:#0d121d;--elev:#131b2b;--bd:rgba(0,229,195,.22);--teal:#00e5c3;--vio:#8b5cf6;--crit:#ef4444;--high:#f59e0b;--med:#38bdf8;--low:#10b981;--txt:#f1f5f9;--mut:#94a3b8}}
*{{box-sizing:border-box;margin:0;padding:0}}
body{{background:radial-gradient(circle at 88% 8%,rgba(0,229,195,.10),transparent 36%),#06090f;color:var(--txt);font-family:Inter,"Segoe UI",system-ui,sans-serif;line-height:1.45;padding-bottom:48px}}
.bar{{display:flex;justify-content:space-between;align-items:center;padding:10px 24px;background:#0a0f18;border-bottom:1px solid var(--bd);font-size:12px;color:var(--mut)}}
.bar strong{{color:var(--teal)}}
.pill{{background:rgba(239,68,68,.15);color:#fca5a5;border:1px solid rgba(239,68,68,.4);border-radius:999px;padding:2px 10px;font-size:10px;font-weight:700;letter-spacing:.7px}}
.wrap{{max-width:1320px;margin:24px auto;padding:0 20px}}
h1{{font-size:24px;margin-bottom:4px}}
.sub{{font-size:11.5px;color:var(--mut);margin-top:2px}}
.kpis{{display:grid;grid-template-columns:repeat(6,1fr);gap:10px;margin:18px 0}}
@media(max-width:900px){{.kpis{{grid-template-columns:repeat(3,1fr)}}}}
.kpi{{background:var(--surf);border:1px solid var(--bd);border-radius:12px;padding:14px}}
.kpi span{{font-size:10.5px;color:var(--mut);text-transform:uppercase;letter-spacing:.7px}}
.kpi b{{display:block;font-size:26px;font-family:"JetBrains Mono",Consolas,monospace;margin-top:4px}}
.meta-row{{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:14px}}
.meta-chip{{background:var(--elev);border:1px solid rgba(139,92,246,.35);border-radius:8px;padding:5px 10px;font-size:12px;color:#cbd5e1}}
.controls{{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:14px;align-items:center}}
input{{flex:1;min-width:220px;padding:9px 12px;border-radius:8px;border:1px solid var(--bd);background:#0a0f18;color:var(--txt);font-size:13px}}
.fbtn{{background:var(--surf);border:1px solid rgba(255,255,255,.12);color:var(--mut);padding:6px 12px;border-radius:999px;font-size:12px;font-weight:700;cursor:pointer}}
.fbtn.active,.fbtn:hover{{border-color:var(--teal);color:var(--teal);background:rgba(0,229,195,.10)}}
.card{{background:var(--surf);border:1px solid var(--bd);border-radius:14px;overflow:auto}}
table{{width:100%;border-collapse:collapse;font-size:12.5px}}
th,td{{padding:10px 12px;border-bottom:1px solid rgba(255,255,255,.06);text-align:left;vertical-align:top}}
th{{background:#0a0f18;color:var(--teal);font-size:11px;text-transform:uppercase;letter-spacing:.6px;position:sticky;top:0}}
.mono{{font-family:"JetBrains Mono",Consolas,monospace;font-size:11.5px;word-break:break-all}}
.ev{{max-width:300px;color:#cbd5e1}}
.sev{{display:inline-block;padding:2px 8px;border-radius:999px;font-size:10px;font-weight:800}}
.sev-CRITICAL{{background:rgba(239,68,68,.2);color:#fca5a5;border:1px solid rgba(239,68,68,.45)}}
.sev-HIGH{{background:rgba(245,158,11,.2);color:#fcd34d;border:1px solid rgba(245,158,11,.45)}}
.sev-MEDIUM{{background:rgba(56,189,248,.18);color:#7dd3fc;border:1px solid rgba(56,189,248,.4)}}
.sev-LOW{{background:rgba(16,185,129,.18);color:#6ee7b7;border:1px solid rgba(16,185,129,.4)}}
.sev-INFO{{background:rgba(148,163,184,.16);color:#cbd5e1;border:1px solid rgba(148,163,184,.35)}}
</style>
</head>
<body>
<div class="bar"><span><strong>{html.escape(tool_name)}</strong> v{html.escape(version)} · Engineered by @pratikkhairnarsec</span><span class="pill">PRIVATE REPORT</span></div>
<div class="wrap">
  <h1>{html.escape(title)}</h1>
  <div class="sub">Generated {html.escape(now_utc)} · All detected credentials/tokens redacted deterministically · Zero external CDN requests</div>
  <div class="kpis">
    <div class="kpi"><span>Total Unique</span><b>{len(findings)}</b></div>
    <div class="kpi"><span>Critical</span><b style="color:var(--crit)">{counts['CRITICAL']}</b></div>
    <div class="kpi"><span>High</span><b style="color:var(--high)">{counts['HIGH']}</b></div>
    <div class="kpi"><span>Medium</span><b style="color:var(--med)">{counts['MEDIUM']}</b></div>
    <div class="kpi"><span>Low</span><b style="color:var(--low)">{counts['LOW']}</b></div>
    <div class="kpi"><span>Info</span><b style="color:var(--mut)">{counts['INFO']}</b></div>
  </div>
  {extra_html}
  <div class="controls">
    <input id="q" placeholder="Search findings, targets, engines, CWE, or evidence..." oninput="flt()"/>
    <button class="fbtn active" onclick="setSev('ALL',this)">ALL</button>
    <button class="fbtn" onclick="setSev('CRITICAL',this)">CRITICAL</button>
    <button class="fbtn" onclick="setSev('HIGH',this)">HIGH</button>
    <button class="fbtn" onclick="setSev('MEDIUM',this)">MEDIUM</button>
    <button class="fbtn" onclick="setSev('LOW',this)">LOW</button>
    <button class="fbtn" onclick="setSev('INFO',this)">INFO</button>
  </div>
  <div class="card">
    <table><thead><tr><th>Severity</th><th>Finding</th><th>Target</th><th>Engine</th><th>CVSS</th><th>Redacted Evidence</th></tr></thead>
    <tbody id="tb">{''.join(rows_html) or '<tr><td colspan="6" class="sub">No findings loaded.</td></tr>'}</tbody></table>
  </div>
</div>
<script>
let curSev='ALL';
function setSev(s,btn){{curSev=s;document.querySelectorAll('.fbtn').forEach(b=>b.classList.remove('active'));btn.classList.add('active');flt();}}
function flt(){{const q=document.getElementById('q').value.toLowerCase();document.querySelectorAll('#tb tr').forEach(tr=>{{const okS=curSev==='ALL'||tr.dataset.sev===curSev;const okQ=!q||tr.textContent.toLowerCase().includes(q);tr.style.display=(okS&&okQ)?'':'none';}});}}
</script>
</body></html>
"""
    op = Path(out_path)
    op.parent.mkdir(parents=True, exist_ok=True)
    op.write_text(doc, encoding="utf-8", newline="\n")
    return op
