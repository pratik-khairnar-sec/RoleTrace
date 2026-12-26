# Changelog — RoleTrace

## [3.4.0] - 2026-12-26
### Added (Enterprise 20-Module Suite & Clean Pure-White UI)
- Added 20 pure Java 17 enterprise modules in `com.roletrace.enterprise` (`ComplianceMapper`, `SarifExporter`, `CsvExporter`, `JUnitXmlExporter`, `JiraPayloadBuilder`, `DefectDojoPayloadBuilder`, `SlackWebhookFormatter`, `RemediationPlaybook`, `SlaTracker`, `RiskScoringEngine`, `FindingDeduplicator`, `EvidenceRedactor`, `AuditTrailLogger`, `BaselineDiffEngine`, `SuppressionRuleEngine`, `ExecutiveSummaryBuilder`, `RouteNormalizer`, `EndpointCoverageTracker`, `OpenApiGapAnalyzer`, `SecurityReleaseGate`) + `EnterpriseModulesTest` JUnit 5 suite.
- Replaced dark Darcula extension UI with clean **Pure White (`#FFFFFF`)** `RoleTraceTheme` + dedicated `EnterpriseHubPanel` workspace tab; disabled Burp host dark-theme override (`applyThemeToComponent`).
- Fixed `AlertConfig.loadFromFile()` fallback so missing `enabled` key defaults safely to `false` (`DEFAULT_ENABLED`).

## [3.3.0] - 2026-12-25
### Added (Wave 2 Ultra-Advance Upgrade — Zero Deletions)
- Added pure-stdlib **`pratiksec_core.py`** (`Finding` schema, SHA-256 fingerprint dedup, Shannon entropy, deterministic secret redaction, `ScopeGuard`, `SARIF 2.1.0` exporter, XSS-escaped **Obsidian-Teal Pro HTML** reporter, retry/backoff HTTP client).
- Added `scripts/verify_roletrace_static.py`, `scripts/export_sarif.py`, and `tests/test_wave2_features.py`.

## [3.2.0] - 2026-12-25
### Added & Upgraded (100% Additive — Zero Existing Features Removed)
- Unified **PratikSec Obsidian Pro** branding, `assets/pratiksec-theme.css`, and standardized author attribution (`Pratik Sanjay Khairnar (@pratikkhairnarsec)`).
- Added `.gitattributes` pinning Unix LF line endings on all `*.sh` / `*.py` scripts for clean Linux & WSL2 Kali execution.
- Added automated **GitHub Actions CI** (`.github/workflows/ci.yml`), `CONTRIBUTING.md`, and `tests/test_suite_integrity.py`.
- Removed hardcoded user paths in helper scripts (now portable via `Path.home()` / environment variables).

## 3.0.0 — Native Burp Suite UI, Strict Zero False Positive Engine & Bug Bounty Exporter

- **100% Native Burp Suite UI & Deep Integration**:
  - Dynamically adopts Burp Suite FlatLaf theme tokens with seamless Darcula dark mode integration.
  - Completely eliminated all broken unicode emoji glyphs that caused square boxes (`[]`) across Windows Swing font environments.
  - Removed bulky vertical banners to maximize vertical screen space for JTable inspection and raw traffic analysis.
  - Streamlined into 5 core workspaces: **Findings Console**, **Secrets & Client Hunter**, **Active Verifier**, **Attack Chains**, and **Dashboard & Settings**.
  - **Native Burp Suite Context Menu (`ContextMenuItemsProvider`)**: Right-click any request/response in Proxy, Logger, Repeater, Intruder, or SiteMap to dispatch Active IDOR probes, JWT none probes, OTP replay checks, CORS tests, or copy Kali Linux cURL commands.
  - **Native Request/Response `[RoleTrace]` Tabs (`HttpRequestEditorProvider` & `HttpResponseEditorProvider`)**: Injects official `[RoleTrace]` deep intelligence tabs directly inside Burp Suite's native message viewers.
  - **Interactive Actor Session Tagging**: 1-click tagging of requests as "Alice (Victim)", "Bob (Attacker)", or "Admin" with automatic credential mapping for instant BOLA differential verification.
- **1-Click Bug Bounty Report Studio**:
  - Automatically compiles HackerOne and Bugcrowd submission-ready Markdown reports with CVSS v3.1 calculation, impact analysis, full Kali Linux cURL commands, and remediation steps.
  - Integrated 1-click clipboard copy button directly in the traffic inspector.
- **Strict Zero-False-Positive Verification Engine**:
  - Universal Soft-200 application error disambiguation across all 29 invariants and 4 active probes.
  - Multi-tenant boundary awareness (`tenantA == tenantB` suppressed as intra-tenant collaboration; `tenantA != tenantB` flagged as confirmed BOLA).
  - 3-Way Differential Cross-Actor IDOR verification (Victim request replayed with Attacker credentials vs. Unauthenticated control probe).
  - Live read-only canary verification for cloud credentials (AWS SigV4 STS, OpenAI, Stripe, GitHub, Google Gemini).
  - Dummy and template placeholder secret suppression (`isPlaceholderSecret`).
  - Route-isolated account enumeration and entropy-based session cookie disambiguation.
- **Build & Artifacts**:
  - Production JAR: `ROLETRACE-3.0.0.jar` (clean, self-contained, ~335 KB).

## 2.1.0 — File & secret analyzer, 29 invariants, security fix, repository hardening

- Deep file/JS/response analyzer (`FileAnalyzerEngine`): leaked OTPs, client-side 2FA/RBAC bypass patterns,
  hardcoded secrets and cloud/SaaS/AI API keys, hidden admin routes, source maps.
- 29 built-in invariants (adds OAuth misconfiguration, OTP brute-force window, pre-auth reset-token leak,
  weak reset token, IDOR/BFLA family and others).

---
- **Security:** removed a hardcoded Telegram bot token and chat ID from `AlertConfig`; Telegram alerts are now
  disabled by default and require your own credentials in the UI. If you used an earlier build, revoke any token it contained.
- Documentation corrected to match the code (exact invariant IDs, 29 invariants, verification numbers).
- Build targets Java 17 (runs on 17 and 21); Montoya API 2026.7.
- Added CI workflow, `.gitignore`, `SECURITY.md`, `CONTRIBUTING.md`.

## 2.0.0 — IDOR/BOLA Engine + Telegram Alerts + Premium UI

### New: IDOR/BOLA Detection Engine
- **`IdorCandidateInvariant`** — Detects sequential/predictable numeric or UUID object IDs in
  API paths (`/api/accounts/101`, `/api/users/42`). Raises **HIGH** when an actor accesses
  2+ different IDs on the same route family — the surface prerequisite for IDOR/BOLA.
- **`CrossActorIdorInvariant`** (GlobalInvariant) — **CRITICAL / CONFIRMED** finding when two
  distinct actors both successfully access the **same** resource ID on the same API route.
  This is confirmed Horizontal Privilege Escalation: the server does not enforce ownership.
- **`UnauthenticatedResourceAccessInvariant`** — **CRITICAL** when an API path with an object ID
  returns HTTP 2xx with no valid session — confirmed pre-authentication IDOR / auth bypass.
- **`BrokenFunctionLevelAuthInvariant`** — Detects Vertical Privilege Escalation: non-admin actors
  successfully accessing admin/privileged endpoints (OWASP API5:2023 BFLA).

### New: Password Reset Chain
- **`WeakPasswordResetTokenInvariant`** — Extracts reset tokens from server responses; flags tokens
  shorter than 128 bits of entropy (brute-forceable), tokens in URLs, and timestamp-derived tokens.

### New: OTP Analysis
- **`OtpBruteForceWindowInvariant`** — **CRITICAL / CONFIRMED** when an actor achieves OTP_SUCCESS
  after 3+ OTP_FAILURE events with no lockout observed. Confirmed brute-force bypass.

### New: Telegram Real-Time Alerting
- `TelegramAlertService` — Asynchronous, non-blocking HTTP alerts to Telegram Bot API.
  Rich MarkdownV2-formatted messages with severity emoji, evidence details, and remediation.
  De-duplicated within a session to prevent alert storms.
- `AlertConfig` — Bot token and chat ID are entered in the UI (no built-in defaults as of 2.1.0).
  Change the minimum severity to filter noise (default: MEDIUM+).
- Startup ping fires when RoleTrace loads in Burp — confirms connectivity immediately.
- Separate attack-chain alerts for correlated multi-step ATO paths.

### New: Attack Chain Correlations (v2 adds 6 new chains, total 9)
- **IDOR + Pre-Auth → Mass Data Exposure** (no account needed)
- **Weak Reset Token + Token Not Invalidated → ATO via Brute-force**
- **OTP Brute-force Confirmed + Weak OTP Length → Trivial 2FA Bypass**
- **JWT Algorithm Confusion + BFLA → Forged Admin Access**
- **Cross-Actor IDOR + Session Survives Logout → Persistent Unauthorized Access**
- **🔴 Full ATO Kill Chain** (3-step): Account Enumeration → Weak Reset Token → Token Reuse

### New: NimbusBank v2 Lab (companion project, distributed separately)
- New IDOR-vulnerable routes: `GET /api/accounts/:id`, `GET /api/transactions/:id`
- New pre-auth route: `GET /api/accounts/:id/statement` (no auth middleware)
- New BFLA route: `GET /api/admin/accounts/all` (auth but no admin check)
- Mass Assignment surface: `POST /api/register` accepts `role` field from body
- Premium bank UI redesign: dark fintech theme, Inter + JetBrains Mono fonts,
  gold accent design system, IDOR Playground panel in dashboard

### UI Overhaul
- Full dark-theme rebuild (`#0F1117` base, `#00A8FF` accent, `#C8A96E` gold)
- Severity-color-coded findings rows (CRITICAL=red, HIGH=orange, MEDIUM=yellow)
- Blinking live indicator (`◉ LIVE`)
- Telegram connectivity panel and ping button
- Stats tab with live counters
- SwingWorker async re-scan (never blocks Burp's EDT)
- Enhanced finding detail panel with box-drawing character layout

### Build
- Java 21 target (reverted to Java 17 compatibility in 2.1.0)
- Version bumped to `2.0.0`

---

## 1.1.0 — Major invariant expansion + real vulnerable lab

- Expanded from 8 to 20 invariants: 11 new per-actor checks (old-password verification, OTP
  client-trust bypass, CSRF-missing, insecure cookie flags, host-header reset-poisoning surface,
  weak OTP length, refresh-token rotation, JWT algorithm-confusion surface, JWT sensitive-claim
  exposure, reset-token-not-invalidated-on-new-request, logout-does-not-invalidate-session) plus
  a new cross-actor capability: `AccountEnumerationInvariant`.
- Fixed two real bugs found during re-verification (not cosmetic).
- Re-verified: 23/23 expected findings, 3 correlated chains, 0 false positives.
- New companion project (distributed separately): **RoleTrace Lab (NimbusBank)** — Express.js target with all 12 new
  invariants' vulnerabilities genuinely implemented.

## 1.0.0 — Initial release

- Core engine: `HttpExchange`, `AuthEvent`, `TokenArtifact`, `Finding`, `Evidence` data model.
- Traffic Interpreter: classifies HTTP traffic into 16 authentication event types.
- Artifact Extractor, Token Lifecycle Tracker, Authentication Flow Graph.
- Invariant Engine with 8 built-in invariants.
- Attack-Path Correlator with 3 rule-based chain patterns.
- Markdown report generator.
- Swing UI: Findings / Attack Chains / Flow Graphs / Token Registry.
- Montoya API adapter and extension entry point.
- JUnit 5 test suite.
