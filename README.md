<p align="center">
  <img src="assets/banner.svg" width="100%" alt="RoleTrace v3.4.0 — Burp Suite Montoya API Extension" />
</p>

<p align="center">
  <a href="https://github.com/pratik-khairnar-sec/RoleTrace/actions/workflows/build.yml"><img src="https://img.shields.io/github/actions/workflow/status/pratik-khairnar-sec/RoleTrace/build.yml?branch=main&style=for-the-badge&label=Java%2017%2F21%20Build&color=9f2b36" alt="Java Build CI"></a>
  <a href="https://github.com/pratik-khairnar-sec/RoleTrace/releases/latest"><img src="https://img.shields.io/github/v/release/pratik-khairnar-sec/RoleTrace?style=for-the-badge&color=2a161a" alt="Latest Release"></a>
  <a href="https://pratik-khairnar-sec.github.io/RoleTrace/"><img src="https://img.shields.io/badge/Docs%20%26%20Catalog-Live%20Portal-7f1d28?style=for-the-badge" alt="Interactive Catalog"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-1a1113?style=for-the-badge" alt="MIT License"></a>
</p>

<p align="center">
  <b><a href="#why-roletrace">Why RoleTrace</a></b> •
  <b><a href="#architecture">Architecture</a></b> •
  <b><a href="#3-way-differential-idor">IDOR Engine</a></b> •
  <b><a href="#invariants--ato-chains">Invariants (34)</a></b> •
  <b><a href="#quick-start">Quick Start</a></b> •
  <b><a href="#companion-cli--sarif">SARIF CLI</a></b> •
  <b><a href="#faq">FAQ</a></b>
</p>

---

**RoleTrace** is a pure **PortSwigger Montoya API (`2026.7`)** Burp Suite extension written in **Java 17/21** for deterministic authentication testing, **3-way differential BOLA/IDOR**, multi-tenant isolation checks, session lifecycle verification, and passive secret scanning — with **zero bundled runtime dependencies**.

> Searchable interactive catalog of all **34 invariants** and **16 ATO chains**: **[pratik-khairnar-sec.github.io/RoleTrace](https://pratik-khairnar-sec.github.io/RoleTrace/)**

---

## Why RoleTrace

| Capability | Generic Scanners | Manual Proxy Diffing | RoleTrace v3.4.0 |
|---|---|---|---|
| **Cross-actor BOLA / IDOR** | Often unauthenticated or noisy | Tedious across 3 sessions | Automated Victim vs. Attacker vs. Unauth replay |
| **Soft-200 SPA error filtering** | High false-positive rate | Manual body inspection | Built-in envelope suppression |
| **Stateful auth flows (OTP / reset / logout)** | Rarely modeled across requests | Easy to miss replay windows | Per-actor FSM + SHA-256 token tracking |
| **Multi-step ATO correlation** | Flat single-finding list | Manual chaining in notes | 16 automatic compound chain rules |
| **CI/CD / report handoff** | Proprietary exports | Copy-paste screenshots | Redacted SARIF 2.1.0 + HTML + Kali cURL |

---

## Architecture

<p align="center">
  <img src="assets/architecture.svg" width="100%" alt="RoleTrace Event-Driven Montoya Pipeline" />
</p>

## 3-Way Differential IDOR

<p align="center">
  <img src="assets/diff-idor.svg" width="100%" alt="3-Way Differential IDOR and Soft-200 Decision Engine" />
</p>

## Invariants & ATO Chains

<p align="center">
  <img src="assets/invariants-matrix.svg" width="100%" alt="34 Invariants Severity and OWASP Coverage" />
</p>

<details>
  <summary><b>Expand all 34 registered invariants (extracted from <code>InvariantEngine.java</code>)</b></summary>

| Invariant ID | Peak Severity | CWE | OWASP | Java Class |
|---|---|---|---|---|
| `ROLETRACE-OTP-REPLAY` | `HIGH` | CWE-294 | A07:2021 | `OtpReplayInvariant` |
| `ROLETRACE-SESSION-NOT-KILLED-ON-PW-CHANGE` | `HIGH` | CWE-613 | A07:2021 | `SessionInvalidationOnPasswordChangeInvariant` |
| `ROLETRACE-RESET-TOKEN-REUSABLE` | `HIGH` | CWE-640 | A07:2021 | `ResetTokenSingleUseInvariant` |
| `ROLETRACE-SESSION-FIXATION` | `MEDIUM` | CWE-384 | A07:2021 | `SessionFixationInvariant` |
| `ROLETRACE-TOKEN-IN-URL` | `MEDIUM` | CWE-598 | A07:2021 | `SensitiveTokenInUrlInvariant` |
| `ROLETRACE-POSSIBLE-MISSING-RATE-LIMIT` | `MEDIUM` | CWE-307 | A07:2021 | `MissingRateLimitHeuristicInvariant` |
| `ROLETRACE-LOW-ENTROPY-TOKEN` | `HIGH` | CWE-330 | A02:2021 | `TokenEntropyInvariant` |
| `ROLETRACE-JWT-STRUCTURAL-WEAKNESS` | `CRITICAL` | CWE-347 | A02:2021 | `JwtStructuralInvariant` |
| `ROLETRACE-PW-CHANGE-NO-OLD-PASSWORD` | `HIGH` | CWE-620 | A07:2021 | `OldPasswordNotVerifiedInvariant` |
| `ROLETRACE-OTP-CLIENT-TRUST-BYPASS` | `CRITICAL` | CWE-602 | A07:2021 | `OtpVerificationBypassInvariant` |
| `ROLETRACE-CSRF-MISSING-ON-AUTH-ENDPOINT` | `MEDIUM` | CWE-352 | A01:2021 | `CsrfMissingOnStateChangeInvariant` |
| `ROLETRACE-INSECURE-COOKIE-FLAGS` | `HIGH` | CWE-614 | A05:2021 | `InsecureCookieFlagsInvariant` |
| `ROLETRACE-CORS-CREDENTIAL-LEAK` | `CRITICAL` | CWE-942 | A05:2021 | `CorsMisconfigurationInvariant` |
| `ROLETRACE-HOST-HEADER-RESET-SURFACE` | `HIGH` | CWE-350 | A01:2021 | `HostHeaderResetSurfaceInvariant` |
| `ROLETRACE-WEAK-OTP-LENGTH` | `MEDIUM` | CWE-330 | A07:2021 | `WeakOtpLengthInvariant` |
| `ROLETRACE-REFRESH-TOKEN-NOT-ROTATED` | `MEDIUM` | CWE-613 | A07:2021 | `RefreshTokenNotRotatedInvariant` |
| `ROLETRACE-JWT-ALGORITHM-CONFUSION-SURFACE` | `LOW` | CWE-347 | A02:2021 | `JwtAlgorithmConfusionSurfaceInvariant` |
| `ROLETRACE-JWT-SENSITIVE-CLAIM-EXPOSURE` | `LOW` | CWE-565 | A01:2021 | `JwtSensitiveClaimExposureInvariant` |
| `ROLETRACE-RESET-TOKEN-NOT-INVALIDATED-ON-NEW-REQUEST` | `MEDIUM` | CWE-640 | A07:2021 | `ResetTokenNotInvalidatedOnNewRequestInvariant` |
| `ROLETRACE-LOGOUT-DOES-NOT-INVALIDATE-SESSION` | `HIGH` | CWE-613 | A07:2021 | `LogoutDoesNotInvalidateSessionInvariant` |
| `ROLETRACE-IDOR-CANDIDATE` | `LOW` | CWE-639 | API1:2023 | `IdorCandidateInvariant` |
| `ROLETRACE-UNAUTH-RESOURCE-ACCESS` | `CRITICAL` | CWE-306 | API2:2023 | `UnauthenticatedResourceAccessInvariant` |
| `ROLETRACE-BFLA` | `CRITICAL` | CWE-285 | API5:2023 | `BrokenFunctionLevelAuthInvariant` |
| `ROLETRACE-WEAK-RESET-TOKEN` | `HIGH` | CWE-640 | A07:2021 | `WeakPasswordResetTokenInvariant` |
| `ROLETRACE-PREAUTH-ATO-TOKEN-LEAK` | `CRITICAL` | CWE-640 | A07:2021 | `PreAuthResetTokenLeakInvariant` |
| `ROLETRACE-OAUTH-MISCONFIGURATION` | `HIGH` | CWE-352 | A07:2021 | `OAuthMisconfigurationInvariant` |
| `ROLETRACE-OTP-BRUTE-FORCE-WINDOW` | `CRITICAL` | CWE-307 | A07:2021 | `OtpBruteForceWindowInvariant` |
| `ROLETRACE-MASS-ASSIGNMENT` | `CRITICAL` | CWE-915 | API6:2023 | `MassAssignmentInvariant` |
| `ROLETRACE-GRAPHQL-INTROSPECTION` | `HIGH` | CWE-200 | API5:2023 | `GraphQLIntrospectionInvariant` |
| `ROLETRACE-VERB-TAMPERING` | `HIGH` | CWE-650 | API5:2023 | `HttpVerbTamperingInvariant` |
| `ROLETRACE-PATH-NORMALIZATION-BYPASS` | `CRITICAL` | CWE-863 | A01:2021 | `PathNormalizationAuthBypassInvariant` |
| `ROLETRACE-MULTI-TENANT-ISOLATION-BYPASS` | `CRITICAL` | CWE-639 | API1:2023 | `MultiTenantIsolationBypassInvariant` |
| `ROLETRACE-ACCOUNT-ENUMERATION` | `MEDIUM` | CWE-203 | A07:2021 | `AccountEnumerationInvariant` |
| `ROLETRACE-CROSS-ACTOR-IDOR` | `CRITICAL` | CWE-639 | API1:2023 | `CrossActorIdorInvariant` |

</details>

<details>
  <summary><b>Expand all 16 compound ATO attack chains (<code>AttackPathCorrelator.java</code>)</b></summary>

| Chain | Severity | Name | Correlated Invariants |
|---|---|---|---|
| **Chain 01** | `CRITICAL` | Session Fixation + Persistent Session | `ROLETRACE-SESSION-FIXATION` → `ROLETRACE-SESSION-NOT-KILLED-ON-PW-CHANGE` |
| **Chain 02** | `HIGH` | Token in URL + Reusable Reset Token | `ROLETRACE-TOKEN-IN-URL` → `ROLETRACE-RESET-TOKEN-REUSABLE` |
| **Chain 03** | `HIGH` | Missing Rate Limit + OTP Replay | `ROLETRACE-POSSIBLE-MISSING-RATE-LIMIT` → `ROLETRACE-OTP-REPLAY` |
| **Chain 04** | `CRITICAL` | IDOR Surface + Unauthenticated Access | `ROLETRACE-IDOR-CANDIDATE` → `ROLETRACE-UNAUTH-RESOURCE-ACCESS` |
| **Chain 05** | `HIGH` | Weak Reset Token + Not Invalidated | `ROLETRACE-WEAK-RESET-TOKEN` → `ROLETRACE-RESET-TOKEN-NOT-INVALIDATED-ON-NEW-REQUEST` |
| **Chain 06** | `CRITICAL` | OTP Brute-Force Window + Weak Length | `ROLETRACE-OTP-BRUTE-FORCE-WINDOW` → `ROLETRACE-WEAK-OTP-LENGTH` |
| **Chain 07** | `CRITICAL` | JWT Algorithm Confusion + BFLA | `ROLETRACE-JWT-ALGORITHM-CONFUSION-SURFACE` → `ROLETRACE-BFLA` |
| **Chain 08** | `CRITICAL` | Cross-Actor IDOR + Unrevoked Logout | `ROLETRACE-CROSS-ACTOR-IDOR` → `ROLETRACE-LOGOUT-DOES-NOT-INVALIDATE-SESSION` |
| **Chain 09** | `CRITICAL` | Enumeration + Weak Reset + Reuse | `ROLETRACE-ACCOUNT-ENUMERATION` → `ROLETRACE-WEAK-RESET-TOKEN + RESET-TOKEN-REUSABLE` |
| **Chain 10** | `CRITICAL` | IDOR Enumeration + Admin BFLA | `ROLETRACE-IDOR-CANDIDATE` → `ROLETRACE-BFLA` |
| **Chain 11** | `HIGH` | OTP Replay + Weak OTP Length | `ROLETRACE-OTP-REPLAY` → `ROLETRACE-WEAK-OTP-LENGTH` |
| **Chain 12** | `HIGH` | CORS Credential Leak + Cookie Flags | `ROLETRACE-CORS-CREDENTIAL-LEAK` → `ROLETRACE-INSECURE-COOKIE-FLAGS` |
| **Chain 13** | `CRITICAL` | Mass Assignment + BFLA | `ROLETRACE-MASS-ASSIGNMENT` → `ROLETRACE-BFLA` |
| **Chain 14** | `HIGH` | GraphQL Introspection + IDOR Surface | `ROLETRACE-GRAPHQL-INTROSPECTION` → `ROLETRACE-IDOR-CANDIDATE` |
| **Chain 15** | `CRITICAL` | Path Normalization Bypass + BFLA | `ROLETRACE-PATH-NORMALIZATION-BYPASS` → `ROLETRACE-BFLA` |
| **Chain 16** | `CRITICAL` | Multi-Tenant Bypass + Cross-Actor IDOR | `ROLETRACE-MULTI-TENANT-ISOLATION-BYPASS` → `ROLETRACE-CROSS-ACTOR-IDOR` |

</details>

---

## Enterprise Suite (20 Modules — `v3.4.0`, Pure-White UI)

Built inside `com.roletrace.enterprise` (zero external dependencies, pure Java 17 stdlib) and surfaced in the clean **Pure White (`#FFFFFF`)** `Enterprise Hub` tab (`RoleTraceTheme.java`):

| # | Module | Enterprise Value |
|---|---|---|
| 1 | `ComplianceMapper` | SOC 2 Type II, ISO/IEC 27001:2022, PCI DSS 4.0, HIPAA, NIST 800-53 & GDPR control mapping |
| 2 | `SarifExporter` | Native Java SARIF 2.1.0 export for GitHub Code Scanning & Azure DevOps |
| 3 | `CsvExporter` | RFC-4180 CSV with CWE-1236 formula-injection neutralization |
| 4 | `JUnitXmlExporter` | CI/CD JUnit XML security gate output |
| 5 | `JiraPayloadBuilder` | Jira REST API v3 ADF ticket payload + SLA due date |
| 6 | `DefectDojoPayloadBuilder` | OWASP DefectDojo Generic Findings JSON import format |
| 7 | `SlackWebhookFormatter` | Redacted Slack Block Kit & Microsoft Teams card formatters |
| 8 | `RemediationPlaybook` | Fix snippets for Spring Security, Node/Express, Python FastAPI & Nginx |
| 9 | `SlaTracker` | Configurable remediation SLA deadlines & breach tracking |
| 10 | `RiskScoringEngine` | Business-weighted risk score (0–100) & posture grade (`A–F`) |
| 11 | `FindingDeduplicator` | Deterministic SHA-256 fingerprint deduplication |
| 12 | `EvidenceRedactor` | Masks JWTs, cookies, API keys, emails & phone numbers before export |
| 13 | `AuditTrailLogger` | Tamper-evident SHA-256 hash-chained JSONL audit log |
| 14 | `BaselineDiffEngine` | Sprint regression diff (`NEW` / `PERSISTENT` / `RESOLVED`) |
| 15 | `SuppressionRuleEngine` | Owner/ticket-backed risk acceptance with auto-expiry |
| 16 | `ExecutiveSummaryBuilder` | CISO-ready Markdown posture summary |
| 17 | `RouteNormalizer` | Canonicalizes IDs, UUIDs, ObjectIds & hashes into route templates |
| 18 | `EndpointCoverageTracker` | Tracks tested routes, methods & multi-actor coverage % |
| 19 | `OpenApiGapAnalyzer` | Flags undocumented Shadow APIs & untested spec routes |
| 20 | `SecurityReleaseGate` | Policy gate returning `PASS` / `WARN` / `FAIL` |

## Quick Start

### Option 1 — Prebuilt Release JAR + SHA-256 Verification
1. Download `RoleTrace-3.4.0.jar` from [GitHub Releases](https://github.com/pratik-khairnar-sec/RoleTrace/releases/latest).
2. Verify integrity:
   ```bash
   # Linux / macOS
   sha256sum RoleTrace-3.4.0.jar
   # Expected: compare with the sha256 digest shown on the v3.4.0 GitHub Release asset
   ```
   ```powershell
   # Windows PowerShell
   Get-FileHash RoleTrace-3.4.0.jar -Algorithm SHA256
   ```
3. In Burp Suite (**Pro or Community**), open **Extensions → Installed → Add** → **Extension type: Java** → select `RoleTrace-3.4.0.jar`.

### Option 2 — Build from Source (JDK 17 or 21)
```bash
git clone https://github.com/pratik-khairnar-sec/RoleTrace.git
cd RoleTrace
./gradlew clean test jar
```
On Windows PowerShell:
```powershell
.\gradlew.bat clean test jar
```
Artifact path: `build/libs/RoleTrace-3.4.0.jar`

### Deterministic Multi-Account Attribution
Optionally tag browser profiles or Repeater tabs via **Proxy → Match and Replace**:
```text
X-RoleTrace-Actor: alice
```

## Companion CLI & SARIF

```bash
python3 scripts/verify_roletrace_static.py
python3 scripts/export_sarif.py exported_findings.json -o report_out
python3 -m unittest -v tests/test_suite_integrity.py tests/test_wave2_features.py
```

## FAQ

<details>
  <summary><b>Does RoleTrace work on Burp Suite Community Edition?</b></summary>
  Yes — <code>BappManifest.bmf</code> declares <code>ProOnly: False</code> and targets Montoya API <code>2026.7</code> on Java 17 or 21.
</details>

<details>
  <summary><b>Are tokens, cookies, or Telegram credentials ever hardcoded or stored in plaintext?</b></summary>
  No. <code>TokenLifecycleTracker</code> stores SHA-256 digests only, and <code>AlertConfig</code> ships empty and disabled by default.
</details>

<details>
  <summary><b>Where do I verify build and source checks without Burp open?</b></summary>
  Every push and tag runs Gradle build + all 16 JUnit 5 suites on JDK 17 &amp; 21 in <a href="https://github.com/pratik-khairnar-sec/RoleTrace/actions/workflows/build.yml">GitHub Actions</a>, plus Python static &amp; integrity tests in <a href="https://github.com/pratik-khairnar-sec/RoleTrace/actions/workflows/ci.yml">RoleTrace CI</a>.
</details>

## Documentation
- [Interactive Invariants & ATO Chains Catalog](https://pratik-khairnar-sec.github.io/RoleTrace/)
- [Architecture](docs/ARCHITECTURE.md) · [Invariants Reference](docs/INVARIANTS.md) · [Usage Guide](docs/USAGE.md)
- [Threat Model](docs/THREAT_MODEL.md) · [Code Walkthrough](docs/UNDERSTAND_THE_CODE.md) · [Verification Notes](docs/VERIFICATION.md)
- [Publishing & BApp Store Guide](docs/SETUP_AND_PUBLISHING_GUIDE.md) · [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md)

## Security & License
- **Authorized use only:** Strictly for authorized assessments, scoped bug bounty research, and local defensive testing. See [SECURITY.md](SECURITY.md).
- **Author:** **Pratik Sanjay Khairnar (@pratikkhairnarsec)** · [Portfolio](https://pratikkhairnarsec.web.app/) · [GitHub](https://github.com/pratik-khairnar-sec) · [X](https://x.com/PratikSec)
- **License:** [MIT](LICENSE)
