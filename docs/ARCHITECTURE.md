# RoleTrace v3.0.0 Architecture

## Design Principle: The Engine Has Zero Runtime Dependency on Burp

Every package except `com.roletrace.burp` has **no Montoya API types anywhere in its code**.
This allows the entire core logic (traffic classification, token tracking, invariant checking,
static file analysis, flow graph, attack correlation) to be unit-tested in a plain JVM with JUnit 5,
with no Burp instance running. `com.roletrace.burp.MontoyaTrafficAdapter` exists as a single, narrow seam:
it converts a real `HttpRequest`/`HttpResponse` pair into the engine's own `HttpExchange`, and
nothing downstream of that conversion ever sees a Montoya type again.

```
Burp Suite Traffic (Proxy / Repeater / Intruder / Scanner)
     │
     ▼
[com.roletrace.burp.RoleTraceExtension$HttpHandler]   ← ONLY Montoya-aware code
     │  (MontoyaTrafficAdapter converts request+response -> HttpExchange)
     ▼
[com.roletrace.core.RoleTraceEngine.ingest()]
     │
     ├──> [TrafficInterpreter.interpret()]        → AuthEvent (classified type + resulting FlowState)
     │         │
     │         ├──> [ArtifactExtractor]            → raw candidate tokens (cookies/headers/body fields)
     │         └──> [TokenLifecycleTracker]       → TokenArtifact (SHA-256 fingerprinted, Shannon entropy)
     │
     ├──> [FileAnalyzerEngine.analyze()]          → List<Finding> (30+ static JS, HTML, JSON & API key rules)
     │
     ├──> [FlowGraphEngine.ingest()]               → updates the per-actor FlowGraph state machine
     │
     ├──> [InvariantEngine.evaluateAll()]          → List<Finding> (34 evidence-gated invariants)
     │         │
     │         ├──> [IdorCandidateInvariant]       → Sequential/UUID path analysis
     │         ├──> [CrossActorIdorInvariant]     → Global cross-tenant access comparison
     │         ├──> [PathNormalizationAuthBypass]  → Spring ; and proxy rewrite bypasses
     │         └──> [MultiTenantIsolationBypass]   → Tenant context header swapping
     │
     ├──> [AttackPathCorrelator.correlate()]       → List<AttackChain> (16 compound ATO exploit graphs)
     │
     ├──> [TelegramAlertService.sendFindingAlert()] → Real-time mobile webhook/Bot API push + Kali cURL
     │
     └──> [EnginePerformanceTracker]              → Sub-millisecond latency, throughput, and counter telemetry
     │
     ▼
[RoleTraceTab]  ← Native FlatLaf Swing UI:
  • Master Findings Tab + Dedicated Bug Class Sub-Windows (IDOR, OTP, Session, Reset, JWT, CSRF)
  • 🔬 File & JS Logic Hunter (Target Domain & Leaked Secret Columns)
  • Burp Logger-Style Request/Response Split Viewer with Double-Click to Repeater
  • 🎯 PoC & Exploit Studio (cURL Generator, Burp Repeater / Intruder Dispatch)
  • ⚡ Attack Chains Visualizer (16 ATO Kill Paths)
  • 🗺️ 3-Way Differential IDOR & BOLA Cross-Actor Matrix
  • 🕸️ State Machine Flow Graphs & Token Registry
  • 📊 Performance Telemetry & ⚙️ Telegram Settings
```

## Why Each Seam Exists

1. **`HttpExchange`** — a flat, Burp-independent snapshot of one request/response pair (method,
   path, headers, body, status, response headers/body). This is the true unit-test boundary:
   every test in `src/test` builds these directly instead of mocking Montoya interfaces.

2. **`AuthEvent`** — the classified output of the Traffic Interpreter. Carries an
   `AuthEventType`, a resolved actor id, the resulting `FlowState`, a classification-confidence
   score, and the `TokenArtifact`s observed on that exchange — never full raw bodies beyond
   what's needed to prove a finding.

3. **`FileAnalyzerEngine`** — dedicated static analysis engine inspecting JavaScript bundles,
   HTML source, JSON responses, and route definitions. Executes 30+ deterministic pattern-matching
   rules for exposed OTPs, cloud/AI API keys (OpenAI, Gemini, GCP, AWS, Stripe), and client-side
   2FA/RBAC guard bypasses with zero false positives on binary/CSS assets.

4. **`TokenArtifact`** — owned exclusively by `TokenLifecycleTracker`. Keyed by a SHA-256
   fingerprint of the raw value (see `com.roletrace.util.Hashing`), never the raw value itself.
   Tracks every use (timestamp, count) and invalidation, plus structural/statistical metadata
   computed once at first observation (entropy estimate, JWT structure) — all derived facts,
   never the secret.

5. **`FlowGraph`** — a per-actor state machine over `FlowState` (`ANONYMOUS` ->
   `CREDENTIALS_SUBMITTED` -> `OTP_PENDING` -> `AUTHENTICATED` -> `PASSWORD_RESET_PENDING` /
   `SESSION_TERMINATED`).

6. **`InvariantEngine`** — evaluates 34 mathematical rules over the FlowGraph history and
   traffic exchanges. Every rule requires strict corroborating evidence before firing.

7. **`AttackPathCorrelator`** — tracks graph relationships between findings and synthesizes
   16 multi-step Account Takeover (ATO) exploit chains.

8. **`TelegramAlertService`** — runs asynchronously in a daemon thread pool. Never blocks
   Burp Suite proxy threads, and generates copy-paste ready multi-line Kali Linux cURL commands.
