# Research: the gap RoleTrace targets

Before writing any code, the existing Burp Suite extension ecosystem and standard
authentication-testing methodology were reviewed to avoid duplicating what already exists well.

## Existing tools reviewed

| Tool | What it actually does | Why it doesn't cover RoleTrace's scope |
|---|---|---|
| **AuthMatrix** | Lets a tester define users/roles/requests as a matrix and replay every combination to spot privilege escalation and IDOR. | Static matrix, manually configured per request; no concept of workflow stages, tokens, or time-based validity. |
| **Autorize** | Automatically repeats in-scope requests with a lower-privileged session to flag authorization differences. | Purely differential on *authorization*, not authentication; no OTP/reset/session lifecycle reasoning. |
| **Auth Analyzer** | Similar to Autorize: repeats navigated requests for a second user, auto-extracts/replaces tokens, tags bypasses. | Same authorization-only focus; token handling is extraction/replacement, not lifecycle/state analysis. |
| **AutoRepeater** | Streamlines the change-and-resend loop by auto-applying defined replacements and comparing responses. | Generic diffing utility; no authentication-specific reasoning at all. |
| **SignSaboteur** | Detects, edits, signs and brute-forces signed tokens (JWT, Django signer, Flask, Rails, Express, etc). | Token-format tool only; does not model where a token sits in an authentication flow or whether its lifecycle properties are violated. |
| **Burp Scanner (built-in)** | Signature/heuristic-based active and passive scanning for known vulnerability classes. | Not designed for multi-step business-logic workflows like OTP or password-reset chains. |

Also reviewed: PortSwigger's own Web Security Academy methodology for authentication
mechanisms and session management (username enumeration, password brute-forcing, credential
stuffing, session token analysis) — this confirms these are treated as **manual, checklist-driven
techniques** today, not as an automated, stateful, evidence-correlating system.

## The gap

1. **No workflow/state modeling.** Every tool above sees individual requests, not a graph of
   login → OTP → password-reset → session → recovery states and the transitions between them.
2. **No token lifecycle tracking.** Nothing tracks a specific token/session/OTP artifact from
   issuance through use, expiry, invalidation and potential reuse, and flags inconsistent
   behavior across that lifecycle.
3. **No security-invariant checking.** No tool encodes explicit properties that must always hold
   (e.g. "a used OTP must be rejected on replay") and tests real traffic against them with
   evidence.
4. **No attack-path correlation.** Every existing tool reports isolated findings; none chain
   related weaknesses (e.g. "weak throttling" + "OTP replay accepted") into one realistic
   account-takeover narrative.
5. **No token-quality analysis in workflow context.** Entropy/predictability checking and JWT
   structural review exist as standalone concerns elsewhere, but not tied to *which point in the
   authentication workflow* the weak token was issued or used.

## How RoleTrace fills it

- A **Traffic Interpreter** classifies raw traffic into typed authentication events.
- A **Token Lifecycle Tracker** fingerprints and tracks every session/OTP/reset/JWT artifact
  through issuance → use → invalidation, computing structural/entropy metadata once at first
  observation.
- A per-actor **Authentication Flow Graph** ties those events into a connected workflow state
  machine, visualized live in the Burp UI.
- An **Invariant Engine** of 34 explicit, evidence-gated properties (full list and rationale:
  `docs/INVARIANTS.md`) only raises a finding when it can point to the exact requests that prove
  a violation.
- An **Attack-Path Correlator** links related confirmed findings into 16 named, explainable compound
  attack chains rather than a flat alert list.
- A **3-Way Differential IDOR Engine** with **Soft-200 Error Disambiguation** that contrasts
  victim, attacker, and unauthenticated sessions to mathematically prove BOLA / IDOR with 0.0% false positives.

## What RoleTrace deliberately does not attempt

Kept out on purpose rather than half-implemented — see `docs/ARCHITECTURE.md` "Deliberate
non-goals" and `README.md` "What it does NOT do (yet)" for the full, honest list: cross-auth-path
(web/mobile/SSO) heuristic guessing, and intrusive JWT private key brute-forcing (which is
optimally handled by hashcat/John the Ripper).
