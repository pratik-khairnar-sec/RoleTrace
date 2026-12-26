# RoleTrace Threat Model & Responsible Use

## Intended use

RoleTrace is built for **authorized penetration testing and security research** — testing
applications you own, or have explicit written permission to test (a client engagement, a bug
bounty program's defined scope, your own lab/CTF environment). It is a passive traffic-analysis
tool operating on requests you or your tools (Proxy, Repeater, Scanner, Intruder) already sent.

## What RoleTrace does NOT do, by design

- **It never sends its own requests.** It is a passive `HttpHandler` observer only. Every
  finding is derived from traffic the tester (or another Burp tool acting on the tester's
  instruction) already generated.
- **It never modifies traffic.** Both the request and response handler callbacks always call
  `continueWith(...)` unchanged.
- **It never attempts to verify, forge, or brute-force a cryptographic signature** (JWT or
  otherwise). `JwtStructuralInvariant` performs read-only structural decoding of the header and
  payload segments only.
- **It never performs its own brute-force/credential-stuffing attack.** The
  `ROLETRACE-POSSIBLE-MISSING-RATE-LIMIT` invariant only observes failures the tester's own
  traffic already produced; it does not generate additional attempts itself.

## Data handling

- **No raw secret is ever persisted.** Session cookies, bearer tokens, OTP codes, and reset/
  recovery tokens are stored only as a SHA-256 fingerprint (`com.roletrace.util.Hashing`,
  salted per-run so fingerprints cannot be correlated across separate RoleTrace sessions) plus a
  short, non-reversible redacted preview for display.
- **Findings and reports redact evidence.** `Evidence` objects store method/path/status/
  description and an explicitly-redacted detail string — never a raw header or body value that
  could contain a live secret.
- **Everything stays local.** RoleTrace makes no network calls of its own; all state lives in
  memory inside the Burp process for the duration of the session (nothing is written to disk
  unless the tester explicitly uses the Export Markdown Report button, which they control the
  destination of).

## Known limitations a tester should be aware of

- **Actor attribution from passive traffic is heuristic** (see `TrafficInterpreter`'s design
  note and `docs/USAGE.md` §5 for the `X-RoleTrace-Actor` header mitigation). Misattribution
  could theoretically cause a finding to reference the wrong logical identity in a complex
  multi-account test session — always sanity-check the "Actor" column against what you were
  actually doing.
- **`LIKELY` and `HEURISTIC` confidence findings are explicitly not proven** — they exist to
  direct a tester's attention, not to be reported to a client as confirmed without the
  recommended manual follow-up described in `docs/INVARIANTS.md`.
- **This tool has not been tested against a live application by its author at the time of this
  build** (see `docs/VERIFICATION.md`) — treat any finding as a lead to manually confirm, the
  same professional standard you'd apply to any automated scanner's output.

## Reporting a security issue in RoleTrace itself

If you find a bug in RoleTrace that could cause it to mishandle sensitive data (e.g. a code path
that logs a raw token instead of a fingerprint), please open a GitHub issue describing it. This
is a portfolio/research project, not a maintained commercial product, but data-handling bugs
will be prioritized and fixed.
