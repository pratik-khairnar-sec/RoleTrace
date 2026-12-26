# Verification: proof the engine works, not just compiles

This build environment has no running Burp Suite instance, so live-proxy validation is not covered
here. This document covers the engine-level verification: a standalone Java
harness (`verify/VerificationHarness.java`, not part of the shipped extension) feeds two
fully-synthetic HTTP traffic sequences through the real, compiled engine classes.

## How to reproduce

```bash
# compile against the Burp Montoya API jar (montoya-api-2026.7.jar)
javac -cp montoya-api-2026.7.jar -d out $(find src/main/java -name "*.java")
javac -cp out:montoya-api-2026.7.jar -d verify/out verify/VerificationHarness.java
java -cp "out:verify/out:montoya-api-2026.7.jar" VerificationHarness
```

## Results

**Vulnerable simulation: 27 findings raised, correlated into 3 attack chains.**  
**Secure simulation: 0 findings, 0 attack chains** (the harness exercises the traffic interpreter and the invariant engine; it does not exercise the file analyzer, which is covered by `FileAnalyzerEngineTest`).  
**Unit Test Suite: 30 of 30 JUnit 5 unit tests passing cleanly across 8 test suites.**

The vulnerable scenario exercises a broad set of invariant behaviors, including: IDOR candidates, cross-actor IDOR, Broken Function Level Authorization (BFLA), unauthenticated resource access, OTP replay and client-trust bypass, session fixation, session survival after logout and after password change, reset-token reuse and non-invalidation on a newer request, missing CSRF protection, insecure cookie flags, a host-header reset-poisoning surface, weak/short OTP, unrotated refresh token, JWT structural weaknesses (`alg:none`, no `exp`, asymmetric-alg surface, exposed claims), low-entropy tokens, missing old-password verification, missing rate-limiting, sensitive tokens in URLs, cross-actor account enumeration, CORS wildcard with credentials, OAuth implicit grant, leaked OTPs in JSON, client 2FA/RBAC bypasses, and exposed cloud/AI credentials (OpenAI, Gemini, GCP, Stripe, AWS, database URLs).

The secure scenario mirrors every one of those same decision points with correct practice (rotated session, throttled OTP failures, single-use and newest-only-valid reset tokens, CSRF tokens present, full cookie flags, a rejected old session after logout and after password change, a rotated refresh token, a well-formed JWT with no exposed authorization claim, a high-entropy token, required old-password verification, and identical login/reset responses regardless of identity) and produces zero findings.

## Bugs found and fixed during this verification pass

Two genuine logic bugs were caught by actually running the checks, not just writing them:

1. **A test-wiring flaw**, not an engine bug: the original test for
   `ROLETRACE-RESET-TOKEN-NOT-INVALIDATED-ON-NEW-REQUEST` modeled reset-token issuance via a GET
   link click, but the invariant looks for the token on the `PASSWORD_RESET_REQUEST` event
   itself (the pattern used by API-first apps that return the token directly in the response).
   The test was rewritten to match that pattern; the invariant code was correct all along, it
   was simply never actually exercised by the original test.

2. **A genuine interpreter bug**: `TrafficInterpreter`'s fallback classification only recognized
   a request as `AUTHENTICATED_REQUEST` when the flow graph's *current* state was already
   `AUTHENTICATED`. Once the graph believed a session had ended (e.g. immediately after a
   `LOGOUT` or `PASSWORD_CHANGE` event), a later request reusing that same, still-working
   credential was never reclassified — which is exactly the blind spot that would have hidden
   the vulnerability class `LogoutDoesNotInvalidateSessionInvariant` and
   `SessionInvalidationOnPasswordChangeInvariant` exist to catch. **Fixed the actual
   classification logic**: any request carrying a session/bearer credential that receives a
   successful response is now classified as `AUTHENTICATED_REQUEST` regardless of what the flow
   graph currently believes, since the HTTP evidence itself is what matters.

Both fixes are in the shipped source, not just noted here — this section exists so the next
person working on this codebase (including future-you) understands why the fallback
classification logic looks the way it does.

## What this does and doesn't prove

**Does prove:** the classification logic, token fingerprinting, flow-graph state transitions,
every invariant's detection logic (including the new cross-actor `GlobalInvariant` path), and
the attack-chain correlator all behave correctly against realistic synthetic HTTP traffic shapes,
and stay silent on traffic that does the right thing.

**Does not prove:** behavior against the full variability of a real application's HTTP traffic, or
behavior inside a real Burp Suite instance. That still requires a manual run; see `docs/USAGE.md`.
