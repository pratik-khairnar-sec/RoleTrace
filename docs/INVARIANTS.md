# RoleTrace Invariants

Each invariant is a plain Java class implementing `com.roletrace.invariants.Invariant`,
registered in `InvariantEngine.registerDefaults()`. Every one only emits a finding when it has
concrete request/response evidence — no invariant guesses.

## ROLETRACE-OTP-REPLAY

**Property:** an OTP/2FA code that has already been accepted must never be accepted again.
**Why it matters:** "one-time" is the entire security property of an OTP. If the server accepts
replay, an attacker who captures a used code (logs, shoulder-surfing, a compromised SMS
gateway, a race-condition window) can authenticate with it later.
**Evidence:** two distinct `OTP_SUCCESS` events for the same actor submitting the identical OTP
fingerprint.
**Severity / confidence:** HIGH / CONFIRMED.
**CWE / OWASP:** CWE-294 / OWASP Top 10 A07:2021.

## ROLETRACE-SESSION-NOT-KILLED-ON-PW-CHANGE

**Property:** the session token active *before* a successful password change must not work
afterwards.
**Why it matters:** a password change is meant to cut off anyone else holding a live session
(e.g. an attacker with a stolen cookie). If the old session survives, the change provides no
containment.
**Evidence:** the session/bearer fingerprint used on the `PASSWORD_CHANGE` request reappears on
a later successful authenticated request.
**Severity / confidence:** HIGH / CONFIRMED.
**CWE / OWASP:** CWE-613 / OWASP Top 10 A07:2021.

## ROLETRACE-RESET-TOKEN-REUSABLE

**Property:** a password-reset token must be usable exactly once.
**Why it matters:** a reset link commonly ends up in browser history, email-forwarding chains,
or proxy/CDN logs. If the token still works after first use, anyone who later obtains that link
can reset the password again, indefinitely.
**Evidence:** the same reset-token fingerprint accepted on two separate successful
`PASSWORD_RESET_CONFIRM` events.
**Severity / confidence:** HIGH / CONFIRMED.
**CWE / OWASP:** CWE-640 / OWASP Top 10 A07:2021.

## ROLETRACE-SESSION-FIXATION

**Property:** the session identifier active before login must not remain unchanged after login
succeeds.
**Why it matters:** if an attacker can set or predict a victim's pre-auth session id, and it
survives login unrotated, the attacker inherits an authenticated session the moment the victim
logs in.
**Evidence:** identical session-cookie fingerprint observed both before and after a
`LOGIN_SUCCESS` / `SESSION_ESTABLISHED` / `OTP_SUCCESS` event.
**Severity / confidence:** MEDIUM / **LIKELY** — some frameworks legitimately keep one outer
identifier while rotating an inner token; the finding explicitly recommends manual confirmation.
**CWE / OWASP:** CWE-384 / OWASP Top 10 A07:2021.

## ROLETRACE-TOKEN-IN-URL

**Property:** session ids, bearer tokens, OTP codes, and reset/recovery tokens must not travel
in a URL query string.
**Why it matters:** URLs are persisted outside the app's own security boundary — browser
history, server/proxy access logs, and the `Referer` header sent to any third-party resource the
page loads — even over HTTPS.
**Evidence:** a request URL matching a sensitive-field-name pattern in its query string.
**Severity / confidence:** MEDIUM / LIKELY.
**CWE / OWASP:** CWE-598 / OWASP Top 10 A07:2021.

## ROLETRACE-POSSIBLE-MISSING-RATE-LIMIT

**Property:** repeated login/OTP failures should eventually trigger a visible throttling signal
(429, CAPTCHA, lockout message).
**Why it matters:** unlimited attempts make credential-stuffing and OTP brute-forcing practical.
**Evidence:** 5+ consecutive failures for one actor with no throttling indicator in any response.
**Severity / confidence:** MEDIUM / **HEURISTIC**, by explicit design — passive observation
cannot prove the *absence* of a limit that exists on a window RoleTrace didn't observe, or is
scoped per-IP/per-device rather than per-account. Flagged for manual follow-up, not asserted.
**CWE / OWASP:** CWE-307 / OWASP Top 10 A07:2021.

## ROLETRACE-LOW-ENTROPY-TOKEN

**Property:** session identifiers and reset/recovery tokens must show adequate estimated
randomness.
**Why it matters:** a short, numeric, sequential, or timestamp-derived token can be predicted or
brute-forced directly, bypassing the login/OTP/email-ownership check it was meant to enforce.
**Evidence:** Shannon character-distribution entropy × length estimate below ~64 bits (OWASP
ASVS V3.2.2's practical floor), or the value structurally resembling a Unix timestamp, or being
purely numeric for a token type that shouldn't be.
**Severity / confidence:** HIGH / **LIKELY** — a single-sample statistical estimate, not a
measurement of the generator across many samples; the finding text says so and recommends
collecting several fresh tokens for stronger confirmation.
**CWE / OWASP:** CWE-330 / OWASP Top 10 A02:2021.

## ROLETRACE-JWT-STRUCTURAL-WEAKNESS

**Property:** a JWT used as a session/bearer credential must not declare `"alg":"none"` and must
carry an `exp` claim.
**Why it matters:** `alg:none`, if honored by the server's verifier, lets an attacker submit a
completely unsigned, self-crafted token. No `exp` means a leaked token is valid forever.
**Evidence:** structural base64url decode of the JWT header/payload segments (no signature
verification, no forgery, no secret brute-forcing — deliberately out of scope, see
`com.roletrace.util.JwtInspector`).
**Severity / confidence:** CRITICAL (alg:none) or MEDIUM (missing exp) / CONFIRMED — these are
direct structural facts about the decoded token, not statistical estimates.
**CWE / OWASP:** CWE-347 / OWASP Top 10 A02:2021.

## Adding a new invariant

1. Implement `com.roletrace.invariants.Invariant`.
2. Only return a `Finding` when you have a concrete `Evidence` (specific exchange) backing it.
3. Pick `Confidence.CONFIRMED` only for a direct, unambiguous evidence-based conclusion;
   `LIKELY` when a legitimate alternative explanation exists; `HEURISTIC` for a pattern that
   needs a human to confirm.
4. Register it in `InvariantEngine.registerDefaults()`.
5. Add a test in `src/test/java/com/roletrace/invariants/`.

---

# Invariants added in v1.1.0 (workflow logic & modern web-app patterns)

## ROLETRACE-PW-CHANGE-NO-OLD-PASSWORD
**Property:** a password change must require the current password. **Why it matters:** without
it, any authenticated-request-forgery or session-hijack primitive instantly upgrades to a silent
account takeover. **Confidence:** LIKELY (a small number of legitimate step-up-auth flows
intentionally skip it). **CWE/OWASP:** CWE-620 / ASVS V2.1.9.

## ROLETRACE-OTP-CLIENT-TRUST-BYPASS
**Property:** an actor must not reach AUTHENTICATED right after an OTP failure with no
intervening success. **Why it matters:** this is the exact traffic signature of a response-
manipulation or forced-browsing OTP bypass. **Confidence:** LIKELY. **CWE/OWASP:** CWE-602 /
ASVS V2.8.

## ROLETRACE-CSRF-MISSING-ON-AUTH-ENDPOINT
**Property:** cookie-session-authenticated, state-changing requests to password-change/reset-
confirm endpoints should carry a CSRF token. **Why it matters:** classic cross-site request
forgery surface. **Confidence:** LIKELY (a SameSite cookie can provide equivalent protection,
which RoleTrace can't fully verify alone). **CWE/OWASP:** CWE-352 / ASVS V4.2. Deliberately does
NOT include LOGOUT (forcing a logout via CSRF is low-impact, not worth the noise).

## ROLETRACE-INSECURE-COOKIE-FLAGS
**Property:** a session cookie must carry HttpOnly, Secure, and an explicit SameSite attribute.
**Confidence:** CONFIRMED (direct inspection of the Set-Cookie header). **CWE/OWASP:** CWE-614 /
CWE-1004 / ASVS V3.4.

## ROLETRACE-HOST-HEADER-RESET-SURFACE
**Property:** password-reset requests shouldn't be influenceable by client-supplied host headers
(X-Forwarded-Host etc). **Why it matters:** if the emailed reset link is built from this header
unsanitized, an attacker can poison it to point at their own domain. **Confidence:** HEURISTIC —
RoleTrace can't see the actual email, only the surface; manual confirmation required. **CWE/OWASP:**
CWE-350 / ASVS V2.5.

## ROLETRACE-WEAK-OTP-LENGTH
**Property:** an OTP should be at least 6 digits. **Confidence:** CONFIRMED (direct length
measurement). **CWE/OWASP:** CWE-330 / ASVS V2.8.1.

## ROLETRACE-REFRESH-TOKEN-NOT-ROTATED
**Property:** an OAuth-style refresh token should rotate on every use. **Why it matters:** RFC
9700 (OAuth 2.0 Security BCP) — without rotation, a stolen refresh token grants standing,
undetectable access. **Confidence:** CONFIRMED. **CWE/OWASP:** CWE-613 / RFC 9700.

## ROLETRACE-JWT-ALGORITHM-CONFUSION-SURFACE
**Property (informational):** an asymmetric-alg JWT (RS256/ES256/...) is worth a manual
algorithm-confusion test (resigning with HS256 using the public key as the HMAC secret).
RoleTrace never attempts the forgery itself. **Confidence:** HEURISTIC. **CWE/OWASP:** CWE-347 /
ASVS V3.5.

## ROLETRACE-JWT-SENSITIVE-CLAIM-EXPOSURE
**Property (informational):** a JWT payload carrying role/isAdmin/permissions/scope claims is
worth a manual claim-tampering test, since JWT payloads are readable by anyone holding the token.
**Confidence:** HEURISTIC. **CWE/OWASP:** CWE-565 / OWASP Top 10 A01:2021.

## ROLETRACE-RESET-TOKEN-NOT-INVALIDATED-ON-NEW-REQUEST
**Property:** requesting a new reset token should invalidate any earlier, unused one for the same
account. Distinct from `ROLETRACE-RESET-TOKEN-REUSABLE` (same-token-twice) — this catches a
different scenario: an older outstanding token surviving a newer request. **Confidence:**
CONFIRMED. **CWE/OWASP:** CWE-640 / ASVS V2.5.

## ROLETRACE-LOGOUT-DOES-NOT-INVALIDATE-SESSION
**Property:** a session token must stop working after logout. Distinct from the password-change
session-invalidation check — this is the simplest, most common session-lifecycle expectation,
and a frequent real-world gap especially in "stateless" JWT designs with no revocation list.
**Confidence:** CONFIRMED. **CWE/OWASP:** CWE-613 / ASVS V3.3.1.

## ROLETRACE-ACCOUNT-ENUMERATION (cross-actor)
**Property:** login and password-reset-request responses must not differ by attempted
identifier. **Why it matters:** lets an attacker enumerate valid accounts with zero password
guesses. **Architecture note:** this is RoleTrace's first check that must compare traffic
*across* multiple tracked actors rather than within one actor's history — implemented via the
new `com.roletrace.invariants.GlobalInvariant` interface rather than the per-actor `Invariant`
interface, since enumeration is only visible by definition when comparing two or more identities.
**Confidence:** LIKELY (a small tolerance for trivial byte-length differences avoids noise).
**CWE/OWASP:** CWE-203 / ASVS V2.1.4.

## ROLETRACE-IDOR-CANDIDATE
**Property:** API routes must not expose sequential integer or predictable UUID identifiers in path parameters without explicit authorization validation.
**Why it matters:** Predictable keys enable horizontal privilege escalation (BOLA/IDOR), allowing an attacker to iterate through customer records, orders, or private messages.
**Confidence:** CONFIRMED.
**CWE/OWASP:** CWE-639 / OWASP API1:2023 Broken Object Level Authorization (BOLA/IDOR).

## ROLETRACE-CROSS-ACTOR-IDOR (cross-actor)
**Property:** A private resource accessed by Actor A must not be accessible by Actor B unless explicit delegation or sharing is configured.
**Why it matters:** Confirmed cross-tenant data leakage and unauthorized access between distinct user accounts.
**Confidence:** CONFIRMED.
**CWE/OWASP:** CWE-639 / OWASP API1:2023 BOLA & A01:2021 Broken Access Control.

## ROLETRACE-BFLA
**Property:** Administrative, configuration, or management API endpoints must enforce role-based access control (RBAC) at the route level.
**Why it matters:** Unprivileged actors invoking administrative APIs causes vertical privilege escalation, granting tenant takeover or full system compromise.
**Confidence:** CONFIRMED.
**CWE/OWASP:** CWE-285 / OWASP API5:2023 Broken Function Level Authorization (BFLA).

## ROLETRACE-UNAUTH-RESOURCE-ACCESS
**Property:** Protected internal data or operational endpoints must reject unauthenticated requests.
**Why it matters:** Missing authentication middleware exposes sensitive backend metrics, health checks, or customer records to anonymous public traffic.
**Confidence:** CONFIRMED.
**CWE/OWASP:** CWE-306 / OWASP API2:2023 Broken Authentication.

## ROLETRACE-CORS-CREDENTIAL-LEAK
**Property:** CORS Access-Control-Allow-Origin must not be set to `*` or reflected arbitrarily when Access-Control-Allow-Credentials is true.
**Why it matters:** Allows cross-origin websites to execute authenticated cross-origin requests and read private responses.
**Confidence:** CONFIRMED.
**CWE/OWASP:** CWE-942 / OWASP Top 10 A05:2021 Security Misconfiguration.

## ROLETRACE-OAUTH-MISCONFIGURATION
**Property:** OAuth 2.0 / OIDC authorization requests must carry an unguessable `state` parameter and should not use the deprecated Implicit Grant flow (`response_type=token`). Emits two finding types: missing `state`, and implicit grant.
**Why it matters:** Access tokens travel in URL fragment identifiers and are exposed in browser history, proxy logs, and Referer headers.
**Confidence:** CONFIRMED.
**CWE/OWASP:** CWE-352 (missing state), CWE-598 (implicit grant) / OWASP Top 10 A07:2021 Identification and Authentication Failures.

---


## ROLETRACE-OTP-BRUTE-FORCE-WINDOW
**Property:** An OTP challenge must lock out or throttle after a small number of failed attempts.
**Why it matters:** If an actor reaches OTP success after several failures with no lockout, the code space can be brute-forced.
**Severity / Confidence:** CRITICAL / CONFIRMED.
**CWE/OWASP:** CWE-307 / OWASP A07:2021.

## ROLETRACE-PREAUTH-ATO-TOKEN-LEAK
**Property:** A password-reset request must never return the reset token or link in the HTTP response; it must go out-of-band (email/SMS).
**Why it matters:** Anyone who can trigger a reset for a victim's account can take it over without access to the victim's inbox.
**Severity / Confidence:** CRITICAL / CONFIRMED.
**CWE/OWASP:** CWE-640 / OWASP A07:2021.

## ROLETRACE-WEAK-RESET-TOKEN
**Property:** Password-reset tokens must be unpredictable (at least 128 bits of randomness is the usual target), not timestamp-derived, and not placed in URLs.
**Why it matters:** Short or structured tokens can be brute-forced or predicted.
**Severity / Confidence:** HIGH / CONFIRMED.
**CWE/OWASP:** CWE-640 / OWASP A07:2021.

## ROLETRACE-MASS-ASSIGNMENT
**Property:** User registration, profile updates, and account modifications must never allow client injection of internal administrative attributes (e.g. `role: "admin"`, `isAdmin: true`).
**Why it matters:** Direct auto-binding of client inputs to backend database entity models enables instant vertical privilege escalation without administrative verification.
**Severity / Confidence:** CRITICAL / CONFIRMED.
**CWE/OWASP:** CWE-915 / OWASP API6:2023 Mass Assignment.

## ROLETRACE-GRAPHQL-INTROSPECTION
**Property:** Production GraphQL endpoints must disable full schema introspection queries (`__schema`).
**Why it matters:** Schema introspection exposes internal data structures, private field hierarchies, and administrative mutation routes, enabling targeted zero-day vulnerability mapping.
**Severity / Confidence:** HIGH / CONFIRMED.
**CWE/OWASP:** CWE-200 / OWASP API5:2023 Broken Function Level Authorization.

## ROLETRACE-VERB-TAMPERING
**Property:** Access control middleware must enforce authorization based on the effective HTTP verb, not just the outer request line.
**Why it matters:** Clients can use `X-HTTP-Method-Override` or `X-Method-Override` to execute privileged `DELETE` or `PUT` actions when reverse proxies only gate the outer `POST`.
**Severity / Confidence:** HIGH / CONFIRMED.
**CWE/OWASP:** CWE-650 / OWASP API5:2023 Broken Function Level Authorization.

## ROLETRACE-PATH-NORMALIZATION-BYPASS
**Property:** URL path normalization differences between edge reverse proxies and backend application servers must not allow perimeter authorization bypass.
**Why it matters:** Attackers use semicolon path artifacts (`/..;/admin`) or override headers (`X-Original-URL`) to bypass reverse proxy rules and reach protected backend services.
**Severity / Confidence:** CRITICAL / CONFIRMED.
**CWE/OWASP:** CWE-863 / OWASP A01:2021 Broken Access Control.

## ROLETRACE-MULTI-TENANT-ISOLATION-BYPASS
**Property:** Multi-tenant SaaS architectures must derive tenant context strictly from authenticated cryptographic tokens, never from unvalidated client-controllable request headers.
**Why it matters:** Tampering with `X-Tenant-Id` or `X-Org-Id` allows an authenticated actor in Tenant A to access and modify confidential assets in Tenant B (BOLA).
**Severity / Confidence:** CRITICAL / CONFIRMED.
**CWE/OWASP:** CWE-639 / OWASP API1:2023 Broken Object Level Authorization.

---

# Deep File & JavaScript Logic Hunter Rules

The `FileAnalyzerEngine` evaluates static bundles, HTML responses, JSON APIs, and source maps using 28 targeted rules:

1. **`FILE-LEAKED-OTP`**: Pre-authentication JSON responses leaking OTP codes (`otp`, `code`, `verificationCode`).
2. **`FILE-LEAKED-RESET-TOKEN`**: Password reset token leaked in response before delivery (`reset_token`, `recoveryKey`).
3. **`FILE-CLIENT-2FA-BYPASS`**: Client-side JavaScript evaluation switches that return `true` to skip 2FA verification.
4. **`FILE-CLIENT-RBAC-BYPASS`**: Client-side role inspection logic that can be tampered via localStorage or response body.
5. **`FILE-RESPONSE-MANIPULATION-GATE`**: UI routing gates checking `success: true` or `role: admin` on unverified responses.
6. **`FILE-HARDCODED-JWT-SECRET`**: Client-side JavaScript bundles declaring hardcoded HMAC secrets (`jwtSecret = "..."`).
7. **`FILE-OPENAI-API-KEY`**: High-entropy active OpenAI project and standard API keys (`sk-proj-...`, `sk-...`).
8. **`FILE-GOOGLE-GEMINI-KEY`**: Google Gemini and AI Studio API keys (`AIzaSy...`).
9. **`FILE-GOOGLE-MAPS-KEY`**: Exposed Google Maps Platform API keys with unrestricted referrer access.
10. **`FILE-GCP-SERVICE-ACCOUNT`**: GCP service account private keys (`"type": "service_account"`).
11. **`FILE-AWS-ACCESS-KEY`**: AWS Access Key IDs (`AKIA[0-9A-Z]{16}`).
12. **`FILE-STRIPE-SECRET-KEY`**: Live Stripe API secret keys (`sk_live_[0-9a-zA-Z]{24,}`).
13. **`FILE-GITHUB-PAT`**: GitHub Personal Access Tokens (`ghp_[0-9a-zA-Z]{36}`).
14. **`FILE-DATABASE-URL`**: Database connection URIs with embedded credentials (`postgres://`, `mongodb://`, `mysql://`).
15. **`FILE-HIDDEN-ADMIN-ROUTE`**: Admin routes in JavaScript router tables (`/admin/users`, `/admin/debug`, `/internal/metrics`).
16. **`FILE-FIREBASE-CREDENTIALS`**: Firebase configuration blocks with unrestricted database URLs.
17. **`FILE-SLACK-WEBHOOK`**: Slack incoming webhook URLs allowing arbitrary channel messaging.
18. **`FILE-SENDGRID-KEY`**: SendGrid email API keys (`SG.[0-9a-zA-Z_-]{22}`).
19. **`FILE-TWILIO-KEY`**: Twilio account SID and auth token credentials.
20. **`FILE-SSH-PRIVATE-KEY`**: RSA/EC private keys (`-----BEGIN OPENSSH PRIVATE KEY-----`).
21. **`FILE-PGP-PRIVATE-KEY`**: PGP private keys (`-----BEGIN PGP PRIVATE KEY BLOCK-----`).
22. **`FILE-BASIC-AUTH-HEADER`**: Hardcoded `Authorization: Basic ...` headers in client scripts.
23. **`FILE-SENSITIVE-LOGGING`**: Console logs printing sensitive session tokens or passwords.
24. **`FILE-SOURCE-MAP-EXPOSED`**: Accessible `.map` files leaking raw TypeScript/ES6 source code.
25. **`FILE-UNPROTECTED-METRICS`**: Prometheus or Actuator endpoints exposed in bundle configurations.
26. **`FILE-WEBSOCKET-TOKEN`**: Static WebSocket connection strings with query-string tokens.
27. **`FILE-INTERNAL-IP-LEAK`**: RFC 1918 private IPv4 addresses hardcoded in client scripts.
28. **`FILE-DEV-ENVIRONMENT-FLAG`**: Debug flags (`DEBUG=true`, `IS_DEVELOPMENT=true`) active in production bundles.


