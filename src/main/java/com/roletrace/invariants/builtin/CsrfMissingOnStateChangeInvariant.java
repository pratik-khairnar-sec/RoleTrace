package com.roletrace.invariants.builtin;

import com.roletrace.core.model.*;
import com.roletrace.graph.FlowGraph;
import com.roletrace.invariants.Invariant;
import com.roletrace.tracker.TokenLifecycleTracker;

import java.util.*;

/**
 * INVARIANT: state-changing, cookie-session-authenticated requests to sensitive authentication
 * endpoints (password change, logout, reset confirm) should carry a CSRF token.
 *
 * <p>Rationale: a cookie-authenticated state-changing endpoint with no CSRF token is a classic
 * cross-site request forgery surface - a malicious page can trigger the action using the
 * victim's browser-held session cookie with no visibility into the response.</p>
 *
 * <p>Reported at LIKELY, not CONFIRMED: a modern {@code SameSite=Strict} or {@code Lax} cookie
 * can provide equivalent protection without an explicit token, which RoleTrace cannot fully
 * verify from traffic alone (see {@code InsecureCookieFlagsInvariant} for the complementary
 * cookie-attribute check) - the finding says so and recommends confirming the cookie's SameSite
 * attribute before treating this as confirmed.</p>
 */
public final class CsrfMissingOnStateChangeInvariant implements Invariant {

    private static final Set<AuthEventType> SENSITIVE_TYPES = EnumSet.of(
            AuthEventType.PASSWORD_CHANGE, AuthEventType.PASSWORD_RESET_CONFIRM);
    // LOGOUT is deliberately excluded: a forged logout via CSRF only logs the victim out, which
    // is a minor nuisance, not a state change with real security impact - flagging it as a CSRF
    // finding on every app that skips CSRF-protecting logout would be noise, not signal.

    @Override public String id() { return "ROLETRACE-CSRF-MISSING-ON-AUTH-ENDPOINT"; }
    @Override public String title() { return "Sensitive authentication endpoint missing CSRF protection"; }
    @Override public String cwe() { return "CWE-352: Cross-Site Request Forgery"; }
    @Override public String owaspCategory() { return "OWASP ASVS V4.2 / OWASP Top 10 A01:2021 - Broken Access Control"; }

    @Override
    public List<Finding> evaluate(FlowGraph graph, TokenLifecycleTracker tracker) {
        List<Finding> findings = new ArrayList<>();
        for (AuthEvent event : graph.eventLog()) {
            if (!SENSITIVE_TYPES.contains(event.type())) continue;
            if ("GET".equalsIgnoreCase(event.exchange().method())) continue;

            boolean usesCookieSession = event.observedArtifacts().stream()
                    .anyMatch(a -> a.type() == TokenType.SESSION_COOKIE);
            if (!usesCookieSession) continue; // bearer-token APIs are not CSRF-relevant in the classic sense

            boolean hasCsrfToken = event.observedArtifacts().stream()
                    .anyMatch(a -> a.type() == TokenType.CSRF_TOKEN);
            if (hasCsrfToken) continue;

            List<Evidence> evidence = new ArrayList<>();
            evidence.add(new Evidence("Cookie-session-authenticated state-changing request with no CSRF token observed",
                    event.exchange(), "eventType=" + event.type()));

            findings.add(new Finding(
                    id(), title(),
                    "A " + event.type() + " request for actor '" + graph.actorId() + "' was authenticated via a "
                            + "session cookie and changed state, but RoleTrace observed no CSRF token on the "
                            + "request. Confirm the session cookie's SameSite attribute (see the cookie-flags "
                            + "finding, if any) before treating this as fully confirmed - a Strict/Lax SameSite "
                            + "cookie can provide equivalent protection without an explicit token.",
                    Severity.MEDIUM, Confidence.LIKELY, graph.actorId(), event.resultingState(),
                    evidence, cwe(), owaspCategory(),
                    "Require a per-session or per-request CSRF token validated server-side on every state-"
                            + "changing authentication endpoint, in addition to (not instead of) a properly "
                            + "configured SameSite cookie attribute."
            ));
        }
        return findings;
    }
}
