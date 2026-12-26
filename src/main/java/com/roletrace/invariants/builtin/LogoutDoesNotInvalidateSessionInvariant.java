package com.roletrace.invariants.builtin;

import com.roletrace.core.model.*;
import com.roletrace.graph.FlowGraph;
import com.roletrace.invariants.Invariant;
import com.roletrace.tracker.TokenLifecycleTracker;

import java.util.*;

/**
 * INVARIANT: a session token must stop working after logout.
 *
 * <p>Rationale: distinct from {@code SessionInvalidationOnPasswordChangeInvariant} (which
 * checks the password-change trigger specifically), this checks the simplest and most common
 * session-lifecycle expectation: clicking "Log out" should actually end the session server-side,
 * not just clear a client-side cookie/token while the value remains valid if replayed (a
 * frequent real-world gap, especially in JWT-based "stateless" session designs that have no
 * server-side revocation list at all).</p>
 */
public final class LogoutDoesNotInvalidateSessionInvariant implements Invariant {

    @Override public String id() { return "ROLETRACE-LOGOUT-DOES-NOT-INVALIDATE-SESSION"; }
    @Override public String title() { return "Session token still valid after logout"; }
    @Override public String cwe() { return "CWE-613: Insufficient Session Expiration"; }
    @Override public String owaspCategory() { return "OWASP ASVS V3.3.1 Session Termination / OWASP Top 10 A07:2021"; }

    @Override
    public List<Finding> evaluate(FlowGraph graph, TokenLifecycleTracker tracker) {
        List<Finding> findings = new ArrayList<>();

        for (AuthEvent logout : graph.eventsOfType(AuthEventType.LOGOUT)) {
            String fingerprint = sessionFingerprintUsedIn(logout);
            if (fingerprint == null) continue;

            for (AuthEvent later : graph.eventLog()) {
                if (later.exchange().timestampMillis() <= logout.exchange().timestampMillis()) continue;
                if (later.exchange().statusCode() < 200 || later.exchange().statusCode() >= 300
                        || com.roletrace.interpreter.TrafficInterpreter.isApplicationError(later.exchange())) {
                    continue;
                }

                String usedFingerprint = sessionFingerprintUsedIn(later);
                if (fingerprint.equals(usedFingerprint)) {
                    List<Evidence> evidence = new ArrayList<>();
                    evidence.add(new Evidence("Logout request using this session", logout.exchange(), "fingerprint " + fingerprint));
                    evidence.add(new Evidence("Same session token still authenticated a request after logout",
                            later.exchange(), "fingerprint " + usedFingerprint));

                    findings.add(new Finding(
                            id(), title(),
                            "The session token for actor '" + graph.actorId() + "' continued to authenticate "
                                    + "requests after a logout request was sent. If this token is later obtained by "
                                    + "an attacker (e.g. from a shared device, browser history, or a proxy log), "
                                    + "logging out provides no actual protection.",
                            Severity.HIGH, Confidence.CONFIRMED, graph.actorId(), FlowState.AUTHENTICATED,
                            evidence, cwe(), owaspCategory(),
                            "Maintain a server-side session/token revocation mechanism (a session store entry to "
                                    + "delete, or a denylist for stateless tokens) and invalidate it synchronously "
                                    + "as part of the logout request, before responding."
                    ));
                    break;
                }
            }
        }
        return findings;
    }

    private String sessionFingerprintUsedIn(AuthEvent event) {
        for (TokenArtifact a : event.observedArtifacts()) {
            if (a.type() == TokenType.SESSION_COOKIE || a.type() == TokenType.BEARER_TOKEN) return a.fingerprint();
        }
        return null;
    }
}
