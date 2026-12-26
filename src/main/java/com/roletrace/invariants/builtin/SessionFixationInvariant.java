package com.roletrace.invariants.builtin;

import com.roletrace.core.model.*;
import com.roletrace.graph.FlowGraph;
import com.roletrace.invariants.Invariant;
import com.roletrace.tracker.TokenLifecycleTracker;

import java.util.*;

/**
 * INVARIANT: the session identifier held before authentication must not remain the exact
 * same identifier after authentication succeeds.
 *
 * <p>Rationale: if the pre-login session token is preserved unchanged post-login, an attacker
 * who can set or predict a victim's pre-auth session id (session fixation) inherits an
 * authenticated session once the victim logs in - without ever needing the victim's
 * credentials.</p>
 *
 * <p>This invariant is reported at {@code LIKELY} rather than {@code CONFIRMED} confidence:
 * some frameworks legitimately keep a stable outer session identifier while rotating an inner
 * authorization token, which passive traffic analysis cannot always distinguish from a genuine
 * fixation bug. The finding explicitly says so and recommends manual confirmation.</p>
 */
public final class SessionFixationInvariant implements Invariant {

    @Override public String id() { return "ROLETRACE-SESSION-FIXATION"; }
    @Override public String title() { return "Session identifier not rotated on authentication"; }
    @Override public String cwe() { return "CWE-384: Session Fixation"; }
    @Override public String owaspCategory() { return "OWASP ASVS V3.2 Session Binding / OWASP Top 10 A07:2021"; }

    @Override
    public List<Finding> evaluate(FlowGraph graph, TokenLifecycleTracker tracker) {
        List<Finding> findings = new ArrayList<>();

        String preAuthFingerprint = null;
        AuthEvent preAuthEvent = null;
        for (AuthEvent e : graph.eventLog()) {
            if (e.resultingState() == FlowState.AUTHENTICATED) break;
            String fp = sessionFingerprintIn(e);
            if (fp != null) {
                preAuthFingerprint = fp;
                preAuthEvent = e;
            }
        }
        if (preAuthFingerprint == null) return findings;

        for (AuthEvent e : graph.eventLog()) {
            if (e.type() != AuthEventType.LOGIN_SUCCESS && e.type() != AuthEventType.SESSION_ESTABLISHED
                    && e.type() != AuthEventType.OTP_SUCCESS) continue;

            String postAuthFingerprint = sessionFingerprintIn(e);
            if (postAuthFingerprint == null) continue;

            if (postAuthFingerprint.equals(preAuthFingerprint)) {
                List<Evidence> evidence = new ArrayList<>();
                evidence.add(new Evidence("Session identifier observed before authentication",
                        preAuthEvent.exchange(), "session fingerprint " + preAuthFingerprint));
                evidence.add(new Evidence("Identical session identifier still in use after successful authentication",
                        e.exchange(), "session fingerprint " + postAuthFingerprint));

                findings.add(new Finding(
                        id(), title(),
                        "For actor '" + graph.actorId() + "', the session identifier present before login was "
                                + "still in use, unchanged, after authentication succeeded. If this identifier can be "
                                + "set or predicted by an attacker before the victim logs in, this may allow session "
                                + "fixation. Manual confirmation recommended (attempt to pre-set a known session id "
                                + "and verify whether it becomes privileged after a victim's login).",
                        Severity.MEDIUM, Confidence.LIKELY, graph.actorId(), FlowState.AUTHENTICATED,
                        evidence, cwe(), owaspCategory(),
                        "Issue a newly generated, unpredictable session identifier immediately upon successful "
                                + "authentication and invalidate the pre-authentication identifier."
                ));
                return findings; // one instance is sufficient evidence for this actor
            }
        }
        return findings;
    }

    private String sessionFingerprintIn(AuthEvent event) {
        for (TokenArtifact a : event.observedArtifacts()) {
            if (a.type() == TokenType.SESSION_COOKIE) return a.fingerprint();
        }
        return null;
    }
}
