package com.roletrace.invariants.builtin;

import com.roletrace.core.model.*;
import com.roletrace.graph.FlowGraph;
import com.roletrace.invariants.Invariant;
import com.roletrace.tracker.TokenLifecycleTracker;

import java.util.*;

/**
 * INVARIANT: after a successful password change, the session/bearer token that was active
 * *before* the change must stop working.
 *
 * <p>Rationale: a password change is meant to cut off access for anyone else holding a live
 * session on the account (e.g. an attacker who stole a session cookie, or a device the
 * legitimate user no longer trusts). If the pre-change token still authenticates afterwards,
 * the password change provides no real containment benefit.</p>
 *
 * <p>Evidence required: the session/bearer token fingerprint used to authenticate the
 * PASSWORD_CHANGE request is later seen on a subsequent request that the interpreter still
 * classifies as an authenticated/successful request.</p>
 */
public final class SessionInvalidationOnPasswordChangeInvariant implements Invariant {

    @Override public String id() { return "ROLETRACE-SESSION-NOT-KILLED-ON-PW-CHANGE"; }
    @Override public String title() { return "Session remains valid after password change"; }
    @Override public String cwe() { return "CWE-613: Insufficient Session Expiration"; }
    @Override public String owaspCategory() { return "OWASP ASVS V3.3 Session Termination / OWASP Top 10 A07:2021"; }

    @Override
    public List<Finding> evaluate(FlowGraph graph, TokenLifecycleTracker tracker) {
        List<Finding> findings = new ArrayList<>();

        for (AuthEvent changeEvent : graph.eventsOfType(AuthEventType.PASSWORD_CHANGE)) {
            if (changeEvent.exchange().statusCode() < 200 || changeEvent.exchange().statusCode() >= 300) continue;

            String preChangeFingerprint = sessionFingerprintUsedIn(changeEvent);
            if (preChangeFingerprint == null) continue;

            for (AuthEvent later : graph.eventLog()) {
                if (later.exchange().timestampMillis() <= changeEvent.exchange().timestampMillis()) continue;
                if (later.type() != AuthEventType.AUTHENTICATED_REQUEST) continue;
                if (later.exchange().statusCode() < 200 || later.exchange().statusCode() >= 300
                        || com.roletrace.interpreter.TrafficInterpreter.isApplicationError(later.exchange())) {
                    continue;
                }

                String usedFingerprint = sessionFingerprintUsedIn(later);
                if (preChangeFingerprint.equals(usedFingerprint)) {
                    List<Evidence> evidence = new ArrayList<>();
                    evidence.add(new Evidence("Password successfully changed using this session",
                            changeEvent.exchange(), "session fingerprint " + preChangeFingerprint));
                    evidence.add(new Evidence("Same pre-change session token still authenticated a request afterwards",
                            later.exchange(), "session fingerprint " + usedFingerprint));

                    findings.add(new Finding(
                            id(), title(),
                            "The session token active before a successful password change for actor '"
                                    + graph.actorId() + "' continued to authenticate requests after the change. "
                                    + "Any party already holding this session (including an attacker) retains access "
                                    + "even after the legitimate user changes their password.",
                            Severity.HIGH, Confidence.CONFIRMED, graph.actorId(), FlowState.AUTHENTICATED,
                            evidence, cwe(), owaspCategory(),
                            "Invalidate all existing session tokens server-side as part of the password-change "
                                    + "transaction (or at minimum every token except the one used to perform the "
                                    + "change, if 'don't log the current device out' is a deliberate product decision)."
                    ));
                    break; // one confirmed instance per change event is sufficient evidence
                }
            }
        }
        return findings;
    }

    private String sessionFingerprintUsedIn(AuthEvent event) {
        for (TokenArtifact a : event.observedArtifacts()) {
            if (a.type() == TokenType.SESSION_COOKIE || a.type() == TokenType.BEARER_TOKEN) {
                return a.fingerprint();
            }
        }
        return null;
    }
}
