package com.roletrace.invariants.builtin;

import com.roletrace.core.model.*;
import com.roletrace.graph.FlowGraph;
import com.roletrace.invariants.Invariant;
import com.roletrace.tracker.TokenLifecycleTracker;

import java.util.*;

/**
 * INVARIANT: a password-reset token that has already been used to successfully set a new
 * password must not be usable a second time.
 *
 * <p>Rationale: a reset token is a bearer credential that proves control of the account
 * recovery channel (email/SMS) at one point in time. If it remains valid after use, anyone who
 * later obtains the same link (browser history, email forwarding, proxy/CDN logs, a shared
 * inbox) can reset the password again indefinitely.</p>
 */
public final class ResetTokenSingleUseInvariant implements Invariant {

    @Override public String id() { return "ROLETRACE-RESET-TOKEN-REUSABLE"; }
    @Override public String title() { return "Password-reset token usable more than once"; }
    @Override public String cwe() { return "CWE-640: Weak Password Recovery Mechanism"; }
    @Override public String owaspCategory() { return "OWASP ASVS V2.5 Credential Recovery / OWASP Top 10 A07:2021"; }

    @Override
    public List<Finding> evaluate(FlowGraph graph, TokenLifecycleTracker tracker) {
        List<Finding> findings = new ArrayList<>();
        Map<String, AuthEvent> firstUseByFingerprint = new HashMap<>();

        for (AuthEvent event : graph.eventsOfType(AuthEventType.PASSWORD_RESET_CONFIRM)) {
            if (event.exchange().statusCode() < 200 || event.exchange().statusCode() >= 300
                    || com.roletrace.interpreter.TrafficInterpreter.isApplicationError(event.exchange())) {
                continue;
            }

            String tokenFingerprint = resetTokenFingerprintUsedIn(event);
            if (tokenFingerprint == null) continue;

            AuthEvent priorUse = firstUseByFingerprint.get(tokenFingerprint);
            if (priorUse == null) {
                firstUseByFingerprint.put(tokenFingerprint, event);
                continue;
            }
            if (event.exchange().timestampMillis() <= priorUse.exchange().timestampMillis()) continue;

            List<Evidence> evidence = new ArrayList<>();
            evidence.add(new Evidence("Reset token first used to successfully change the password",
                    priorUse.exchange(), "reset token fingerprint " + tokenFingerprint));
            evidence.add(new Evidence("Same reset token accepted again on a later request",
                    event.exchange(), "reset token fingerprint " + tokenFingerprint));

            findings.add(new Finding(
                    id(), title(),
                    "The same password-reset token was accepted by the server to complete a password reset more "
                            + "than once for actor '" + graph.actorId() + "'. Reset tokens must be single-use.",
                    Severity.HIGH, Confidence.CONFIRMED, graph.actorId(), FlowState.PASSWORD_RESET_PENDING,
                    evidence, cwe(), owaspCategory(),
                    "Invalidate the reset token server-side (mark consumed / delete) atomically as part of the "
                            + "transaction that changes the password, before responding, and reject any later use."
            ));
        }
        return findings;
    }

    private String resetTokenFingerprintUsedIn(AuthEvent event) {
        for (TokenArtifact a : event.observedArtifacts()) {
            if (a.type() == TokenType.RESET_TOKEN) return a.fingerprint();
        }
        for (TokenArtifact a : event.observedArtifacts()) {
            if (a.type() == TokenType.RECOVERY_TOKEN || a.type() == TokenType.UNKNOWN) {
                return a.fingerprint();
            }
        }
        if (event.observedArtifacts().size() == 1) {
            return event.observedArtifacts().get(0).fingerprint();
        }
        return null;
    }
}
