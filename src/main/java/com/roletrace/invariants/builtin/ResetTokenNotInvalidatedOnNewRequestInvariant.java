package com.roletrace.invariants.builtin;

import com.roletrace.core.model.*;
import com.roletrace.graph.FlowGraph;
import com.roletrace.invariants.Invariant;
import com.roletrace.tracker.TokenLifecycleTracker;

import java.util.*;

/**
 * INVARIANT: requesting a new password-reset token should invalidate any earlier, still-unused
 * reset token for the same account.
 *
 * <p>Rationale: this is distinct from {@code ResetTokenSingleUseInvariant} (which checks whether
 * the *same* token can be used twice). Here the concern is a different, equally realistic
 * scenario: a user requests a reset, doesn't use the link, requests a second one, and the
 * *first* (older) token remains valid indefinitely - meaning an attacker who obtained the first
 * (e.g. from an email intercepted or forwarded earlier) can still use it even after the
 * legitimate user believes they've moved on to a fresh request.</p>
 */
public final class ResetTokenNotInvalidatedOnNewRequestInvariant implements Invariant {

    @Override public String id() { return "ROLETRACE-RESET-TOKEN-NOT-INVALIDATED-ON-NEW-REQUEST"; }
    @Override public String title() { return "Earlier password-reset token still valid after a newer one was requested"; }
    @Override public String cwe() { return "CWE-640: Weak Password Recovery Mechanism"; }
    @Override public String owaspCategory() { return "OWASP ASVS V2.5 Credential Recovery / OWASP Top 10 A07:2021"; }

    @Override
    public List<Finding> evaluate(FlowGraph graph, TokenLifecycleTracker tracker) {
        List<Finding> findings = new ArrayList<>();

        // Collect reset tokens in the order their PASSWORD_RESET_REQUEST events issued them
        // (as extracted from the response), then check whether an older one still succeeds
        // in a PASSWORD_RESET_CONFIRM issued after a newer request event.
        List<AuthEvent> requests = graph.eventsOfType(AuthEventType.PASSWORD_RESET_REQUEST);
        if (requests.size() < 2) return findings;

        List<String> issuedTokenFingerprintsInOrder = new ArrayList<>();
        Map<String, AuthEvent> issuanceEventByFingerprint = new HashMap<>();
        for (AuthEvent req : requests) {
            for (TokenArtifact a : req.observedArtifacts()) {
                if (a.type() == TokenType.RESET_TOKEN && !issuanceEventByFingerprint.containsKey(a.fingerprint())) {
                    issuedTokenFingerprintsInOrder.add(a.fingerprint());
                    issuanceEventByFingerprint.put(a.fingerprint(), req);
                }
            }
        }
        if (issuedTokenFingerprintsInOrder.size() < 2) return findings;

        for (AuthEvent confirm : graph.eventsOfType(AuthEventType.PASSWORD_RESET_CONFIRM)) {
            if (confirm.exchange().statusCode() < 200 || confirm.exchange().statusCode() >= 300) continue;
            String usedFingerprint = null;
            for (TokenArtifact a : confirm.observedArtifacts()) {
                if (a.type() == TokenType.RESET_TOKEN) { usedFingerprint = a.fingerprint(); break; }
            }
            if (usedFingerprint == null) continue;

            int usedIndex = issuedTokenFingerprintsInOrder.indexOf(usedFingerprint);
            if (usedIndex < 0 || usedIndex == issuedTokenFingerprintsInOrder.size() - 1) continue; // it IS the newest

            AuthEvent olderIssuance = issuanceEventByFingerprint.get(usedFingerprint);
            AuthEvent newerIssuance = issuanceEventByFingerprint.get(
                    issuedTokenFingerprintsInOrder.get(usedIndex + 1));
            if (newerIssuance.exchange().timestampMillis() > confirm.exchange().timestampMillis()) continue;

            List<Evidence> evidence = new ArrayList<>();
            evidence.add(new Evidence("Older reset token issued", olderIssuance.exchange(), null));
            evidence.add(new Evidence("Newer reset token issued afterward", newerIssuance.exchange(), null));
            evidence.add(new Evidence("The OLDER token still succeeded in completing a reset", confirm.exchange(), null));

            findings.add(new Finding(
                    id(), title(),
                    "For actor '" + graph.actorId() + "', an older password-reset token successfully completed a "
                            + "reset even after a newer reset token had already been requested for the same "
                            + "account. Requesting a new reset should invalidate any earlier outstanding token.",
                    Severity.MEDIUM, Confidence.CONFIRMED, graph.actorId(), FlowState.PASSWORD_RESET_PENDING,
                    evidence, cwe(), owaspCategory(),
                    "When a new password-reset token is issued, invalidate all previously issued, unused reset "
                            + "tokens for that account."
            ));
        }
        return findings;
    }
}
