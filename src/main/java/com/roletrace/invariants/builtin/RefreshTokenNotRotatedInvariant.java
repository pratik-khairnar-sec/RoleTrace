package com.roletrace.invariants.builtin;

import com.roletrace.core.model.*;
import com.roletrace.graph.FlowGraph;
import com.roletrace.invariants.Invariant;
import com.roletrace.tracker.TokenLifecycleTracker;

import java.util.*;

/**
 * INVARIANT: an OAuth-style refresh token should be rotated (a new one issued, the old one
 * invalidated) on every use, not reused indefinitely.
 *
 * <p>Rationale: refresh-token rotation is the standard mitigation against refresh-token theft
 * (RFC 6819 / OAuth 2.0 Security BCP) - if a stolen refresh token can be used repeatedly, theft
 * detection becomes impossible and the stolen token grants standing access. RoleTrace detects
 * rotation by fingerprinting the token artifact used to authenticate each {@code TOKEN_REFRESH}
 * request and checking whether the same fingerprint is reused across multiple refresh events for
 * the same actor.</p>
 */
public final class RefreshTokenNotRotatedInvariant implements Invariant {

    @Override public String id() { return "ROLETRACE-REFRESH-TOKEN-NOT-ROTATED"; }
    @Override public String title() { return "Refresh token reused across multiple refresh requests (not rotated)"; }
    @Override public String cwe() { return "CWE-613: Insufficient Session Expiration"; }
    @Override public String owaspCategory() { return "OAuth 2.0 Security Best Current Practice (RFC 9700) - Refresh Token Rotation / OWASP Top 10 A07:2021"; }

    @Override
    public List<Finding> evaluate(FlowGraph graph, TokenLifecycleTracker tracker) {
        List<Finding> findings = new ArrayList<>();
        List<AuthEvent> refreshEvents = graph.eventsOfType(AuthEventType.TOKEN_REFRESH);
        if (refreshEvents.size() < 2) return findings;

        Map<String, AuthEvent> firstUseByFingerprint = new HashMap<>();
        for (AuthEvent event : refreshEvents) {
            if (event.exchange().statusCode() < 200 || event.exchange().statusCode() >= 300
                    || com.roletrace.interpreter.TrafficInterpreter.isApplicationError(event.exchange())) {
                continue;
            }
            String fp = refreshTokenFingerprintUsedIn(event);
            if (fp == null) continue;

            AuthEvent priorUse = firstUseByFingerprint.get(fp);
            if (priorUse == null) {
                firstUseByFingerprint.put(fp, event);
                continue;
            }
            if (event.exchange().timestampMillis() <= priorUse.exchange().timestampMillis()) continue;

            List<Evidence> evidence = new ArrayList<>();
            evidence.add(new Evidence("Refresh token first used", priorUse.exchange(), "fingerprint " + fp));
            evidence.add(new Evidence("Same refresh token fingerprint used again on a later refresh request",
                    event.exchange(), "fingerprint " + fp));

            findings.add(new Finding(
                    id(), title(),
                    "The same refresh token was used across multiple token-refresh requests for actor '"
                            + graph.actorId() + "' without being rotated. A stolen refresh token therefore grants "
                            + "standing, undetectable access rather than being invalidated on next legitimate use.",
                    Severity.MEDIUM, Confidence.CONFIRMED, graph.actorId(), event.resultingState(),
                    evidence, cwe(), owaspCategory(),
                    "Issue a new refresh token on every use and invalidate the previous one (refresh token "
                            + "rotation), and treat reuse of an already-rotated-out refresh token as a signal of "
                            + "theft, invalidating the entire token family."
            ));
        }
        return findings;
    }

    private String refreshTokenFingerprintUsedIn(AuthEvent event) {
        for (TokenArtifact a : event.observedArtifacts()) {
            if (a.type() == TokenType.REFRESH_TOKEN || a.type() == TokenType.BEARER_TOKEN) return a.fingerprint();
        }
        return null;
    }
}
