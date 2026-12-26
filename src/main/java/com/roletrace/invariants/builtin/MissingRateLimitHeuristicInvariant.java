package com.roletrace.invariants.builtin;

import com.roletrace.core.model.*;
import com.roletrace.graph.FlowGraph;
import com.roletrace.invariants.Invariant;
import com.roletrace.tracker.TokenLifecycleTracker;

import java.util.*;

/**
 * HEURISTIC INVARIANT: repeated failed login or OTP attempts for the same actor should, at
 * some point, be met with a visible throttling signal (HTTP 429, a CAPTCHA challenge, an
 * account-lockout message, or a growing response delay).
 *
 * <p>This is deliberately registered as a {@code HEURISTIC}-confidence finding, not
 * {@code CONFIRMED}: passive traffic observation cannot prove the *absence* of rate limiting
 * (limits may exist per-IP, per-device-fingerprint, or reset on a window RoleTrace did not
 * observe). It exists to flag a pattern worth a tester's manual follow-up, not to assert a
 * vulnerability on its own - consistent with RoleTrace's low-false-positive design goal.</p>
 */
public final class MissingRateLimitHeuristicInvariant implements Invariant {

    private static final int FAILURE_THRESHOLD = 5;

    @Override public String id() { return "ROLETRACE-POSSIBLE-MISSING-RATE-LIMIT"; }
    @Override public String title() { return "Repeated authentication failures with no observed throttling signal"; }
    @Override public String cwe() { return "CWE-307: Improper Restriction of Excessive Authentication Attempts"; }
    @Override public String owaspCategory() { return "OWASP ASVS V2.2 Anti-Automation / OWASP Top 10 A07:2021"; }

    @Override
    public List<Finding> evaluate(FlowGraph graph, TokenLifecycleTracker tracker) {
        List<Finding> findings = new ArrayList<>();
        findings.addAll(checkStreak(graph, AuthEventType.LOGIN_FAILURE, "login"));
        findings.addAll(checkStreak(graph, AuthEventType.OTP_FAILURE, "OTP verification"));
        return findings;
    }

    private List<Finding> checkStreak(FlowGraph graph, AuthEventType failureType, String label) {
        List<Finding> findings = new ArrayList<>();
        List<AuthEvent> failures = graph.eventsOfType(failureType);
        if (failures.size() < FAILURE_THRESHOLD) return findings;

        boolean sawThrottleSignal = false;
        for (AuthEvent e : failures) {
            if (e.exchange().statusCode() == 429) { sawThrottleSignal = true; break; }
            String body = e.exchange().responseBody();
            if (body != null) {
                String lower = body.toLowerCase();
                if (lower.contains("captcha") || lower.contains("locked") || lower.contains("too many attempts")
                        || lower.contains("try again later") || lower.contains("rate limit")) {
                    sawThrottleSignal = true;
                    break;
                }
            }
        }
        if (sawThrottleSignal) return findings;

        List<Evidence> evidence = new ArrayList<>();
        int shown = Math.min(failures.size(), 5);
        for (int i = 0; i < shown; i++) {
            evidence.add(new Evidence("Failed " + label + " attempt #" + (i + 1) + " with no throttling indicator",
                    failures.get(i).exchange(), null));
        }

        findings.add(new Finding(
                id(), title(),
                "Observed " + failures.size() + " consecutive failed " + label + " attempts for actor '"
                        + graph.actorId() + "' with no HTTP 429, CAPTCHA, lockout message, or similar throttling "
                        + "signal in any response. This is a heuristic signal based only on the traffic RoleTrace "
                        + "observed - manual confirmation (e.g. a larger, timed brute-force test) is recommended "
                        + "before treating this as a confirmed missing-rate-limit finding.",
                Severity.MEDIUM, Confidence.HEURISTIC, graph.actorId(), graph.currentState(),
                evidence, cwe(), owaspCategory(),
                "Implement account/IP/device-aware throttling, progressive delays, CAPTCHA after a small number of "
                        + "failures, and consider notifying the account owner of repeated failed attempts."
        ));
        return findings;
    }
}
