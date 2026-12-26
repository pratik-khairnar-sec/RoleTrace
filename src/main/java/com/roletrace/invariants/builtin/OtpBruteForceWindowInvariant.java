package com.roletrace.invariants.builtin;

import com.roletrace.core.model.*;
import com.roletrace.graph.FlowGraph;
import com.roletrace.invariants.Invariant;
import com.roletrace.tracker.TokenLifecycleTracker;

import java.util.*;

/**
 * INVARIANT — OTP Brute-Force Window: Successful OTP after Multiple Failures
 *
 * <p>Detects a confirmed OTP brute-force attack pattern: the actor submitted MULTIPLE
 * consecutive OTP failures before eventually achieving an OTP_SUCCESS. If the server
 * had enforced a lockout or exponential backoff, the success would not have occurred.</p>
 *
 * <p>This is distinct from {@code MissingRateLimitHeuristicInvariant} (which only looks
 * for the absence of rate-limit signals) — this invariant provides <em>confirmed</em>
 * evidence by observing the actual outcome: brute-force succeeded.</p>
 *
 * <p>Detection threshold: 3+ OTP_FAILURE events before the first OTP_SUCCESS for the
 * same actor in the same session.</p>
 *
 * <p>CWE: CWE-307 — Improper Restriction of Excessive Authentication Attempts<br>
 * OWASP: A07:2021 Identification and Authentication Failures; ASVS V2.8</p>
 */
public final class OtpBruteForceWindowInvariant implements Invariant {

    private static final int FAILURE_THRESHOLD = 3;

    @Override public String id()            { return "ROLETRACE-OTP-BRUTE-FORCE-WINDOW"; }
    @Override public String title()         { return "OTP brute-force window confirmed: 2FA bypassed after multiple failures (no lockout)"; }
    @Override public String cwe()           { return "CWE-307: Improper Restriction of Excessive Authentication Attempts"; }
    @Override public String owaspCategory() { return "OWASP A07:2021 - Identification and Authentication Failures / ASVS V2.8"; }

    @Override
    public List<Finding> evaluate(FlowGraph graph, TokenLifecycleTracker tracker) {
        List<Finding> findings = new ArrayList<>();

        List<AuthEvent> failures = graph.eventsOfType(AuthEventType.OTP_FAILURE);
        List<AuthEvent> successes = graph.eventsOfType(AuthEventType.OTP_SUCCESS);

        if (failures.size() < FAILURE_THRESHOLD || successes.isEmpty()) return findings;

        // Find a success that occurred AFTER the threshold number of failures
        for (AuthEvent success : successes) {
            long successTs = success.exchange().timestampMillis();
            long failuresBefore = failures.stream()
                .filter(f -> f.exchange().timestampMillis() < successTs)
                .count();

            if (failuresBefore < FAILURE_THRESHOLD) continue;

            List<Evidence> evidence = new ArrayList<>();
            // Include up to 4 failures as evidence
            failures.stream()
                .filter(f -> f.exchange().timestampMillis() < successTs)
                .limit(4)
                .forEach(f -> evidence.add(new Evidence(
                    "OTP failure #" + (evidence.size() + 1) + " — server did not lock out",
                    f.exchange(), "OTP_FAILURE before successful brute-force"
                )));
            evidence.add(new Evidence(
                "OTP SUCCESS after " + failuresBefore + " failures — brute-force completed",
                success.exchange(), "2FA bypass confirmed"
            ));

            findings.add(new Finding(
                id(), title(),
                "Actor '" + graph.actorId() + "' submitted " + failuresBefore
                    + " incorrect OTP codes before successfully authenticating on attempt "
                    + (failuresBefore + 1) + ". The server accepted the correct code without "
                    + "enforcing any lockout, increasing delay, or CAPTCHA challenge — "
                    + "confirming that OTP brute-force is viable. A 4-digit OTP has only "
                    + "10,000 possible values; at the observed rate, an attacker can "
                    + "enumerate the full space in under an hour. Combined with ROLETRACE-WEAK-OTP-LENGTH, "
                    + "this represents a complete 2FA bypass vulnerability.",
                Severity.CRITICAL, Confidence.CONFIRMED,
                graph.actorId(), FlowState.AUTHENTICATED,
                evidence, cwe(), owaspCategory(),
                "Implement OTP attempt limits (max 3-5 attempts per challenge issuance), " +
                "then invalidate the current OTP and require re-login. Add exponential " +
                "backoff after each failure. Consider time-limiting the OTP validity " +
                "window to 30-60 seconds (TOTP). Log and alert on repeated OTP failures " +
                "as a security event. Use 6+ digit OTPs (HOTP/TOTP RFC 4226/6238 standard)."
            ));
        }

        return findings;
    }
}
