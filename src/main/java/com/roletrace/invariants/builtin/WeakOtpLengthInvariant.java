package com.roletrace.invariants.builtin;

import com.roletrace.core.model.*;
import com.roletrace.graph.FlowGraph;
import com.roletrace.invariants.Invariant;
import com.roletrace.tracker.TokenLifecycleTracker;

import java.util.*;

/**
 * INVARIANT: an OTP/2FA code should be long enough that brute-forcing it within its validity
 * window is impractical, even accounting for rate-limiting.
 *
 * <p>Rationale: a 4-digit numeric OTP has only 10,000 possible values; combined with even a
 * moderately generous rate limit or a validity window of a few minutes, this is a genuinely
 * feasible brute-force target. This is a distinct, narrower check than
 * {@code TokenEntropyInvariant} (which deliberately excludes OTP codes, since short numeric
 * values are an expected OTP pattern in general - the concern here is specifically whether the
 * *length* is long enough on its own, independent of the OTP's necessarily-numeric alphabet).</p>
 */
public final class WeakOtpLengthInvariant implements Invariant {

    private static final int MIN_ACCEPTABLE_DIGITS = 6;

    @Override public String id() { return "ROLETRACE-WEAK-OTP-LENGTH"; }
    @Override public String title() { return "OTP code shorter than 6 digits (brute-forceable)"; }
    @Override public String cwe() { return "CWE-330: Use of Insufficiently Random Values"; }
    @Override public String owaspCategory() { return "OWASP ASVS V2.8.1 / OWASP Top 10 A07:2021"; }

    @Override
    public List<Finding> evaluate(FlowGraph graph, TokenLifecycleTracker tracker) {
        List<Finding> findings = new ArrayList<>();
        Set<String> flagged = new HashSet<>();

        for (AuthEvent event : graph.eventLog()) {
            for (TokenArtifact artifact : event.observedArtifacts()) {
                if (artifact.type() != TokenType.OTP_CODE) continue;
                // An OTP code is at least 4 digits; values < 4 are API error/status codes or enum values
                if (artifact.rawLength() < 4 || artifact.rawLength() >= MIN_ACCEPTABLE_DIGITS) continue;
                if (!flagged.add(artifact.fingerprint())) continue;

                double space = Math.pow(10, artifact.rawLength());
                List<Evidence> evidence = new ArrayList<>();
                evidence.add(new Evidence("OTP code observed with length " + artifact.rawLength() + " digits",
                        event.exchange(), "possible value space ~" + (long) space));

                findings.add(new Finding(
                        id(), title(),
                        "An OTP code for actor '" + graph.actorId() + "' was " + artifact.rawLength()
                                + " digits long (~" + (long) space + " possible values). Combined with weak or "
                                + "absent rate-limiting (see the missing-rate-limit finding, if any) this may be "
                                + "brute-forceable within the code's validity window.",
                        Severity.MEDIUM, Confidence.CONFIRMED, graph.actorId(), event.resultingState(),
                        evidence, cwe(), owaspCategory(),
                        "Use at least a 6-digit OTP (10^6 possible values) combined with strict per-account "
                                + "rate-limiting and a short validity window, per OWASP ASVS V2.8.1."
                ));
            }
        }
        return findings;
    }
}
