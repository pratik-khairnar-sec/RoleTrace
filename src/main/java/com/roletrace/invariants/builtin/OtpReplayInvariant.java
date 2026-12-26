package com.roletrace.invariants.builtin;

import com.roletrace.core.model.*;
import com.roletrace.graph.FlowGraph;
import com.roletrace.invariants.Invariant;
import com.roletrace.tracker.TokenLifecycleTracker;

import java.util.*;

/**
 * INVARIANT: an OTP / 2FA code that has already been successfully consumed must never be
 * accepted a second time.
 *
 * <p>Rationale: OTP codes exist to prove one-time possession of a second factor at a single
 * moment. If the server accepts the same code twice, the "one-time" guarantee is void and an
 * attacker who captures a used code (e.g. via logs, shoulder-surfing, a compromised SMS
 * gateway, or a race-condition window) can replay it to authenticate.</p>
 *
 * <p>Evidence required: two distinct {@code OTP_SUCCESS} events for the same actor where the
 * OTP_CODE artifact fingerprint submitted in each is identical. Both requests are captured as
 * evidence.</p>
 */
public final class OtpReplayInvariant implements Invariant {

    @Override public String id() { return "ROLETRACE-OTP-REPLAY"; }
    @Override public String title() { return "OTP code accepted more than once (replay allowed)"; }
    @Override public String cwe() { return "CWE-294: Authentication Bypass by Capture-replay"; }
    @Override public String owaspCategory() { return "OWASP ASVS V2.8 / OWASP Top 10 A07:2021 - Identification and Authentication Failures"; }

    @Override
    public List<Finding> evaluate(FlowGraph graph, TokenLifecycleTracker tracker) {
        List<Finding> findings = new ArrayList<>();
        Map<String, AuthEvent> firstSuccessByOtpFingerprint = new HashMap<>();

        for (AuthEvent event : graph.eventsOfType(AuthEventType.OTP_SUCCESS)) {
            String otpFingerprint = otpFingerprintUsedIn(event);
            if (otpFingerprint == null) continue;

            AuthEvent priorSuccess = firstSuccessByOtpFingerprint.get(otpFingerprint);
            if (priorSuccess == null) {
                firstSuccessByOtpFingerprint.put(otpFingerprint, event);
                continue;
            }
            if (event.exchange().timestampMillis() <= priorSuccess.exchange().timestampMillis()) continue;

            List<Evidence> evidence = new ArrayList<>();
            evidence.add(new Evidence("First successful OTP verification consuming this code",
                    priorSuccess.exchange(), "OTP fingerprint " + otpFingerprint));
            evidence.add(new Evidence("Same OTP code accepted again on a later request",
                    event.exchange(), "OTP fingerprint " + otpFingerprint));

            findings.add(new Finding(
                    id(), title(),
                    "The same one-time-passcode was submitted and accepted as valid by the server on two "
                            + "separate requests for actor '" + graph.actorId() + "'. A genuinely one-time code "
                            + "must be invalidated by the server the instant it is first accepted.",
                    Severity.HIGH, Confidence.CONFIRMED, graph.actorId(), FlowState.AUTHENTICATED,
                    evidence, cwe(), owaspCategory(),
                    "Invalidate the OTP server-side (mark consumed / delete) atomically within the same "
                            + "transaction that grants access, before returning the success response, and reject "
                            + "any later verification attempt using that same code, even if it has not expired yet."
            ));
        }
        return findings;
    }

    private String otpFingerprintUsedIn(AuthEvent event) {
        for (TokenArtifact a : event.observedArtifacts()) {
            if (a.type() == TokenType.OTP_CODE) return a.fingerprint();
        }
        return null;
    }
}
