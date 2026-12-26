package com.roletrace.invariants.builtin;

import com.roletrace.core.model.*;
import com.roletrace.graph.FlowGraph;
import com.roletrace.invariants.Invariant;
import com.roletrace.tracker.TokenLifecycleTracker;

import java.util.*;

/**
 * INVARIANT: an actor must not reach {@code AUTHENTICATED} immediately after an
 * {@code OTP_FAILURE} with no intervening {@code OTP_SUCCESS} event.
 *
 * <p>Rationale: this is the exact traffic pattern left behind by the classic "OTP response
 * manipulation" bypass - a tester intercepts a failed verification response (e.g.
 * {@code {"verified":false}}), flips the field to {@code true} (or simply continues past a
 * client-side-only gate), and the application grants access anyway because the actual
 * authorization decision was trusted to the client rather than re-checked server-side on the
 * next request. RoleTrace cannot itself flip the response (it never modifies traffic), but it
 * can recognize the resulting state transition once a tester has manually performed the test in
 * Repeater and continued browsing.</p>
 */
public final class OtpVerificationBypassInvariant implements Invariant {

    @Override public String id() { return "ROLETRACE-OTP-CLIENT-TRUST-BYPASS"; }
    @Override public String title() { return "Authenticated state reached after OTP failure with no successful verification"; }
    @Override public String cwe() { return "CWE-602: Client-Side Enforcement of Server-Side Security"; }
    @Override public String owaspCategory() { return "OWASP ASVS V2.8 Multi-Factor Authentication / OWASP Top 10 A07:2021"; }

    @Override
    public List<Finding> evaluate(FlowGraph graph, TokenLifecycleTracker tracker) {
        List<Finding> findings = new ArrayList<>();
        List<AuthEvent> log = graph.eventLog();

        AuthEvent lastOtpFailure = null;
        for (AuthEvent event : log) {
            if (event.type() == AuthEventType.OTP_FAILURE) {
                lastOtpFailure = event;
            } else if (event.type() == AuthEventType.OTP_SUCCESS) {
                lastOtpFailure = null; // a genuine success clears the suspicious streak
            } else if (event.resultingState() == FlowState.AUTHENTICATED && lastOtpFailure != null) {
                List<Evidence> evidence = new ArrayList<>();
                evidence.add(new Evidence("OTP verification failed", lastOtpFailure.exchange(), null));
                evidence.add(new Evidence("Actor reached AUTHENTICATED with no intervening OTP_SUCCESS event",
                        event.exchange(), null));

                findings.add(new Finding(
                        id(), title(),
                        "Actor '" + graph.actorId() + "' reached the AUTHENTICATED state after an OTP "
                                + "verification failure, with no successful OTP verification observed in between. "
                                + "This is the traffic signature of an OTP response-manipulation or forced-browsing "
                                + "bypass, where the server trusted a client-side verification result instead of "
                                + "re-checking it. If this was produced by manually tampering with a failure "
                                + "response and then continuing, this confirms the bypass; if not, confirm no other "
                                + "explanation (e.g. a separate valid login path) accounts for it.",
                        Severity.CRITICAL, Confidence.LIKELY, graph.actorId(), FlowState.AUTHENTICATED,
                        evidence, cwe(), owaspCategory(),
                        "Re-verify the OTP/2FA result server-side on every subsequent privileged request (or, "
                                + "better, only issue the authenticated session/token after a server-side-confirmed "
                                + "success) rather than trusting a client-visible verification flag."
                ));
                lastOtpFailure = null;
            }
        }
        return findings;
    }
}
