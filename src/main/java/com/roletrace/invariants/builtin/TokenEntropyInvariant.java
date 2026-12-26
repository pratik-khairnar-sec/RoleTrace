package com.roletrace.invariants.builtin;

import com.roletrace.core.model.*;
import com.roletrace.graph.FlowGraph;
import com.roletrace.invariants.Invariant;
import com.roletrace.tracker.TokenLifecycleTracker;

import java.util.*;

/**
 * INVARIANT: session identifiers and password-reset/recovery tokens must be generated with
 * enough randomness that they cannot practically be guessed or predicted.
 *
 * <p>Rationale: an authentication or recovery mechanism is only as strong as the
 * unpredictability of the secret that proves possession. A session id or reset token that is
 * short, purely numeric, sequential, or timestamp-derived can be brute-forced or predicted
 * directly, bypassing the login/OTP/email-ownership check the token was meant to enforce
 * entirely.</p>
 *
 * <p>The entropy estimate here is a conservative, single-sample statistical approximation
 * (character-distribution Shannon entropy x length) - not a measurement of the server's actual
 * random generator across many samples. Findings are reported at {@code LIKELY} confidence and
 * explicitly say so, recommending the tester collect several fresh tokens and compare them for
 * a stronger confirmation.</p>
 */
public final class TokenEntropyInvariant implements Invariant {

    /** Below this many estimated bits, a token is flagged. 48 bits represents a realistic threshold
     *  where brute-forcing or predicting a token is computationally feasible. */
    private static final double MIN_ACCEPTABLE_BITS = 48.0;

    private static final Set<TokenType> RELEVANT_TYPES = EnumSet.of(
            TokenType.SESSION_COOKIE, TokenType.RESET_TOKEN, TokenType.RECOVERY_TOKEN, TokenType.BEARER_TOKEN);

    @Override public String id() { return "ROLETRACE-LOW-ENTROPY-TOKEN"; }
    @Override public String title() { return "Session/reset token has low estimated entropy (potentially predictable)"; }
    @Override public String cwe() { return "CWE-330: Use of Insufficiently Random Values"; }
    @Override public String owaspCategory() { return "OWASP ASVS V3.2.2 / V2.5 Credential Recovery / OWASP Top 10 A02:2021 - Cryptographic Failures"; }

    @Override
    public List<Finding> evaluate(FlowGraph graph, TokenLifecycleTracker tracker) {
        List<Finding> findings = new ArrayList<>();
        Set<String> flaggedFingerprints = new HashSet<>();

        for (AuthEvent event : graph.eventLog()) {
            String path = event.exchange().path();
            if (path != null) {
                String pLower = path.split("\\?")[0].toLowerCase();
                if (pLower.endsWith(".js") || pLower.endsWith(".css") || pLower.endsWith(".png")
                        || pLower.endsWith(".jpg") || pLower.endsWith(".gif") || pLower.endsWith(".ico")
                        || pLower.endsWith(".svg") || pLower.endsWith(".woff2") || pLower.endsWith(".woff")) {
                    continue;
                }
            }
            String host = event.exchange().host();
            if (host != null) {
                String hLower = host.toLowerCase();
                if (hLower.contains("twimg.com") || hLower.contains("githubassets.com") || hLower.contains("licdn.com")
                        || hLower.contains("googletagmanager.com") || hLower.contains("google-analytics.com")
                        || hLower.contains("linkedin.com") || hLower.contains("github.com")) {
                    continue;
                }
            }

            for (TokenArtifact artifact : event.observedArtifacts()) {
                if (!RELEVANT_TYPES.contains(artifact.type())) continue;
                if (artifact.isJwt()) continue; // JWTs are assessed by JwtStructuralInvariant instead
                if (!flaggedFingerprints.add(artifact.fingerprint())) continue;

                List<String> reasons = new ArrayList<>();
                if (artifact.estimatedEntropyBits() >= 0 && artifact.estimatedEntropyBits() < MIN_ACCEPTABLE_BITS) {
                    reasons.add(String.format("estimated randomness ~%.1f bits (below the ~%.0f-bit practical floor)",
                            artifact.estimatedEntropyBits(), MIN_ACCEPTABLE_BITS));
                }
                if (artifact.looksLikeTimestamp()) {
                    reasons.add("value structurally resembles a Unix timestamp");
                }
                if (artifact.isPurelyNumeric() && artifact.type() != TokenType.RESET_TOKEN) {
                    // Purely numeric alone is expected for some short-lived OTP-adjacent codes but
                    // is a red flag for a session/bearer/recovery token specifically.
                    reasons.add("value is purely numeric");
                }
                if (reasons.isEmpty()) continue;

                List<Evidence> evidence = new ArrayList<>();
                evidence.add(new Evidence("Token of type " + artifact.type() + " observed with weak structural characteristics",
                        event.exchange(), String.join("; ", reasons)));

                findings.add(new Finding(
                        id(), title(),
                        "A " + artifact.type() + " for actor '" + graph.actorId() + "' shows signs of weak "
                                + "randomness (" + String.join("; ", reasons) + "). This is a single-sample "
                                + "statistical estimate; confirm by collecting several freshly issued tokens of the "
                                + "same type and checking whether they are sequential, share a predictable prefix, "
                                + "or otherwise fail a proper randomness test before treating this as fully confirmed.",
                        Severity.HIGH, Confidence.LIKELY, graph.actorId(), event.resultingState(),
                        evidence, cwe(), owaspCategory(),
                        "Generate session identifiers and recovery/reset tokens using a cryptographically secure "
                                + "random number generator with at least 128 bits of entropy, encoded so the full "
                                + "entropy is preserved (e.g. base64url of raw random bytes), and never derive them "
                                + "from timestamps, counters, or user-supplied data."
                ));
            }
        }
        return findings;
    }
}
