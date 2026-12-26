package com.roletrace.invariants.builtin;

import com.roletrace.core.model.*;
import com.roletrace.graph.FlowGraph;
import com.roletrace.invariants.Invariant;
import com.roletrace.tracker.TokenLifecycleTracker;

import java.util.*;

/**
 * INVARIANT: a JSON Web Token used as a session/bearer credential must not declare
 * {@code "alg": "none"} and must carry an expiration ({@code exp}) claim.
 *
 * <p>Rationale: {@code alg: none} is a well-known JWT library footgun that, if the server's
 * verifier accepts it, lets an attacker forge an entirely unsigned token with arbitrary claims.
 * A missing {@code exp} claim means the token is valid forever once issued, removing any
 * natural bound on how long a stolen token remains useful.</p>
 *
 * <p>This is purely structural decoding (base64url of the header/payload segments) - RoleTrace
 * never attempts signature verification, forgery, or secret brute-forcing, which is
 * deliberately out of scope (see {@code com.roletrace.util.JwtInspector} Javadoc).</p>
 */
public final class JwtStructuralInvariant implements Invariant {

    @Override public String id() { return "ROLETRACE-JWT-STRUCTURAL-WEAKNESS"; }
    @Override public String title() { return "JWT session/bearer token has a structural weakness"; }
    @Override public String cwe() { return "CWE-347: Improper Verification of Cryptographic Signature"; }
    @Override public String owaspCategory() { return "OWASP ASVS V3.5 Token-based Session Management / OWASP Top 10 A02:2021"; }

    @Override
    public List<Finding> evaluate(FlowGraph graph, TokenLifecycleTracker tracker) {
        List<Finding> findings = new ArrayList<>();
        Set<String> flaggedFingerprints = new HashSet<>();

        for (AuthEvent event : graph.eventLog()) {
            for (TokenArtifact artifact : event.observedArtifacts()) {
                if (!artifact.isJwt()) continue;
                if (artifact.type() != TokenType.BEARER_TOKEN && artifact.type() != TokenType.SESSION_COOKIE) continue;
                if (!flaggedFingerprints.add(artifact.fingerprint())) continue;

                if (artifact.jwtAlgNone()) {
                    findings.add(buildFinding(graph, event, artifact,
                            "declares \"alg\":\"none\" in its header",
                            "If the server's JWT verifier honors this, an attacker can submit an entirely "
                                    + "unsigned token with arbitrary claims (e.g. a different user id or role) and "
                                    + "be treated as authenticated. Confirm by crafting such a token and replaying it.",
                            Severity.CRITICAL));
                }
                if (!artifact.jwtHasExpClaim()) {
                    findings.add(buildFinding(graph, event, artifact,
                            "has no \"exp\" (expiration) claim",
                            "A token with no expiration remains valid indefinitely once issued, so a single "
                                    + "leaked token provides standing access with no natural time bound.",
                            Severity.MEDIUM));
                }
            }
        }
        return findings;
    }

    private Finding buildFinding(FlowGraph graph, AuthEvent event, TokenArtifact artifact,
                                  String observation, String impact, Severity severity) {
        List<Evidence> evidence = new ArrayList<>();
        evidence.add(new Evidence("JWT " + observation, event.exchange(),
                "alg=" + artifact.jwtAlg() + ", fingerprint=" + artifact.fingerprint()));

        return new Finding(
                id(), title(),
                "A JWT used as a " + artifact.type() + " for actor '" + graph.actorId() + "' " + observation
                        + ". " + impact,
                severity, Confidence.CONFIRMED, graph.actorId(), event.resultingState(),
                evidence, cwe(), owaspCategory(),
                artifact.jwtAlgNone()
                        ? "Reject tokens with alg=none server-side; explicitly allow-list acceptable algorithms "
                          + "in the verifier configuration rather than trusting the token's own header."
                        : "Always include and enforce a short, appropriate exp claim, validated on every request."
        );
    }
}
