package com.roletrace.invariants.builtin;

import com.roletrace.core.model.*;
import com.roletrace.graph.FlowGraph;
import com.roletrace.invariants.Invariant;
import com.roletrace.tracker.TokenLifecycleTracker;

import java.util.*;

/**
 * INVARIANT (informational surface flag): a JWT carrying an authorization-relevant claim
 * (role, isAdmin, permissions, scope, ...) in its payload is worth a manual claim-tampering test.
 *
 * <p>Rationale: JWT payloads are base64url-encoded, not encrypted - anyone holding the token can
 * read every claim in it. If the server also trusts those claims for authorization decisions
 * without cross-checking them against a server-side source of truth, and the token's signature
 * can be bypassed or forged by any other weakness (alg:none, algorithm confusion, a weak HMAC
 * secret), the claim becomes directly attacker-controlled. This invariant does not attempt to
 * forge or tamper with anything itself; it only flags where that follow-up test is worth doing.</p>
 */
public final class JwtSensitiveClaimExposureInvariant implements Invariant {

    @Override public String id() { return "ROLETRACE-JWT-SENSITIVE-CLAIM-EXPOSURE"; }
    @Override public String title() { return "JWT payload exposes an authorization-relevant claim"; }
    @Override public String cwe() { return "CWE-565: Reliance on Cookies/Tokens without Validation and Integrity Checking"; }
    @Override public String owaspCategory() { return "OWASP Top 10 A01:2021 - Broken Access Control"; }

    @Override
    public List<Finding> evaluate(FlowGraph graph, TokenLifecycleTracker tracker) {
        List<Finding> findings = new ArrayList<>();
        Set<String> flagged = new HashSet<>();

        for (AuthEvent event : graph.eventLog()) {
            for (TokenArtifact artifact : event.observedArtifacts()) {
                if (!artifact.isJwt() || artifact.jwtSensitiveClaims().isEmpty()) continue;
                if (!flagged.add(artifact.fingerprint())) continue;

                String claimList = String.join(", ", artifact.jwtSensitiveClaims());
                List<Evidence> evidence = new ArrayList<>();
                evidence.add(new Evidence("JWT payload contains claim(s): " + claimList,
                        event.exchange(), "fingerprint=" + artifact.fingerprint()));

                findings.add(new Finding(
                        id(), title(),
                        "A JWT for actor '" + graph.actorId() + "' carries the authorization-relevant claim(s) "
                                + claimList + " directly in its (readable, not encrypted) payload. Manually test "
                                + "whether modifying this claim and re-submitting - combined with any signature "
                                + "weakness found elsewhere (alg:none, algorithm confusion, a guessable HMAC secret) "
                                + "- results in a privilege change the server honors.",
                        Severity.LOW, Confidence.HEURISTIC, graph.actorId(), event.resultingState(),
                        evidence, cwe(), owaspCategory(),
                        "Treat JWT claims as untrusted input on the server; re-derive authorization decisions from "
                                + "a server-side source of truth rather than trusting client-visible claims alone, "
                                + "and ensure the signature is strongly and correctly verified."
                ));
            }
        }
        return findings;
    }
}
