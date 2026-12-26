package com.roletrace.invariants.builtin;

import com.roletrace.core.model.*;
import com.roletrace.graph.FlowGraph;
import com.roletrace.invariants.Invariant;
import com.roletrace.tracker.TokenLifecycleTracker;

import java.util.*;

/**
 * INVARIANT (informational surface flag): a JWT signed with an asymmetric algorithm (RS256,
 * ES256, PS256, ...) is worth a manual algorithm-confusion test.
 *
 * <p>Rationale: the classic "RS256 to HS256" algorithm-confusion attack exploits verifiers that
 * use the same key material for both signing and MAC verification without pinning the expected
 * algorithm - an attacker resigns a token with HS256, using the server's public RSA key
 * (routinely available) as the HMAC secret. RoleTrace cannot safely test this itself (doing so
 * would mean forging and replaying a credential, which is out of scope - see
 * {@code JwtInspector}'s Javadoc), so this invariant only flags the surface and explains exactly
 * what to manually test.</p>
 */
public final class JwtAlgorithmConfusionSurfaceInvariant implements Invariant {

    private static final Set<String> ASYMMETRIC_ALGS = Set.of("RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "PS256", "PS384", "PS512");

    @Override public String id() { return "ROLETRACE-JWT-ALGORITHM-CONFUSION-SURFACE"; }
    @Override public String title() { return "Asymmetric-algorithm JWT observed - worth a manual algorithm-confusion test"; }
    @Override public String cwe() { return "CWE-347: Improper Verification of Cryptographic Signature"; }
    @Override public String owaspCategory() { return "OWASP ASVS V3.5 / OWASP Top 10 A02:2021"; }

    @Override
    public List<Finding> evaluate(FlowGraph graph, TokenLifecycleTracker tracker) {
        List<Finding> findings = new ArrayList<>();
        Set<String> flagged = new HashSet<>();

        for (AuthEvent event : graph.eventLog()) {
            for (TokenArtifact artifact : event.observedArtifacts()) {
                if (!artifact.isJwt() || artifact.jwtAlg() == null) continue;
                if (!ASYMMETRIC_ALGS.contains(artifact.jwtAlg().toUpperCase())) continue;
                if (!flagged.add(artifact.fingerprint())) continue;

                List<Evidence> evidence = new ArrayList<>();
                evidence.add(new Evidence("JWT signed with asymmetric algorithm " + artifact.jwtAlg(),
                        event.exchange(), "fingerprint=" + artifact.fingerprint()));

                findings.add(new Finding(
                        id(), title(),
                        "A JWT for actor '" + graph.actorId() + "' uses the asymmetric algorithm " + artifact.jwtAlg()
                                + ". This is not itself a vulnerability, but is exactly the precondition for the "
                                + "well-known algorithm-confusion attack: manually re-sign a copy of this token with "
                                + "HS256, using the application's public RSA/EC key (if obtainable, e.g. from a JWKS "
                                + "endpoint) as the HMAC secret, and test whether the server's verifier accepts it.",
                        Severity.LOW, Confidence.HEURISTIC, graph.actorId(), event.resultingState(),
                        evidence, cwe(), owaspCategory(),
                        "Pin the expected algorithm (and key) explicitly in the verifier configuration rather than "
                                + "trusting the token's own 'alg' header, so a resigned token using a different "
                                + "algorithm is rejected outright."
                ));
            }
        }
        return findings;
    }
}
