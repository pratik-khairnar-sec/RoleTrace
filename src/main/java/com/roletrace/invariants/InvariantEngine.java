package com.roletrace.invariants;

import com.roletrace.core.model.Finding;
import com.roletrace.graph.FlowGraph;
import com.roletrace.graph.FlowGraphEngine;
import com.roletrace.invariants.builtin.*;
import com.roletrace.tracker.TokenLifecycleTracker;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Runs every registered {@link Invariant} against every tracked actor's {@link FlowGraph}
 * and collects the resulting {@link Finding}s, de-duplicated so the same violation observed
 * via multiple overlapping exchanges is reported once.
 *
 * <p>v2: now includes IDOR/BOLA invariants, Broken Function Level Authorization, OTP
 * brute-force window detection, and weak password reset token checks.</p>
 */
public final class InvariantEngine {

    private final List<Invariant>       invariants       = new ArrayList<>();
    private final List<GlobalInvariant> globalInvariants = new ArrayList<>();

    public InvariantEngine() {
        registerDefaults();
    }

    private void registerDefaults() {
        // ---- v1 per-actor invariants ----
        invariants.add(new OtpReplayInvariant());
        invariants.add(new SessionInvalidationOnPasswordChangeInvariant());
        invariants.add(new ResetTokenSingleUseInvariant());
        invariants.add(new SessionFixationInvariant());
        invariants.add(new SensitiveTokenInUrlInvariant());
        invariants.add(new MissingRateLimitHeuristicInvariant());
        invariants.add(new TokenEntropyInvariant());
        invariants.add(new JwtStructuralInvariant());
        invariants.add(new OldPasswordNotVerifiedInvariant());
        invariants.add(new OtpVerificationBypassInvariant());
        invariants.add(new CsrfMissingOnStateChangeInvariant());
        invariants.add(new InsecureCookieFlagsInvariant());
        invariants.add(new CorsMisconfigurationInvariant());
        invariants.add(new HostHeaderResetSurfaceInvariant());
        invariants.add(new WeakOtpLengthInvariant());
        invariants.add(new RefreshTokenNotRotatedInvariant());
        invariants.add(new JwtAlgorithmConfusionSurfaceInvariant());
        invariants.add(new JwtSensitiveClaimExposureInvariant());
        invariants.add(new ResetTokenNotInvalidatedOnNewRequestInvariant());
        invariants.add(new LogoutDoesNotInvalidateSessionInvariant());

        // ---- v2 per-actor invariants: IDOR / BOLA / Authorization ----
        invariants.add(new IdorCandidateInvariant());
        invariants.add(new UnauthenticatedResourceAccessInvariant());
        invariants.add(new BrokenFunctionLevelAuthInvariant());

        // ---- v2 per-actor invariants: Password Reset & Pre-Auth ATO ----
        invariants.add(new WeakPasswordResetTokenInvariant());
        invariants.add(new PreAuthResetTokenLeakInvariant());

        // ---- v2 per-actor invariants: OAuth 2.0 Security ----
        invariants.add(new OAuthMisconfigurationInvariant());

        // ---- v2 per-actor invariants: OTP ----
        invariants.add(new OtpBruteForceWindowInvariant());

        // ---- v3 per-actor invariants: Mass Assignment, GraphQL & Verb Tampering ----
        invariants.add(new MassAssignmentInvariant());
        invariants.add(new GraphQLIntrospectionInvariant());
        invariants.add(new HttpVerbTamperingInvariant());
        invariants.add(new PathNormalizationAuthBypassInvariant());
        invariants.add(new MultiTenantIsolationBypassInvariant());

        // ---- v1 global invariants ----
        globalInvariants.add(new AccountEnumerationInvariant());

        // ---- v2 global invariants: Cross-actor IDOR ----
        globalInvariants.add(new CrossActorIdorInvariant());
    }

    public void register(Invariant invariant)             { invariants.add(invariant); }
    public void registerGlobal(GlobalInvariant invariant) { globalInvariants.add(invariant); }

    public List<Invariant>       registered()       { return List.copyOf(invariants); }
    public List<GlobalInvariant> registeredGlobal() { return List.copyOf(globalInvariants); }

    private static final Set<String> HEURISTIC_NOISE_INVARIANTS = Set.of(
            "ROLETRACE-POSSIBLE-MISSING-RATE-LIMIT",
            "ROLETRACE-HOST-HEADER-RESET-SURFACE",
            "ROLETRACE-LOW-ENTROPY-TOKEN",
            "ROLETRACE-INSECURE-COOKIE-FLAGS",
            "ROLETRACE-JWT-ALGORITHM-CONFUSION-SURFACE",
            "ROLETRACE-IDOR-CANDIDATE"
    );

    public List<Finding> evaluateAll(FlowGraphEngine graphEngine, TokenLifecycleTracker tracker) {
        List<Finding> all      = new ArrayList<>();
        Set<String>   seenKeys = new LinkedHashSet<>();
        boolean strictMode = com.roletrace.core.EngineConfig.isStrictZeroFalsePositiveMode();

        for (FlowGraph graph : graphEngine.allGraphs()) {
            for (Invariant inv : invariants) {
                if (strictMode && HEURISTIC_NOISE_INVARIANTS.contains(inv.id())) {
                    continue; // Suppress speculative heuristics for 100% zero false positive fidelity
                }
                List<Finding> findings;
                try {
                    findings = inv.evaluate(graph, tracker);
                } catch (RuntimeException e) {
                    // An invariant must never crash the whole engine — skip defensively.
                    continue;
                }
                for (Finding f : findings) {
                    String key = f.invariantId() + "|" + f.actorId() + "|" + firstExchangeId(f);
                    if (seenKeys.add(key)) all.add(f);
                }
            }
        }

        for (GlobalInvariant inv : globalInvariants) {
            List<Finding> findings;
            try {
                findings = inv.evaluate(graphEngine, tracker);
            } catch (RuntimeException e) {
                continue;
            }
            for (Finding f : findings) {
                String key = f.invariantId() + "|" + f.actorId() + "|" + firstExchangeId(f);
                if (seenKeys.add(key)) all.add(f);
            }
        }

        return all;
    }

    private String firstExchangeId(Finding f) {
        return f.evidence().isEmpty() ? "none" : f.evidence().get(0).exchangeId();
    }
}
