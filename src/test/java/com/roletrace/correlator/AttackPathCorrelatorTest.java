package com.roletrace.correlator;

import com.roletrace.core.model.Confidence;
import com.roletrace.core.model.Finding;
import com.roletrace.core.model.FlowState;
import com.roletrace.core.model.Severity;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class AttackPathCorrelatorTest {

    private final AttackPathCorrelator correlator = new AttackPathCorrelator();

    private Finding makeFinding(String invariantId, String actorId) {
        return new Finding(
                invariantId,
                "Title for " + invariantId,
                "Description",
                Severity.HIGH,
                Confidence.CONFIRMED,
                actorId,
                FlowState.AUTHENTICATED,
                List.of(),
                "CWE-000",
                "OWASP A01",
                "Remediation"
        );
    }

    @Test
    void correlatesChain7JwtConfusionWithBfla() {
        Finding jwtFinding = makeFinding("ROLETRACE-JWT-ALGORITHM-CONFUSION-SURFACE", "actor-1");
        Finding bflaFinding = makeFinding("ROLETRACE-BFLA", "actor-1");

        List<AttackChain> chains = correlator.correlate(List.of(jwtFinding, bflaFinding));
        assertFalse(chains.isEmpty(), "Chain 7 should fire when JWT confusion and BFLA are present for actor");
        assertTrue(chains.get(0).narrative().contains("JWT Algorithm Confusion"));
    }

    @Test
    void correlatesChain12CorsMisconfigurationWithInsecureCookies() {
        Finding corsFinding = makeFinding("ROLETRACE-CORS-CREDENTIAL-LEAK", "actor-1");
        Finding cookieFinding = makeFinding("ROLETRACE-INSECURE-COOKIE-FLAGS", "actor-1");

        List<AttackChain> chains = correlator.correlate(List.of(corsFinding, cookieFinding));
        assertFalse(chains.isEmpty(), "Chain 12 should fire when CORS leak and insecure cookies are present");
        assertTrue(chains.get(0).narrative().contains("CORS Wildcard"));
    }

    @Test
    void correlatesChain8CrossActorIdorWithLogoutSurvival() {
        Finding idorFinding = makeFinding("ROLETRACE-CROSS-ACTOR-IDOR", "actor-alice / actor-bob");
        Finding logoutFinding = makeFinding("ROLETRACE-LOGOUT-DOES-NOT-INVALIDATE-SESSION", "actor-alice");

        List<AttackChain> chains = correlator.correlate(List.of(idorFinding, logoutFinding));
        assertFalse(chains.isEmpty(), "Chain 8 should fire for actor-alice when cross-actor IDOR is detected");
        assertTrue(chains.stream().anyMatch(c -> c.narrative().contains("Confirmed IDOR + Session Survives Logout")));
    }

    @Test
    void correlatesChain9FullAtoWithGlobalAccountEnumeration() {
        Finding enumFinding = makeFinding("ROLETRACE-ACCOUNT-ENUMERATION", "cross-actor");
        Finding weakResetFinding = makeFinding("ROLETRACE-WEAK-RESET-TOKEN", "actor-victim");
        Finding reuseFinding = makeFinding("ROLETRACE-RESET-TOKEN-REUSABLE", "actor-victim");

        List<AttackChain> chains = correlator.correlate(List.of(enumFinding, weakResetFinding, reuseFinding));
        assertFalse(chains.isEmpty(), "Chain 9 should fire linking global account enumeration with actor-victim reset flaws");
        assertTrue(chains.stream().anyMatch(c -> c.narrative().contains("FULL ACCOUNT TAKEOVER KILL CHAIN")));
    }
}
