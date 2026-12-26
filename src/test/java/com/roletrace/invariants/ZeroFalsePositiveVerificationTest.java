package com.roletrace.invariants;

import com.roletrace.analyzer.FileAnalyzerEngine;
import com.roletrace.analyzer.FileFinding;
import com.roletrace.core.model.*;
import com.roletrace.graph.FlowGraphEngine;
import com.roletrace.interpreter.TrafficInterpreter;
import com.roletrace.invariants.builtin.*;
import com.roletrace.tracker.TokenLifecycleTracker;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/**
 * End-to-end verification of RoleTrace Zero False Positive & Empirical Verification principles.
 */
class ZeroFalsePositiveVerificationTest {

    @Test
    @DisplayName("Same tenant collaboration does not trigger critical cross-actor IDOR")
    void sameTenantCollaborationDoesNotTriggerCriticalCrossActorIdor() {
        TokenLifecycleTracker tracker = new TokenLifecycleTracker();
        TrafficInterpreter interpreter = new TrafficInterpreter(tracker);
        FlowGraphEngine graphEngine = new FlowGraphEngine();
        CrossActorIdorInvariant invariant = new CrossActorIdorInvariant();

        // Alice and Bob both work in tenant 'tenant-finance-42'
        HttpExchange aliceExchange = HttpExchange.builder()
                .exchangeId("ex-alice").method("GET").url("https://corp.test/api/reports/999").path("/api/reports/999")
                .requestHeader("X-RoleTrace-Actor", "actor-alice")
                .requestHeader("X-Tenant-Id", "tenant-finance-42")
                .requestHeader("Authorization", "Bearer token-alice")
                .statusCode(200).responseBody("{\"reportId\": 999, \"data\": \"quarterly numbers\"}")
                .timestampMillis(1000).build();

        HttpExchange bobExchange = HttpExchange.builder()
                .exchangeId("ex-bob").method("GET").url("https://corp.test/api/reports/999").path("/api/reports/999")
                .requestHeader("X-RoleTrace-Actor", "actor-bob")
                .requestHeader("X-Tenant-Id", "tenant-finance-42")
                .requestHeader("Authorization", "Bearer token-bob")
                .statusCode(200).responseBody("{\"reportId\": 999, \"data\": \"quarterly numbers\"}")
                .timestampMillis(2000).build();

        graphEngine.ingest(interpreter.interpret(aliceExchange, FlowState.AUTHENTICATED));
        graphEngine.ingest(interpreter.interpret(bobExchange, FlowState.AUTHENTICATED));

        List<Finding> findings = invariant.evaluate(graphEngine, tracker);
        assertFalse(findings.isEmpty());
        // Same-tenant access should be downgraded to LOW / intra-tenant sharing rather than a false CRITICAL BOLA
        Finding finding = findings.get(0);
        assertEquals(Severity.LOW, finding.severity());
        assertEquals(Confidence.HEURISTIC, finding.confidence());
        assertTrue(finding.title().contains("Intra-Tenant"));
    }

    @Test
    @DisplayName("Cross-tenant breach triggers confirmed CRITICAL BOLA")
    void crossTenantBreachTriggersConfirmedBola() {
        TokenLifecycleTracker tracker = new TokenLifecycleTracker();
        TrafficInterpreter interpreter = new TrafficInterpreter(tracker);
        FlowGraphEngine graphEngine = new FlowGraphEngine();
        CrossActorIdorInvariant invariant = new CrossActorIdorInvariant();

        // Alice in Tenant 1, Attacker Eve in Tenant 2 accessing Alice's confidential report
        HttpExchange aliceExchange = HttpExchange.builder()
                .exchangeId("ex-alice").method("GET").url("https://corp.test/api/reports/999").path("/api/reports/999")
                .requestHeader("X-RoleTrace-Actor", "actor-alice")
                .requestHeader("X-Tenant-Id", "tenant-alpha")
                .requestHeader("Authorization", "Bearer token-alice")
                .statusCode(200).responseBody("{\"reportId\": 999, \"secret\": \"confidential\"}")
                .timestampMillis(1000).build();

        HttpExchange eveExchange = HttpExchange.builder()
                .exchangeId("ex-eve").method("GET").url("https://corp.test/api/reports/999").path("/api/reports/999")
                .requestHeader("X-RoleTrace-Actor", "actor-eve")
                .requestHeader("X-Tenant-Id", "tenant-beta")
                .requestHeader("Authorization", "Bearer token-eve")
                .statusCode(200).responseBody("{\"reportId\": 999, \"secret\": \"confidential\"}")
                .timestampMillis(2000).build();

        graphEngine.ingest(interpreter.interpret(aliceExchange, FlowState.AUTHENTICATED));
        graphEngine.ingest(interpreter.interpret(eveExchange, FlowState.AUTHENTICATED));

        List<Finding> findings = invariant.evaluate(graphEngine, tracker);
        assertFalse(findings.isEmpty());
        Finding finding = findings.get(0);
        assertEquals(Severity.CRITICAL, finding.severity());
        assertEquals(Confidence.CONFIRMED, finding.confidence());
        assertTrue(finding.title().contains("Cross-Tenant BOLA Confirmed"));
    }

    @Test
    @DisplayName("Soft 200 application errors ignored across Unauthenticated Resource Access and BFLA")
    void soft200ApplicationErrorsIgnoredAcrossInvariants() {
        TokenLifecycleTracker tracker = new TokenLifecycleTracker();
        TrafficInterpreter interpreter = new TrafficInterpreter(tracker);
        FlowGraphEngine graphEngine = new FlowGraphEngine();
        UnauthenticatedResourceAccessInvariant unauthInvariant = new UnauthenticatedResourceAccessInvariant();
        BrokenFunctionLevelAuthInvariant bflaInvariant = new BrokenFunctionLevelAuthInvariant();

        // HTTP 200 OK but body is an unauthorized application error (SPA/GraphQL)
        HttpExchange soft200Exchange = HttpExchange.builder()
                .exchangeId("ex-soft200").method("GET").url("https://target.com/api/admin/users").path("/api/admin/users")
                .requestHeader("Authorization", "Bearer token-regular-user")
                .statusCode(200)
                .responseBody("{\"status\": 401, \"error\": \"Unauthorized: access denied to admin resources\"}")
                .timestampMillis(1000).build();

        AuthEvent event = interpreter.interpret(soft200Exchange, FlowState.AUTHENTICATED);
        graphEngine.ingest(event);

        // Neither Unauthenticated Resource Access nor BFLA should falsely trigger on soft 200 error bodies
        List<Finding> unauthFindings = unauthInvariant.evaluate(graphEngine.forActor(event.actorId()), tracker);
        assertTrue(unauthFindings.isEmpty(), "Soft 200 with unauthorized error should not be flagged as unauthenticated access");

        List<Finding> bflaFindings = bflaInvariant.evaluate(graphEngine.forActor(event.actorId()), tracker);
        assertTrue(bflaFindings.isEmpty(), "Soft 200 with access denied should not trigger BFLA");
    }

    @Test
    @DisplayName("Placeholder and template secrets rejected by FileAnalyzerEngine")
    void placeholderSecretsIgnoredBySecretScanner() {
        FileAnalyzerEngine engine = new FileAnalyzerEngine();

        String dummyJs = "const key1 = 'sk-proj-YOUR_API_KEY_HERE_PLACEHOLDER_12345';\n"
                + "const key2 = 'ghp_YOUR_TOKEN_HERE_EXAMPLE_XXXXXXXXXX';\n"
                + "const key3 = '0000000000000000000000000000000000000000';\n";

        HttpExchange ex = HttpExchange.builder()
                .exchangeId("ex-dummy-js").method("GET").url("https://target.com/dummy.js").path("/dummy.js")
                .statusCode(200).responseBody(dummyJs).timestampMillis(1000).build();

        List<FileFinding> findings = engine.analyze(ex);
        assertTrue(findings.isEmpty(), "Placeholder/template secrets must be rejected with zero false positives");
    }

    @Test
    @DisplayName("Route isolated account enumeration does not compare across different endpoints")
    void routeIsolatedAccountEnumerationDoesNotCrossPollute() {
        TokenLifecycleTracker tracker = new TokenLifecycleTracker();
        TrafficInterpreter interpreter = new TrafficInterpreter(tracker);
        FlowGraphEngine graphEngine = new FlowGraphEngine();
        AccountEnumerationInvariant enumInvariant = new AccountEnumerationInvariant();

        // Testing endpoint /api/login with user 'alice'
        HttpExchange ex1 = HttpExchange.builder()
                .exchangeId("ex1").method("POST").url("https://target.com/api/login").path("/api/login")
                .statusCode(401).responseBody("{\"error\":\"invalid password\"}")
                .timestampMillis(1000).build();

        // Testing totally different endpoint /api/reset-password with user 'bob'
        HttpExchange ex2 = HttpExchange.builder()
                .exchangeId("ex2").method("POST").url("https://target.com/api/reset-password").path("/api/reset-password")
                .statusCode(200).responseBody("{\"success\":true,\"message\":\"email sent\"}")
                .timestampMillis(2000).build();

        graphEngine.ingest(interpreter.interpret(ex1, FlowState.ANONYMOUS));
        graphEngine.ingest(interpreter.interpret(ex2, FlowState.ANONYMOUS));

        List<Finding> findings = enumInvariant.evaluate(graphEngine, tracker);
        assertTrue(findings.isEmpty(), "Discrepancies across totally different endpoints must not trigger Account Enumeration");
    }
}
