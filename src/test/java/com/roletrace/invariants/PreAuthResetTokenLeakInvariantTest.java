package com.roletrace.invariants;

import com.roletrace.core.model.*;
import com.roletrace.graph.FlowGraphEngine;
import com.roletrace.interpreter.TrafficInterpreter;
import com.roletrace.invariants.builtin.PreAuthResetTokenLeakInvariant;
import com.roletrace.tracker.TokenLifecycleTracker;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class PreAuthResetTokenLeakInvariantTest {

    @Test
    void detectsPasswordResetTokenLeakedInApiResponse() {
        TokenLifecycleTracker tracker = new TokenLifecycleTracker();
        TrafficInterpreter interpreter = new TrafficInterpreter(tracker);
        FlowGraphEngine graphEngine = new FlowGraphEngine();

        String responsePayload = """
            {
                "status": "success",
                "message": "Reset instructions generated",
                "reset_token": "rst_99182a4c8e71b2d3f4"
            }
            """;

        HttpExchange ex = HttpExchange.builder()
                .exchangeId("ex-forgot-leak")
                .method("POST")
                .url("https://app.test/api/v1/forgot-password")
                .host("app.test")
                .path("/api/v1/forgot-password")
                .requestHeader("X-RoleTrace-Actor", "victim-actor")
                .requestBody("{\"email\":\"ceo@targetcompany.com\"}")
                .statusCode(200)
                .responseBody(responsePayload)
                .timestampMillis(System.currentTimeMillis())
                .build();

        graphEngine.ingest(interpreter.interpret(ex, FlowState.ANONYMOUS));

        List<Finding> findings = new PreAuthResetTokenLeakInvariant().evaluate(
                graphEngine.forActor("victim-actor"), tracker);

        assertFalse(findings.isEmpty(), "Should detect pre-auth reset token leak");
        Finding f = findings.get(0);
        assertEquals(Severity.CRITICAL, f.severity());
        assertEquals(Confidence.CONFIRMED, f.confidence());
        assertTrue(f.title().contains("Password Reset Token Leaked"));
        assertTrue(f.description().contains("rst_99182a4c8e71b2d3f4"));
    }

    @Test
    void safeWhenResetTokenIsNotInResponse() {
        TokenLifecycleTracker tracker = new TokenLifecycleTracker();
        TrafficInterpreter interpreter = new TrafficInterpreter(tracker);
        FlowGraphEngine graphEngine = new FlowGraphEngine();

        String responsePayload = """
            {
                "status": "success",
                "message": "If the email exists, password reset instructions have been dispatched."
            }
            """;

        HttpExchange ex = HttpExchange.builder()
                .exchangeId("ex-forgot-safe")
                .method("POST")
                .url("https://app.test/api/v1/forgot-password")
                .host("app.test")
                .path("/api/v1/forgot-password")
                .requestHeader("X-RoleTrace-Actor", "user-actor")
                .requestBody("{\"email\":\"user@targetcompany.com\"}")
                .statusCode(200)
                .responseBody(responsePayload)
                .timestampMillis(System.currentTimeMillis())
                .build();

        graphEngine.ingest(interpreter.interpret(ex, FlowState.ANONYMOUS));

        List<Finding> findings = new PreAuthResetTokenLeakInvariant().evaluate(
                graphEngine.forActor("user-actor"), tracker);

        assertTrue(findings.isEmpty(), "Should not report leak when response contains no token");
    }
}
