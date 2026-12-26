package com.roletrace.invariants;

import com.roletrace.core.model.*;
import com.roletrace.graph.FlowGraphEngine;
import com.roletrace.interpreter.TrafficInterpreter;
import com.roletrace.invariants.builtin.CorsMisconfigurationInvariant;
import com.roletrace.tracker.TokenLifecycleTracker;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class CorsMisconfigurationInvariantTest {

    @Test
    void detectsWildcardWithCredentials() {
        TokenLifecycleTracker tracker = new TokenLifecycleTracker();
        TrafficInterpreter interpreter = new TrafficInterpreter(tracker);
        FlowGraphEngine graphEngine = new FlowGraphEngine();

        HttpExchange ex = HttpExchange.builder()
                .exchangeId("ex-cors-1")
                .method("GET")
                .url("https://app.test/api/user/profile")
                .host("app.test")
                .path("/api/user/profile")
                .requestHeader("X-RoleTrace-Actor", "victim-user")
                .statusCode(200)
                .responseHeader("Access-Control-Allow-Origin", "*")
                .responseHeader("Access-Control-Allow-Credentials", "true")
                .responseBody("{\"email\":\"victim@example.com\"}")
                .timestampMillis(System.currentTimeMillis())
                .build();

        graphEngine.ingest(interpreter.interpret(ex, FlowState.AUTHENTICATED));

        List<Finding> findings = new CorsMisconfigurationInvariant().evaluate(
                graphEngine.forActor("victim-user"), tracker);

        assertFalse(findings.isEmpty(), "Should detect CORS wildcard with credentials");
        Finding f = findings.get(0);
        assertEquals(Severity.CRITICAL, f.severity());
        assertTrue(f.title().contains("CORS Misconfiguration"));
        assertTrue(f.pocSteps().contains("fetch("));
    }

    @Test
    void detectsNullOriginWithCredentials() {
        TokenLifecycleTracker tracker = new TokenLifecycleTracker();
        TrafficInterpreter interpreter = new TrafficInterpreter(tracker);
        FlowGraphEngine graphEngine = new FlowGraphEngine();

        HttpExchange ex = HttpExchange.builder()
                .exchangeId("ex-cors-2")
                .method("GET")
                .url("https://app.test/api/account")
                .host("app.test")
                .path("/api/account")
                .requestHeader("X-RoleTrace-Actor", "victim-user")
                .requestHeader("Origin", "null")
                .statusCode(200)
                .responseHeader("Access-Control-Allow-Origin", "null")
                .responseHeader("Access-Control-Allow-Credentials", "true")
                .responseBody("{\"balance\":5000}")
                .timestampMillis(System.currentTimeMillis())
                .build();

        graphEngine.ingest(interpreter.interpret(ex, FlowState.AUTHENTICATED));

        List<Finding> findings = new CorsMisconfigurationInvariant().evaluate(
                graphEngine.forActor("victim-user"), tracker);

        assertFalse(findings.isEmpty(), "Should detect CORS null origin trust with credentials");
        Finding f = findings.get(0);
        assertEquals(Severity.CRITICAL, f.severity());
    }

    @Test
    void safeWhenCorsWithoutCredentials() {
        TokenLifecycleTracker tracker = new TokenLifecycleTracker();
        TrafficInterpreter interpreter = new TrafficInterpreter(tracker);
        FlowGraphEngine graphEngine = new FlowGraphEngine();

        HttpExchange ex = HttpExchange.builder()
                .exchangeId("ex-cors-safe")
                .method("GET")
                .url("https://app.test/api/public")
                .host("app.test")
                .path("/api/public")
                .requestHeader("X-RoleTrace-Actor", "tester")
                .statusCode(200)
                .responseHeader("Access-Control-Allow-Origin", "*")
                .responseBody("{\"public\":true}")
                .timestampMillis(System.currentTimeMillis())
                .build();

        graphEngine.ingest(interpreter.interpret(ex, FlowState.ANONYMOUS));

        List<Finding> findings = new CorsMisconfigurationInvariant().evaluate(
                graphEngine.forActor("tester"), tracker);

        assertTrue(findings.isEmpty(), "Safe public CORS should not trigger alert");
    }
}
