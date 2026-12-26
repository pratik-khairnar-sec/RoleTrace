package com.roletrace.invariants;

import com.roletrace.core.model.*;
import com.roletrace.graph.FlowGraphEngine;
import com.roletrace.interpreter.TrafficInterpreter;
import com.roletrace.invariants.builtin.OAuthMisconfigurationInvariant;
import com.roletrace.tracker.TokenLifecycleTracker;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class OAuthMisconfigurationInvariantTest {

    @Test
    void detectsMissingStateParameterInOAuthAuthorize() {
        TokenLifecycleTracker tracker = new TokenLifecycleTracker();
        TrafficInterpreter interpreter = new TrafficInterpreter(tracker);
        FlowGraphEngine graphEngine = new FlowGraphEngine();

        HttpExchange ex = HttpExchange.builder()
                .exchangeId("ex-oauth-nostate")
                .method("GET")
                .url("https://oauth.test/oauth2/authorize?client_id=client123&response_type=code&redirect_uri=https://app.test/callback")
                .host("oauth.test")
                .path("/oauth2/authorize")
                .requestHeader("X-RoleTrace-Actor", "oauth-user")
                .statusCode(302)
                .responseBody("")
                .timestampMillis(System.currentTimeMillis())
                .build();

        graphEngine.ingest(interpreter.interpret(ex, FlowState.ANONYMOUS));

        List<Finding> findings = new OAuthMisconfigurationInvariant().evaluate(
                graphEngine.forActor("oauth-user"), tracker);

        assertFalse(findings.isEmpty(), "Should detect missing state parameter");
        Finding f = findings.stream().filter(x -> x.title().contains("Missing State")).findFirst().orElse(null);
        assertNotNull(f);
        assertEquals(Severity.HIGH, f.severity());
        assertEquals(Confidence.CONFIRMED, f.confidence());
    }

    @Test
    void detectsDeprecatedImplicitGrantFlow() {
        TokenLifecycleTracker tracker = new TokenLifecycleTracker();
        TrafficInterpreter interpreter = new TrafficInterpreter(tracker);
        FlowGraphEngine graphEngine = new FlowGraphEngine();

        HttpExchange ex = HttpExchange.builder()
                .exchangeId("ex-oauth-implicit")
                .method("GET")
                .url("https://oauth.test/oauth2/authorize?client_id=client123&response_type=token&state=xyz998&redirect_uri=https://app.test/cb")
                .host("oauth.test")
                .path("/oauth2/authorize")
                .requestHeader("X-RoleTrace-Actor", "oauth-user")
                .statusCode(302)
                .responseBody("")
                .timestampMillis(System.currentTimeMillis())
                .build();

        graphEngine.ingest(interpreter.interpret(ex, FlowState.ANONYMOUS));

        List<Finding> findings = new OAuthMisconfigurationInvariant().evaluate(
                graphEngine.forActor("oauth-user"), tracker);

        assertFalse(findings.isEmpty(), "Should detect implicit flow (response_type=token)");
        Finding f = findings.stream().filter(x -> x.title().contains("Implicit Flow")).findFirst().orElse(null);
        assertNotNull(f);
        assertEquals(Severity.HIGH, f.severity());
    }

    @Test
    void safeWhenStatePresentWithCodeFlow() {
        TokenLifecycleTracker tracker = new TokenLifecycleTracker();
        TrafficInterpreter interpreter = new TrafficInterpreter(tracker);
        FlowGraphEngine graphEngine = new FlowGraphEngine();

        HttpExchange ex = HttpExchange.builder()
                .exchangeId("ex-oauth-safe")
                .method("GET")
                .url("https://oauth.test/oauth2/authorize?client_id=client123&response_type=code&state=cryptosecure123&redirect_uri=https://app.test/cb")
                .host("oauth.test")
                .path("/oauth2/authorize")
                .requestHeader("X-RoleTrace-Actor", "oauth-user")
                .statusCode(302)
                .responseBody("")
                .timestampMillis(System.currentTimeMillis())
                .build();

        graphEngine.ingest(interpreter.interpret(ex, FlowState.ANONYMOUS));

        List<Finding> findings = new OAuthMisconfigurationInvariant().evaluate(
                graphEngine.forActor("oauth-user"), tracker);

        assertTrue(findings.isEmpty(), "Should be safe when state is present and code flow is used");
    }
}
