package com.roletrace.invariants;

import com.roletrace.analyzer.FileAnalyzerEngine;
import com.roletrace.analyzer.FileFinding;
import com.roletrace.core.model.*;
import com.roletrace.graph.FlowGraphEngine;
import com.roletrace.interpreter.TrafficInterpreter;
import com.roletrace.invariants.builtin.CrossActorIdorInvariant;
import com.roletrace.invariants.builtin.IdorCandidateInvariant;
import com.roletrace.tracker.TokenLifecycleTracker;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class IdorAndCatalogFilteringTest {

    private final IdorCandidateInvariant candidateInvariant = new IdorCandidateInvariant();
    private final CrossActorIdorInvariant crossActorInvariant = new CrossActorIdorInvariant();

    @Test
    @DisplayName("Public catalog and article routes are ignored and not flagged as IDOR candidates")
    void publicCatalogAndArticleRoutesIgnoredForIdorCandidate() {
        TokenLifecycleTracker tracker = new TokenLifecycleTracker();
        TrafficInterpreter interpreter = new TrafficInterpreter(tracker);
        FlowGraphEngine graphEngine = new FlowGraphEngine();

        // Alice visits two different products and an article
        HttpExchange ex1 = createExchange("e1", "actor-alice", "/api/products/101", 200, 1000);
        HttpExchange ex2 = createExchange("e2", "actor-alice", "/api/products/102", 200, 2000);
        HttpExchange ex3 = createExchange("e3", "actor-alice", "/api/articles/55", 200, 3000);

        graphEngine.ingest(interpreter.interpret(ex1, FlowState.AUTHENTICATED));
        graphEngine.ingest(interpreter.interpret(ex2, FlowState.AUTHENTICATED));
        graphEngine.ingest(interpreter.interpret(ex3, FlowState.AUTHENTICATED));

        List<Finding> findings = candidateInvariant.evaluate(graphEngine.forActor("actor-alice"), tracker);
        assertTrue(findings.isEmpty(), "Public products/articles should not be flagged as IDOR candidate surface");
    }

    @Test
    @DisplayName("Private API routes with object IDs are correctly flagged as IDOR candidates")
    void privateObjectRoutesFlaggedAsIdorCandidate() {
        TokenLifecycleTracker tracker = new TokenLifecycleTracker();
        TrafficInterpreter interpreter = new TrafficInterpreter(tracker);
        FlowGraphEngine graphEngine = new FlowGraphEngine();

        HttpExchange ex1 = createExchange("e1", "actor-alice", "/api/accounts/101", 200, 1000);
        HttpExchange ex2 = createExchange("e2", "actor-alice", "/api/accounts/102", 200, 2000);

        graphEngine.ingest(interpreter.interpret(ex1, FlowState.AUTHENTICATED));
        graphEngine.ingest(interpreter.interpret(ex2, FlowState.AUTHENTICATED));

        List<Finding> findings = candidateInvariant.evaluate(graphEngine.forActor("actor-alice"), tracker);
        assertEquals(1, findings.size(), "Private /api/accounts/:id should be flagged as IDOR candidate surface");
        assertEquals("ROLETRACE-IDOR-CANDIDATE", findings.get(0).invariantId());
    }

    @Test
    @DisplayName("Public product catalog accessed by both Alice and Bob does not trigger Cross-Actor IDOR")
    void publicCatalogAccessAcrossActorsDoesNotTriggerCrossActorIdor() {
        TokenLifecycleTracker tracker = new TokenLifecycleTracker();
        TrafficInterpreter interpreter = new TrafficInterpreter(tracker);
        FlowGraphEngine graphEngine = new FlowGraphEngine();

        HttpExchange aliceProd = createExchange("e1", "actor-alice", "/api/products/999", 200, 1000);
        HttpExchange bobProd = createExchange("e2", "actor-bob", "/api/products/999", 200, 2000);

        graphEngine.ingest(interpreter.interpret(aliceProd, FlowState.AUTHENTICATED));
        graphEngine.ingest(interpreter.interpret(bobProd, FlowState.AUTHENTICATED));

        List<Finding> findings = crossActorInvariant.evaluate(graphEngine, tracker);
        assertTrue(findings.isEmpty(), "Both users viewing public product /api/products/999 must not trigger cross-actor IDOR");
    }

    @Test
    @DisplayName("Private sensitive object accessed by both Alice and Bob triggers confirmed Cross-Actor IDOR")
    void privateObjectAccessAcrossActorsTriggersCrossActorIdor() {
        TokenLifecycleTracker tracker = new TokenLifecycleTracker();
        TrafficInterpreter interpreter = new TrafficInterpreter(tracker);
        FlowGraphEngine graphEngine = new FlowGraphEngine();

        HttpExchange aliceAcct = createExchange("e1", "actor-alice", "/api/accounts/201", 200, 1000);
        HttpExchange bobAcct = createExchange("e2", "actor-bob", "/api/accounts/201", 200, 2000);

        graphEngine.ingest(interpreter.interpret(aliceAcct, FlowState.AUTHENTICATED));
        graphEngine.ingest(interpreter.interpret(bobAcct, FlowState.AUTHENTICATED));

        List<Finding> findings = crossActorInvariant.evaluate(graphEngine, tracker);
        assertFalse(findings.isEmpty(), "Cross-actor access to /api/accounts/201 must trigger cross-actor IDOR");
        assertEquals("ROLETRACE-CROSS-ACTOR-IDOR", findings.get(0).invariantId());
    }

    @Test
    @DisplayName("AWS key alone without secret is calibrated to Medium/Likely rather than unverified 100% exploit")
    void awsKeyAloneCalibratedToLikely() {
        FileAnalyzerEngine engine = new FileAnalyzerEngine();
        String js = "const config = { awsKey: 'AKIAIOSFODNN7EXAMPLE' };";
        HttpExchange ex = HttpExchange.builder()
                .exchangeId("ex-js").method("GET").url("https://app.test/main.js").path("/main.js")
                .statusCode(200).responseBody(js).timestampMillis(1000).build();

        List<FileFinding> findings = engine.analyze(ex);
        FileFinding awsFinding = findings.stream()
                .filter(f -> f.bugClass().contains("AWS"))
                .findFirst()
                .orElse(null);

        assertNotNull(awsFinding, "AWS Key should be detected");
        assertEquals(Severity.MEDIUM, awsFinding.severity());
        assertTrue(awsFinding.confidence().contains("LIKELY"));
        assertFalse(awsFinding.isCritical100Percent(), "Key alone without secret key should not be 100% Critical");
    }

    private HttpExchange createExchange(String id, String actor, String path, int status, long ts) {
        return HttpExchange.builder()
                .exchangeId(id).method("GET").url("https://app.test" + path).path(path)
                .requestHeader("X-RoleTrace-Actor", actor)
                .requestHeader("Authorization", "Bearer token-" + actor)
                .statusCode(status).responseBody("{\"data\":\"ok\"}")
                .timestampMillis(ts).build();
    }
}
