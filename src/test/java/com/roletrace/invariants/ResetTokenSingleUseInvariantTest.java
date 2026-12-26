package com.roletrace.invariants;

import com.roletrace.core.model.*;
import com.roletrace.graph.FlowGraphEngine;
import com.roletrace.interpreter.TrafficInterpreter;
import com.roletrace.invariants.builtin.ResetTokenSingleUseInvariant;
import com.roletrace.tracker.TokenLifecycleTracker;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class ResetTokenSingleUseInvariantTest {

    @Test
    void firesWhenResetTokenAcceptedTwice() {
        TokenLifecycleTracker tracker = new TokenLifecycleTracker();
        TrafficInterpreter interpreter = new TrafficInterpreter(tracker);
        FlowGraphEngine graphEngine = new FlowGraphEngine();

        graphEngine.ingest(interpreter.interpret(resetConfirm("e1", "TOK1", 200, 1000), FlowState.PASSWORD_RESET_PENDING));
        graphEngine.ingest(interpreter.interpret(resetConfirm("e2", "TOK1", 200, 2000), FlowState.PASSWORD_RESET_PENDING));

        List<Finding> findings = new ResetTokenSingleUseInvariant()
                .evaluate(graphEngine.forActor("tester"), tracker);

        assertEquals(1, findings.size());
        assertEquals(Confidence.CONFIRMED, findings.get(0).confidence());
    }

    @Test
    void doesNotFireWhenSecondAttemptIsRejected() {
        TokenLifecycleTracker tracker = new TokenLifecycleTracker();
        TrafficInterpreter interpreter = new TrafficInterpreter(tracker);
        FlowGraphEngine graphEngine = new FlowGraphEngine();

        graphEngine.ingest(interpreter.interpret(resetConfirm("e1", "TOK1", 200, 1000), FlowState.PASSWORD_RESET_PENDING));
        graphEngine.ingest(interpreter.interpret(resetConfirm("e2", "TOK1", 400, 2000), FlowState.PASSWORD_RESET_PENDING));

        List<Finding> findings = new ResetTokenSingleUseInvariant()
                .evaluate(graphEngine.forActor("tester"), tracker);

        assertTrue(findings.isEmpty());
    }

    private HttpExchange resetConfirm(String id, String token, int status, long ts) {
        return HttpExchange.builder()
                .exchangeId(id).method("POST").url("https://app.test/reset-password").path("/reset-password")
                .requestHeader("X-RoleTrace-Actor", "tester")
                .requestBody("{\"token\":\"" + token + "\",\"newPassword\":\"x\"}")
                .statusCode(status).timestampMillis(ts).build();
    }
}
