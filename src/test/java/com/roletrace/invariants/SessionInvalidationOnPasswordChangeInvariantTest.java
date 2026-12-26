package com.roletrace.invariants;

import com.roletrace.core.model.*;
import com.roletrace.graph.FlowGraphEngine;
import com.roletrace.interpreter.TrafficInterpreter;
import com.roletrace.invariants.builtin.SessionInvalidationOnPasswordChangeInvariant;
import com.roletrace.tracker.TokenLifecycleTracker;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class SessionInvalidationOnPasswordChangeInvariantTest {

    @Test
    void firesWhenOldSessionStillWorksAfterPasswordChange() {
        TokenLifecycleTracker tracker = new TokenLifecycleTracker();
        TrafficInterpreter interpreter = new TrafficInterpreter(tracker);
        FlowGraphEngine graphEngine = new FlowGraphEngine();

        HttpExchange change = HttpExchange.builder()
                .exchangeId("e1").method("POST").url("https://app.test/account/password").path("/account/password")
                .requestHeader("X-RoleTrace-Actor", "tester")
                .requestHeader("Cookie", "sessionid=OLDSESSION")
                .requestBody("{\"newPassword\":\"x\"}").statusCode(200).timestampMillis(1000).build();

        HttpExchange after = HttpExchange.builder()
                .exchangeId("e2").method("GET").url("https://app.test/account/profile").path("/account/profile")
                .requestHeader("X-RoleTrace-Actor", "tester")
                .requestHeader("Cookie", "sessionid=OLDSESSION")
                .statusCode(200).timestampMillis(2000).build();

        graphEngine.ingest(interpreter.interpret(change, FlowState.AUTHENTICATED));
        graphEngine.ingest(interpreter.interpret(after, FlowState.AUTHENTICATED));

        List<Finding> findings = new SessionInvalidationOnPasswordChangeInvariant()
                .evaluate(graphEngine.forActor("tester"), tracker);

        assertEquals(1, findings.size());
        assertEquals(Severity.HIGH, findings.get(0).severity());
    }

    @Test
    void doesNotFireWhenOldSessionIsRejectedAfterChange() {
        TokenLifecycleTracker tracker = new TokenLifecycleTracker();
        TrafficInterpreter interpreter = new TrafficInterpreter(tracker);
        FlowGraphEngine graphEngine = new FlowGraphEngine();

        HttpExchange change = HttpExchange.builder()
                .exchangeId("e1").method("POST").url("https://app.test/account/password").path("/account/password")
                .requestHeader("X-RoleTrace-Actor", "tester")
                .requestHeader("Cookie", "sessionid=OLDSESSION")
                .requestBody("{\"newPassword\":\"x\"}").statusCode(200).timestampMillis(1000).build();

        HttpExchange after = HttpExchange.builder()
                .exchangeId("e2").method("GET").url("https://app.test/account/profile").path("/account/profile")
                .requestHeader("X-RoleTrace-Actor", "tester")
                .requestHeader("Cookie", "sessionid=OLDSESSION")
                .statusCode(401).responseBody("{\"error\":\"session expired\"}").timestampMillis(2000).build();

        graphEngine.ingest(interpreter.interpret(change, FlowState.AUTHENTICATED));
        graphEngine.ingest(interpreter.interpret(after, FlowState.AUTHENTICATED));

        List<Finding> findings = new SessionInvalidationOnPasswordChangeInvariant()
                .evaluate(graphEngine.forActor("tester"), tracker);

        assertTrue(findings.isEmpty());
    }
}
