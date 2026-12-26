package com.roletrace.invariants;

import com.roletrace.core.model.*;
import com.roletrace.graph.FlowGraphEngine;
import com.roletrace.interpreter.TrafficInterpreter;
import com.roletrace.invariants.builtin.OtpReplayInvariant;
import com.roletrace.tracker.TokenLifecycleTracker;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class OtpReplayInvariantTest {

    @Test
    void firesWhenSameOtpAcceptedTwice() {
        TokenLifecycleTracker tracker = new TokenLifecycleTracker();
        TrafficInterpreter interpreter = new TrafficInterpreter(tracker);
        FlowGraphEngine graphEngine = new FlowGraphEngine();

        HttpExchange first = otpVerify("e1", "999111", 200, 1000);
        HttpExchange replay = otpVerify("e2", "999111", 200, 2000);

        graphEngine.ingest(interpreter.interpret(first, FlowState.OTP_PENDING));
        graphEngine.ingest(interpreter.interpret(replay, FlowState.AUTHENTICATED));

        List<Finding> findings = new OtpReplayInvariant().evaluate(
                graphEngine.forActor("tester"), tracker);

        assertEquals(1, findings.size());
        assertEquals(Severity.HIGH, findings.get(0).severity());
        assertEquals(Confidence.CONFIRMED, findings.get(0).confidence());
        assertEquals(2, findings.get(0).evidence().size());
    }

    @Test
    void doesNotFireWhenEachOtpIsDistinct() {
        TokenLifecycleTracker tracker = new TokenLifecycleTracker();
        TrafficInterpreter interpreter = new TrafficInterpreter(tracker);
        FlowGraphEngine graphEngine = new FlowGraphEngine();

        graphEngine.ingest(interpreter.interpret(otpVerify("e1", "111111", 200, 1000), FlowState.OTP_PENDING));
        graphEngine.ingest(interpreter.interpret(otpVerify("e2", "222222", 200, 2000), FlowState.AUTHENTICATED));

        List<Finding> findings = new OtpReplayInvariant().evaluate(
                graphEngine.forActor("tester"), tracker);

        assertTrue(findings.isEmpty());
    }

    private HttpExchange otpVerify(String id, String code, int status, long ts) {
        return HttpExchange.builder()
                .exchangeId(id).method("POST").url("https://app.test/otp/verify").path("/otp/verify")
                .requestHeader("X-RoleTrace-Actor", "tester")
                .requestBody("{\"code\":\"" + code + "\"}")
                .statusCode(status).responseBody("{\"status\":\"authenticated\"}")
                .timestampMillis(ts).build();
    }
}
