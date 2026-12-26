package com.roletrace.interpreter;

import com.roletrace.core.model.*;
import com.roletrace.tracker.TokenLifecycleTracker;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class TrafficInterpreterTest {

    private final TokenLifecycleTracker tracker = new TokenLifecycleTracker();
    private final TrafficInterpreter interpreter = new TrafficInterpreter(tracker);

    @Test
    void classifiesSuccessfulLoginWithOtpChallengeAsLoginSuccessIntoOtpPending() {
        HttpExchange ex = HttpExchange.builder()
                .exchangeId("e1").method("POST").url("https://app.test/login").path("/login")
                .requestBody("{\"username\":\"alice\",\"password\":\"x\"}")
                .statusCode(200).responseBody("{\"status\":\"otp_required\"}")
                .timestampMillis(1000).build();

        AuthEvent event = interpreter.interpret(ex, FlowState.ANONYMOUS);

        assertEquals(AuthEventType.LOGIN_SUCCESS, event.type());
        assertEquals(FlowState.OTP_PENDING, event.resultingState());
    }

    @Test
    void classifiesFailedLoginAsLoginFailureStayingAnonymous() {
        HttpExchange ex = HttpExchange.builder()
                .exchangeId("e2").method("POST").url("https://app.test/login").path("/login")
                .requestBody("{\"username\":\"alice\",\"password\":\"wrong\"}")
                .statusCode(401).responseBody("{\"error\":\"invalid credentials\"}")
                .timestampMillis(1000).build();

        AuthEvent event = interpreter.interpret(ex, FlowState.ANONYMOUS);

        assertEquals(AuthEventType.LOGIN_FAILURE, event.type());
        assertEquals(FlowState.ANONYMOUS, event.resultingState());
    }

    @Test
    void extractsSessionCookieFromSetCookieHeaderOnResponse() {
        HttpExchange ex = HttpExchange.builder()
                .exchangeId("e3").method("POST").url("https://app.test/otp/verify").path("/otp/verify")
                .requestBody("{\"code\":\"123456\"}")
                .statusCode(200).responseBody("{\"status\":\"authenticated\"}")
                .responseHeader("Set-Cookie", "sessionid=abcXYZ123; Path=/; HttpOnly")
                .timestampMillis(1000).build();

        AuthEvent event = interpreter.interpret(ex, FlowState.OTP_PENDING);

        boolean sawSessionCookie = event.observedArtifacts().stream()
                .anyMatch(a -> a.type() == TokenType.SESSION_COOKIE);
        assertTrue(sawSessionCookie, "Expected a SESSION_COOKIE artifact to be extracted from Set-Cookie");
    }

    @Test
    void resolvesExplicitActorHeaderOverSessionFingerprint() {
        HttpExchange ex = HttpExchange.builder()
                .exchangeId("e4").method("GET").url("https://app.test/account").path("/account")
                .requestHeader("X-RoleTrace-Actor", "tester-A")
                .requestHeader("Cookie", "sessionid=someSession")
                .statusCode(200).timestampMillis(1000).build();

        String actorId = interpreter.resolveActorId(ex);
        assertEquals("tester-A", actorId);
    }

    @Test
    void extractsRefreshTokenFromBodyAndHeader() {
        HttpExchange ex = HttpExchange.builder()
                .exchangeId("e5").method("POST").url("https://app.test/api/token/refresh").path("/api/token/refresh")
                .requestBody("{\"refresh_token\":\"r_abc123xyz456\"}")
                .statusCode(200).responseBody("{\"access_token\":\"new_access_token\"}")
                .timestampMillis(1000).build();

        AuthEvent event = interpreter.interpret(ex, FlowState.AUTHENTICATED);
        boolean sawRefreshToken = event.observedArtifacts().stream()
                .anyMatch(a -> a.type() == TokenType.REFRESH_TOKEN);
        assertTrue(sawRefreshToken, "Expected REFRESH_TOKEN artifact to be extracted from body");
    }

    @Test
    void classifiesUnauthenticatedSuccessfulApiRequestAsUnauthenticatedResourceAccess() {
        HttpExchange ex = HttpExchange.builder()
                .exchangeId("e6").method("GET").url("https://app.test/api/internal/system-status").path("/api/internal/system-status")
                .statusCode(200).responseBody("{\"status\":\"ONLINE\"}")
                .timestampMillis(1000).build();

        AuthEvent event = interpreter.interpret(ex, FlowState.ANONYMOUS);
        assertEquals(AuthEventType.UNAUTHENTICATED_RESOURCE_ACCESS, event.type());
    }
}
