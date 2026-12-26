package com.roletrace.prober;

import com.roletrace.core.RoleTraceEngine;
import com.roletrace.core.EngineConfig;
import com.roletrace.core.model.AuthEvent;
import com.roletrace.core.model.Finding;
import com.roletrace.core.model.HttpExchange;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

public class ActiveVerificationEngineTest {

    private RoleTraceEngine engine;

    @BeforeEach
    void setUp() {
        EngineConfig.resetCounters();
        EngineConfig.setActiveProbingEnabled(true);
        engine = new RoleTraceEngine();
    }

    @Test
    void testActiveOtpReplayVerification() throws Exception {
        CountDownLatch probeLatch = new CountDownLatch(1);
        AtomicReference<HttpExchange> capturedProbeReq = new AtomicReference<>();

        engine.setActiveSender(request -> {
            String probeHeader = request.requestHeader("X-RoleTrace-Probe");
            if ("OTP-REPLAY".equals(probeHeader)) {
                capturedProbeReq.set(request);
                HttpExchange response = request.toBuilder()
                        .statusCode(200)
                        .responseBody("{\"success\":true,\"message\":\"OTP verified successfully\"}")
                        .build();
                probeLatch.countDown();
                return CompletableFuture.completedFuture(response);
            }
            return CompletableFuture.completedFuture(null);
        });

        // Legitimate user sends OTP
        HttpExchange legitimateExchange = HttpExchange.builder()
                .method("POST")
                .url("http://bank.local/api/auth/otp")
                .host("bank.local")
                .path("/api/auth/otp")
                .requestHeader("Content-Type", "application/json")
                .requestHeader("Cookie", "session=valid-sess-1")
                .requestBody("{\"otp\":\"849201\"}")
                .statusCode(200)
                .responseBody("{\"success\":true,\"token\":\"jwt-xyz\"}")
                .build();

        engine.ingest(legitimateExchange);

        // Wait for asynchronous autonomous active probe to fire
        assertTrue(probeLatch.await(3, TimeUnit.SECONDS), "Active OTP probe must be dispatched");
        assertNotNull(capturedProbeReq.get(), "Probe request must be captured");
        assertEquals("OTP-REPLAY", capturedProbeReq.get().requestHeader("X-RoleTrace-Probe"));

        // Allow probe completion to process
        Thread.sleep(150);

        List<Finding> findings = engine.reevaluate();
        boolean hasOtpReplay = findings.stream().anyMatch(f -> "ROLETRACE-OTP-REPLAY".equals(f.invariantId()));
        assertTrue(hasOtpReplay, "OtpReplayInvariant must be triggered with 100% real active evidence");
        assertTrue(EngineConfig.getActiveExploitsConfirmed() > 0, "Exploit counter must increment");
    }

    @Test
    void testActiveLogoutInvalidationVerification() throws Exception {
        CountDownLatch probeLatch = new CountDownLatch(1);

        engine.setActiveSender(request -> {
            String probeHeader = request.requestHeader("X-RoleTrace-Probe");
            if ("LOGOUT-INVALIDATION".equals(probeHeader)) {
                // Server vulnerably responds with 200 OK to the supposedly terminated session
                HttpExchange response = request.toBuilder()
                        .timestampMillis(System.currentTimeMillis() + 100)
                        .statusCode(200)
                        .responseBody("{\"username\":\"alice\",\"email\":\"alice@bank.local\",\"balance\":5000}")
                        .build();
                probeLatch.countDown();
                return CompletableFuture.completedFuture(response);
            }
            return CompletableFuture.completedFuture(null);
        });

        // 1. User accesses profile (authenticated)
        HttpExchange profileReq = HttpExchange.builder()
                .method("GET")
                .url("http://bank.local/api/user/profile")
                .host("bank.local")
                .path("/api/user/profile")
                .requestHeader("Cookie", "session=session-token-alice")
                .statusCode(200)
                .responseBody("{\"username\":\"alice\"}")
                .build();
        engine.ingest(profileReq);

        // 2. User logs out
        HttpExchange logoutReq = HttpExchange.builder()
                .method("POST")
                .url("http://bank.local/api/auth/logout")
                .host("bank.local")
                .path("/api/auth/logout")
                .requestHeader("Cookie", "session=session-token-alice")
                .statusCode(200)
                .responseBody("{\"message\":\"logged out\"}")
                .build();
        engine.ingest(logoutReq);

        assertTrue(probeLatch.await(3, TimeUnit.SECONDS), "Active logout probe must be dispatched");
        Thread.sleep(150);

        List<Finding> findings = engine.reevaluate();
        boolean hasLogoutFlaw = findings.stream()
                .anyMatch(f -> "ROLETRACE-LOGOUT-DOES-NOT-INVALIDATE-SESSION".equals(f.invariantId()));
        assertTrue(hasLogoutFlaw, "LogoutDoesNotInvalidateSessionInvariant must confirm exploit actively");
    }

    @Test
    void testActiveCorsReflectionVerification() throws Exception {
        CountDownLatch probeLatch = new CountDownLatch(1);

        engine.setActiveSender(request -> {
            String probeHeader = request.requestHeader("X-RoleTrace-Probe");
            if ("CORS-REFLECTION".equals(probeHeader)) {
                String origin = request.requestHeader("Origin");
                HttpExchange response = request.toBuilder()
                        .statusCode(200)
                        .responseHeader("Access-Control-Allow-Origin", origin)
                        .responseHeader("Access-Control-Allow-Credentials", "true")
                        .responseBody("{\"secret\":\"bank-confidential\"}")
                        .build();
                probeLatch.countDown();
                return CompletableFuture.completedFuture(response);
            }
            return CompletableFuture.completedFuture(null);
        });

        HttpExchange apiReq = HttpExchange.builder()
                .method("GET")
                .url("http://bank.local/api/account/data")
                .host("bank.local")
                .path("/api/account/data")
                .requestHeader("Authorization", "Bearer user-token")
                .statusCode(200)
                .responseBody("{\"secret\":\"bank-confidential\"}")
                .build();
        engine.ingest(apiReq);

        assertTrue(probeLatch.await(3, TimeUnit.SECONDS), "Active CORS probe must be dispatched");
        Thread.sleep(150);

        List<Finding> findings = engine.reevaluate();
        boolean hasCorsFlaw = findings.stream().anyMatch(f -> "ROLETRACE-CORS-CREDENTIAL-LEAK".equals(f.invariantId()));
        assertTrue(hasCorsFlaw, "CorsMisconfigurationInvariant must confirm exploit actively");
    }

    @Test
    void testActiveCrossActorIdorVerification() throws Exception {
        CountDownLatch probeLatch = new CountDownLatch(1);

        engine.setActiveSender(request -> {
            String probeHeader = request.requestHeader("X-RoleTrace-Probe");
            if ("CROSS-ACTOR-IDOR".equals(probeHeader)) {
                HttpExchange response = request.toBuilder()
                        .statusCode(200)
                        .responseBody("{\"docId\":420,\"owner\":\"bob\",\"sensitive_content\":\"payroll\"}")
                        .build();
                probeLatch.countDown();
                return CompletableFuture.completedFuture(response);
            } else if ("UNAUTH-CONTROL-PROBE".equals(probeHeader)) {
                // Server properly rejects unauthenticated request (proving auth is required)
                HttpExchange unauthResponse = request.toBuilder()
                        .statusCode(401)
                        .responseBody("{\"error\":\"Authentication required\"}")
                        .build();
                return CompletableFuture.completedFuture(unauthResponse);
            }
            return CompletableFuture.completedFuture(null);
        });

        // Actor A performs authenticated request
        HttpExchange actorAReq = HttpExchange.builder()
                .method("GET")
                .url("http://bank.local/api/dashboard")
                .host("bank.local")
                .path("/api/dashboard")
                .requestHeader("Authorization", "Bearer token-actor-alice")
                .statusCode(200)
                .responseBody("{\"welcome\":\"alice\"}")
                .build();
        engine.ingest(actorAReq);

        // Actor B accesses resource /api/documents/420
        HttpExchange actorBReq = HttpExchange.builder()
                .method("GET")
                .url("http://bank.local/api/documents/420")
                .host("bank.local")
                .path("/api/documents/420")
                .requestHeader("Authorization", "Bearer token-actor-bob")
                .statusCode(200)
                .responseBody("{\"docId\":420,\"owner\":\"bob\"}")
                .build();
        engine.ingest(actorBReq);

        assertTrue(probeLatch.await(3, TimeUnit.SECONDS), "Active Cross-Actor IDOR probe must be dispatched");
        Thread.sleep(200);

        List<Finding> findings = engine.reevaluate();
        boolean hasIdor = findings.stream().anyMatch(f -> "ROLETRACE-CROSS-ACTOR-IDOR".equals(f.invariantId()));
        assertTrue(hasIdor, "CrossActorIdorInvariant must confirm exploit actively with 3-way differential proof");
    }

    @Test
    void testActiveCrossActorIdorSuppressedWhenUnauthenticatedAlsoSucceeds() throws Exception {
        CountDownLatch probeLatch = new CountDownLatch(1);
        long startExploitCount = EngineConfig.getActiveExploitsConfirmed();

        engine.setActiveSender(request -> {
            String probeHeader = request.requestHeader("X-RoleTrace-Probe");
            if ("CROSS-ACTOR-IDOR".equals(probeHeader)) {
                HttpExchange response = request.toBuilder()
                        .statusCode(200)
                        .responseBody("{\"docId\":777,\"info\":\"public-info\"}")
                        .build();
                probeLatch.countDown();
                return CompletableFuture.completedFuture(response);
            } else if ("UNAUTH-CONTROL-PROBE".equals(probeHeader)) {
                // Public endpoint returns 200 without authentication!
                HttpExchange unauthResponse = request.toBuilder()
                        .statusCode(200)
                        .responseBody("{\"docId\":777,\"info\":\"public-info\"}")
                        .build();
                return CompletableFuture.completedFuture(unauthResponse);
            }
            return CompletableFuture.completedFuture(null);
        });

        HttpExchange actorAReq = HttpExchange.builder()
                .method("GET")
                .url("http://bank.local/api/home")
                .host("bank.local")
                .path("/api/home")
                .requestHeader("Authorization", "Bearer token-alice")
                .statusCode(200)
                .responseBody("{\"home\":\"alice\"}")
                .build();
        engine.ingest(actorAReq);

        HttpExchange actorBReq = HttpExchange.builder()
                .method("GET")
                .url("http://bank.local/api/records/777")
                .host("bank.local")
                .path("/api/records/777")
                .requestHeader("Authorization", "Bearer token-bob")
                .statusCode(200)
                .responseBody("{\"docId\":777,\"info\":\"public-info\"}")
                .build();
        engine.ingest(actorBReq);

        assertTrue(probeLatch.await(3, TimeUnit.SECONDS));
        Thread.sleep(200);

        // Exploit counter must NOT increment because resource was proven to be publicly accessible (0% False Positive)
        assertEquals(startExploitCount, EngineConfig.getActiveExploitsConfirmed(),
                "Publicly accessible endpoints must NOT increment confirmed exploit count");
    }
}
