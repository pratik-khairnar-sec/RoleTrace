package com.roletrace.util;

import com.roletrace.core.model.AuthEvent;
import com.roletrace.core.model.AuthEventType;
import com.roletrace.core.model.FlowState;
import com.roletrace.core.model.HttpExchange;
import com.roletrace.core.model.TokenType;
import com.roletrace.interpreter.ArtifactExtractor;
import com.roletrace.prober.ActiveJwtNoneProbe;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

public class ResourceExtractorAndRealWorldTest {

    @Test
    @DisplayName("ResourceExtractor extracts 64-bit Snowflake, UUID, and MongoDB ObjectIds from REST paths")
    void testExtractRestPathIds() {
        // 64-bit Snowflake ID (18 digits)
        HttpExchange exSnowflake = createExchange("GET", "/api/v2/orders/1789452819284719283", "", 200);
        List<ResourceExtractor.ExtractedResource> res1 = ResourceExtractor.extract(exSnowflake);
        assertFalse(res1.isEmpty());
        assertEquals("PATH", res1.get(0).source());
        assertTrue(res1.get(0).identifiers().contains("1789452819284719283"));

        // MongoDB ObjectId (24 hex characters)
        HttpExchange exMongo = createExchange("GET", "/api/v1/documents/60d5ec49f1a2c8a34b281f9a", "", 200);
        List<ResourceExtractor.ExtractedResource> res2 = ResourceExtractor.extract(exMongo);
        assertFalse(res2.isEmpty());
        assertTrue(res2.get(0).identifiers().contains("60d5ec49f1a2c8a34b281f9a"));

        // Standard UUID
        HttpExchange exUuid = createExchange("GET", "/api/users/550e8400-e29b-41d4-a716-446655440000", "", 200);
        List<ResourceExtractor.ExtractedResource> res3 = ResourceExtractor.extract(exUuid);
        assertFalse(res3.isEmpty());
        assertTrue(res3.get(0).identifiers().contains("550e8400-e29b-41d4-a716-446655440000"));
    }

    @Test
    @DisplayName("ResourceExtractor extracts IDs from Query parameters and JSON request bodies")
    void testExtractQueryAndJsonBody() {
        // Query parameter ID
        HttpExchange exQuery = createExchange("GET", "/api/v1/profile?userId=99182&ref=home", "", 200);
        List<ResourceExtractor.ExtractedResource> resQuery = ResourceExtractor.extract(exQuery);
        assertFalse(resQuery.isEmpty());
        assertEquals("QUERY", resQuery.get(0).source());
        assertTrue(resQuery.get(0).identifiers().contains("99182"));

        // JSON Request Body ID
        String jsonBody = "{\"accountId\": \"ACC-1004\", \"amount\": 250, \"recipient_id\": \"usr_882\"}";
        HttpExchange exJson = createExchange("POST", "/api/transfer", jsonBody, 200);
        List<ResourceExtractor.ExtractedResource> resJson = ResourceExtractor.extract(exJson);
        assertFalse(resJson.isEmpty());
        assertEquals("JSON_BODY", resJson.get(0).source());
        assertTrue(resJson.get(0).identifiers().contains("ACC-1004") || resJson.get(0).identifiers().contains("usr_882"));
    }

    @Test
    @DisplayName("ResourceExtractor parses GraphQL operations and extracts variable entity IDs")
    void testExtractGraphQL() {
        String gqlPayload = "{"
                + "\"operationName\": \"GetBillingStatement\","
                + "\"variables\": {\"statementId\": \"STMT-9942\", \"organizationId\": \"org_7712\"},"
                + "\"query\": \"query GetBillingStatement($statementId: ID!) { statement(id: $statementId) { amount } }\""
                + "}";
        HttpExchange exGql = createExchange("POST", "/graphql", gqlPayload, 200);
        List<ResourceExtractor.ExtractedResource> resGql = ResourceExtractor.extract(exGql);
        assertFalse(resGql.isEmpty());
        assertEquals("GRAPHQL", resGql.get(0).source());
        assertEquals("graphql:query:GetBillingStatement", resGql.get(0).routeFamily());
        assertTrue(resGql.get(0).identifiers().contains("STMT-9942") || resGql.get(0).identifiers().contains("org_7712"));
    }

    @Test
    @DisplayName("ArtifactExtractor filters tracking cookies and only retains authentic session cookies")
    void testFilterTrackingCookies() {
        ArtifactExtractor extractor = new ArtifactExtractor();
        HttpExchange.Builder b = HttpExchange.builder()
                .exchangeId("ex-cookie-test")
                .method("GET")
                .url("https://target.com/dashboard")
                .path("/dashboard")
                .statusCode(200)
                .host("target.com")
                .requestHeader("Cookie", "_ga=GA1.2.1928374; cf_clearance=0123456789abcdef; theme=dark; connect.sid=s%3A7a8b9c0d1e2f3a4b.token_hash")
                .requestHeader("Host", "target.com")
                .requestBody("")
                .responseBody("{}")
                .timestampMillis(System.currentTimeMillis())
                .toolSource("TEST");

        HttpExchange ex = b.build();

        List<ArtifactExtractor.ExtractedArtifact> artifacts = extractor.extractFromRequest(ex);
        // Only connect.sid should be classified as SESSION_COOKIE; _ga, cf_clearance, and theme must NOT be
        long sessionCookies = artifacts.stream().filter(a -> a.type == TokenType.SESSION_COOKIE).count();
        assertEquals(1, sessionCookies);
        assertEquals("connect.sid", artifacts.stream().filter(a -> a.type == TokenType.SESSION_COOKIE).findFirst().get().fieldName);
    }

    @Test
    @DisplayName("ActiveJwtNoneProbe crafts valid alg:none token and proves signature bypass on HTTP 200")
    void testActiveJwtNoneProbe() {
        ActiveJwtNoneProbe probe = new ActiveJwtNoneProbe();

        // Valid RS256 JWT
        String signedJwt = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyLTEyMyIsImFkbWluIjpmYWxzZX0.FakeValidSignatureSegmentBytes123";
        HttpExchange ex = HttpExchange.builder()
                .exchangeId("ex-jwt-test")
                .method("GET")
                .url("https://target.com/api/admin/users")
                .path("/api/admin/users")
                .host("target.com")
                .statusCode(200)
                .requestHeader("Authorization", "Bearer " + signedJwt)
                .requestHeader("Host", "target.com")
                .requestBody("")
                .responseBody("{\"users\": [\"alice\", \"bob\"]}")
                .timestampMillis(System.currentTimeMillis())
                .toolSource("TEST")
                .build();

        AuthEvent event = new AuthEvent("evt-1", AuthEventType.AUTHENTICATED_REQUEST, ex, "actor-1", List.of(), FlowState.AUTHENTICATED, 1.0);

        assertTrue(probe.shouldProbe(event, ex));

        HttpExchange probeReq = probe.buildProbeRequest(event, ex);
        assertNotNull(probeReq);
        String probeAuth = probeReq.requestHeader("Authorization");
        assertNotNull(probeAuth);
        assertTrue(probeAuth.startsWith("Bearer "));

        String craftedToken = probeAuth.substring(7).trim();
        JwtInspector.JwtInfo info = JwtInspector.inspect(craftedToken);
        assertTrue(info.isJwt);
        assertTrue(info.algIsNone);
        assertTrue(craftedToken.endsWith(".")); // Empty signature segment with trailing dot per RFC 7515

        // Verify exploit evaluation: 200 with authorized body confirms exploit; 401 rejects
        HttpExchange vulnerableResp = ex.toBuilder().statusCode(200).responseBody("{\"users\": [\"alice\", \"bob\"]}").build();
        assertTrue(probe.verifyExploit(ex, vulnerableResp));

        HttpExchange secureResp = ex.toBuilder().statusCode(401).responseBody("{\"error\": \"Invalid signature\"}").build();
        assertFalse(probe.verifyExploit(ex, secureResp));
    }

    private static HttpExchange createExchange(String method, String path, String body, int status) {
        String fullUrl = "https://api.target.com" + path;
        return HttpExchange.builder()
                .exchangeId("ex-" + System.nanoTime())
                .method(method)
                .url(fullUrl)
                .host("api.target.com")
                .path(path.split("\\?")[0])
                .statusCode(status)
                .requestHeader("Host", "api.target.com")
                .requestHeader("Content-Type", "application/json")
                .requestBody(body)
                .responseBody("{\"status\": \"ok\", \"id\": 1004}")
                .timestampMillis(System.currentTimeMillis())
                .toolSource("TEST")
                .build();
    }
}
