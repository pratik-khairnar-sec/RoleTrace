package com.roletrace.invariants;

import com.roletrace.correlator.AttackChain;
import com.roletrace.correlator.AttackPathCorrelator;
import com.roletrace.core.model.*;
import com.roletrace.graph.FlowGraphEngine;
import com.roletrace.interpreter.TrafficInterpreter;
import com.roletrace.invariants.builtin.*;
import com.roletrace.tracker.TokenLifecycleTracker;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Unit & Integration tests for RoleTrace v3 invariants and attack chains:
 * 1. Mass Assignment (CWE-915 / OWASP API6:2023)
 * 2. GraphQL Introspection (CWE-200 / OWASP API5:2023)
 * 3. HTTP Verb Tampering / Override (CWE-650 / OWASP API5:2023)
 * 4. Attack Chains 13 and 14 in AttackPathCorrelator
 */
class V3InvariantsAndAttackChainsTest {

    @Test
    @DisplayName("Mass Assignment invariant triggers on registration payload with role admin")
    void massAssignmentTriggersOnAdminPayload() {
        TokenLifecycleTracker tracker = new TokenLifecycleTracker();
        TrafficInterpreter interpreter = new TrafficInterpreter(tracker);
        FlowGraphEngine graphEngine = new FlowGraphEngine();
        MassAssignmentInvariant invariant = new MassAssignmentInvariant();

        HttpExchange exchange = HttpExchange.builder()
                .exchangeId("ex-mass-1")
                .method("POST")
                .url("https://api.target.com/api/register")
                .path("/api/register")
                .statusCode(201)
                .requestBody("{\"username\": \"attacker\", \"password\": \"Secret123!\", \"role\": \"admin\"}")
                .responseBody("{\"status\": \"created\", \"role\": \"admin\", \"userId\": 101}")
                .timestampMillis(1000)
                .build();

        AuthEvent event = interpreter.interpret(exchange, FlowState.ANONYMOUS);
        graphEngine.ingest(event);

        List<Finding> findings = invariant.evaluate(graphEngine.forActor(event.actorId()), tracker);
        assertEquals(1, findings.size());
        Finding f = findings.get(0);
        assertEquals("ROLETRACE-MASS-ASSIGNMENT", f.invariantId());
        assertEquals(Severity.CRITICAL, f.severity());
        assertEquals(Confidence.CONFIRMED, f.confidence());
        assertTrue(f.description().contains("role"));
    }

    @Test
    @DisplayName("Mass Assignment invariant rejects application error soft 200 responses")
    void massAssignmentRejectsSoft200Error() {
        TokenLifecycleTracker tracker = new TokenLifecycleTracker();
        TrafficInterpreter interpreter = new TrafficInterpreter(tracker);
        FlowGraphEngine graphEngine = new FlowGraphEngine();
        MassAssignmentInvariant invariant = new MassAssignmentInvariant();

        HttpExchange exchange = HttpExchange.builder()
                .exchangeId("ex-mass-err")
                .method("POST")
                .url("https://api.target.com/api/register")
                .path("/api/register")
                .statusCode(200)
                .requestBody("{\"username\": \"attacker\", \"role\": \"admin\"}")
                .responseBody("{\"error\": \"Unauthorized field 'role' not allowed for registration\"}")
                .timestampMillis(1000)
                .build();

        AuthEvent event = interpreter.interpret(exchange, FlowState.ANONYMOUS);
        graphEngine.ingest(event);

        List<Finding> findings = invariant.evaluate(graphEngine.forActor(event.actorId()), tracker);
        assertTrue(findings.isEmpty(), "Application error responses must not trigger Mass Assignment finding");
    }

    @Test
    @DisplayName("GraphQL Introspection invariant triggers on schema query response")
    void graphQLIntrospectionTriggersOnSchemaResponse() {
        TokenLifecycleTracker tracker = new TokenLifecycleTracker();
        TrafficInterpreter interpreter = new TrafficInterpreter(tracker);
        FlowGraphEngine graphEngine = new FlowGraphEngine();
        GraphQLIntrospectionInvariant invariant = new GraphQLIntrospectionInvariant();

        HttpExchange exchange = HttpExchange.builder()
                .exchangeId("ex-gql-1")
                .method("POST")
                .url("https://target.com/graphql")
                .path("/graphql")
                .statusCode(200)
                .requestBody("{\"query\": \"{ __schema { types { name } } }\"}")
                .responseBody("{\"data\": {\"__schema\": {\"queryType\": {\"name\": \"Query\"}, \"types\": [{\"name\": \"User\"}, {\"name\": \"AdminMutation\"}]}}}")
                .timestampMillis(1000)
                .build();

        AuthEvent event = interpreter.interpret(exchange, FlowState.ANONYMOUS);
        graphEngine.ingest(event);

        List<Finding> findings = invariant.evaluate(graphEngine.forActor(event.actorId()), tracker);
        assertEquals(1, findings.size());
        Finding f = findings.get(0);
        assertEquals("ROLETRACE-GRAPHQL-INTROSPECTION", f.invariantId());
        assertEquals(Severity.HIGH, f.severity());
        assertEquals(Confidence.CONFIRMED, f.confidence());
    }

    @Test
    @DisplayName("HTTP Verb Tampering triggers when X-HTTP-Method-Override is accepted")
    void verbTamperingTriggersOnOverrideHeader() {
        TokenLifecycleTracker tracker = new TokenLifecycleTracker();
        TrafficInterpreter interpreter = new TrafficInterpreter(tracker);
        FlowGraphEngine graphEngine = new FlowGraphEngine();
        HttpVerbTamperingInvariant invariant = new HttpVerbTamperingInvariant();

        HttpExchange exchange = HttpExchange.builder()
                .exchangeId("ex-verb-1")
                .method("POST")
                .url("https://target.com/api/admin/users/42")
                .path("/api/admin/users/42")
                .requestHeader("X-HTTP-Method-Override", "DELETE")
                .statusCode(200)
                .responseBody("{\"success\": true, \"deleted\": 42}")
                .timestampMillis(1000)
                .build();

        AuthEvent event = interpreter.interpret(exchange, FlowState.AUTHENTICATED);
        graphEngine.ingest(event);

        List<Finding> findings = invariant.evaluate(graphEngine.forActor(event.actorId()), tracker);
        assertEquals(1, findings.size());
        Finding f = findings.get(0);
        assertEquals("ROLETRACE-VERB-TAMPERING", f.invariantId());
        assertEquals(Severity.HIGH, f.severity());
        assertTrue(f.description().contains("DELETE"));
    }

    @Test
    @DisplayName("Path Normalization invariant triggers on Spring semicolon path traversal")
    void pathNormalizationTriggersOnSpringSemicolonTraversal() {
        TokenLifecycleTracker tracker = new TokenLifecycleTracker();
        TrafficInterpreter interpreter = new TrafficInterpreter(tracker);
        FlowGraphEngine graphEngine = new FlowGraphEngine();
        PathNormalizationAuthBypassInvariant invariant = new PathNormalizationAuthBypassInvariant();

        HttpExchange exchange = HttpExchange.builder()
                .exchangeId("ex-norm-1")
                .method("GET")
                .url("https://target.com/api/v1/users/..;/admin/settings")
                .path("/api/v1/users/..;/admin/settings")
                .statusCode(200)
                .responseBody("{\"adminPanel\": true, \"systemMode\": \"production\"}")
                .timestampMillis(1000)
                .build();

        AuthEvent event = interpreter.interpret(exchange, FlowState.AUTHENTICATED);
        graphEngine.ingest(event);

        List<Finding> findings = invariant.evaluate(graphEngine.forActor(event.actorId()), tracker);
        assertEquals(1, findings.size());
        Finding f = findings.get(0);
        assertEquals("ROLETRACE-PATH-NORMALIZATION-BYPASS", f.invariantId());
        assertEquals(Severity.CRITICAL, f.severity());
        assertEquals(Confidence.CONFIRMED, f.confidence());
        assertTrue(f.description().contains("Path Normalization Artifacts"));
    }

    @Test
    @DisplayName("Path Normalization invariant triggers on X-Original-URL header bypass")
    void pathNormalizationTriggersOnOriginalUrlHeader() {
        TokenLifecycleTracker tracker = new TokenLifecycleTracker();
        TrafficInterpreter interpreter = new TrafficInterpreter(tracker);
        FlowGraphEngine graphEngine = new FlowGraphEngine();
        PathNormalizationAuthBypassInvariant invariant = new PathNormalizationAuthBypassInvariant();

        HttpExchange exchange = HttpExchange.builder()
                .exchangeId("ex-norm-hdr")
                .method("GET")
                .url("https://target.com/public/homepage")
                .path("/public/homepage")
                .requestHeader("X-Original-URL", "/admin/users")
                .statusCode(200)
                .responseBody("{\"users\": [{\"id\": 1, \"name\": \"root\"}]}")
                .timestampMillis(1000)
                .build();

        AuthEvent event = interpreter.interpret(exchange, FlowState.AUTHENTICATED);
        graphEngine.ingest(event);

        List<Finding> findings = invariant.evaluate(graphEngine.forActor(event.actorId()), tracker);
        assertEquals(1, findings.size());
        Finding f = findings.get(0);
        assertEquals("ROLETRACE-PATH-NORMALIZATION-BYPASS", f.invariantId());
        assertTrue(f.description().contains("X-Original-URL"));
    }

    @Test
    @DisplayName("Multi-Tenant Isolation Bypass triggers when cross-tenant header is accepted with data")
    void multiTenantIsolationBypassTriggersOnCrossTenantHeader() {
        TokenLifecycleTracker tracker = new TokenLifecycleTracker();
        TrafficInterpreter interpreter = new TrafficInterpreter(tracker);
        FlowGraphEngine graphEngine = new FlowGraphEngine();
        MultiTenantIsolationBypassInvariant invariant = new MultiTenantIsolationBypassInvariant();

        // Initial baseline request establishing home tenant
        HttpExchange ex1 = HttpExchange.builder()
                .exchangeId("ex-tenant-base")
                .method("GET")
                .url("https://target.com/api/dashboard")
                .path("/api/dashboard")
                .requestHeader("X-Tenant-Id", "tenant-alpha")
                .statusCode(200)
                .responseBody("{\"tenant\": \"tenant-alpha\", \"sales\": 1500}")
                .timestampMillis(1000)
                .build();

        // Subsequent cross-tenant request with swapped tenant header
        HttpExchange ex2 = HttpExchange.builder()
                .exchangeId("ex-tenant-swap")
                .method("GET")
                .url("https://target.com/api/organization/financials")
                .path("/api/organization/financials")
                .requestHeader("X-Tenant-Id", "tenant-bravo-victim")
                .statusCode(200)
                .responseBody("{\"tenant\": \"tenant-bravo-victim\", \"confidentialLedger\": [100000, 250000]}")
                .timestampMillis(2000)
                .build();

        AuthEvent ev1 = interpreter.interpret(ex1, FlowState.AUTHENTICATED);
        AuthEvent ev2 = interpreter.interpret(ex2, FlowState.AUTHENTICATED);
        graphEngine.ingest(ev1);
        graphEngine.ingest(ev2);

        List<Finding> findings = invariant.evaluate(graphEngine.forActor(ev1.actorId()), tracker);
        assertEquals(1, findings.size());
        Finding f = findings.get(0);
        assertEquals("ROLETRACE-MULTI-TENANT-ISOLATION-BYPASS", f.invariantId());
        assertEquals(Severity.CRITICAL, f.severity());
        assertEquals(Confidence.CONFIRMED, f.confidence());
        assertTrue(f.description().contains("tenant-bravo-victim"));
    }

    @Test
    @DisplayName("AttackPathCorrelator identifies Chains 13, 14, 15, and 16")
    void attackPathCorrelatorIdentifiesNewChains() {
        AttackPathCorrelator correlator = new AttackPathCorrelator();

        Finding fMass = new Finding(
                "ROLETRACE-MASS-ASSIGNMENT", "Mass Assignment Privilege Escalation",
                "Role injected", Severity.CRITICAL, Confidence.CONFIRMED,
                "actor-1", FlowState.AUTHENTICATED, List.of(), "CWE-915", "OWASP API6:2023", "remedy"
        );

        Finding fBfla = new Finding(
                "ROLETRACE-BFLA", "Broken Function Level Authorization",
                "Admin access", Severity.HIGH, Confidence.CONFIRMED,
                "actor-1", FlowState.AUTHENTICATED, List.of(), "CWE-285", "OWASP API5:2023", "remedy"
        );

        Finding fGql = new Finding(
                "ROLETRACE-GRAPHQL-INTROSPECTION", "GraphQL Introspection",
                "Schema exposed", Severity.HIGH, Confidence.CONFIRMED,
                "actor-1", FlowState.AUTHENTICATED, List.of(), "CWE-200", "OWASP API5:2023", "remedy"
        );

        Finding fIdor = new Finding(
                "ROLETRACE-IDOR-CANDIDATE", "IDOR / BOLA",
                "Object leak", Severity.HIGH, Confidence.LIKELY,
                "actor-1", FlowState.AUTHENTICATED, List.of(), "CWE-639", "OWASP API1:2023", "remedy"
        );

        Finding fNorm = new Finding(
                "ROLETRACE-PATH-NORMALIZATION-BYPASS", "Path Normalization Bypass",
                "Perimeter bypass", Severity.CRITICAL, Confidence.CONFIRMED,
                "actor-1", FlowState.AUTHENTICATED, List.of(), "CWE-863", "OWASP A01:2021", "remedy"
        );

        Finding fTenant = new Finding(
                "ROLETRACE-MULTI-TENANT-ISOLATION-BYPASS", "Multi-Tenant Isolation Bypass",
                "Tenant boundary failure", Severity.CRITICAL, Confidence.CONFIRMED,
                "actor-1", FlowState.AUTHENTICATED, List.of(), "CWE-639", "OWASP API1:2023", "remedy"
        );

        Finding fCrossIdor = new Finding(
                "ROLETRACE-CROSS-ACTOR-IDOR", "Cross-Actor IDOR Confirmed",
                "Data leak", Severity.CRITICAL, Confidence.CONFIRMED,
                "actor-1", FlowState.AUTHENTICATED, List.of(), "CWE-639", "OWASP API1:2023", "remedy"
        );

        List<AttackChain> chains = correlator.correlate(List.of(fMass, fBfla, fGql, fIdor, fNorm, fTenant, fCrossIdor));
        assertFalse(chains.isEmpty());

        boolean hasChain13 = chains.stream().anyMatch(c -> c.narrative().contains("Mass Assignment") && c.narrative().contains("Administrative Takeover"));
        boolean hasChain14 = chains.stream().anyMatch(c -> c.narrative().contains("GraphQL") && c.narrative().contains("Mass Entity Exfiltration"));
        boolean hasChain15 = chains.stream().anyMatch(c -> c.narrative().contains("Path Normalization") && c.narrative().contains("Gateway Perimeter Bypass"));
        boolean hasChain16 = chains.stream().anyMatch(c -> c.narrative().contains("Multi-Tenant Header Tampering") && c.narrative().contains("Enterprise Multi-Tenant Breach"));

        assertTrue(hasChain13, "Should detect Chain 13: Mass Assignment + BFLA");
        assertTrue(hasChain14, "Should detect Chain 14: GraphQL Introspection + IDOR");
        assertTrue(hasChain15, "Should detect Chain 15: Path Normalization + BFLA");
        assertTrue(hasChain16, "Should detect Chain 16: Multi-Tenant Swap + Cross-Actor IDOR");
    }
}
