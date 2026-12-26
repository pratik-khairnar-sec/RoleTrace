package com.roletrace.enterprise;

import com.roletrace.core.model.*;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.time.LocalDate;
import java.util.*;

import static org.junit.jupiter.api.Assertions.*;

class EnterpriseModulesTest {

    private static Finding sampleFinding(String id, Severity sev, String path, String cwe, String owasp, String desc) {
        HttpExchange ex = HttpExchange.builder()
            .method("GET")
            .url("https://api.example.com" + path)
            .host("api.example.com")
            .path(path)
            .requestHeader("Host", "api.example.com")
            .statusCode(200)
            .responseBody("{}")
            .toolSource("PROXY")
            .build();
        Evidence ev = new Evidence("test", ex, "detail");
        return new Finding(id, "Sample " + id, desc, sev, Confidence.CONFIRMED, "alice",
            FlowState.AUTHENTICATED, List.of(ev), cwe, owasp, "Fix server-side authorization.");
    }

    @Test
    void testComplianceMapperAndExecutiveSummary() {
        Finding f = sampleFinding("ROLETRACE-CROSS-ACTOR-IDOR", Severity.CRITICAL, "/api/accounts/201", "CWE-639", "API1:2023", "Cross-actor access");
        ComplianceMapper.ControlMapping cm = ComplianceMapper.map(f);
        assertTrue(cm.soc2().contains("CC6.1"));
        assertTrue(cm.pciDss4().contains("7.2"));
        EndpointCoverageTracker cov = new EndpointCoverageTracker();
        cov.record("GET", "/api/accounts/201", "alice");
        cov.record("GET", "/api/accounts/201", "bob");
        String md = ExecutiveSummaryBuilder.buildMarkdown(List.of(f), RiskScoringEngine.AssetCriticality.TIER_1_CROWN_JEWEL, new SlaTracker(), cov);
        assertTrue(md.contains("Posture Grade"));
        assertTrue(md.contains("SOC 2"));
        assertEquals(100.0, cov.multiActorCoveragePercent());
    }

    @Test
    void testRedactorAndCsvNeutralization() {
        String raw = "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NSJ9.signature123\n"
            + "Cookie: sid=secret123\n"
            + "{\"password\":\"hunter2\",\"email\":\"alice@corp.test\"} +91 98765 43210";
        String red = EvidenceRedactor.redact(raw);
        assertFalse(red.contains("hunter2"));
        assertFalse(red.contains("secret123"));
        assertFalse(red.contains("signature123"));
        assertFalse(red.contains("98765"));
        assertEquals("'=cmd|' /C calc'!A0", EvidenceRedactor.neutralizeCsvCell("=cmd|' /C calc'!A0"));
    }

    @Test
    void testRouteNormalizerAndDeduplication() {
        assertEquals("/api/users/{uuid}/orders/{id}", RouteNormalizer.normalize("/api/users/123e4567-e89b-12d3-a456-426614174000/orders/9921?expand=1"));
        Finding f1 = sampleFinding("ROLETRACE-CROSS-ACTOR-IDOR", Severity.HIGH, "/api/accounts/101", "CWE-639", "API1:2023", "a");
        Finding f2 = sampleFinding("ROLETRACE-CROSS-ACTOR-IDOR", Severity.CRITICAL, "/api/accounts/202", "CWE-639", "API1:2023", "b");
        List<Finding> dedup = FindingDeduplicator.deduplicate(List.of(f1, f2));
        assertEquals(1, dedup.size());
        assertEquals(Severity.CRITICAL, dedup.get(0).severity());
    }

    @Test
    void testExportersAndIntegrations() {
        Finding f = sampleFinding("ROLETRACE-JWT-STRUCTURAL-WEAKNESS", Severity.HIGH, "/api/profile", "CWE-347", "A02:2021", "Authorization: Bearer eyJhbGciOiJub25lIn0.eyJyb2xlIjoiYWRtaW4ifQ.abcd");
        String sarif = SarifExporter.export(List.of(f), "3.4.0", true);
        assertTrue(sarif.contains("\"version\": \"2.1.0\""));
        assertTrue(sarif.contains("[REDACTED]"));

        String csv = CsvExporter.export(List.of(f), true);
        assertTrue(csv.startsWith("Fingerprint,Severity,CVSS"));

        String junit = JUnitXmlExporter.export(List.of(f), Severity.HIGH);
        assertTrue(junit.contains("failures=\"1\""));
        Finding lowFinding = sampleFinding("ROLETRACE-LOW", Severity.LOW, "/api/health", "CWE-200", "A05:2021", "low");
        assertTrue(JUnitXmlExporter.export(List.of(lowFinding), Severity.HIGH).contains("failures=\"0\""));
        assertTrue(JUnitXmlExporter.export(List.of(sampleFinding("ROLETRACE-CRIT", Severity.CRITICAL, "/api/admin", "CWE-285", "API5:2023", "crit")), Severity.HIGH).contains("failures=\"1\""));

        String jira = JiraPayloadBuilder.buildIssueJson("APPSEC", f, new SlaTracker());
        assertTrue(jira.contains("\"key\": \"APPSEC\""));

        String dojo = DefectDojoPayloadBuilder.export(List.of(f));
        assertTrue(dojo.contains("\"unique_id_from_tool\""));

        assertTrue(SlackWebhookFormatter.toSlackBlockKit(f).contains("blocks"));
        assertTrue(SlackWebhookFormatter.toTeamsAdaptiveCard(f).contains("MessageCard"));
        assertTrue(RemediationPlaybook.snippet("CWE-347", RemediationPlaybook.Stack.SPRING_JAVA).contains("Jwts.parser"));
    }

    @Test
    void testAuditChainBaselineSuppressionsOpenApiAndGate() {
        AuditTrailLogger audit = new AuditTrailLogger();
        audit.record("SCAN", "Authorization: Bearer secret_token");
        audit.record("EXPORT", "sarif");
        assertTrue(audit.verifyChain());
        assertTrue(audit.toJsonl().contains("[REDACTED]"));

        Finding f = sampleFinding("ROLETRACE-BFLA", Severity.CRITICAL, "/api/admin/users", "CWE-285", "API5:2023", "admin");
        Set<String> base = BaselineDiffEngine.snapshotFingerprints(List.of());
        BaselineDiffEngine.DiffResult diff = BaselineDiffEngine.diff(base, List.of(f));
        assertTrue(diff.hasNewFindings());
        assertEquals(1, diff.added().size());

        SuppressionRuleEngine sup = new SuppressionRuleEngine();
        sup.addRule(new SuppressionRuleEngine.SuppressionRule(
            FindingDeduplicator.fingerprint(f), "sec-lead", "SEC-101", "accepted temporarily", LocalDate.now().minusDays(1)
        ));
        assertEquals(1, sup.filterActive(List.of(f), LocalDate.now()).size()); // expired rule must not suppress!

        SecurityReleaseGate.GateDecision fail = SecurityReleaseGate.evaluate(
            List.of(f), SecurityReleaseGate.Policy.strictEnterprise(), new SlaTracker(), sup, LocalDate.now()
        );
        assertEquals(SecurityReleaseGate.Verdict.FAIL, fail.verdict());

        SecurityReleaseGate.GateDecision pass = SecurityReleaseGate.evaluate(
            List.of(), SecurityReleaseGate.Policy.strictEnterprise(), new SlaTracker(), new SuppressionRuleEngine(), LocalDate.now()
        );
        assertEquals(SecurityReleaseGate.Verdict.PASS, pass.verdict());

        String spec = "{\"paths\": {\"/api/users/{id}\": {}, \"/api/health\": {}}}";
        OpenApiGapAnalyzer.GapReport gap = OpenApiGapAnalyzer.analyze(spec, Set.of("GET /api/users/42", "POST /api/shadow/debug"));
        assertTrue(gap.shadowApis().contains("/api/shadow/debug"));
        assertTrue(gap.untestedRoutes().contains("/api/health"));
        assertEquals(50.0, gap.testedPercent());
        assertTrue(new SlaTracker().hoursFor(Severity.CRITICAL) == 24L);
        assertFalse(new SlaTracker().evaluate(f, Instant.now()).breached());
    }
}
