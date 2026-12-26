package com.roletrace.enterprise;

import com.roletrace.core.model.Finding;

import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;

/**
 * Module 5: Builds Jira Cloud REST API v3 issue payloads (ADF description, labels, SLA due date).
 */
public final class JiraPayloadBuilder {

    private static final DateTimeFormatter DATE_FMT = DateTimeFormatter.ofPattern("yyyy-MM-dd").withZone(ZoneOffset.UTC);

    private JiraPayloadBuilder() {}

    public static String buildIssueJson(String projectKey, Finding f, SlaTracker sla) {
        SlaTracker.SlaStatus status = sla.evaluate(f, Instant.now());
        ComplianceMapper.ControlMapping cm = ComplianceMapper.map(f);
        String summary = "[" + f.severity() + "] " + f.title() + " (" + RouteNormalizer.normalize(f.primaryPath()) + ")";
        String body = EvidenceRedactor.redact(f.description())
            + "\n\nHost: " + f.targetHost()
            + "\nEndpoint: " + f.primaryMethod() + " " + RouteNormalizer.normalize(f.primaryPath())
            + "\nCWE: " + f.cwe() + " | OWASP: " + f.owasp() + " | CVSS: " + f.cvssScore()
            + "\nSOC 2: " + cm.soc2() + " | ISO 27001: " + cm.iso27001() + " | PCI DSS 4.0: " + cm.pciDss4()
            + "\n\nRemediation:\n" + f.remediation();

        String priority = switch (f.severity()) {
            case CRITICAL -> "Highest";
            case HIGH -> "High";
            case MEDIUM -> "Medium";
            default -> "Low";
        };
        return "{\n"
            + "  \"fields\": {\n"
            + "    \"project\": {\"key\": " + JsonUtil.quote(projectKey) + "},\n"
            + "    \"summary\": " + JsonUtil.quote(summary) + ",\n"
            + "    \"issuetype\": {\"name\": \"Bug\"},\n"
            + "    \"priority\": {\"name\": " + JsonUtil.quote(priority) + "},\n"
            + "    \"duedate\": " + JsonUtil.quote(DATE_FMT.format(status.dueAt())) + ",\n"
            + "    \"labels\": [\"roletrace\", \"security\", " + JsonUtil.quote(f.severity().name().toLowerCase()) + ", " + JsonUtil.quote(f.cwe()) + "],\n"
            + "    \"description\": {\n"
            + "      \"type\": \"doc\", \"version\": 1,\n"
            + "      \"content\": [{\"type\": \"paragraph\", \"content\": [{\"type\": \"text\", \"text\": " + JsonUtil.quote(body) + "}]}]\n"
            + "    }\n"
            + "  }\n"
            + "}\n";
    }
}
