package com.roletrace.enterprise;

import com.roletrace.core.model.Finding;
import com.roletrace.core.model.Severity;

import java.util.List;

/**
 * Module 6: Formats findings into OWASP DefectDojo Generic Findings JSON import format.
 */
public final class DefectDojoPayloadBuilder {

    private DefectDojoPayloadBuilder() {}

    public static String export(List<Finding> findings) {
        List<Finding> unique = FindingDeduplicator.deduplicate(findings);
        StringBuilder sb = new StringBuilder();
        sb.append("{\n  \"findings\": [\n");
        for (int i = 0; i < unique.size(); i++) {
            Finding f = unique.get(i);
            if (i > 0) sb.append(",\n");
            String sev = switch (f.severity()) {
                case CRITICAL -> "Critical";
                case HIGH -> "High";
                case MEDIUM -> "Medium";
                case LOW -> "Low";
                case INFO -> "Info";
            };
            String cweNum = f.cwe() != null ? f.cwe().replaceAll("\\D", "") : "0";
            if (cweNum.isEmpty()) cweNum = "0";
            sb.append("    {\n")
              .append("      \"title\": ").append(JsonUtil.quote(f.title())).append(",\n")
              .append("      \"severity\": ").append(JsonUtil.quote(sev)).append(",\n")
              .append("      \"cvssv3_score\": ").append(f.cvssScore()).append(",\n")
              .append("      \"cwe\": ").append(cweNum).append(",\n")
              .append("      \"description\": ").append(JsonUtil.quote(EvidenceRedactor.redact(f.description()))).append(",\n")
              .append("      \"mitigation\": ").append(JsonUtil.quote(f.remediation())).append(",\n")
              .append("      \"unique_id_from_tool\": ").append(JsonUtil.quote(FindingDeduplicator.fingerprint(f))).append(",\n")
              .append("      \"vuln_id_from_tool\": ").append(JsonUtil.quote(f.invariantId())).append(",\n")
              .append("      \"endpoints\": [").append(JsonUtil.quote("https://" + f.targetHost() + RouteNormalizer.normalize(f.primaryPath()))).append("],\n")
              .append("      \"active\": true,\n")
              .append("      \"verified\": ").append(f.severity() == Severity.CRITICAL || f.severity() == Severity.HIGH).append("\n")
              .append("    }");
        }
        sb.append("\n  ]\n}\n");
        return sb.toString();
    }
}
