package com.roletrace.enterprise;

import com.roletrace.core.model.Finding;
import com.roletrace.core.model.Severity;

import java.util.*;

/**
 * Module 2: Native Java SARIF 2.1.0 exporter for direct upload to GitHub Code Scanning,
 * Azure DevOps, and DefectDojo without external Python scripts.
 */
public final class SarifExporter {

    private SarifExporter() {}

    public static String export(List<Finding> findings, String toolVersion, boolean redact) {
        List<Finding> unique = FindingDeduplicator.deduplicate(findings);
        Map<String, Finding> rules = new LinkedHashMap<>();
        for (Finding f : unique) rules.putIfAbsent(f.invariantId(), f);

        StringBuilder sb = new StringBuilder();
        sb.append("{\n");
        sb.append("  \"$schema\": \"https://json.schemastore.org/sarif-2.1.0.json\",\n");
        sb.append("  \"version\": \"2.1.0\",\n");
        sb.append("  \"runs\": [{\n");
        sb.append("    \"tool\": {\n");
        sb.append("      \"driver\": {\n");
        sb.append("        \"name\": \"RoleTrace\",\n");
        sb.append("        \"version\": ").append(JsonUtil.quote(toolVersion)).append(",\n");
        sb.append("        \"informationUri\": \"https://github.com/pratik-khairnar-sec/RoleTrace\",\n");
        sb.append("        \"rules\": [\n");

        int ri = 0;
        for (Map.Entry<String, Finding> e : rules.entrySet()) {
            Finding f = e.getValue();
            if (ri++ > 0) sb.append(",\n");
            sb.append("          {\n");
            sb.append("            \"id\": ").append(JsonUtil.quote(e.getKey())).append(",\n");
            sb.append("            \"shortDescription\": {\"text\": ").append(JsonUtil.quote(f.title())).append("},\n");
            sb.append("            \"defaultConfiguration\": {\"level\": ").append(JsonUtil.quote(toLevel(f.severity()))).append("},\n");
            sb.append("            \"properties\": {\"cwe\": ").append(JsonUtil.quote(f.cwe())).append(", \"owasp\": ").append(JsonUtil.quote(f.owasp())).append("}\n");
            sb.append("          }");
        }
        sb.append("\n        ]\n      }\n    },\n");
        sb.append("    \"results\": [\n");

        for (int i = 0; i < unique.size(); i++) {
            Finding f = unique.get(i);
            String desc = redact ? EvidenceRedactor.redact(f.description()) : f.description();
            String uri = f.targetHost() + RouteNormalizer.normalize(f.primaryPath());
            if (i > 0) sb.append(",\n");
            sb.append("      {\n");
            sb.append("        \"ruleId\": ").append(JsonUtil.quote(f.invariantId())).append(",\n");
            sb.append("        \"level\": ").append(JsonUtil.quote(toLevel(f.severity()))).append(",\n");
            sb.append("        \"message\": {\"text\": ").append(JsonUtil.quote(desc)).append("},\n");
            sb.append("        \"partialFingerprints\": {\"roletraceSha256\": ").append(JsonUtil.quote(FindingDeduplicator.fingerprint(f))).append("},\n");
            sb.append("        \"locations\": [{\"physicalLocation\": {\"artifactLocation\": {\"uri\": ").append(JsonUtil.quote(uri)).append("}}}]\n");
            sb.append("      }");
        }
        sb.append("\n    ]\n  }]\n}\n");
        return sb.toString();
    }

    private static String toLevel(Severity s) {
        return switch (s) {
            case CRITICAL, HIGH -> "error";
            case MEDIUM -> "warning";
            default -> "note";
        };
    }
}
