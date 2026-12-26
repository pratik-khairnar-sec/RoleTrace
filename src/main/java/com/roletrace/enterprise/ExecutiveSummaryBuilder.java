package com.roletrace.enterprise;

import com.roletrace.core.model.Finding;
import com.roletrace.core.model.Severity;

import java.time.Instant;
import java.util.*;

/**
 * Module 16: Generates a concise CISO / leadership Executive Summary in clean Markdown.
 */
public final class ExecutiveSummaryBuilder {

    private ExecutiveSummaryBuilder() {}

    public static String buildMarkdown(
        List<Finding> findings,
        RiskScoringEngine.AssetCriticality tier,
        SlaTracker sla,
        EndpointCoverageTracker coverage
    ) {
        List<Finding> unique = FindingDeduplicator.deduplicate(findings);
        Map<Severity, Integer> sevCounts = new EnumMap<>(Severity.class);
        for (Severity s : Severity.values()) sevCounts.put(s, 0);
        for (Finding f : unique) sevCounts.merge(f.severity(), 1, Integer::sum);

        double risk = RiskScoringEngine.portfolioRiskScore(unique, tier);
        String grade = RiskScoringEngine.postureGrade(risk);
        long breaches = sla.countBreaches(unique, Instant.now());
        Map<String, Integer> comp = ComplianceMapper.summarizeFrameworkHits(unique);

        StringBuilder sb = new StringBuilder();
        sb.append("# RoleTrace Executive Security Summary\n\n");
        sb.append("| Metric | Value |\n|---|---|\n");
        sb.append("| **Overall Posture Grade** | **").append(grade).append("** (Risk Score: ").append(risk).append(" / 100) |\n");
        sb.append("| **Unique Findings** | ").append(unique.size())
          .append(" (Critical: ").append(sevCounts.get(Severity.CRITICAL))
          .append(", High: ").append(sevCounts.get(Severity.HIGH))
          .append(", Medium: ").append(sevCounts.get(Severity.MEDIUM))
          .append(", Low: ").append(sevCounts.get(Severity.LOW)).append(") |\n");
        sb.append("| **Asset Criticality** | ").append(tier.name()).append(" |\n");
        sb.append("| **Active SLA Breaches** | ").append(breaches).append(" |\n");
        sb.append("| **Observed Routes** | ").append(coverage != null ? coverage.uniqueRouteCount() : 0).append(" |\n\n");

        sb.append("## Compliance Impact\n\n| Framework | Impacted Findings |\n|---|---|\n");
        for (Map.Entry<String, Integer> e : comp.entrySet()) {
            sb.append("| ").append(e.getKey()).append(" | ").append(e.getValue()).append(" |\n");
        }
        sb.append("\n## Priority Remediation Queue\n\n");
        unique.stream()
            .sorted(Comparator.comparingInt((Finding f) -> f.severity().ordinal()).reversed())
            .limit(10)
            .forEach(f -> sb.append("- **[").append(f.severity()).append("]** ")
                .append(f.title()).append(" (`").append(f.primaryMethod()).append(" ")
                .append(RouteNormalizer.normalize(f.primaryPath())).append("`, ").append(f.cwe()).append(")\n"));
        return sb.toString();
    }
}
