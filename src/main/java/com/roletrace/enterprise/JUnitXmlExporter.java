package com.roletrace.enterprise;

import com.roletrace.core.model.Finding;
import com.roletrace.core.model.Severity;

import java.util.List;

/**
 * Module 4: CI/CD JUnit XML security gate exporter for GitHub Actions, GitLab CI, and Jenkins.
 */
public final class JUnitXmlExporter {

    private JUnitXmlExporter() {}

    public static String export(List<Finding> findings, Severity failThreshold) {
        List<Finding> unique = FindingDeduplicator.deduplicate(findings);
        int failures = 0;
        for (Finding f : unique) {
            if (f.severity().ordinal() >= failThreshold.ordinal()) failures++;
        }
        StringBuilder sb = new StringBuilder();
        sb.append("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
        sb.append("<testsuite name=\"RoleTrace\" tests=\"").append(unique.size())
          .append("\" failures=\"").append(failures).append("\" errors=\"0\">\n");
        for (Finding f : unique) {
            String name = f.invariantId() + " " + f.primaryMethod() + " " + RouteNormalizer.normalize(f.primaryPath());
            sb.append("  <testcase classname=\"com.roletrace.invariants\" name=\"").append(JsonUtil.xmlEscape(name)).append("\">\n");
            if (f.severity().ordinal() >= failThreshold.ordinal()) {
                sb.append("    <failure type=\"").append(JsonUtil.xmlEscape(f.severity().name()))
                  .append("\" message=\"").append(JsonUtil.xmlEscape(f.title())).append("\">")
                  .append(JsonUtil.xmlEscape(EvidenceRedactor.redact(f.description())))
                  .append("</failure>\n");
            }
            sb.append("  </testcase>\n");
        }
        sb.append("</testsuite>\n");
        return sb.toString();
    }
}
