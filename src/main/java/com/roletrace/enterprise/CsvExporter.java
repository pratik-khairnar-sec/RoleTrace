package com.roletrace.enterprise;

import com.roletrace.core.model.Finding;

import java.util.List;

/**
 * Module 3: RFC-4180 CSV exporter with CWE-1236 spreadsheet formula-injection neutralization.
 */
public final class CsvExporter {

    private CsvExporter() {}

    public static String export(List<Finding> findings, boolean redact) {
        StringBuilder sb = new StringBuilder();
        sb.append("Fingerprint,Severity,CVSS,Confidence,InvariantId,Title,Host,Method,Route,CWE,OWASP,SOC2,ISO27001,PCIDSS4,Remediation\n");
        for (Finding f : FindingDeduplicator.deduplicate(findings)) {
            ComplianceMapper.ControlMapping cm = ComplianceMapper.map(f);
            String title = redact ? EvidenceRedactor.redact(f.title()) : f.title();
            String rem = redact ? EvidenceRedactor.redact(f.remediation()) : f.remediation();
            sb.append(String.join(",",
                JsonUtil.csvEscape(FindingDeduplicator.fingerprint(f)),
                JsonUtil.csvEscape(f.severity().name()),
                JsonUtil.csvEscape(String.valueOf(f.cvssScore())),
                JsonUtil.csvEscape(f.confidence().name()),
                JsonUtil.csvEscape(f.invariantId()),
                JsonUtil.csvEscape(title),
                JsonUtil.csvEscape(f.targetHost()),
                JsonUtil.csvEscape(f.primaryMethod()),
                JsonUtil.csvEscape(RouteNormalizer.normalize(f.primaryPath())),
                JsonUtil.csvEscape(f.cwe()),
                JsonUtil.csvEscape(f.owasp()),
                JsonUtil.csvEscape(cm.soc2()),
                JsonUtil.csvEscape(cm.iso27001()),
                JsonUtil.csvEscape(cm.pciDss4()),
                JsonUtil.csvEscape(rem)
            )).append('\n');
        }
        return sb.toString();
    }
}
