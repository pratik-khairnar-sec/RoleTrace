package com.roletrace.enterprise;

import com.roletrace.core.model.Finding;

import java.util.*;

/**
 * Module 1: Maps findings, CWEs, and OWASP categories to enterprise compliance controls
 * (SOC 2 Type II, ISO/IEC 27001:2022, PCI DSS 4.0, HIPAA, NIST SP 800-53, GDPR).
 */
public final class ComplianceMapper {

    public record ControlMapping(
        String soc2,
        String iso27001,
        String pciDss4,
        String hipaa,
        String nist80053,
        String gdpr
    ) {}

    private ComplianceMapper() {}

    public static ControlMapping map(Finding finding) {
        return mapByCwe(finding != null ? finding.cwe() : "", finding != null ? finding.owasp() : "");
    }

    public static ControlMapping mapByCwe(String cwe, String owasp) {
        String c = cwe == null ? "" : cwe.toUpperCase(Locale.ROOT);
        String o = owasp == null ? "" : owasp.toUpperCase(Locale.ROOT);

        if (c.contains("639") || c.contains("285") || c.contains("863") || c.contains("915") || c.contains("650") || o.contains("API1") || o.contains("API5") || o.contains("A01")) {
            return new ControlMapping("CC6.1, CC6.3", "A.5.15, A.8.3", "Req 7.2, 6.2.4", "164.312(a)(1)", "AC-3, AC-6", "Art. 32(1)(b)");
        }
        if (c.contains("294") || c.contains("307") || c.contains("384") || c.contains("602") || c.contains("613") || c.contains("620") || c.contains("640") || c.contains("306") || o.contains("A07") || o.contains("API2")) {
            return new ControlMapping("CC6.1, CC6.2", "A.5.17, A.8.5", "Req 8.3, 8.4", "164.312(d)", "IA-2, IA-5, AC-12", "Art. 32(1)(b)");
        }
        if (c.contains("330") || c.contains("347") || c.contains("565") || o.contains("A02")) {
            return new ControlMapping("CC6.7", "A.8.24", "Req 3.5, 4.2", "164.312(a)(2)(iv)", "SC-12, SC-13", "Art. 32(1)(a)");
        }
        if (c.contains("352") || c.contains("614") || c.contains("942") || c.contains("350") || o.contains("A05")) {
            return new ControlMapping("CC6.6, CC7.1", "A.8.9, A.8.20", "Req 6.4.1, 6.2.4", "164.312(e)(1)", "SC-8, CM-6", "Art. 32(1)(b)");
        }
        if (c.contains("200") || c.contains("203") || c.contains("598")) {
            return new ControlMapping("CC6.7, CC7.2", "A.8.11, A.8.12", "Req 6.2.4, 3.4", "164.312(b)", "SI-11, AC-4", "Art. 5(1)(f)");
        }
        return new ControlMapping("CC6.1, CC7.2", "A.8.28", "Req 6.2.4", "164.308(a)(1)", "SI-2, SA-11", "Art. 32");
    }

    public static Map<String, Integer> summarizeFrameworkHits(List<Finding> findings) {
        Map<String, Integer> counts = new LinkedHashMap<>();
        counts.put("SOC 2", 0);
        counts.put("ISO 27001", 0);
        counts.put("PCI DSS 4.0", 0);
        counts.put("HIPAA", 0);
        counts.put("NIST 800-53", 0);
        counts.put("GDPR", 0);
        for (Finding f : findings) {
            ControlMapping m = map(f);
            if (!m.soc2().isEmpty()) counts.merge("SOC 2", 1, Integer::sum);
            if (!m.iso27001().isEmpty()) counts.merge("ISO 27001", 1, Integer::sum);
            if (!m.pciDss4().isEmpty()) counts.merge("PCI DSS 4.0", 1, Integer::sum);
            if (!m.hipaa().isEmpty()) counts.merge("HIPAA", 1, Integer::sum);
            if (!m.nist80053().isEmpty()) counts.merge("NIST 800-53", 1, Integer::sum);
            if (!m.gdpr().isEmpty()) counts.merge("GDPR", 1, Integer::sum);
        }
        return counts;
    }
}
