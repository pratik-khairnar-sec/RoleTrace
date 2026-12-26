package com.roletrace.report;

import com.roletrace.analyzer.FileFinding;
import com.roletrace.core.model.Evidence;
import com.roletrace.core.model.Finding;
import com.roletrace.core.model.Severity;
import com.roletrace.correlator.AttackChain;

import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.Comparator;
import java.util.List;

/**
 * Renders findings and attack chains into professional Markdown, standalone HTML, and JSON reports
 * suitable for executive deliverables, client pentests, and bug bounty submissions.
 */
public final class ReportGenerator {

    private static final DateTimeFormatter TS_FMT = DateTimeFormatter
        .ofPattern("yyyy-MM-dd HH:mm:ss z").withZone(ZoneId.systemDefault());

    public String renderMarkdown(List<Finding> findings, List<AttackChain> chains) {
        return renderMarkdown(findings, List.of(), chains);
    }

    public String renderMarkdown(List<Finding> findings, List<FileFinding> fileFindings, List<AttackChain> chains) {
        StringBuilder sb = new StringBuilder();
        sb.append("# RoleTrace v3.0 — Comprehensive Security Assessment Report\n\n");
        sb.append("**Generated:** ").append(TS_FMT.format(Instant.now())).append("  \n");
        sb.append("**Total Invariant Findings:** ").append(findings.size())
          .append(" | **File & Secret Findings:** ").append(fileFindings.size())
          .append(" | **Correlated Attack Chains:** ").append(chains.size()).append("\n\n");

        if (!chains.isEmpty()) {
            sb.append("## ⛓ Correlated Attack Chains (Multi-Step ATO Paths)\n\n");
            int i = 1;
            for (AttackChain chain : chains) {
                sb.append("### Attack Chain #").append(i++).append(" — Target Actor: `").append(chain.actorId())
                  .append("` — Severity: **").append(chain.overallSeverity()).append("**\n\n");
                sb.append("**Attack Narrative:**\n").append(chain.narrative()).append("\n\n");
                sb.append("**Exploit Step Sequence:**\n");
                int step = 1;
                for (Finding f : chain.steps()) {
                    sb.append(step++).append(". [").append(f.severity()).append("] **")
                      .append(f.title()).append("** (").append(f.cwe()).append(")\n");
                }
                sb.append("\n---\n\n");
            }
        }

        if (!fileFindings.isEmpty()) {
            sb.append("## 🔬 Deep File & JS Logic Findings (Leaked Secrets, API Keys & Logic Bypasses)\n\n");
            int fNum = 1;
            for (FileFinding ff : fileFindings) {
                sb.append("### ").append(fNum++).append(". ").append(ff.title()).append("\n\n");
                sb.append("- **Domain / Host:** `").append(ff.targetHost()).append("`\n");
                sb.append("- **Severity:** `").append(ff.severity()).append("` (Confidence: **").append(ff.confidence()).append("**)\n");
                sb.append("- **Bug Category:** `").append(ff.bugClass()).append("`\n");
                sb.append("- **Source File:** `").append(ff.filePath()).append("` (Line ").append(ff.lineNumber()).append(")\n");
                if (ff.extractedSecret() != null && !ff.extractedSecret().isBlank()) {
                    sb.append("- **🔑 Leaked Credential / Secret:** `").append(ff.extractedSecret()).append("`\n");
                }
                sb.append("- **CWE:** ").append(ff.cwe()).append("\n");
                sb.append("- **OWASP:** ").append(ff.owasp()).append("\n\n");
                sb.append("#### Vulnerability Description\n\n").append(ff.description()).append("\n\n");
                if (ff.matchedSnippet() != null && !ff.matchedSnippet().isBlank()) {
                    sb.append("#### Code Context & Snippet\n```javascript\n").append(ff.matchedSnippet()).append("\n```\n\n");
                }
                if (ff.exploitPoc() != null && !ff.exploitPoc().isBlank()) {
                    sb.append("#### Verification & Reproduction PoC\n```bash\n").append(ff.exploitPoc()).append("\n```\n\n");
                }
                sb.append("---\n\n");
            }
        }

        sb.append("## 🔍 Confirmed Vulnerability Findings & Proof of Concept (PoC)\n\n");
        List<Finding> sorted = findings.stream()
                .sorted(Comparator.comparing((Finding f) -> f.severity().ordinal()).reversed())
                .toList();

        int fNum = 1;
        for (Finding f : sorted) {
            sb.append("### ").append(fNum++).append(". ").append(f.title()).append("\n\n");
            sb.append("- **Target Host:** `").append(f.targetHost()).append("`\n");
            sb.append("- **Severity:** `").append(f.severity()).append("` (CVSS v3.1: **").append(f.cvssScore()).append("**)\n");
            sb.append("- **CVSS Vector:** `").append(f.cvssVector()).append("`\n");
            sb.append("- **Confidence:** `").append(f.confidence()).append("`\n");
            sb.append("- **Actor:** `").append(f.actorId()).append("`\n");
            sb.append("- **Affected State:** `").append(f.affectedState()).append("`\n");
            sb.append("- **CWE:** ").append(f.cwe()).append("\n");
            sb.append("- **OWASP:** ").append(f.owasp()).append("\n");
            if (f.chainId() != null) sb.append("- **Attack Chain:** `").append(f.chainId()).append("`\n");
            sb.append("\n#### Vulnerability Description & Root Cause\n\n").append(f.description()).append("\n\n");

            sb.append("#### Step-by-Step Reproduction Proof of Concept (PoC)\n\n");
            for (String step : f.pocSteps().split("\n")) {
                sb.append(step).append("\n");
            }
            sb.append("\n");

            if (!f.evidence().isEmpty()) {
                sb.append("#### Observed HTTP Traffic Evidence\n\n");
                for (Evidence e : f.evidence()) {
                    sb.append("**[Evidence]** `").append(e.method()).append(" ").append(e.path())
                      .append("` → HTTP `").append(e.statusCode()).append("`  \n");
                    sb.append("_").append(e.description()).append("_\n\n");

                    if (!e.formattedRequest().isBlank()) {
                        sb.append("##### HTTP Request:\n```http\n").append(e.formattedRequest()).append("\n```\n\n");
                    }
                    if (!e.formattedResponse().isBlank()) {
                        sb.append("##### HTTP Response:\n```http\n").append(e.formattedResponse()).append("\n```\n\n");
                    }
                }
            }

            sb.append("#### Secure Code Remediation\n\n").append(f.remediation()).append("\n\n---\n\n");
        }
        return sb.toString();
    }

    public String renderHtmlReport(List<Finding> findings, List<AttackChain> chains) {
        return renderHtmlReport(findings, List.of(), chains);
    }

    /**
     * Generates a self-contained, responsive, dark-mode HTML security audit report including both
     * invariant findings and deep client-side file/secret findings.
     */
    public String renderHtmlReport(List<Finding> findings, List<FileFinding> fileFindings, List<AttackChain> chains) {
        StringBuilder sb = new StringBuilder();
        sb.append("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"UTF-8\">\n")
          .append("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">\n")
          .append("<title>RoleTrace v3.0 — Security Assessment Report</title>\n<style>\n")
          .append("body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #0A0D14; color: #E1E7EF; margin: 0; padding: 30px; line-height: 1.6; }\n")
          .append(".container { max-width: 1200px; margin: 0 auto; }\n")
          .append(".header { border-bottom: 2px solid #1E293B; padding-bottom: 20px; margin-bottom: 30px; display: flex; justify-content: space-between; align-items: center; }\n")
          .append(".brand { font-size: 28px; font-weight: 800; color: #00A8FF; }\n")
          .append(".badge-crit { background: #FF3B3B; color: white; padding: 4px 10px; border-radius: 4px; font-weight: bold; font-size: 12px; }\n")
          .append(".badge-high { background: #FF8C00; color: white; padding: 4px 10px; border-radius: 4px; font-weight: bold; font-size: 12px; }\n")
          .append(".badge-med  { background: #FFD700; color: black; padding: 4px 10px; border-radius: 4px; font-weight: bold; font-size: 12px; }\n")
          .append(".badge-low  { background: #00C853; color: white; padding: 4px 10px; border-radius: 4px; font-weight: bold; font-size: 12px; }\n")
          .append(".card { background: #131A29; border: 1px solid #1E293B; border-radius: 8px; padding: 24px; margin-bottom: 24px; }\n")
          .append(".stats { display: grid; grid-template-columns: repeat(5, 1fr); gap: 16px; margin-bottom: 30px; }\n")
          .append(".stat-box { background: #131A29; border: 1px solid #1E293B; border-radius: 6px; padding: 18px; text-align: center; }\n")
          .append(".stat-val { font-size: 32px; font-weight: bold; color: #00E5CC; }\n")
          .append(".secret-pill { background: rgba(255, 107, 107, 0.15); border: 1px solid #FF6B6B; color: #FF6B6B; padding: 6px 12px; border-radius: 4px; font-family: monospace; font-size: 14px; word-break: break-all; margin: 8px 0; display: inline-block; }\n")
          .append("pre { background: #080B11; border: 1px solid #1E293B; padding: 14px; border-radius: 6px; overflow-x: auto; font-family: 'JetBrains Mono', Consolas, monospace; font-size: 13px; color: #A5B4FC; }\n")
          .append("code { font-family: 'JetBrains Mono', monospace; background: #1E293B; padding: 2px 6px; border-radius: 4px; font-size: 13px; color: #38BDF8; }\n")
          .append("h1, h2, h3 { color: #F1F5F9; }\n")
          .append(".meta-row { display: flex; flex-wrap: wrap; gap: 12px; margin: 12px 0; font-size: 13px; }\n")
          .append(".meta-item { background: #1E293B; padding: 4px 12px; border-radius: 4px; }\n")
          .append("</style>\n</head>\n<body>\n<div class=\"container\">\n")
          .append("<div class=\"header\"><div><div class=\"brand\">RoleTrace v3.0</div><div>Full-Spectrum Authentication, IDOR & Secret Audit Report</div></div>\n")
          .append("<div>Generated: ").append(TS_FMT.format(Instant.now())).append("</div></div>\n");

        long invCrit = findings.stream().filter(f -> f.severity() == Severity.CRITICAL).count();
        long fileCrit = fileFindings.stream().filter(ff -> ff.severity() == Severity.CRITICAL).count();
        long totalCrit = invCrit + fileCrit;

        long invHigh = findings.stream().filter(f -> f.severity() == Severity.HIGH).count();
        long fileHigh = fileFindings.stream().filter(ff -> ff.severity() == Severity.HIGH).count();
        long totalHigh = invHigh + fileHigh;

        long invMed = findings.stream().filter(f -> f.severity() == Severity.MEDIUM).count();
        long fileMed = fileFindings.stream().filter(ff -> ff.severity() == Severity.MEDIUM).count();
        long totalMed = invMed + fileMed;

        long leakedSecrets = fileFindings.stream().filter(FileFinding::isLeakedCredentialOrOtp).count();

        sb.append("<div class=\"stats\">\n")
          .append("<div class=\"stat-box\"><div class=\"stat-val\" style=\"color:#FF3B3B\">").append(totalCrit).append("</div><div>Critical Findings</div></div>\n")
          .append("<div class=\"stat-box\"><div class=\"stat-val\" style=\"color:#FF8C00\">").append(totalHigh).append("</div><div>High Findings</div></div>\n")
          .append("<div class=\"stat-box\"><div class=\"stat-val\" style=\"color:#FFD700\">").append(totalMed).append("</div><div>Medium Findings</div></div>\n")
          .append("<div class=\"stat-box\"><div class=\"stat-val\" style=\"color:#FF6B6B\">").append(leakedSecrets).append("</div><div>Exposed Secrets / Keys</div></div>\n")
          .append("<div class=\"stat-box\"><div class=\"stat-val\" style=\"color:#00E5CC\">").append(chains.size()).append("</div><div>Attack Chains</div></div>\n")
          .append("</div>\n");

        if (!chains.isEmpty()) {
            sb.append("<h2>⛓ Correlated Attack Chains</h2>\n");
            for (AttackChain c : chains) {
                sb.append("<div class=\"card\" style=\"border-left: 4px solid #FF3B3B;\">\n")
                  .append("<h3>Attack Chain: Actor <code>").append(escapeHtml(c.actorId())).append("</code></h3>\n")
                  .append("<p><b>Combined Severity:</b> <span class=\"badge-crit\">").append(c.overallSeverity()).append("</span></p>\n")
                  .append("<p>").append(escapeHtml(c.narrative())).append("</p>\n")
                  .append("<ol>\n");
                for (Finding sf : c.steps()) {
                    sb.append("<li><b>[").append(sf.severity()).append("]</b> ").append(escapeHtml(sf.title())).append("</li>\n");
                }
                sb.append("</ol></div>\n");
            }
        }

        if (!fileFindings.isEmpty()) {
            sb.append("<h2>🔬 Deep File & JS Logic Findings (Leaked Secrets, API Keys & Logic Bypasses)</h2>\n");
            for (FileFinding ff : fileFindings) {
                String badgeClass = switch (ff.severity()) {
                    case CRITICAL -> "badge-crit";
                    case HIGH     -> "badge-high";
                    case MEDIUM   -> "badge-med";
                    default       -> "badge-low";
                };

                sb.append("<div class=\"card\" style=\"border-left: 4px solid ").append(ff.severity() == Severity.CRITICAL ? "#FF3B3B" : "#FF8C00").append(";\">\n")
                  .append("<div style=\"display:flex; justify-content:space-between; align-items:center;\">\n")
                  .append("<h3>").append(escapeHtml(ff.title())).append("</h3>\n")
                  .append("<span class=\"").append(badgeClass).append("\">").append(ff.severity()).append("</span></div>\n")
                  .append("<div class=\"meta-row\">\n")
                  .append("<span class=\"meta-item\"><b>Domain / Host:</b> <code>").append(escapeHtml(ff.targetHost())).append("</code></span>\n")
                  .append("<span class=\"meta-item\"><b>Bug Class:</b> ").append(escapeHtml(ff.bugClass())).append("</span>\n")
                  .append("<span class=\"meta-item\"><b>Confidence:</b> ").append(escapeHtml(ff.confidence())).append("</span>\n")
                  .append("<span class=\"meta-item\"><b>File:</b> <code>").append(escapeHtml(ff.filePath())).append("</code> (Line ").append(ff.lineNumber()).append(")</span>\n")
                  .append("<span class=\"meta-item\"><b>CWE:</b> ").append(escapeHtml(ff.cwe())).append("</span>\n")
                  .append("</div>\n");

                if (ff.extractedSecret() != null && !ff.extractedSecret().isBlank()) {
                    sb.append("<div><b>🔑 Leaked Secret / Credential:</b><br/>")
                      .append("<div class=\"secret-pill\">").append(escapeHtml(ff.extractedSecret())).append("</div></div>\n");
                }

                sb.append("<h4>Description</h4>\n<p>").append(escapeHtml(ff.description())).append("</p>\n");

                if (ff.matchedSnippet() != null && !ff.matchedSnippet().isBlank()) {
                    sb.append("<h4>Code Context & Snippet</h4>\n<pre>").append(escapeHtml(ff.matchedSnippet())).append("</pre>\n");
                }

                if (ff.exploitPoc() != null && !ff.exploitPoc().isBlank()) {
                    sb.append("<h4>Terminal PoC / Verification Command</h4>\n<pre>").append(escapeHtml(ff.exploitPoc())).append("</pre>\n");
                }

                sb.append("</div>\n");
            }
        }

        sb.append("<h2>🔍 Detailed Invariant Findings & Proof of Concept (PoC)</h2>\n");
        for (Finding f : findings) {
            String badgeClass = switch (f.severity()) {
                case CRITICAL -> "badge-crit";
                case HIGH     -> "badge-high";
                case MEDIUM   -> "badge-med";
                default       -> "badge-low";
            };

            sb.append("<div class=\"card\">\n")
              .append("<div style=\"display:flex; justify-content:space-between; align-items:center;\">\n")
              .append("<h3>").append(escapeHtml(f.title())).append("</h3>\n")
              .append("<span class=\"").append(badgeClass).append("\">").append(f.severity()).append("</span></div>\n")
              .append("<div class=\"meta-row\">\n")
              .append("<span class=\"meta-item\"><b>Domain / Host:</b> <code>").append(escapeHtml(f.targetHost())).append("</code></span>\n")
              .append("<span class=\"meta-item\"><b>Endpoint:</b> <code>").append(escapeHtml(f.primaryMethod())).append(" ").append(escapeHtml(f.primaryPath())).append("</code></span>\n")
              .append("<span class=\"meta-item\"><b>CVSS v3.1:</b> ").append(f.cvssScore()).append("</span>\n")
              .append("<span class=\"meta-item\"><b>CWE:</b> ").append(escapeHtml(f.cwe())).append("</span>\n")
              .append("<span class=\"meta-item\"><b>OWASP:</b> ").append(escapeHtml(f.owasp())).append("</span>\n")
              .append("<span class=\"meta-item\"><b>Actor:</b> <code>").append(escapeHtml(f.actorId())).append("</code></span>\n")
              .append("<span class=\"meta-item\"><b>Confidence:</b> ").append(f.confidence()).append("</span>\n")
              .append("</div>\n")
              .append("<h4>Description & Root Cause</h4>\n<p>").append(escapeHtml(f.description())).append("</p>\n")
              .append("<h4>Step-by-Step Proof of Concept (PoC)</h4>\n<pre>").append(escapeHtml(f.pocSteps())).append("</pre>\n");

            if (!f.evidence().isEmpty()) {
                sb.append("<h4>Observed HTTP Evidence</h4>\n");
                for (Evidence e : f.evidence()) {
                    sb.append("<p><b>").append(escapeHtml(e.method())).append(" ").append(escapeHtml(e.path()))
                      .append(" → HTTP ").append(e.statusCode()).append("</b> (<i>").append(escapeHtml(e.description())).append("</i>)</p>\n");
                    if (!e.formattedRequest().isBlank()) {
                        sb.append("<p><b>HTTP Request:</b></p><pre>").append(escapeHtml(e.formattedRequest())).append("</pre>\n");
                    }
                    if (!e.formattedResponse().isBlank()) {
                        sb.append("<p><b>HTTP Response:</b></p><pre>").append(escapeHtml(e.formattedResponse())).append("</pre>\n");
                    }
                }
            }

            sb.append("<h4>Remediation Guidance</h4>\n<p><i>").append(escapeHtml(f.remediation())).append("</i></p>\n")
              .append("</div>\n");
        }

        sb.append("<div style=\"text-align:center; color:#64748B; margin-top:40px;\">Generated by RoleTrace v2.1 • Security Engineering Tooling</div>\n")
          .append("</div>\n</body>\n</html>");
        return sb.toString();
    }

    /**
     * Generates a structured JSON security audit report for automated toolchains and CI/CD pipelines.
     */
    public String renderJsonReport(List<Finding> findings, List<FileFinding> fileFindings, List<AttackChain> chains) {
        StringBuilder sb = new StringBuilder();
        sb.append("{\n");
        sb.append("  \"engine\": \"RoleTrace v3.0\",\n");
        sb.append("  \"version\": \"3.0.0\",\n");
        sb.append("  \"generated\": \"").append(escapeJson(TS_FMT.format(Instant.now()))).append("\",\n");
        sb.append("  \"summary\": {\n");
        sb.append("    \"totalInvariantFindings\": ").append(findings.size()).append(",\n");
        sb.append("    \"totalFileFindings\": ").append(fileFindings.size()).append(",\n");
        sb.append("    \"attackChains\": ").append(chains.size()).append("\n");
        sb.append("  },\n");

        sb.append("  \"fileFindings\": [\n");
        for (int i = 0; i < fileFindings.size(); i++) {
            FileFinding ff = fileFindings.get(i);
            sb.append("    {\n");
            sb.append("      \"id\": \"").append(escapeJson(ff.id())).append("\",\n");
            sb.append("      \"domain\": \"").append(escapeJson(ff.targetHost())).append("\",\n");
            sb.append("      \"title\": \"").append(escapeJson(ff.title())).append("\",\n");
            sb.append("      \"severity\": \"").append(ff.severity()).append("\",\n");
            sb.append("      \"confidence\": \"").append(escapeJson(ff.confidence())).append("\",\n");
            sb.append("      \"bugClass\": \"").append(escapeJson(ff.bugClass())).append("\",\n");
            sb.append("      \"fileUrl\": \"").append(escapeJson(ff.fileUrl())).append("\",\n");
            sb.append("      \"filePath\": \"").append(escapeJson(ff.filePath())).append("\",\n");
            sb.append("      \"lineNumber\": ").append(ff.lineNumber()).append(",\n");
            sb.append("      \"extractedSecret\": \"").append(escapeJson(ff.extractedSecret())).append("\",\n");
            sb.append("      \"cwe\": \"").append(escapeJson(ff.cwe())).append("\",\n");
            sb.append("      \"owasp\": \"").append(escapeJson(ff.owasp())).append("\",\n");
            sb.append("      \"exploitPoc\": \"").append(escapeJson(ff.exploitPoc())).append("\"\n");
            sb.append("    }").append(i < fileFindings.size() - 1 ? "," : "").append("\n");
        }
        sb.append("  ],\n");

        sb.append("  \"invariantFindings\": [\n");
        for (int i = 0; i < findings.size(); i++) {
            Finding f = findings.get(i);
            sb.append("    {\n");
            sb.append("      \"invariantId\": \"").append(escapeJson(f.invariantId())).append("\",\n");
            sb.append("      \"domain\": \"").append(escapeJson(f.targetHost())).append("\",\n");
            sb.append("      \"title\": \"").append(escapeJson(f.title())).append("\",\n");
            sb.append("      \"severity\": \"").append(f.severity()).append("\",\n");
            sb.append("      \"cvssScore\": ").append(f.cvssScore()).append(",\n");
            sb.append("      \"confidence\": \"").append(f.confidence()).append("\",\n");
            sb.append("      \"actorId\": \"").append(escapeJson(f.actorId())).append("\",\n");
            sb.append("      \"cwe\": \"").append(escapeJson(f.cwe())).append("\",\n");
            sb.append("      \"owasp\": \"").append(escapeJson(f.owasp())).append("\",\n");
            sb.append("      \"pocSteps\": \"").append(escapeJson(f.pocSteps())).append("\",\n");
            sb.append("      \"remediation\": \"").append(escapeJson(f.remediation())).append("\"\n");
            sb.append("    }").append(i < findings.size() - 1 ? "," : "").append("\n");
        }
        sb.append("  ]\n");
        sb.append("}\n");
        return sb.toString();
    }

    /**
     * Generates a domain-specific responsive HTML security assessment and PoC report.
     */
    public String renderDomainHtmlReport(String domain, List<Finding> findings, List<AttackChain> chains) {
        String cleanDomain = (domain == null || domain.isBlank()) ? "Target Domain" : domain;
        StringBuilder sb = new StringBuilder();
        sb.append("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"UTF-8\">\n")
          .append("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">\n")
          .append("<title>RoleTrace PoC Report — ").append(escapeHtml(cleanDomain)).append("</title>\n<style>\n")
          .append("body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #0A0D14; color: #E1E7EF; margin: 0; padding: 30px; line-height: 1.6; }\n")
          .append(".container { max-width: 1200px; margin: 0 auto; }\n")
          .append(".header { border-bottom: 2px solid #1E293B; padding-bottom: 20px; margin-bottom: 30px; display: flex; justify-content: space-between; align-items: center; }\n")
          .append(".brand { font-size: 28px; font-weight: 800; color: #00A8FF; }\n")
          .append(".domain-tag { font-size: 18px; color: #00E5CC; font-weight: bold; margin-top: 4px; }\n")
          .append(".badge-crit { background: #FF3B3B; color: white; padding: 4px 10px; border-radius: 4px; font-weight: bold; font-size: 12px; }\n")
          .append(".badge-high { background: #FF8C00; color: white; padding: 4px 10px; border-radius: 4px; font-weight: bold; font-size: 12px; }\n")
          .append(".badge-med  { background: #FFD700; color: black; padding: 4px 10px; border-radius: 4px; font-weight: bold; font-size: 12px; }\n")
          .append(".badge-low  { background: #00C853; color: white; padding: 4px 10px; border-radius: 4px; font-weight: bold; font-size: 12px; }\n")
          .append(".card { background: #131A29; border: 1px solid #1E293B; border-radius: 8px; padding: 24px; margin-bottom: 24px; }\n")
          .append(".stats { display: grid; grid-template-columns: repeat(4, 1fr); gap: 16px; margin-bottom: 30px; }\n")
          .append(".stat-box { background: #131A29; border: 1px solid #1E293B; border-radius: 6px; padding: 18px; text-align: center; }\n")
          .append(".stat-val { font-size: 32px; font-weight: bold; color: #00E5CC; }\n")
          .append("pre { background: #080B11; border: 1px solid #1E293B; padding: 14px; border-radius: 6px; overflow-x: auto; font-family: 'JetBrains Mono', Consolas, monospace; font-size: 13px; color: #A5B4FC; }\n")
          .append("code { font-family: 'JetBrains Mono', monospace; background: #1E293B; padding: 2px 6px; border-radius: 4px; font-size: 13px; color: #38BDF8; }\n")
          .append("h1, h2, h3 { color: #F1F5F9; }\n")
          .append(".meta-row { display: flex; flex-wrap: wrap; gap: 12px; margin: 12px 0; font-size: 13px; }\n")
          .append(".meta-item { background: #1E293B; padding: 4px 12px; border-radius: 4px; }\n")
          .append("</style>\n</head>\n<body>\n<div class=\"container\">\n")
          .append("<div class=\"header\"><div><div class=\"brand\">🔐 RoleTrace v2.0</div><div class=\"domain-tag\">🌐 Target Domain: <code>").append(escapeHtml(cleanDomain)).append("</code></div><div>Dedicated Security Assessment & Proof of Concept Report</div></div>\n")
          .append("<div>Generated: ").append(TS_FMT.format(Instant.now())).append("</div></div>\n");

        long crit = findings.stream().filter(f -> f.severity() == Severity.CRITICAL).count();
        long high = findings.stream().filter(f -> f.severity() == Severity.HIGH).count();
        long med  = findings.stream().filter(f -> f.severity() == Severity.MEDIUM).count();

        sb.append("<div class=\"stats\">\n")
          .append("<div class=\"stat-box\"><div class=\"stat-val\" style=\"color:#FF3B3B\">").append(crit).append("</div><div>Critical Findings</div></div>\n")
          .append("<div class=\"stat-box\"><div class=\"stat-val\" style=\"color:#FF8C00\">").append(high).append("</div><div>High Findings</div></div>\n")
          .append("<div class=\"stat-box\"><div class=\"stat-val\" style=\"color:#FFD700\">").append(med).append("</div><div>Medium Findings</div></div>\n")
          .append("<div class=\"stat-box\"><div class=\"stat-val\" style=\"color:#00E5CC\">").append(chains.size()).append("</div><div>Attack Chains</div></div>\n")
          .append("</div>\n");

        if (!chains.isEmpty()) {
            sb.append("<h2>⛓ Correlated Attack Chains for ").append(escapeHtml(cleanDomain)).append("</h2>\n");
            for (AttackChain c : chains) {
                sb.append("<div class=\"card\" style=\"border-left: 4px solid #FF3B3B;\">\n")
                  .append("<h3>Attack Chain: Actor <code>").append(escapeHtml(c.actorId())).append("</code></h3>\n")
                  .append("<p><b>Combined Severity:</b> <span class=\"badge-crit\">").append(c.overallSeverity()).append("</span></p>\n")
                  .append("<p>").append(escapeHtml(c.narrative())).append("</p>\n")
                  .append("<ol>\n");
                for (Finding sf : c.steps()) {
                    sb.append("<li><b>[").append(sf.severity()).append("]</b> ").append(escapeHtml(sf.title())).append("</li>\n");
                }
                sb.append("</ol></div>\n");
            }
        }

        sb.append("<h2>🔍 Confirmed Vulnerabilities on ").append(escapeHtml(cleanDomain)).append("</h2>\n");
        List<Finding> sorted = findings.stream()
                .sorted(Comparator.comparing((Finding f) -> f.severity().ordinal()).reversed())
                .toList();

        int fNum = 1;
        for (Finding f : sorted) {
            String badgeClass = switch (f.severity()) {
                case CRITICAL -> "badge-crit";
                case HIGH     -> "badge-high";
                case MEDIUM   -> "badge-med";
                case LOW      -> "badge-low";
                case INFO     -> "badge-low";
            };

            sb.append("<div class=\"card\">\n")
              .append("<div style=\"display:flex; justify-content:space-between; align-items:center;\">\n")
              .append("<h3>#").append(fNum++).append(" ").append(escapeHtml(f.title())).append("</h3>\n")
              .append("<span class=\"").append(badgeClass).append("\">").append(f.severity()).append("</span>\n")
              .append("</div>\n")
              .append("<div class=\"meta-row\">\n")
              .append("<span class=\"meta-item\"><b>Domain:</b> <code>").append(escapeHtml(f.targetHost())).append("</code></span>\n")
              .append("<span class=\"meta-item\"><b>Endpoint:</b> <code>").append(escapeHtml(f.primaryMethod())).append(" ").append(escapeHtml(f.primaryPath())).append("</code></span>\n")
              .append("<span class=\"meta-item\"><b>CVSS v3.1:</b> ").append(f.cvssScore()).append("</span>\n")
              .append("<span class=\"meta-item\"><b>CWE:</b> ").append(escapeHtml(f.cwe())).append("</span>\n")
              .append("<span class=\"meta-item\"><b>OWASP:</b> ").append(escapeHtml(f.owasp())).append("</span>\n")
              .append("<span class=\"meta-item\"><b>Actor:</b> <code>").append(escapeHtml(f.actorId())).append("</code></span>\n")
              .append("<span class=\"meta-item\"><b>Confidence:</b> ").append(f.confidence()).append("</span>\n")
              .append("</div>\n")
              .append("<h4>Description & Root Cause</h4>\n<p>").append(escapeHtml(f.description())).append("</p>\n")
              .append("<h4>Step-by-Step Proof of Concept (PoC)</h4>\n<pre>").append(escapeHtml(f.pocSteps())).append("</pre>\n");

            if (!f.evidence().isEmpty()) {
                sb.append("<h4>Observed HTTP Traffic Evidence</h4>\n");
                for (Evidence e : f.evidence()) {
                    sb.append("<p><b>").append(escapeHtml(e.method())).append(" ").append(escapeHtml(e.path()))
                      .append(" → HTTP ").append(e.statusCode()).append("</b> (<i>").append(escapeHtml(e.description())).append("</i>)</p>\n");
                    if (!e.formattedRequest().isBlank()) {
                        sb.append("<p><b>HTTP Request:</b></p><pre>").append(escapeHtml(e.formattedRequest())).append("</pre>\n");
                    }
                    if (!e.formattedResponse().isBlank()) {
                        sb.append("<p><b>HTTP Response:</b></p><pre>").append(escapeHtml(e.formattedResponse())).append("</pre>\n");
                    }
                }
            }

            sb.append("<h4>Remediation Guidance</h4>\n<p><i>").append(escapeHtml(f.remediation())).append("</i></p>\n")
              .append("</div>\n");
        }

        sb.append("<div style=\"text-align:center; color:#64748B; margin-top:40px;\">Generated by RoleTrace v2.1 • Target: ").append(escapeHtml(cleanDomain)).append("</div>\n")
          .append("</div>\n</body>\n</html>");
        return sb.toString();
    }

    private static String escapeHtml(String s) {
        if (s == null) return "";
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;");
    }

    private static String escapeJson(String s) {
        if (s == null) return "";
        return s.replace("\\", "\\\\")
                .replace("\"", "\\\"")
                .replace("\b", "\\b")
                .replace("\f", "\\f")
                .replace("\n", "\\n")
                .replace("\r", "\\r")
                .replace("\t", "\\t");
    }
}
