package com.roletrace.analyzer;

import com.roletrace.core.model.Severity;

/**
 * Represents a vulnerability, exposed credential, or client-side logic flaw discovered
 * through deep static inspection of files observed in proxy traffic (JavaScript bundles,
 * HTML pages, JSON configurations, source maps, API responses).
 */
public record FileFinding(
        String id,
        String fileUrl,
        String filePath,
        String bugClass,
        Severity severity,
        String confidence,
        String title,
        String description,
        String matchedSnippet,
        String extractedSecret,
        int lineNumber,
        String exploitPoc,
        String cwe,
        String owasp,
        long timestampMillis,
        String rawSnippetContext,
        String rawRequest,
        String rawResponse
) {
    public FileFinding(
            String id, String fileUrl, String filePath, String bugClass,
            Severity severity, String confidence, String title, String description,
            String matchedSnippet, int lineNumber, String exploitPoc, String cwe,
            String owasp, long timestampMillis, String rawSnippetContext) {
        this(id, fileUrl, filePath, bugClass, severity, confidence, title, description,
             matchedSnippet, matchedSnippet, lineNumber, exploitPoc, cwe, owasp, timestampMillis,
             rawSnippetContext, "", "");
    }

    public boolean isCritical100Percent() {
        return severity == Severity.CRITICAL && confidence.contains("100%");
    }

    public boolean isLeakedCredentialOrOtp() {
        String bc = bugClass != null ? bugClass.toLowerCase() : "";
        String t = title != null ? title.toLowerCase() : "";
        return bc.contains("otp") || bc.contains("secret") || bc.contains("credential")
            || bc.contains("2fa") || t.contains("leaked") || t.contains("hardcoded");
    }

    public String targetHost() {
        if (fileUrl != null && !fileUrl.isBlank()) {
            try {
                java.net.URI uri = java.net.URI.create(fileUrl);
                if (uri.getHost() != null && !uri.getHost().isBlank()) {
                    int port = uri.getPort();
                    return (port > 0 && port != 80 && port != 443) ? uri.getHost() + ":" + port : uri.getHost();
                }
            } catch (Exception ignored) {}
        }
        return "target.local";
    }
}
