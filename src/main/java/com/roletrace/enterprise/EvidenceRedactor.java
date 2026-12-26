package com.roletrace.enterprise;

import java.util.regex.Pattern;

/**
 * Module 12: Deterministic PII and credential redaction before findings leave the tester host.
 */
public final class EvidenceRedactor {

    private static final Pattern BEARER_JWT = Pattern.compile(
        "(?i)(Authorization\\s*:\\s*(?:Bearer|Basic|Token)\\s+)([^\\r\\n]+)"
    );
    private static final Pattern COOKIE_HDR = Pattern.compile(
        "(?i)((?:Set-)?Cookie\\s*:\\s*)([^\\r\\n]+)"
    );
    private static final Pattern API_KEY_HDR = Pattern.compile(
        "(?i)(X-API-Key|Api-Key|X-Auth-Token)(\\s*:\\s*)([^\\r\\n]+)"
    );
    private static final Pattern SECRET_JSON = Pattern.compile(
        "(?i)(\"(?:password|passwd|secret|token|access_token|refresh_token|api_key|client_secret|otp|code)\"\\s*:\\s*\")([^\"]+)(\")"
    );
    private static final Pattern EMAIL = Pattern.compile(
        "\\b([A-Za-z0-9._%+-])[A-Za-z0-9._%+-]*@([A-Za-z0-9.-]+\\.[A-Za-z]{2,})\\b"
    );
    private static final Pattern PHONE = Pattern.compile(
        "(\\+?\\d{1,3}[\\s-]?)?(?:\\d[\\s-]?){9,12}"
    );
    private static final Pattern RAW_JWT = Pattern.compile(
        "\\beyJ[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{4,}\\b"
    );

    private EvidenceRedactor() {}

    public static String redact(String input) {
        if (input == null || input.isEmpty()) return "";
        String out = input;
        out = BEARER_JWT.matcher(out).replaceAll("$1[REDACTED]");
        out = COOKIE_HDR.matcher(out).replaceAll("$1[REDACTED]");
        out = API_KEY_HDR.matcher(out).replaceAll("$1$2[REDACTED]");
        out = SECRET_JSON.matcher(out).replaceAll("$1[REDACTED]$3");
        out = RAW_JWT.matcher(out).replaceAll("[REDACTED_JWT]");
        out = EMAIL.matcher(out).replaceAll("$1***@$2");
        out = PHONE.matcher(out).replaceAll(mr -> {
            String digits = mr.group(0).replaceAll("\\D", "");
            return digits.length() >= 10 && digits.length() <= 13 ? "[REDACTED_PHONE]" : mr.group(0);
        });
        return out;
    }

    /** Neutralizes spreadsheet formula injection (CWE-1236) for safe Excel/Sheets CSV exports. */
    public static String neutralizeCsvCell(String value) {
        if (value == null) return "";
        if (!value.isEmpty()) {
            char first = value.charAt(0);
            if (first == '=' || first == '+' || first == '-' || first == '@' || first == '\t' || first == '\r') {
                return "'" + value;
            }
        }
        return value;
    }
}
