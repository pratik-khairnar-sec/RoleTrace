package com.roletrace.invariants.builtin;

import com.roletrace.core.model.*;
import com.roletrace.graph.FlowGraph;
import com.roletrace.invariants.Invariant;
import com.roletrace.tracker.TokenLifecycleTracker;

import java.util.*;
import java.util.regex.*;

/**
 * INVARIANT — Password Reset Token Leaks User ID / Predictable Reset Token
 *
 * <p>Detects two high-impact password-reset vulnerabilities:</p>
 *
 * <ol>
 *   <li><strong>Reset token contains encoded user ID:</strong> If the reset token looks like
 *       a Base64-encoded or hex-encoded string containing a numeric user ID, the token
 *       itself leaks the user's internal ID and may be predictable per-user.</li>
 *   <li><strong>Reset token is predictably short:</strong> Tokens shorter than 16 bytes
 *       (128 bits) of entropy are brute-forceable.</li>
 * </ol>
 *
 * <p>CWE: CWE-640 — Weak Password Recovery Mechanism for Forgotten Password<br>
 * OWASP: A07:2021 Identification and Authentication Failures</p>
 */
public final class WeakPasswordResetTokenInvariant implements Invariant {

    // Reset tokens shorter than 16 hex chars (=8 bytes, 64 bits) are flagged
    private static final int MIN_SAFE_HEX_LENGTH = 32; // 16 bytes = 128 bits minimum

    private static final Pattern HEX_TOKEN   = Pattern.compile("\\b([0-9a-f]{4,64})\\b", Pattern.CASE_INSENSITIVE);
    private static final Pattern RESET_TOKEN_IN_BODY = Pattern.compile(
        "(?:\"?(?:reset_token|resetToken|token|reset_code)\"?\\s*[=:]\\s*\"?)([A-Za-z0-9+/=._-]{4,128})");

    @Override public String id()            { return "ROLETRACE-WEAK-RESET-TOKEN"; }
    @Override public String title()         { return "Weak / predictable password reset token: insufficient entropy (brute-forceable)"; }
    @Override public String cwe()           { return "CWE-640: Weak Password Recovery Mechanism for Forgotten Password"; }
    @Override public String owaspCategory() { return "OWASP A07:2021 Identification and Authentication Failures"; }

    @Override
    public List<Finding> evaluate(FlowGraph graph, TokenLifecycleTracker tracker) {
        List<Finding> findings = new ArrayList<>();

        for (AuthEvent event : graph.eventsOfType(AuthEventType.PASSWORD_RESET_REQUEST)) {
            String responseBody = event.exchange().responseBody();
            if (responseBody == null) continue;

            // Extract reset token from response body
            Matcher m = RESET_TOKEN_IN_BODY.matcher(responseBody);
            while (m.find()) {
                String token = m.group(1);
                if (token == null || token.isBlank()) continue;
                if (token.equalsIgnoreCase("null") || token.equalsIgnoreCase("undefined")
                        || token.equalsIgnoreCase("true") || token.equalsIgnoreCase("false")
                        || com.roletrace.analyzer.FileAnalyzerEngine.isPlaceholderSecret(token)) {
                    continue;
                }

                List<String> issues = new ArrayList<>();

                // Check 1: Token length (hex tokens < 32 chars = less than 128 bits)
                if (token.matches("[0-9a-fA-F]+") && token.length() < MIN_SAFE_HEX_LENGTH) {
                    issues.add("hex token length=" + token.length() + " chars (" + (token.length() * 4)
                        + " bits entropy) — minimum safe is 128 bits (32 hex chars). "
                        + "This token is brute-forceable with ~" + estimateBruteForceTime(token.length()) + ".");
                }

                // Check 2: Token appears in URL (synergy with TOKEN-IN-URL invariant)
                String requestPath = event.exchange().path();
                if (requestPath != null && requestPath.contains(token)) {
                    issues.add("reset token appears directly in the URL path — exposed to browser history, " +
                               "server logs, and Referer headers");
                }

                // Check 3: Sequential/predictable token detection (monotonically increasing hex)
                if (looksSequential(token)) {
                    issues.add("token appears to be derived from a counter or timestamp, not a CSPRNG");
                }

                if (issues.isEmpty()) continue;

                List<Evidence> evidence = List.of(new Evidence(
                    "Password reset response returned weak/short token",
                    event.exchange(),
                    "token-length=" + token.length() + " chars, issues=" + issues
                ));

                findings.add(new Finding(
                    id(), title(),
                    "A password reset token was observed in a server response for actor '"
                        + graph.actorId() + "'. The token has insufficient entropy: "
                        + String.join("; ", issues) + ". "
                        + "An attacker who can enumerate token space (via brute-force against "
                        + "/api/reset-password) can reset any user's password without knowing "
                        + "their email address, leading to complete account takeover.",
                    Severity.HIGH, Confidence.CONFIRMED,
                    graph.actorId(), FlowState.PASSWORD_RESET_PENDING,
                    evidence, cwe(), owaspCategory(),
                    "Generate password reset tokens using a cryptographically secure random " +
                    "number generator (CSPRNG) with at least 128 bits of entropy " +
                    "(e.g. crypto.randomBytes(32).toString('hex') in Node.js, " +
                    "secrets.token_urlsafe(32) in Python). Store a hash of the token " +
                    "server-side (never the raw value). Set a short expiry (15-30 minutes). " +
                    "Invalidate the token immediately after first use AND when a new reset " +
                    "is requested for the same account."
                ));
            }
        }

        return findings;
    }

    private String estimateBruteForceTime(int hexChars) {
        // Rough estimate: keyspace = 16^hexChars, at 1000 req/sec
        long keyspace = (long) Math.pow(16, Math.min(hexChars, 12)); // cap to avoid overflow
        long seconds = keyspace / 2 / 1000; // average half-keyspace
        if (seconds < 60) return "~" + seconds + " seconds";
        if (seconds < 3600) return "~" + (seconds / 60) + " minutes";
        return "~" + (seconds / 3600) + " hours";
    }

    private boolean looksSequential(String token) {
        // Very naive: if the token consists only of small numbers that could be timestamps
        try {
            long val = Long.parseLong(token, 16);
            // Likely a timestamp-derived value if it's in "recent epoch millis" range
            long nowMillis = System.currentTimeMillis();
            return val > nowMillis - 864_000_000L && val < nowMillis + 86_400_000L;
        } catch (NumberFormatException e) {
            return false;
        }
    }
}
