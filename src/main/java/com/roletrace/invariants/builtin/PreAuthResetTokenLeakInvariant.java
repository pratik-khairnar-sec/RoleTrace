package com.roletrace.invariants.builtin;

import com.roletrace.core.model.*;
import com.roletrace.graph.FlowGraph;
import com.roletrace.invariants.Invariant;
import com.roletrace.tracker.TokenLifecycleTracker;

import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * INVARIANT: A password reset, account recovery, or magic-link generation endpoint must
 * NEVER return the sensitive reset token, OTP, or reset URL in the HTTP response body.
 *
 * <p>Returning the reset token in the HTTP response directly to the requester allows an
 * unauthenticated attacker who knows a victim's email or username to trigger a password reset
 * and instantly complete the reset without access to the victim's email or phone, resulting in
 * a 100% Pre-Authentication Zero-Click Account Takeover (P1 Critical).</p>
 */
public final class PreAuthResetTokenLeakInvariant implements Invariant {

    private static final Pattern RESET_ENDPOINT_PATH = Pattern.compile(
        "(?i)(/forgot|/reset-password|/password/forgot|/password-reset|/recovery|/account/recover|/magic-link)"
    );

    private static final Pattern LEAKED_RESET_TOKEN = Pattern.compile(
        "(?i)[\"']?(?:reset_token|resetToken|reset_code|password_reset_token|recovery_token|temp_password|reset_link|reset_url|password_reset_url)[\"']?\\s*[:=]\\s*[\"']?([^\"'\\s,}{]{6,128})[\"']?"
    );

    @Override public String id() { return "ROLETRACE-PREAUTH-ATO-TOKEN-LEAK"; }
    @Override public String title() { return "Pre-Auth Account Takeover: Password Reset Token Leaked in API Response"; }
    @Override public String cwe() { return "CWE-640: Weak Password Recovery Mechanism for Forgotten Password"; }
    @Override public String owaspCategory() { return "OWASP Top 10 A07:2021 - Identification and Authentication Failures"; }

    @Override
    public List<Finding> evaluate(FlowGraph graph, TokenLifecycleTracker tracker) {
        List<Finding> findings = new ArrayList<>();
        Set<String> checkedTokens = new HashSet<>();

        for (AuthEvent event : graph.eventLog()) {
            HttpExchange ex = event.exchange();
            String path = ex.path() != null ? ex.path() : "";
            if (!RESET_ENDPOINT_PATH.matcher(path).find()) continue;

            String body = ex.responseBody();
            if (body == null || body.isBlank()) continue;

            Matcher m = LEAKED_RESET_TOKEN.matcher(body);
            while (m.find()) {
                String leakedToken = m.group(1).trim();
                String lowerToken = leakedToken.toLowerCase();
                if (leakedToken.equalsIgnoreCase("null") || leakedToken.equalsIgnoreCase("undefined")
                        || leakedToken.equalsIgnoreCase("false") || leakedToken.equalsIgnoreCase("true")
                        || leakedToken.length() < 12
                        || lowerToken.contains("example") || lowerToken.contains("placeholder")
                        || lowerToken.contains("your_") || lowerToken.contains("token_here")) {
                    continue;
                }
                if (!checkedTokens.add(leakedToken)) continue;

                List<Evidence> evidence = new ArrayList<>();
                evidence.add(new Evidence(
                    "Password reset endpoint returned sensitive token/link directly in response: '" + leakedToken + "'",
                    ex,
                    m.group(0)
                ));

                String poc = "1. Send a password reset request for any target account via " + ex.method() + " " + path + ":\n"
                    + "   " + (ex.requestBody().isBlank() ? "(No body)" : ex.requestBody()) + "\n\n"
                    + "2. Inspect the HTTP " + ex.statusCode() + " response body.\n"
                    + "3. Observe the server leaks the sensitive token/url directly: '" + leakedToken + "'.\n"
                    + "4. Submit the leaked token to the password reset confirmation endpoint to overwrite the victim password and achieve Full Account Takeover (P1 Critical).";

                findings.add(new Finding(
                    id(),
                    title() + " (Token: " + (leakedToken.length() > 14 ? leakedToken.substring(0, 10) + "..." : leakedToken) + ")",
                    "The password reset service on endpoint '" + path + "' returned the active reset token or reset link ('"
                        + leakedToken + "') directly in the HTTP response payload. An unauthenticated attacker can supply any "
                        + "victim's email or username, intercept the leaked reset token directly from the response without accessing "
                        + "the victim's inbox, and reset the victim's credentials instantly.",
                    Severity.CRITICAL,
                    Confidence.CONFIRMED,
                    graph.actorId(),
                    event.resultingState(),
                    evidence,
                    cwe(),
                    owaspCategory(),
                    "Ensure password reset tokens are exclusively dispatched via secure out-of-band communication channels "
                        + "(such as encrypted email or SMS) and NEVER included in HTTP responses, API payloads, or client-accessible metadata."
                ));
            }
        }
        return findings;
    }
}
