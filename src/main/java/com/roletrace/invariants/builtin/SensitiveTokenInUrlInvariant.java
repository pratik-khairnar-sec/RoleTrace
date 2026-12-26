package com.roletrace.invariants.builtin;

import com.roletrace.core.model.*;
import com.roletrace.graph.FlowGraph;
import com.roletrace.invariants.Invariant;
import com.roletrace.tracker.TokenLifecycleTracker;

import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * INVARIANT: session identifiers, bearer tokens, OTP codes, and password-reset/recovery
 * tokens must not travel in the URL (query string).
 *
 * <p>Rationale: URLs are routinely persisted outside the security boundary of the
 * application - browser history, proxy and load-balancer access logs, the {@code Referer}
 * header sent to third-party resources loaded by the page, and server logs. A sensitive
 * credential placed in a URL leaks through all of these channels even over HTTPS, because
 * TLS only protects the transport, not the endpoints that later store the URL.</p>
 */
public final class SensitiveTokenInUrlInvariant implements Invariant {

    private static final Pattern QUERY_TOKEN_FIELD = Pattern.compile(
            "(?i)[?&](sessionid|session_id|sid|token|access_token|auth|otp|code|reset_?token|recovery_?token)=([^&#\\s]{4,})");

    @Override public String id() { return "ROLETRACE-TOKEN-IN-URL"; }
    @Override public String title() { return "Sensitive authentication artifact transmitted in URL"; }
    @Override public String cwe() { return "CWE-598: Use of GET Request Method With Sensitive Query Strings"; }
    @Override public String owaspCategory() { return "OWASP ASVS V3.1 Session Token Handling / OWASP Top 10 A07:2021"; }

    @Override
    public List<Finding> evaluate(FlowGraph graph, TokenLifecycleTracker tracker) {
        List<Finding> findings = new ArrayList<>();
        for (AuthEvent event : graph.eventLog()) {
            String url = event.exchange().url();
            String path = event.exchange().path();
            if (url == null) continue;
            Matcher m = QUERY_TOKEN_FIELD.matcher(url);
            if (m.find()) {
                String fieldName = m.group(1);
                String value = m.group(2);

                // Eliminate false positives: RFC 6749 OAuth callbacks (/callback?code=...) and pagination
                if (isExemptFromUrlTokenFlag(path, fieldName, value)) continue;

                List<Evidence> evidence = new ArrayList<>();
                evidence.add(new Evidence(
                        "Authentication-relevant parameter '" + fieldName + "' observed in the request URL query string",
                        event.exchange(), "field=" + fieldName));

                findings.add(new Finding(
                        id(), title(),
                        "A request for actor '" + graph.actorId() + "' carried what appears to be a sensitive "
                                + "authentication artifact ('" + fieldName + "') as a URL query parameter rather than "
                                + "in the request body or a header. This risks exposure via browser history, server/"
                                + "proxy access logs, and the Referer header on any outbound request the page makes.",
                        Severity.MEDIUM, Confidence.LIKELY, graph.actorId(), event.resultingState(),
                        evidence, cwe(), owaspCategory(),
                        "Move session identifiers, tokens, OTP codes and reset/recovery codes out of the URL and "
                                + "into the request body (POST) or a dedicated header/cookie with Secure, HttpOnly "
                                + "and appropriate SameSite attributes."
                ));
            }
        }
        return findings;
    }

    private static boolean isExemptFromUrlTokenFlag(String path, String fieldName, String value) {
        if (path == null) return false;
        String lowerPath = path.toLowerCase();
        String lowerField = fieldName.toLowerCase();

        // RFC 6749 OAuth 2.0 Authorization Code callback
        if (lowerField.equals("code") && (lowerPath.contains("callback") || lowerPath.contains("oauth") || lowerPath.contains("/connect/"))) {
            return true;
        }

        // Pagination or tracking tokens in list/catalog APIs
        if (lowerField.equals("token") && (lowerPath.contains("search") || lowerPath.contains("list")
                || lowerPath.contains("catalog") || lowerPath.contains("feed") || lowerPath.contains("page"))) {
            return true;
        }

        // Static assets and tracking tags (e.g. mdt.js, utag.js, pixel.gif, beacon)
        String cleanPath = lowerPath.split("\\?")[0];
        if (cleanPath.endsWith(".js") || cleanPath.endsWith(".css") || cleanPath.endsWith(".png")
                || cleanPath.endsWith(".jpg") || cleanPath.endsWith(".gif") || cleanPath.endsWith(".ico")
                || cleanPath.contains("pixel") || cleanPath.contains("analytics") || cleanPath.contains("beacon")
                || cleanPath.contains("telemetry") || cleanPath.contains("track") || cleanPath.contains("tag")) {
            return true;
        }

        return false;
    }
}
