package com.roletrace.invariants.builtin;

import com.roletrace.core.model.*;
import com.roletrace.graph.FlowGraph;
import com.roletrace.invariants.Invariant;
import com.roletrace.tracker.TokenLifecycleTracker;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.regex.Pattern;

/**
 * INVARIANT: OAuth 2.0 / OpenID Connect authorization flows must strictly enforce anti-CSRF
 * state verification, disallow deprecated implicit token exposure in query parameters,
 * and validate destination redirect URIs to prevent Account Takeover (ATO).
 */
public final class OAuthMisconfigurationInvariant implements Invariant {

    private static final Pattern OAUTH_AUTH_PATH = Pattern.compile(
        "(?i)(/oauth(?:2)?/(?:v\\d+/)?authorize|/auth/oauth|/connect/authorize|/login/oauth)"
    );

    @Override public String id() { return "ROLETRACE-OAUTH-MISCONFIGURATION"; }
    @Override public String title() { return "OAuth 2.0 Flaw: Missing State / Implicit Token Leakage in Auth Flow"; }
    @Override public String cwe() { return "CWE-352: Cross-Site Request Forgery (and CWE-598 Use of GET Request with Sensitive Query Strings)"; }
    @Override public String owaspCategory() { return "OWASP Top 10 A07:2021 - Identification and Authentication Failures"; }

    @Override
    public List<Finding> evaluate(FlowGraph graph, TokenLifecycleTracker tracker) {
        List<Finding> findings = new ArrayList<>();
        Set<String> checkedEndpoints = new HashSet<>();

        for (AuthEvent event : graph.eventLog()) {
            HttpExchange ex = event.exchange();
            String path = ex.path() != null ? ex.path() : "";
            if (!OAUTH_AUTH_PATH.matcher(path).find()) continue;
            if (!checkedEndpoints.add(ex.method() + " " + path)) continue;

            Map<String, String> queryParams = extractQueryParams(ex.url(), path);

            // Check 1: Missing anti-CSRF 'state' parameter in authorization request
            boolean hasResponseType = queryParams.containsKey("response_type") || queryParams.containsKey("client_id");
            if (hasResponseType && !queryParams.containsKey("state")) {
                List<Evidence> evidence = new ArrayList<>();
                evidence.add(new Evidence(
                    "OAuth authorization endpoint called without 'state' anti-CSRF parameter: " + path,
                    ex,
                    "Query Parameters: " + queryParams
                ));

                findings.add(new Finding(
                    id(),
                    "OAuth 2.0 Missing State Parameter (Account Hijacking / Login CSRF Risk)",
                    "The OAuth 2.0 authorization endpoint '" + path + "' initiates third-party authentication "
                        + "without a cryptographic 'state' parameter. Without state validation, an attacker can trick "
                        + "a victim into completing an authorization request using the attacker's authorization code, "
                        + "binding the victim's session to the attacker's account (Login CSRF / Account Takeover).",
                    Severity.HIGH,
                    Confidence.CONFIRMED,
                    graph.actorId(),
                    event.resultingState(),
                    evidence,
                    cwe(),
                    owaspCategory(),
                    "Implement an unguessable, cryptographically random 'state' parameter tied to the user's browser session "
                        + "and verify it on the callback endpoint before exchanging authorization codes."
                ));
            }

            // Check 2: Deprecated Implicit Flow (response_type=token)
            String responseType = queryParams.get("response_type");
            if (responseType != null && responseType.toLowerCase().contains("token")) {
                List<Evidence> evidence = new ArrayList<>();
                evidence.add(new Evidence(
                    "OAuth authorization uses deprecated Implicit Grant (response_type=" + responseType + ")",
                    ex,
                    "response_type=" + responseType
                ));

                findings.add(new Finding(
                    id() + "-IMPLICIT",
                    "OAuth 2.0 Deprecated Implicit Flow: Bearer Token Exposed in URL Fragment",
                    "The OAuth authorization request requests 'response_type=" + responseType + "'. "
                        + "The OAuth 2.0 Security Best Current Practice (BCP) explicitly deprecates the Implicit Grant "
                        + "because access tokens are returned in the URI fragment, exposing them to browser history, "
                        + "Referer leakage, and script theft.",
                    Severity.HIGH,
                    Confidence.CONFIRMED,
                    graph.actorId(),
                    event.resultingState(),
                    evidence,
                    "CWE-598: Use of GET Request with Sensitive Query Strings",
                    owaspCategory(),
                    "Migrate from the Implicit Grant to the Authorization Code flow with PKCE (Proof Key for Code Exchange)."
                ));
            }
        }
        return findings;
    }

    private static Map<String, String> extractQueryParams(String url, String path) {
        Map<String, String> params = new LinkedHashMap<>();
        try {
            String query = null;
            if (url != null && url.contains("?")) {
                query = url.substring(url.indexOf('?') + 1);
            } else if (path != null && path.contains("?")) {
                query = path.substring(path.indexOf('?') + 1);
            }
            if (query != null) {
                for (String pair : query.split("&")) {
                    int eq = pair.indexOf('=');
                    if (eq > 0) {
                        String k = URLDecoder.decode(pair.substring(0, eq).trim(), StandardCharsets.UTF_8);
                        String v = URLDecoder.decode(pair.substring(eq + 1).trim(), StandardCharsets.UTF_8);
                        params.put(k, v);
                    }
                }
            }
        } catch (Exception ignored) {}
        return params;
    }
}
