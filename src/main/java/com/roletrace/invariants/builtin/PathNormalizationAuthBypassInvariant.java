package com.roletrace.invariants.builtin;

import com.roletrace.core.model.*;
import com.roletrace.graph.FlowGraph;
import com.roletrace.invariants.Invariant;
import com.roletrace.tracker.TokenLifecycleTracker;

import java.util.*;
import java.util.regex.Pattern;

/**
 * INVARIANT — Path Normalization & Reverse Proxy Discrepancy Authorization Bypass
 * (CWE-863 / CWE-285 / OWASP A01:2021 / API5:2023).
 *
 * <p>Detects when an actor bypasses front-end reverse proxy or API gateway access controls
 * by utilizing URL path normalization artifacts (e.g., Spring Boot semicolon path traversal
 * {@code ..;/}, URL-encoded traversal {@code ..%2f}, or proxy override headers such as
 * {@code X-Original-URL}, {@code X-Rewrite-URL}, {@code X-Custom-IP-Authorization}).</p>
 */
public final class PathNormalizationAuthBypassInvariant implements Invariant {

    private static final List<String> PROXY_OVERRIDE_HEADERS = List.of(
        "X-Original-URL", "X-Rewrite-URL", "X-Custom-IP-Authorization", "X-Forwarded-Prefix"
    );

    private static final Pattern PATH_NORMALIZATION_PATTERN = Pattern.compile(
        "(?i)(?:\\.\\.;/|\\.\\.%2f|%2e%2e%2f|%2e%2e/|/\\.\\./|;/[a-z0-9_\\-]+|/admin;|/api/admin;)"
    );

    private static final List<String> SENSITIVE_KEYWORDS = List.of(
        "admin", "internal", "private", "management", "actuator", "users", "secrets", "config", "settings"
    );

    @Override public String id()            { return "ROLETRACE-PATH-NORMALIZATION-BYPASS"; }
    @Override public String title()         { return "Path Normalization / Reverse Proxy Discrepancy Authorization Bypass"; }
    @Override public String cwe()           { return "CWE-863: Incorrect Authorization / CWE-285: Improper Authorization"; }
    @Override public String owaspCategory() { return "OWASP A01:2021 Broken Access Control / API5:2023 Broken Function Level Authorization"; }

    @Override
    public List<Finding> evaluate(FlowGraph graph, TokenLifecycleTracker tracker) {
        List<Finding> findings = new ArrayList<>();

        for (AuthEvent event : graph.eventLog()) {
            HttpExchange ex = event.exchange();
            if (ex == null) continue;

            int status = ex.statusCode();
            if (status < 200 || status >= 300) continue;
            if (com.roletrace.interpreter.TrafficInterpreter.isApplicationError(ex)) continue;

            String path = ex.path() != null ? ex.path() : "";
            boolean hasPathTraversal = PATH_NORMALIZATION_PATTERN.matcher(path).find();

            String activeOverrideHeader = null;
            String activeOverrideVal = null;
            for (String h : PROXY_OVERRIDE_HEADERS) {
                String val = ex.requestHeader(h);
                if (val != null && !val.isBlank()) {
                    activeOverrideHeader = h;
                    activeOverrideVal = val.trim();
                    break;
                }
            }

            if (!hasPathTraversal && activeOverrideHeader == null) {
                continue;
            }

            // Check if targeting a sensitive or administrative resource
            String combinedCheck = (path + " " + (activeOverrideVal != null ? activeOverrideVal : "")).toLowerCase(Locale.ROOT);
            boolean isSensitive = SENSITIVE_KEYWORDS.stream().anyMatch(combinedCheck::contains);
            if (!isSensitive) continue;

            String mechanism = hasPathTraversal
                ? "Path Normalization Artifacts in URL ('" + path + "')"
                : "Reverse Proxy Override Header ('" + activeOverrideHeader + ": " + activeOverrideVal + "')";

            List<Evidence> evidence = List.of(new Evidence(
                "Access control bypassed via " + mechanism,
                ex,
                "path=" + path + ", header=" + activeOverrideHeader + ", status=" + status
            ));

            findings.add(new Finding(
                id(), title(),
                "The target endpoint successfully accepted a request containing " + mechanism + ". "
                    + "The server returned HTTP " + status + " success without enforcing expected perimeter authorization. "
                    + "When front-end reverse proxies (e.g. NGINX, Cloudflare, AWS ALB) interpret path routing differently "
                    + "from backend application frameworks (e.g. Spring Boot matrix variables, Tomcat URI normalization), "
                    + "an unprivileged actor can reach restricted administrative and internal endpoints by smuggling traversal sequences "
                    + "or routing override headers past the edge gateway.",
                Severity.CRITICAL,
                Confidence.CONFIRMED,
                graph.actorId(),
                graph.everReached(FlowState.AUTHENTICATED) ? FlowState.AUTHENTICATED : FlowState.ANONYMOUS,
                evidence, cwe(), owaspCategory(),
                "1. Align URI normalization standards between reverse proxies and backend application servers.\n"
                    + "2. In Spring Boot, disable matrix variable ambiguity by enforcing strict URI path compliance.\n"
                    + "3. Configure reverse proxies to strip client-supplied 'X-Original-URL', 'X-Rewrite-URL', and "
                    + "'X-Custom-IP-Authorization' headers before forwarding requests to internal services.\n"
                    + "4. Enforce defense-in-depth authorization directly at the controller/service method level (@PreAuthorize)."
            ));
        }

        return findings;
    }
}
