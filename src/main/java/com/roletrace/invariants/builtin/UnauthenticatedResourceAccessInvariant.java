package com.roletrace.invariants.builtin;

import com.roletrace.core.model.*;
import com.roletrace.graph.FlowGraph;
import com.roletrace.invariants.Invariant;
import com.roletrace.tracker.TokenLifecycleTracker;

import java.util.*;

/**
 * INVARIANT — Pre-Authentication Resource Access (Unauthenticated IDOR)
 *
 * <p>Detects when an actor successfully accesses an API resource path containing an object
 * identifier WITHOUT holding a valid session credential. If an endpoint returns HTTP 2xx
 * for a request with no session cookie or bearer token, the resource is publicly accessible
 * — which is a direct authentication bypass for any protected data stored behind it.</p>
 *
 * <p>This is a particularly severe variant of IDOR: the attacker does not even need a valid
 * account on the system. Common in APIs where developers forget to apply authentication
 * middleware to individual routes.</p>
 *
 * <p>CWE: CWE-306 — Missing Authentication for Critical Function<br>
 * OWASP: API2:2023 Broken Authentication; A07:2021 Identification and Authentication Failures</p>
 */
public final class UnauthenticatedResourceAccessInvariant implements Invariant {

    private static final java.util.regex.Pattern PUBLIC_RESOURCE_ROUTE = java.util.regex.Pattern.compile(
        "(?i)/(?:products?|articles?|posts?|blogs?|catalog|categories|news|faq|items?|plans?|tiers?|public|announcements?|features?|pricing|docs?|help|legal|terms|privacy)/"
    );

    @Override public String id()            { return "ROLETRACE-UNAUTH-RESOURCE-ACCESS"; }
    @Override public String title()         { return "Unauthenticated access to protected resource (Auth bypass / Pre-auth IDOR)"; }
    @Override public String cwe()           { return "CWE-306: Missing Authentication for Critical Function"; }
    @Override public String owaspCategory() { return "OWASP API2:2023 Broken Authentication / A07:2021 Identification and Authentication Failures"; }

    @Override
    public List<Finding> evaluate(FlowGraph graph, TokenLifecycleTracker tracker) {
        List<Finding> findings = new ArrayList<>();

        // Find events that:
        // 1. Hit an API-style path with an object ID
        // 2. Succeeded (2xx)
        // 3. Were classified as UNAUTHENTICATED_RESOURCE_ACCESS OR
        //    are AUTHENTICATED_REQUEST events where no session artifact was observed
        List<AuthEvent> candidates = new ArrayList<>();
        candidates.addAll(graph.eventsOfType(AuthEventType.UNAUTHENTICATED_RESOURCE_ACCESS));

        // Also check UNKNOWN events on API paths for sessions that never reached AUTHENTICATED
        if (!graph.everReached(FlowState.AUTHENTICATED)) {
            for (AuthEvent e : graph.eventsOfType(AuthEventType.AUTHENTICATED_REQUEST)) {
                String path = e.exchange().path();
                if (path == null) continue;
                if (!path.contains("/api/") && !path.matches(".*/(v\\d+)/.*")) continue;
                List<String> ids = IdorCandidateInvariant.extractIds(path);
                if (!ids.isEmpty() && e.exchange().statusCode() >= 200 && e.exchange().statusCode() < 300) {
                    candidates.add(e);
                }
            }
        }

        // Sensitive resource indicators
        List<String> sensitiveKeywords = List.of(
            "user", "account", "profile", "order", "transaction", "transfer",
            "balance", "wallet", "statement", "payment", "card", "invoice",
            "message", "setting", "admin", "priv", "secret", "token", "document", "vault",
            "internal", "debug", "actuator", "system-status", "management", "backup", "dump", "export"
        );

        for (AuthEvent event : candidates) {
            String path = event.exchange().path();
            if (path == null) continue;

            // Skip media and CDN hosts
            String host = event.exchange().host() != null ? event.exchange().host().toLowerCase() : "";
            if (host.startsWith("media.") || host.startsWith("images.") || host.startsWith("img.") || host.startsWith("static.") || host.startsWith("cdn.")) {
                continue;
            }

            // Skip static media responses by Content-Type
            String contentType = event.exchange().responseHeader("Content-Type");
            if (contentType != null) {
                String ctLower = contentType.toLowerCase();
                if (ctLower.startsWith("image/") || ctLower.startsWith("video/") || ctLower.startsWith("audio/")
                        || ctLower.startsWith("font/") || ctLower.contains("text/css") || ctLower.contains("javascript")
                        || ctLower.contains("octet-stream")) {
                    continue;
                }
            }

            // Skip browser media requests
            String secFetchDest = event.exchange().requestHeader("Sec-Fetch-Dest");
            if (secFetchDest != null && (secFetchDest.equalsIgnoreCase("image") || secFetchDest.equalsIgnoreCase("video")
                    || secFetchDest.equalsIgnoreCase("audio") || secFetchDest.equalsIgnoreCase("font"))) {
                continue;
            }

            // Skip static file extensions and docs (query string stripped)
            String cleanPath = path.split("\\?")[0].toLowerCase();
            if (cleanPath.endsWith(".png") || cleanPath.endsWith(".jpg") || cleanPath.endsWith(".jpeg")
                    || cleanPath.endsWith(".gif") || cleanPath.endsWith(".svg") || cleanPath.endsWith(".ico")
                    || cleanPath.endsWith(".webp") || cleanPath.endsWith(".avif") || cleanPath.endsWith(".css")
                    || cleanPath.endsWith(".js") || cleanPath.endsWith(".woff") || cleanPath.endsWith(".woff2")
                    || cleanPath.endsWith(".ttf") || cleanPath.endsWith(".mp4") || cleanPath.endsWith(".mp3")
                    || cleanPath.contains("/image/") || cleanPath.contains("/images/") || cleanPath.contains("/img/")
                    || cleanPath.contains("/avatar/") || cleanPath.contains("/photos/") || cleanPath.contains("/media/")
                    || cleanPath.contains("swagger") || cleanPath.contains("api-docs")) {
                continue;
            }

            // Skip public non-sensitive catalog routes (blogs, products, faqs, docs)
            if (PUBLIC_RESOURCE_ROUTE.matcher(path).find()) {
                continue;
            }

            // Skip if the response is actually an application error (e.g. 200 with unauthorized body)
            if (com.roletrace.interpreter.TrafficInterpreter.isApplicationError(event.exchange())) {
                continue;
            }

            List<String> ids = IdorCandidateInvariant.extractIds(path);
            boolean hasInternalPrefix = cleanPath.contains("/internal/") || cleanPath.contains("/admin/") || cleanPath.contains("/debug/");
            if (ids.isEmpty() && !hasInternalPrefix) continue;
            if (event.exchange().statusCode() < 200 || event.exchange().statusCode() >= 300) continue;

            boolean isSensitive = hasInternalPrefix || sensitiveKeywords.stream().anyMatch(cleanPath::contains);
            // Zero False Positive gate: Only report genuine sensitive endpoints
            if (!isSensitive) continue;

            Severity sev = Severity.CRITICAL;
            Confidence conf = Confidence.CONFIRMED;

            String entityLabel = ids.isEmpty() ? path : String.join(", ", ids);
            List<Evidence> evidence = List.of(new Evidence(
                "API resource returned HTTP " + event.exchange().statusCode()
                    + " without an authenticated session" + (isSensitive ? " [SENSITIVE ENTITY DETECTED]" : " [PUBLIC / CATALOG CANDIDATE]"),
                event.exchange(),
                "path=" + path + (ids.isEmpty() ? "" : ", extracted-ids=" + ids)
            ));

            String desc = isSensitive
                ? "An API endpoint managing sensitive or privileged data ('" + entityLabel
                    + "') at path '" + path + "' returned a successful HTTP "
                    + event.exchange().statusCode() + " response without requiring an authenticated session. "
                    + "This is a confirmed pre-authentication IDOR / Broken Authentication flaw exposing protected records to anonymous callers."
                : "An API endpoint ('" + entityLabel + "') at path '" + path
                    + "' returned HTTP " + event.exchange().statusCode() + " without authentication. "
                    + "If this entity is intended to be private, this represents missing authentication middleware. Verify whether this catalog/feed is intended to be publicly readable.";

            findings.add(new Finding(
                id(), title(), desc,
                sev, conf,
                graph.actorId(), FlowState.ANONYMOUS,
                evidence, cwe(), owaspCategory(),
                "Apply authentication middleware globally (e.g. app.use(requireAuth)) and " +
                "explicitly whitelist public routes, rather than applying auth per-route where " +
                "individual routes can be missed. Test every API endpoint without a session " +
                "token in your CI pipeline."
            ));
        }

        return findings;
    }
}
