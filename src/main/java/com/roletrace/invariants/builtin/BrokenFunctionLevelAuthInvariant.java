package com.roletrace.invariants.builtin;

import com.roletrace.core.model.*;
import com.roletrace.graph.FlowGraph;
import com.roletrace.invariants.Invariant;
import com.roletrace.tracker.TokenLifecycleTracker;

import java.util.*;

/**
 * INVARIANT — Vertical Privilege Escalation / Broken Function Level Authorization (BFLA)
 *
 * <p>Detects when a non-admin actor successfully accesses admin-only or privileged API
 * endpoints. This covers OWASP API5:2023 (Broken Function Level Authorization) and is
 * a distinct class from BOLA/IDOR: here the authorization failure is on the endpoint
 * itself (the FUNCTION), not just on a specific object within it.</p>
 *
 * <p>Detection: flags 2xx responses to paths that match admin/privileged-function
 * heuristics when the actor has NOT demonstrated admin-level access in their login
 * flow (no admin indicator in JWT claim or session profile).</p>
 *
 * <p>CWE: CWE-285 — Improper Authorization<br>
 * OWASP: API5:2023 Broken Function Level Authorization; A01:2021 Broken Access Control</p>
 */
public final class BrokenFunctionLevelAuthInvariant implements Invariant {

    private static final List<String> ADMIN_PATTERNS = List.of(
        "/admin", "/administrator", "/superuser", "/root",
        "/api/admin", "/api/users/all", "/api/users/list",
        "/management", "/internal", "/debug", "/actuator",
        "/api/v1/admin", "/api/v2/admin",
        "/dashboard/admin", "/panel"
    );

    @Override public String id()            { return "ROLETRACE-BFLA"; }
    @Override public String title()         { return "Broken Function Level Authorization: non-admin accessed privileged endpoint (Vertical Privilege Escalation)"; }
    @Override public String cwe()           { return "CWE-285: Improper Authorization"; }
    @Override public String owaspCategory() { return "OWASP API5:2023 Broken Function Level Authorization / A01:2021 Broken Access Control"; }

    @Override
    public List<Finding> evaluate(FlowGraph graph, TokenLifecycleTracker tracker) {
        List<Finding> findings = new ArrayList<>();

        // Only applicable to authenticated actors
        if (!graph.everReached(FlowState.AUTHENTICATED)) return findings;

        List<AuthEvent> authEvents = graph.eventsOfType(AuthEventType.AUTHENTICATED_REQUEST);

        for (AuthEvent event : authEvents) {
            String path = event.exchange().path();
            if (path == null) continue;
            if (event.exchange().statusCode() < 200 || event.exchange().statusCode() >= 300
                    || com.roletrace.interpreter.TrafficInterpreter.isApplicationError(event.exchange())) {
                continue;
            }

            if (!matchesAdminSegment(path)) continue;

            // Check if actor ever received a JWT with admin role
            // (heuristic: if no JWT claim evidence, assume non-admin for safety)
            boolean likelyAdmin = isLikelyAdmin(graph);
            if (likelyAdmin) continue;

            List<Evidence> evidence = List.of(new Evidence(
                "Non-admin actor successfully accessed privileged/admin endpoint",
                event.exchange(),
                "admin-path=" + path + ", status=" + event.exchange().statusCode()
            ));

            findings.add(new Finding(
                id(), title(),
                "Actor '" + graph.actorId() + "' (no confirmed admin role) received HTTP "
                    + event.exchange().statusCode() + " success on what appears to be an "
                    + "admin or privileged-function endpoint ('" + path + "'). If this actor "
                    + "is a regular user, this is a confirmed Vertical Privilege Escalation: "
                    + "the server does not enforce role-based access control (RBAC) on "
                    + "administrative functions, allowing any authenticated user to call "
                    + "privileged APIs.",
                Severity.CRITICAL, Confidence.CONFIRMED,
                graph.actorId(), FlowState.AUTHENTICATED,
                evidence, cwe(), owaspCategory(),
                "Apply role-based authorization checks on all privileged endpoints, " +
                "not just the UI layer. Use a centralized authorization middleware or " +
                "annotation (e.g. @PreAuthorize('hasRole(ADMIN)') in Spring Security, " +
                "or equivalent in your framework). Audit all admin routes in your router " +
                "configuration and ensure each is covered by a corresponding middleware test."
            ));
        }

        return findings;
    }

    private boolean isLikelyAdmin(FlowGraph graph) {
        String actor = graph.actorId().toLowerCase();
        if (actor.contains("admin") || actor.contains("superuser") || actor.contains("root")) {
            return true;
        }

        for (AuthEvent e : graph.eventLog()) {
            String respBody = e.exchange().responseBody();
            if (respBody != null) {
                String lower = respBody.toLowerCase();
                if (lower.contains("\"role\":\"admin\"") || lower.contains("\"role\": \"admin\"")
                        || lower.contains("\"role\":\"administrator\"") || lower.contains("\"is_admin\":true")
                        || lower.contains("\"isadmin\":true") || lower.contains("\"admin\":true")
                        || lower.contains("\"role\":\"superadmin\"") || lower.contains("\"role\": \"superadmin\"")) {
                    return true;
                }
            }
            String reqBody = e.exchange().requestBody();
            if (reqBody != null) {
                String lower = reqBody.toLowerCase();
                if (lower.contains("admin") && (lower.contains("login") || lower.contains("username") || lower.contains("email"))) {
                    return true;
                }
            }
        }
        return false;
    }

    private static boolean matchesAdminSegment(String path) {
        if (path == null) return false;
        String lower = path.toLowerCase().split("\\?")[0];
        // Skip static media and documentation
        if (lower.endsWith(".png") || lower.endsWith(".svg") || lower.endsWith(".ico")
                || lower.endsWith(".css") || lower.endsWith(".js") || lower.endsWith(".map")
                || lower.contains("/help/") || lower.contains("/faq/") || lower.contains("/docs/")) {
            return false;
        }
        for (String p : ADMIN_PATTERNS) {
            String cleanPattern = p.replaceAll("^/", "").toLowerCase();
            if (lower.equals(p) || lower.startsWith(p + "/") || lower.contains("/" + cleanPattern + "/")
                    || lower.endsWith("/" + cleanPattern)) {
                return true;
            }
        }
        return false;
    }
}
