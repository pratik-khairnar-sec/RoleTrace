package com.roletrace.invariants.builtin;

import com.roletrace.core.model.*;
import com.roletrace.graph.FlowGraph;
import com.roletrace.invariants.Invariant;
import com.roletrace.tracker.TokenLifecycleTracker;

import java.util.*;
import java.util.regex.*;

/**
 * INVARIANT — IDOR Candidate: Insecure Direct Object Reference Surface
 *
 * <p>Detects when an authenticated actor accesses API paths containing sequential or
 * predictable numeric/UUID object identifiers. Such patterns are a prerequisite for
 * IDOR/BOLA (Broken Object Level Authorization) attacks: if the server does not enforce
 * ownership checks, any valid session token can fetch or modify another user's objects.</p>
 *
 * <p>Detection logic:</p>
 * <ol>
 *   <li>Collect all AUTHENTICATED_REQUEST and RESOURCE_ACCESS events for the actor.</li>
 *   <li>Extract resource IDs from path segments matching numeric or UUID patterns.</li>
 *   <li>Flag when two or more DIFFERENT numeric IDs are accessed on the same API route
 *       family (e.g. {@code /api/accounts/1} and {@code /api/accounts/2}) — this is
 *       evidence that the application exposes object IDs that a tester should probe for
 *       horizontal access control failures.</li>
 *   <li>Flag any access to an object ID that is NOT derived from the actor's own profile
 *       response (user ID cross-reference heuristic when available).</li>
 * </ol>
 *
 * <p>CWE: CWE-639 — Authorization Bypass Through User-Controlled Key<br>
 * OWASP: API1:2023 Broken Object Level Authorization (BOLA/IDOR)</p>
 */
public final class IdorCandidateInvariant implements Invariant {

    // Matches path segments that are pure integers (/42) or UUIDs (/550e8400-e29b)
    private static final Pattern NUMERIC_ID    = Pattern.compile("/([0-9]{1,10})(?:/|$|\\?)");
    private static final Pattern UUID_ID       = Pattern.compile(
        "/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:/|$|\\?)",
        Pattern.CASE_INSENSITIVE);

    // API-style paths (heuristic: contains /api/, /v1/, /v2/, etc.)
    private static final Pattern API_PATH      = Pattern.compile("(?i)/(?:api|v\\d+)/");

    // Public non-sensitive resources that are intended to be accessible by all actors
    private static final Pattern PUBLIC_RESOURCE_ROUTE = Pattern.compile(
        "(?i)/(?:products?|articles?|posts?|blogs?|catalog|categories|news|faq|items?|plans?|tiers?|public|announcements?|features?|pricing|docs?|help|legal|terms|privacy)/"
    );

    @Override public String id()            { return "ROLETRACE-IDOR-CANDIDATE"; }
    @Override public String title()         { return "IDOR / BOLA surface: sequential object IDs exposed in API paths"; }
    @Override public String cwe()           { return "CWE-639: Authorization Bypass Through User-Controlled Key"; }
    @Override public String owaspCategory() { return "OWASP API1:2023 - Broken Object Level Authorization (BOLA/IDOR)"; }

    @Override
    public List<Finding> evaluate(FlowGraph graph, TokenLifecycleTracker tracker) {
        List<Finding> findings = new ArrayList<>();

        // Collect all authenticated request events
        List<AuthEvent> authRequests = new ArrayList<>();
        authRequests.addAll(graph.eventsOfType(AuthEventType.AUTHENTICATED_REQUEST));
        authRequests.addAll(graph.eventsOfType(AuthEventType.RESOURCE_ACCESS));

        if (authRequests.size() < 2) return findings; // Need at least 2 to detect pattern

        // Group by route family (path/operation with IDs stripped) -> set of IDs seen
        Map<String, Set<String>> routeToIds = new LinkedHashMap<>();
        Map<String, List<AuthEvent>> routeToEvents = new LinkedHashMap<>();

        for (AuthEvent event : authRequests) {
            if (event.exchange().statusCode() < 200 || event.exchange().statusCode() >= 300
                    || com.roletrace.interpreter.TrafficInterpreter.isApplicationError(event.exchange())) {
                continue;
            }

            List<com.roletrace.util.ResourceExtractor.ExtractedResource> resources =
                    com.roletrace.util.ResourceExtractor.extract(event.exchange());

            for (com.roletrace.util.ResourceExtractor.ExtractedResource res : resources) {
                if (res.identifiers().isEmpty()) continue;
                String routeFamily = res.routeFamily();
                routeToIds.computeIfAbsent(routeFamily, k -> new LinkedHashSet<>()).addAll(res.identifiers());
                routeToEvents.computeIfAbsent(routeFamily, k -> new ArrayList<>()).add(event);
            }
        }

        for (Map.Entry<String, Set<String>> entry : routeToIds.entrySet()) {
            String route = entry.getKey();
            Set<String> ids = entry.getValue();

            if (ids.size() < 2) continue; // Need at least 2 different IDs on same route

            List<AuthEvent> events = routeToEvents.get(route);
            List<Evidence> evidence = new ArrayList<>();

            for (AuthEvent e : events) {
                List<com.roletrace.util.ResourceExtractor.ExtractedResource> resources =
                        com.roletrace.util.ResourceExtractor.extract(e.exchange());
                for (com.roletrace.util.ResourceExtractor.ExtractedResource res : resources) {
                    if (res.routeFamily().equals(route) && !res.identifiers().isEmpty()) {
                        evidence.add(new Evidence(
                            "IDOR probe: " + ids.size() + " distinct object IDs accessed on route family (" + res.source() + ")",
                            e.exchange(),
                            "route=" + route + ", id(s)=" + res.identifiers()
                        ));
                    }
                }
                if (evidence.size() >= 5) break; // Cap evidence for readability
            }

            if (evidence.isEmpty()) continue;

            findings.add(new Finding(
                id(), title(),
                "Actor '" + graph.actorId() + "' accessed " + ids.size()
                    + " distinct object identifiers on route family '" + route
                    + "' (IDs: " + ids + "). This represents an IDOR/BOLA candidate surface: "
                    + "the API exposes direct resource identifiers across path, query, JSON body, or GraphQL variables. "
                    + "To confirm whether an authorization vulnerability exists, test whether "
                    + "another actor without permissions can access these same identifiers "
                    + "(or review the RoleTrace Cross-Actor IDOR Matrix).",
                Severity.LOW, Confidence.HEURISTIC,
                graph.actorId(), FlowState.AUTHENTICATED,
                evidence, cwe(), owaspCategory(),
                "On every API endpoint that accepts an object ID in the path or body, " +
                "verify server-side that the requesting actor owns or has explicit " +
                "permission to access that specific object — never rely solely on " +
                "authentication (a valid session) as authorization. Use an indirect " +
                "reference map or enforce ownership in the data layer (e.g. " +
                "SELECT ... WHERE id=? AND owner_id=current_user_id). " +
                "Return 403 Forbidden (not 404) for unauthorized objects to avoid " +
                "leaking object existence."
            ));
        }

        return findings;
    }

    // -------------------------------------------------------------------------
    // Helpers (Backwards-compatible API for tests and internal callers)
    // -------------------------------------------------------------------------

    public static List<String> extractIds(String path) {
        return com.roletrace.util.ResourceExtractor.extractPathIds(path);
    }

    public static String stripIds(String path) {
        return com.roletrace.util.ResourceExtractor.stripPathIds(path);
    }
}
