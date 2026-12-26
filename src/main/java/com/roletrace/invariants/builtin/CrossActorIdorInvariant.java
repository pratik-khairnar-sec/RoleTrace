package com.roletrace.invariants.builtin;

import com.roletrace.core.model.*;
import com.roletrace.graph.FlowGraph;
import com.roletrace.graph.FlowGraphEngine;
import com.roletrace.invariants.GlobalInvariant;
import com.roletrace.tracker.TokenLifecycleTracker;

import java.util.*;

/**
 * GLOBAL INVARIANT — Cross-Actor IDOR: Broken Object Level Authorization Confirmed
 *
 * <p>This is the strongest IDOR check RoleTrace performs. It operates across ALL tracked
 * actors simultaneously and raises a CRITICAL finding when:</p>
 *
 * <ol>
 *   <li>Actor A (e.g. the "attacker" session) successfully accesses a resource ID at a
 *       given API route.</li>
 *   <li>The SAME resource ID on the SAME route was previously accessed — or is linked to
 *       the profile — of Actor B (e.g. the "victim" session).</li>
 *   <li>Both accesses returned HTTP 2xx (success).</li>
 * </ol>
 *
 * <p>This constitutes confirmed Horizontal Privilege Escalation: Actor A read or modified
 * an object belonging to Actor B without server-side ownership enforcement.</p>
 *
 * <p>CWE: CWE-639 / CWE-284 — Improper Access Control<br>
 * OWASP: API1:2023 Broken Object Level Authorization; A01:2021 Broken Access Control</p>
 */
public final class CrossActorIdorInvariant implements GlobalInvariant {

    private static final java.util.regex.Pattern PUBLIC_RESOURCE_ROUTE = java.util.regex.Pattern.compile(
        "(?i)/(?:products?|articles?|posts?|blogs?|catalog|categories|news|faq|items?|plans?|tiers?|public|announcements?|features?|pricing|docs?|help|legal|terms|privacy)/"
    );

    @Override public String id()            { return "ROLETRACE-CROSS-ACTOR-IDOR"; }
    @Override public String title()         { return "Cross-Actor IDOR confirmed: Actor accessed another user's object (Horizontal Privilege Escalation)"; }
    @Override public String cwe()           { return "CWE-639: Authorization Bypass Through User-Controlled Key / CWE-284: Improper Access Control"; }
    @Override public String owaspCategory() { return "OWASP API1:2023 BOLA / A01:2021 Broken Access Control - Horizontal Privilege Escalation"; }

    @Override
    public List<Finding> evaluate(FlowGraphEngine graphEngine, TokenLifecycleTracker tracker) {
        List<Finding> findings = new ArrayList<>();

        // Build: route+id -> List<(actorId, exchange)>
        Map<String, List<ActorAccess>> resourceToActors = new LinkedHashMap<>();

        for (FlowGraph graph : graphEngine.allGraphs()) {
            String actorId = graph.actorId();
            if ("unattributed".equals(actorId)) continue;

            List<AuthEvent> requests = new ArrayList<>();
            requests.addAll(graph.eventsOfType(AuthEventType.AUTHENTICATED_REQUEST));
            requests.addAll(graph.eventsOfType(AuthEventType.RESOURCE_ACCESS));

            for (AuthEvent event : requests) {
                if (event.exchange().statusCode() < 200 || event.exchange().statusCode() >= 300
                        || com.roletrace.interpreter.TrafficInterpreter.isApplicationError(event.exchange())) {
                    continue;
                }

                List<com.roletrace.util.ResourceExtractor.ExtractedResource> resources =
                        com.roletrace.util.ResourceExtractor.extract(event.exchange());

                for (com.roletrace.util.ResourceExtractor.ExtractedResource res : resources) {
                    for (String id : res.identifiers()) {
                        String key = res.routeFamily() + "|" + id;
                        resourceToActors
                            .computeIfAbsent(key, k -> new ArrayList<>())
                            .add(new ActorAccess(actorId, event));
                    }
                }
            }
        }

        // For each resource accessed by multiple distinct actors → CRITICAL finding
        Set<String> reportedActorPairs = new HashSet<>();

        for (Map.Entry<String, List<ActorAccess>> entry : resourceToActors.entrySet()) {
            List<ActorAccess> accesses = entry.getValue();
            Set<String> distinctActors = new LinkedHashSet<>();
            for (ActorAccess a : accesses) distinctActors.add(a.actorId);
            if (distinctActors.size() < 2) continue;

            // Determine victim (first accessor) and attacker (second accessor)
            Iterator<String> it = distinctActors.iterator();
            String actorA = it.next();
            String actorB = it.next();
            String pairKey = entry.getKey() + "|" + actorA + "|" + actorB;
            if (!reportedActorPairs.add(pairKey)) continue;

            // Multi-tenant boundary check
            String tenantA = null;
            String tenantB = null;
            for (ActorAccess acc : accesses) {
                if (tenantA == null && acc.actorId.equals(actorA)) {
                    tenantA = com.roletrace.util.ResourceExtractor.extractTenantId(acc.event.exchange());
                }
                if (tenantB == null && acc.actorId.equals(actorB)) {
                    tenantB = com.roletrace.util.ResourceExtractor.extractTenantId(acc.event.exchange());
                }
            }

            boolean sameTenant = (tenantA != null && tenantB != null && tenantA.equalsIgnoreCase(tenantB));
            boolean confirmedCrossTenant = (tenantA != null && tenantB != null && !tenantA.equalsIgnoreCase(tenantB));

            List<Evidence> evidence = new ArrayList<>();
            for (ActorAccess acc : accesses) {
                if (acc.actorId.equals(actorA) || acc.actorId.equals(actorB)) {
                    String tenantLabel = acc.actorId.equals(actorA) ? tenantA : tenantB;
                    evidence.add(new Evidence(
                        "Actor '" + acc.actorId + "'" + (tenantLabel != null ? " (Tenant: " + tenantLabel + ")" : "")
                            + " successfully accessed resource",
                        acc.event.exchange(),
                        "resource-key=" + entry.getKey()
                    ));
                }
                if (evidence.size() >= 6) break;
            }

            String[] parts = entry.getKey().split("\\|");
            String route = parts[0];
            String resourceId = parts.length > 1 ? parts[1] : "unknown";

            if (sameTenant) {
                findings.add(new Finding(
                    id(),
                    "Intra-Tenant Resource Sharing Observed (Organization: '" + tenantA + "')",
                    "Two distinct actors ('" + actorA + "' and '" + actorB + "') both accessed the SAME resource ID '"
                        + resourceId + "' on route '" + route + "'. However, both actors belong to the SAME organization/tenant ('"
                        + tenantA + "'). In multi-tenant environments, this frequently represents legitimate team collaboration "
                        + "or shared project access. Manual verification is advised to confirm if intra-tenant ACL restrictions apply.",
                    Severity.LOW, Confidence.HEURISTIC,
                    actorA + " / " + actorB, FlowState.AUTHENTICATED,
                    evidence, cwe(), owaspCategory(),
                    "If the resource is strictly private to an individual user, verify user-level ownership checks "
                        + "in addition to organization/tenant boundary filters."
                ));
            } else {
                String desc = confirmedCrossTenant
                    ? "CONFIRMED CROSS-TENANT BOLA / IDOR: Actor A belongs to tenant '" + tenantA
                        + "' while Actor B belongs to a completely different tenant '" + tenantB + "'. Actor B was able to "
                        + "read or modify Actor A's private resource ID '" + resourceId + "' on route '" + route
                        + "' with HTTP 2xx success. This completely breaks tenant boundary isolation!"
                    : "CONFIRMED IDOR/BOLA: Two distinct actors ('" + actorA + "' and '" + actorB
                        + "') both successfully accessed the SAME resource ID '" + resourceId
                        + "' on route '" + route + "'. The server returned HTTP 2xx for both actors, "
                        + "meaning it did not enforce ownership verification. This is a confirmed "
                        + "Horizontal Privilege Escalation (HPA): one actor can freely read or modify "
                        + "another actor's objects by substituting IDs.";

                findings.add(new Finding(
                    id(),
                    confirmedCrossTenant
                        ? "Cross-Tenant BOLA Confirmed: Multi-tenant boundary breached between '" + tenantA + "' and '" + tenantB + "'"
                        : title(),
                    desc,
                    Severity.CRITICAL, Confidence.CONFIRMED,
                    actorA + " / " + actorB, FlowState.AUTHENTICATED,
                    evidence, cwe(), owaspCategory(),
                    "Enforce strict server-side ownership and tenant isolation on every object-level endpoint. "
                        + "Filter database queries by BOTH tenant_id AND owner_id: "
                        + "SELECT * FROM objects WHERE id = ? AND tenant_id = current_tenant() AND owner_id = current_user()."
                ));
            }
        }

        return findings;
    }

    private record ActorAccess(String actorId, AuthEvent event) {}
}
