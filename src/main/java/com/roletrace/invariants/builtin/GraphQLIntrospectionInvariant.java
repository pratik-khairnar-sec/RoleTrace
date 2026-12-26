package com.roletrace.invariants.builtin;

import com.roletrace.core.model.*;
import com.roletrace.graph.FlowGraph;
import com.roletrace.invariants.Invariant;
import com.roletrace.tracker.TokenLifecycleTracker;

import java.util.*;

/**
 * INVARIANT — GraphQL Introspection Enabled & Schema Exposure (CWE-200 / OWASP API5:2023).
 *
 * <p>Detects when a production GraphQL API enables Full Schema Introspection, permitting
 * external callers to reconstruct the entire API topology, internal types, secret queries,
 * hidden administrative mutations, and backend entity models.</p>
 */
public final class GraphQLIntrospectionInvariant implements Invariant {

    @Override public String id()            { return "ROLETRACE-GRAPHQL-INTROSPECTION"; }
    @Override public String title()         { return "GraphQL Introspection Enabled: full backend schema and mutation topology exposed"; }
    @Override public String cwe()           { return "CWE-200: Exposure of Sensitive Information to an Unauthorized Actor"; }
    @Override public String owaspCategory() { return "OWASP API5:2023 Broken Function Level Authorization / A05:2021 Security Misconfiguration"; }

    @Override
    public List<Finding> evaluate(FlowGraph graph, TokenLifecycleTracker tracker) {
        List<Finding> findings = new ArrayList<>();

        for (AuthEvent event : graph.eventLog()) {
            HttpExchange ex = event.exchange();
            if (ex == null) continue;

            String path = ex.path() != null ? ex.path().toLowerCase(Locale.ROOT) : "";
            if (!path.contains("graphql") && !path.contains("gql")) continue;

            int status = ex.statusCode();
            if (status < 200 || status >= 300) continue;
            if (com.roletrace.interpreter.TrafficInterpreter.isApplicationError(ex)) continue;

            String respBody = ex.responseBody();
            if (respBody == null || respBody.isBlank()) continue;

            // Check if response contains GraphQL introspection schema output
            boolean containsSchema = (respBody.contains("\"__schema\"") || respBody.contains("__schema"))
                    && (respBody.contains("\"types\"") || respBody.contains("\"queryType\"") || respBody.contains("\"mutationType\""));

            if (!containsSchema) continue;

            List<Evidence> evidence = List.of(new Evidence(
                "GraphQL endpoint returned full backend schema introspection payload",
                ex,
                "path=" + ex.path() + ", status=" + status + ", responseSize=" + respBody.length()
            ));

            findings.add(new Finding(
                id(), title(),
                "The target GraphQL endpoint '" + ex.path() + "' permits full schema introspection queries. "
                    + "The response exposed internal object types, field hierarchies, and administrative mutation routes. "
                    + "In production environments, enabling introspection provides attackers with a complete blueprint of all "
                    + "available internal queries, hidden administrative mutations, and authorization-sensitive fields.",
                Severity.HIGH,
                Confidence.CONFIRMED,
                graph.actorId(),
                graph.everReached(FlowState.AUTHENTICATED) ? FlowState.AUTHENTICATED : FlowState.ANONYMOUS,
                evidence, cwe(), owaspCategory(),
                "Disable GraphQL schema introspection in production environments. "
                    + "In Apollo Server, set 'introspection: false' in production mode; in GraphQL-Java, disable Introspection via "
                    + "'GraphQL.Builder.defaultDataFetcherExceptionHandler' or custom schema directives; in Strawberry/Graphene, "
                    + "disable introspection middleware for unauthenticated or non-admin requests."
            ));
        }

        return findings;
    }
}
