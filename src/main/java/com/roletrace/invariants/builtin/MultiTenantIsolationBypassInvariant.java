package com.roletrace.invariants.builtin;

import com.roletrace.core.model.*;
import com.roletrace.graph.FlowGraph;
import com.roletrace.invariants.Invariant;
import com.roletrace.tracker.TokenLifecycleTracker;

import java.util.*;

/**
 * INVARIANT — Multi-Tenant Boundary Isolation Violation (CWE-639 / OWASP API1:2023).
 *
 * <p>Detects when an authenticated actor switches or tampers with tenant/organization context headers
 * (e.g., {@code X-Tenant-Id}, {@code X-Org-Id}, {@code X-Workspace-Id}, {@code X-Company-Id})
 * and the backend processes the request under the foreign tenant's context without validating
 * that the actor's session credential actually possesses membership or authorization in that target tenant.</p>
 */
public final class MultiTenantIsolationBypassInvariant implements Invariant {

    private static final List<String> TENANT_HEADERS = List.of(
        "X-Tenant-Id", "X-Tenant-ID", "X-Org-Id", "X-Org-ID",
        "X-Organization-Id", "X-Workspace-Id", "X-Company-Id", "X-Account-Id"
    );

    @Override public String id()            { return "ROLETRACE-MULTI-TENANT-ISOLATION-BYPASS"; }
    @Override public String title()         { return "Multi-Tenant Boundary Violation: cross-tenant header accepted without tenant validation"; }
    @Override public String cwe()           { return "CWE-639: Authorization Bypass Through User-Controlled Key"; }
    @Override public String owaspCategory() { return "OWASP API1:2023 Broken Object Level Authorization / Multi-Tenant Isolation Failure"; }

    @Override
    public List<Finding> evaluate(FlowGraph graph, TokenLifecycleTracker tracker) {
        List<Finding> findings = new ArrayList<>();

        // 1. Establish the baseline home tenant for this actor
        String baselineTenant = null;
        for (AuthEvent event : graph.eventLog()) {
            HttpExchange ex = event.exchange();
            if (ex == null) continue;
            for (String h : TENANT_HEADERS) {
                String val = ex.requestHeader(h);
                if (val != null && !val.isBlank()) {
                    baselineTenant = val.trim();
                    break;
                }
            }
            if (baselineTenant != null) break;
        }

        if (baselineTenant == null) {
            return findings; // No multi-tenant headers observed in baseline traffic
        }

        // 2. Scan subsequent requests to detect cross-tenant swapping
        for (AuthEvent event : graph.eventLog()) {
            HttpExchange ex = event.exchange();
            if (ex == null) continue;

            int status = ex.statusCode();
            if (status < 200 || status >= 300) continue;
            if (com.roletrace.interpreter.TrafficInterpreter.isApplicationError(ex)) continue;

            String observedTenant = null;
            String headerName = null;
            for (String h : TENANT_HEADERS) {
                String val = ex.requestHeader(h);
                if (val != null && !val.isBlank()) {
                    observedTenant = val.trim();
                    headerName = h;
                    break;
                }
            }

            if (observedTenant == null || observedTenant.equalsIgnoreCase(baselineTenant)) {
                continue;
            }

            // Verify the response contains substantive business data
            String respBody = ex.responseBody();
            if (respBody == null || respBody.trim().length() < 15) continue;

            List<Evidence> evidence = List.of(new Evidence(
                "Actor authenticated in tenant '" + baselineTenant + "' accessed foreign tenant '" + observedTenant + "' via " + headerName,
                ex,
                "baselineTenant=" + baselineTenant + ", foreignTenant=" + observedTenant + ", header=" + headerName + ", status=" + status
            ));

            findings.add(new Finding(
                id(), title(),
                "The authenticated actor session associated with home tenant '" + baselineTenant + "' "
                    + "issued a request containing the foreign tenant header '" + headerName + ": " + observedTenant + "' "
                    + "to endpoint '" + ex.path() + "'. The server responded with HTTP " + status + " OK and valid entity data. "
                    + "This confirms that the backend multi-tenant access control layer blindly trusts client-supplied tenant "
                    + "context headers without verifying that the caller's session token or credentials possess membership "
                    + "in the requested tenant workspace, resulting in enterprise-wide cross-tenant data exposure (BOLA).",
                Severity.CRITICAL,
                Confidence.CONFIRMED,
                graph.actorId(),
                graph.everReached(FlowState.AUTHENTICATED) ? FlowState.AUTHENTICATED : FlowState.ANONYMOUS,
                evidence, cwe(), owaspCategory(),
                "1. Never trust client-supplied tenant context headers (e.g., X-Tenant-Id, X-Org-Id) for authorization.\n"
                    + "2. Derive the authorized tenant identifier strictly from the cryptographically validated session token or JWT claims.\n"
                    + "3. Enforce strict Database Row-Level Security (RLS) or tenant isolation middleware that compares the token tenant against the target entity's tenant_id.\n"
                    + "4. If tenant switching is legitimate (e.g. multi-organization users), require explicit tenant-scoped re-authentication or token exchange."
            ));
        }

        return findings;
    }
}
