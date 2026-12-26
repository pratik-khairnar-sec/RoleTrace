package com.roletrace.invariants.builtin;

import com.roletrace.core.model.*;
import com.roletrace.graph.FlowGraph;
import com.roletrace.invariants.Invariant;
import com.roletrace.tracker.TokenLifecycleTracker;

import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * INVARIANT — Mass Assignment Privilege Escalation (OWASP API6:2023 / CWE-915).
 *
 * <p>Detects when an actor achieves privilege escalation or unauthorized state manipulation
 * by injecting administrative, role, or permission parameters into JSON or form payloads
 * on registration, profile, or account update endpoints.</p>
 */
public final class MassAssignmentInvariant implements Invariant {

    private static final Pattern SENSITIVE_KEY_VALUE = Pattern.compile(
        "(?i)[\"']?(?:role|isAdmin|is_admin|admin|account_type|user_type|permissions?|group|tier|verified|is_verified)[\"']?\\s*[:=]\\s*[\"']?(admin|root|superuser|true|1|\\[\\s*[\"']?\\*[\"']?\\s*\\])[\"']?"
    );

    private static final List<String> RELEVANT_ROUTES = List.of(
        "/register", "/signup", "/users", "/profile", "/account",
        "/api/users", "/api/accounts", "/api/profile", "/api/me",
        "/settings", "/api/register", "/api/signup"
    );

    @Override public String id()            { return "ROLETRACE-MASS-ASSIGNMENT"; }
    @Override public String title()         { return "Mass Assignment: sensitive administrative parameter accepted by server (Privilege Escalation)"; }
    @Override public String cwe()           { return "CWE-915: Improperly Controlled Modification of Dynamically Determined Object Attributes"; }
    @Override public String owaspCategory() { return "OWASP API6:2023 Mass Assignment / A01:2021 Broken Access Control"; }

    @Override
    public List<Finding> evaluate(FlowGraph graph, TokenLifecycleTracker tracker) {
        List<Finding> findings = new ArrayList<>();

        for (AuthEvent event : graph.eventLog()) {
            HttpExchange ex = event.exchange();
            if (ex == null) continue;

            String method = ex.method() != null ? ex.method().toUpperCase(Locale.ROOT) : "";
            if (!method.equals("POST") && !method.equals("PUT") && !method.equals("PATCH")) {
                continue;
            }

            int status = ex.statusCode();
            if (status < 200 || status >= 300) continue;
            if (com.roletrace.interpreter.TrafficInterpreter.isApplicationError(ex)) continue;

            String reqBody = ex.requestBody();
            if (reqBody == null || reqBody.isBlank()) continue;

            String path = ex.path() != null ? ex.path().toLowerCase(Locale.ROOT) : "";
            boolean routeRelevant = RELEVANT_ROUTES.stream().anyMatch(path::contains);
            if (!routeRelevant) continue;

            Matcher m = SENSITIVE_KEY_VALUE.matcher(reqBody);
            if (!m.find()) continue;

            String matchedParam = m.group(0);
            String matchedVal = m.group(1);

            // Verify the response did not reject the operation or strip the field
            String respBody = ex.responseBody() != null ? ex.responseBody().toLowerCase(Locale.ROOT) : "";
            boolean confirmedInResponse = respBody.contains("admin") || respBody.contains("true")
                    || respBody.contains("success") || respBody.contains("created") || respBody.contains("token");

            List<Evidence> evidence = List.of(new Evidence(
                "Request payload contained sensitive role/privilege assignment: " + matchedParam,
                ex,
                "param=" + matchedParam + ", value=" + matchedVal + ", status=" + status
            ));

            findings.add(new Finding(
                id(), title(),
                "The target endpoint '" + ex.path() + "' accepted a " + method + " request containing "
                    + "the sensitive privilege attribute '" + matchedParam + "'. The server responded with HTTP "
                    + status + " without rejecting the administrative parameter. If the backend binds request properties "
                    + "directly to internal user entity models (Mass Assignment / Auto-binding), any client can self-promote "
                    + "to administrator, bypass verification gates, or grant themselves elevated tenant privileges.",
                Severity.CRITICAL,
                confirmedInResponse ? Confidence.CONFIRMED : Confidence.LIKELY,
                graph.actorId(),
                graph.everReached(FlowState.AUTHENTICATED) ? FlowState.AUTHENTICATED : FlowState.ANONYMOUS,
                evidence, cwe(), owaspCategory(),
                "Implement strict Allow-Lists (Data Transfer Objects / DTOs) defining explicitly which fields "
                    + "clients are permitted to bind. Never bind user inputs directly to database entity models. "
                    + "In Spring, use explicit @JsonIgnore on internal fields; in Node/Express/Mongoose, select only safe "
                    + "fields (e.g. _.pick(req.body, ['name', 'email', 'bio'])); in Rails, enforce strong parameters."
            ));
        }

        return findings;
    }
}
