package com.roletrace.invariants.builtin;

import com.roletrace.core.model.*;
import com.roletrace.graph.FlowGraph;
import com.roletrace.invariants.Invariant;
import com.roletrace.tracker.TokenLifecycleTracker;

import java.util.*;

/**
 * INVARIANT — HTTP Verb Tampering & Method Override Authorization Bypass (CWE-650 / OWASP API5:2023).
 *
 * <p>Detects when security access controls are bypassed by sending an alternative HTTP verb
 * or using method override headers (e.g. {@code X-HTTP-Method-Override}, {@code X-Method-Override},
 * {@code _method}) that the application processes without enforcing the corresponding authorization gate.</p>
 */
public final class HttpVerbTamperingInvariant implements Invariant {

    private static final List<String> OVERRIDE_HEADERS = List.of(
        "X-HTTP-Method-Override", "X-Method-Override", "X-HTTP-Method", "X-Method"
    );

    @Override public String id()            { return "ROLETRACE-VERB-TAMPERING"; }
    @Override public String title()         { return "HTTP Verb Tampering / Method Override Authorization Bypass"; }
    @Override public String cwe()           { return "CWE-650: Trusting HTTP Permission Methods on the Server Side"; }
    @Override public String owaspCategory() { return "OWASP API5:2023 Broken Function Level Authorization / A01:2021 Broken Access Control"; }

    @Override
    public List<Finding> evaluate(FlowGraph graph, TokenLifecycleTracker tracker) {
        List<Finding> findings = new ArrayList<>();

        for (AuthEvent event : graph.eventLog()) {
            HttpExchange ex = event.exchange();
            if (ex == null) continue;

            int status = ex.statusCode();
            if (status < 200 || status >= 300) continue;
            if (com.roletrace.interpreter.TrafficInterpreter.isApplicationError(ex)) continue;

            String activeOverride = null;
            String overrideHeaderName = null;
            for (String h : OVERRIDE_HEADERS) {
                String val = ex.requestHeader(h);
                if (val != null && !val.isBlank()) {
                    activeOverride = val.trim().toUpperCase(Locale.ROOT);
                    overrideHeaderName = h;
                    break;
                }
            }

            if (activeOverride == null) continue;

            String origMethod = ex.method() != null ? ex.method().toUpperCase(Locale.ROOT) : "POST";
            if (activeOverride.equalsIgnoreCase(origMethod)) continue;

            List<Evidence> evidence = List.of(new Evidence(
                "Request bypassed standard verb authorization via " + overrideHeaderName + ": " + activeOverride,
                ex,
                "originalMethod=" + origMethod + ", override=" + activeOverride + ", status=" + status
            ));

            findings.add(new Finding(
                id(), title(),
                "The target endpoint '" + ex.path() + "' processed an HTTP " + origMethod + " request containing "
                    + "the method override header '" + overrideHeaderName + ": " + activeOverride + "'. The server responded with "
                    + "HTTP " + status + " success. If reverse proxies or authentication filters only enforce permissions on the "
                    + "outer HTTP method ('" + origMethod + "'), an attacker can bypass access control restrictions to execute "
                    + "privileged operations ('" + activeOverride + "') on sensitive resources.",
                Severity.HIGH,
                Confidence.CONFIRMED,
                graph.actorId(),
                graph.everReached(FlowState.AUTHENTICATED) ? FlowState.AUTHENTICATED : FlowState.ANONYMOUS,
                evidence, cwe(), owaspCategory(),
                "Disable HTTP method override headers unless strictly necessary. If method overrides are required for legacy "
                    + "clients, ensure that authentication and authorization middleware inspects the effective overridden method "
                    + "rather than the outer HTTP verb before allowing the request to proceed."
            ));
        }

        return findings;
    }
}
