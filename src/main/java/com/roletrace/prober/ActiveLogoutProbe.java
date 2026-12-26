package com.roletrace.prober;

import com.roletrace.core.model.AuthEvent;
import com.roletrace.core.model.AuthEventType;
import com.roletrace.core.model.HttpExchange;
import com.roletrace.core.model.TokenArtifact;
import com.roletrace.core.model.TokenType;

import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Autonomous active probe for Session Invalidation on Logout (CWE-613).
 *
 * <p>Tracks each actor's last successful authenticated GET endpoint. When a logout event
 * is observed, this probe actively tests if the supposedly terminated session token can still
 * access that private endpoint. If the server returns HTTP 2xx, the session was not invalidated
 * server-side, confirming the vulnerability with empirical proof.</p>
 */
public final class ActiveLogoutProbe implements ActiveProbe {

    // actorId -> last known authenticated GET exchange
    private final Map<String, HttpExchange> lastAuthenticatedExchangeByActor = new ConcurrentHashMap<>();
    private final Set<String> probedLogoutTokens = ConcurrentHashMap.newKeySet();

    /** Call this whenever any successful authenticated exchange is observed. */
    public void recordAuthenticatedAccess(String actorId, HttpExchange exchange) {
        if (actorId == null || exchange == null || "unattributed".equals(actorId)) return;
        if (!"GET".equalsIgnoreCase(exchange.method())) return;
        if (exchange.statusCode() < 200 || exchange.statusCode() >= 300) return;

        String path = exchange.path();
        if (path == null) return;
        // Don't record static assets or logout endpoints
        if (path.contains("logout") || path.contains("signout")) return;

        lastAuthenticatedExchangeByActor.put(actorId, exchange);
    }

    @Override
    public String probeType() {
        return "LOGOUT_INVALIDATION";
    }

    @Override
    public boolean shouldProbe(AuthEvent event, HttpExchange exchange) {
        if (event == null || exchange == null) return false;
        if (event.type() != AuthEventType.LOGOUT) return false;

        String sessionToken = extractSessionFingerprint(event);
        if (sessionToken == null || sessionToken.isBlank()) return false;

        String actorId = event.actorId();
        if (actorId == null || !lastAuthenticatedExchangeByActor.containsKey(actorId)) {
            return false;
        }

        // Only probe each logout once
        return probedLogoutTokens.add(sessionToken);
    }

    @Override
    public HttpExchange buildProbeRequest(AuthEvent event, HttpExchange exchange) {
        String actorId = event.actorId();
        HttpExchange priorAuth = lastAuthenticatedExchangeByActor.get(actorId);
        if (priorAuth == null) return null;

        // Clone the prior authenticated request, keeping all session headers/cookies
        return priorAuth.toBuilder()
                .exchangeId(java.util.UUID.randomUUID().toString())
                .timestampMillis(System.currentTimeMillis())
                .toolSource("RoleTrace_ACTIVE_PROBE")
                .requestHeader("X-RoleTrace-Probe", "LOGOUT-INVALIDATION")
                .build();
    }

    @Override
    public boolean verifyExploit(HttpExchange originalExchange, HttpExchange probeResponse) {
        if (probeResponse == null) return false;
        int status = probeResponse.statusCode();

        // If server returns 401 Unauthorized or 403 Forbidden or redirect to login, token was properly invalidated
        if (status == 401 || status == 403) return false;
        if (status >= 300 && status < 400) {
            String location = probeResponse.responseHeader("Location");
            if (location != null && (location.contains("login") || location.contains("signin"))) {
                return false;
            }
        }

        if (status >= 200 && status < 300) {
            if (com.roletrace.interpreter.TrafficInterpreter.isApplicationError(probeResponse)) {
                return false;
            }
            String body = probeResponse.responseBody();
            if (body != null && !body.isBlank()) {
                String lower = body.toLowerCase(Locale.ROOT);
                if (lower.contains("session expired") || lower.contains("unauthorized")
                        || lower.contains("please log in") || lower.contains("login required")) {
                    return false;
                }
            }
            return true;
        }

        return false;
    }

    private String extractSessionFingerprint(AuthEvent event) {
        for (TokenArtifact artifact : event.observedArtifacts()) {
            if (artifact.type() == TokenType.SESSION_COOKIE || artifact.type() == TokenType.BEARER_TOKEN) {
                return artifact.fingerprint();
            }
        }
        return null;
    }
}
