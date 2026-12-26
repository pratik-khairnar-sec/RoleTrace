package com.roletrace.prober;

import com.roletrace.core.model.AuthEvent;
import com.roletrace.core.model.HttpExchange;
import com.roletrace.invariants.builtin.IdorCandidateInvariant;

import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Autonomous active probe for Cross-Actor IDOR / Broken Object Level Authorization (CWE-639 / BOLA).
 *
 * <p>When multi-actor sessions are observed in traffic, this probe swaps the credentials
 * between actors on parameterized resource routes (e.g. accessing Actor B's resource using
 * Actor A's session token). If the server responds with HTTP 2xx without ownership checks,
 * it proves Horizontal Privilege Escalation in real time with zero simulation.</p>
 */
public final class ActiveCrossActorIdorProbe implements ActiveProbe {

    // actorId -> map of auth headers (e.g. Authorization, Cookie)
    private final Map<String, Map<String, String>> actorCredentials = new ConcurrentHashMap<>();
    // set of probed route+id+actor pairs to prevent duplicate probing
    private final Set<String> probedPairs = ConcurrentHashMap.newKeySet();

    /** Registers an active actor with their authentication headers. */
    public void recordActorCredentials(String actorId, HttpExchange exchange) {
        if (actorId == null || exchange == null || "unattributed".equals(actorId)) return;

        Map<String, String> creds = new HashMap<>();
        String authHeader = exchange.requestHeader("Authorization");
        if (authHeader != null) creds.put("Authorization", authHeader);

        String cookieHeader = exchange.requestHeader("Cookie");
        if (cookieHeader != null) creds.put("Cookie", cookieHeader);

        String xApiKey = exchange.requestHeader("X-API-Key");
        if (xApiKey != null) creds.put("X-API-Key", xApiKey);

        if (!creds.isEmpty()) {
            actorCredentials.put(actorId, creds);
        }
    }

    @Override
    public String probeType() {
        return "CROSS_ACTOR_IDOR";
    }

    @Override
    public boolean shouldProbe(AuthEvent event, HttpExchange exchange) {
        if (exchange == null) return false;
        if (exchange.statusCode() < 200 || exchange.statusCode() >= 300) return false;

        String path = exchange.path();
        if (path == null) return false;
        if (com.roletrace.util.ResourceExtractor.isPublicRoute(path)) return false;

        List<com.roletrace.util.ResourceExtractor.ExtractedResource> resources =
                com.roletrace.util.ResourceExtractor.extract(exchange);
        if (resources.isEmpty()) return false;

        String currentActor = event != null ? event.actorId() : "unattributed";
        if ("unattributed".equals(currentActor)) return false;

        // Need at least one other distinct actor with recorded credentials
        String otherActor = findAlternateActor(currentActor);
        if (otherActor == null) return false;

        String probeKey = currentActor + "->" + otherActor + "|" + path;
        return probedPairs.add(probeKey);
    }

    @Override
    public HttpExchange buildProbeRequest(AuthEvent event, HttpExchange exchange) {
        String currentActor = event.actorId();
        String alternateActor = findAlternateActor(currentActor);
        if (alternateActor == null) return null;

        Map<String, String> alternateCreds = actorCredentials.get(alternateActor);
        if (alternateCreds == null) return null;

        HttpExchange.Builder builder = exchange.toBuilder()
                .exchangeId(java.util.UUID.randomUUID().toString())
                .timestampMillis(System.currentTimeMillis())
                .toolSource("RoleTrace_ACTIVE_PROBE")
                .requestHeader("X-RoleTrace-Actor", alternateActor)
                .requestHeader("X-RoleTrace-Probe", "CROSS-ACTOR-IDOR");

        // Swap credentials to alternate actor
        for (Map.Entry<String, String> cred : alternateCreds.entrySet()) {
            builder.replaceRequestHeader(cred.getKey(), cred.getValue());
        }

        return builder.build();
    }

    /**
     * Builds an unauthenticated control request by stripping all session cookies and auth tokens,
     * used for 3-way differential IDOR verification to prove the resource is not public.
     */
    public HttpExchange buildUnauthenticatedProbeRequest(HttpExchange exchange) {
        if (exchange == null) return null;
        return exchange.toBuilder()
                .exchangeId(java.util.UUID.randomUUID().toString())
                .timestampMillis(System.currentTimeMillis())
                .toolSource("RoleTrace_ACTIVE_PROBE")
                .requestHeader("X-RoleTrace-Actor", "unauthenticated")
                .requestHeader("X-RoleTrace-Probe", "UNAUTH-CONTROL-PROBE")
                .replaceRequestHeader("Authorization", null)
                .replaceRequestHeader("Cookie", null)
                .replaceRequestHeader("X-API-Key", null)
                .replaceRequestHeader("X-Auth-Token", null)
                .build();
    }

    @Override
    public boolean verifyExploit(HttpExchange originalExchange, HttpExchange probeResponse) {
        if (probeResponse == null) return false;
        int status = probeResponse.statusCode();

        // 401 / 403 / 404 indicates ownership or auth was enforced properly
        if (status == 401 || status == 403 || status == 404) return false;

        if (status >= 200 && status < 300) {
            if (com.roletrace.interpreter.TrafficInterpreter.isApplicationError(probeResponse)) {
                return false;
            }
            String body = probeResponse.responseBody();
            if (body != null && !body.isBlank()) {
                String trimmed = body.trim();
                if (trimmed.equals("{}") || trimmed.equals("[]") || trimmed.equals("null")) {
                    return false; // Trivial/empty response is not proof of object leakage
                }
                String lower = trimmed.toLowerCase(Locale.ROOT);
                if (lower.contains("forbidden") || lower.contains("unauthorized")
                        || lower.contains("access denied") || lower.contains("not your object")
                        || lower.contains("permission denied") || (lower.contains("login") && lower.contains("password"))) {
                    return false;
                }
            }
            return true;
        }
        return false;
    }

    private String findAlternateActor(String currentActor) {
        for (String actor : actorCredentials.keySet()) {
            if (!actor.equals(currentActor) && !"unattributed".equals(actor)) {
                return actor;
            }
        }
        return null;
    }
}
