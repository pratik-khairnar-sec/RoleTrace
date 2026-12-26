package com.roletrace.prober;

import com.roletrace.core.model.AuthEvent;
import com.roletrace.core.model.HttpExchange;

import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Autonomous active probe for CORS Credential Leakage (CWE-942).
 *
 * <p>Probes sensitive authenticated endpoints by sending an arbitrary attacker-controlled
 * {@code Origin: https://attacker.roletrace-probe.com}. If the server reflects this origin in
 * {@code Access-Control-Allow-Origin} while setting {@code Access-Control-Allow-Credentials: true},
 * it produces indisputable proof of an exploit enabling full cross-origin data theft.</p>
 */
public final class ActiveCorsProbe implements ActiveProbe {

    public static final String ATTACKER_ORIGIN = "https://attacker.roletrace-probe.com";
    private final Set<String> probedEndpoints = ConcurrentHashMap.newKeySet();

    @Override
    public String probeType() {
        return "CORS_REFLECTION";
    }

    @Override
    public boolean shouldProbe(AuthEvent event, HttpExchange exchange) {
        if (exchange == null) return false;
        String path = exchange.path();
        String host = exchange.host();
        if (path == null || host == null) return false;

        // Only probe 2xx responses on API or authenticated endpoints
        if (exchange.statusCode() < 200 || exchange.statusCode() >= 300) return false;
        if (path.endsWith(".css") || path.endsWith(".js") || path.endsWith(".png") || path.endsWith(".ico")) return false;

        boolean hasAuth = exchange.requestHeader("Authorization") != null
                || exchange.requestHeader("Cookie") != null
                || path.contains("/api/");
        if (!hasAuth) return false;

        String key = host + "|" + path.split("\\?")[0];
        return probedEndpoints.add(key);
    }

    @Override
    public HttpExchange buildProbeRequest(AuthEvent event, HttpExchange exchange) {
        return exchange.toBuilder()
                .exchangeId(java.util.UUID.randomUUID().toString())
                .timestampMillis(System.currentTimeMillis())
                .toolSource("RoleTrace_ACTIVE_PROBE")
                .replaceRequestHeader("Origin", ATTACKER_ORIGIN)
                .requestHeader("X-RoleTrace-Probe", "CORS-REFLECTION")
                .build();
    }

    @Override
    public boolean verifyExploit(HttpExchange originalExchange, HttpExchange probeResponse) {
        if (probeResponse == null) return false;

        String acao = probeResponse.responseHeader("Access-Control-Allow-Origin");
        if (acao == null) return false;
        acao = acao.trim();

        String acac = probeResponse.responseHeader("Access-Control-Allow-Credentials");
        boolean credsAllowed = "true".equalsIgnoreCase(acac != null ? acac.trim() : "");
        if (!credsAllowed) return false;

        return ATTACKER_ORIGIN.equalsIgnoreCase(acao) || "null".equalsIgnoreCase(acao);
    }
}
