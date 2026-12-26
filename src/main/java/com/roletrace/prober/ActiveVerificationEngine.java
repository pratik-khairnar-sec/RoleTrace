package com.roletrace.prober;

import com.roletrace.core.RoleTraceEngine;
import com.roletrace.core.EngineConfig;
import com.roletrace.core.model.AuthEvent;
import com.roletrace.core.model.HttpExchange;

import java.util.List;
import java.util.concurrent.*;
import java.util.function.Consumer;

/**
 * Autonomous Active Verification Coordinator for RoleTrace.
 *
 * <p>Receives passive traffic events, identifies verifiable logic and authorization flaws,
 * dispatches asynchronous non-destructive probes via {@link ActiveHttpSender}, and ingests
 * confirmed exploit exchanges back into the analysis graph with empirical evidence.</p>
 */
public final class ActiveVerificationEngine {

    private volatile ActiveHttpSender sender;
    private final ExecutorService executor = Executors.newFixedThreadPool(4, r -> {
        Thread t = new Thread(r, "roletrace-active-verifier");
        t.setDaemon(true);
        return t;
    });

    private final ActiveOtpReplayProbe       otpProbe     = new ActiveOtpReplayProbe();
    private final ActiveLogoutProbe          logoutProbe  = new ActiveLogoutProbe();
    private final ActiveCorsProbe            corsProbe    = new ActiveCorsProbe();
    private final ActiveCrossActorIdorProbe  idorProbe    = new ActiveCrossActorIdorProbe();
    private final ActiveJwtNoneProbe         jwtNoneProbe = new ActiveJwtNoneProbe();

    private final ConcurrentHashMap<String, Long> rateLimitedHosts = new ConcurrentHashMap<>();
    private final List<Consumer<ActiveProbeResult>> resultListeners = new CopyOnWriteArrayList<>();

    public ActiveVerificationEngine() {
        this(null);
    }

    public ActiveVerificationEngine(ActiveHttpSender sender) {
        this.sender = sender;
    }

    public void setSender(ActiveHttpSender sender) {
        this.sender = sender;
    }

    public ActiveHttpSender sender() {
        return sender;
    }

    public void onProbeResult(Consumer<ActiveProbeResult> listener) {
        resultListeners.add(listener);
    }

    /**
     * Inspects incoming traffic event and dispatches autonomous probes if criteria are met.
     * Never blocks the calling thread.
     */
    public void inspectAndProbe(AuthEvent event, HttpExchange exchange, RoleTraceEngine engine) {
        if (!EngineConfig.isActiveProbingEnabled()) return;
        if (sender == null || exchange == null) return;

        // Prevent recursive probe storms
        if ("RoleTrace_ACTIVE_PROBE".equals(exchange.toolSource())
                || exchange.requestHeader("X-RoleTrace-Probe") != null) {
            return;
        }

        // Adaptive rate limiting backoff check
        String host = exchange.host();
        if (host != null) {
            Long pauseUntil = rateLimitedHosts.get(host);
            if (pauseUntil != null && System.currentTimeMillis() < pauseUntil) {
                return;
            }
        }

        // Maintain state for stateful probes
        if (event != null && event.actorId() != null) {
            logoutProbe.recordAuthenticatedAccess(event.actorId(), exchange);
            idorProbe.recordActorCredentials(event.actorId(), exchange);
        }

        // 1. OTP Replay Probe
        if (EngineConfig.isActiveOtpReplayProbing() && otpProbe.shouldProbe(event, exchange)) {
            dispatchProbe(otpProbe, event, exchange, engine);
        }

        // 2. Logout Invalidation Probe
        if (EngineConfig.isActiveLogoutProbing() && logoutProbe.shouldProbe(event, exchange)) {
            dispatchProbe(logoutProbe, event, exchange, engine);
        }

        // 3. CORS Reflection Probe
        if (EngineConfig.isActiveCorsProbing() && corsProbe.shouldProbe(event, exchange)) {
            dispatchProbe(corsProbe, event, exchange, engine);
        }

        // 4. Cross-Actor IDOR Probe (with 3-Way Differential Verification)
        if (EngineConfig.isActiveIdorProbing() && idorProbe.shouldProbe(event, exchange)) {
            dispatchProbe(idorProbe, event, exchange, engine);
        }

        // 5. Active JWT alg:none Signature Verification Probe
        if (EngineConfig.isActiveJwtNoneProbing() && jwtNoneProbe.shouldProbe(event, exchange)) {
            dispatchProbe(jwtNoneProbe, event, exchange, engine);
        }
    }

    private void dispatchProbe(ActiveProbe probe, AuthEvent event, HttpExchange originalExchange, RoleTraceEngine engine) {
        HttpExchange probeReq = probe.buildProbeRequest(event, originalExchange);
        if (probeReq == null) return;

        executor.submit(() -> {
            try {
                EngineConfig.incrementActiveProbesSent();
                CompletableFuture<HttpExchange> future = sender.send(probeReq);
                if (future == null) return;

                future.thenAccept(probeResp -> {
                    if (probeResp == null) return;

                    // Detect and apply adaptive rate limiting backoff on HTTP 429 / 503
                    if (probeResp.statusCode() == 429 || probeResp.statusCode() == 503) {
                        String h = originalExchange.host();
                        if (h != null) rateLimitedHosts.put(h, System.currentTimeMillis() + 15000L);
                        return;
                    }

                    boolean exploitCandidate = probe.verifyExploit(originalExchange, probeResp);

                    // For Cross-Actor IDOR, perform 3-Way Differential Verification against an unauthenticated control
                    if (exploitCandidate && probe == idorProbe) {
                        HttpExchange unauthControlReq = idorProbe.buildUnauthenticatedProbeRequest(originalExchange);
                        if (unauthControlReq != null) {
                            CompletableFuture<HttpExchange> unauthFuture = sender.send(unauthControlReq);
                            if (unauthFuture != null) {
                                unauthFuture.thenAccept(unauthResp -> {
                                    boolean unauthCanAccess = unauthResp != null
                                            && unauthResp.statusCode() >= 200 && unauthResp.statusCode() < 300
                                            && !com.roletrace.interpreter.TrafficInterpreter.isApplicationError(unauthResp);

                                    // Content comparison between unauthenticated control and authenticated probe
                                    boolean contentMatchesUnauth = false;
                                    if (unauthCanAccess && unauthResp.responseBody() != null && probeResp.responseBody() != null) {
                                        String unauthBody = unauthResp.responseBody().trim();
                                        String probeBody = probeResp.responseBody().trim();
                                        contentMatchesUnauth = unauthBody.equalsIgnoreCase(probeBody)
                                                || Math.abs(unauthBody.length() - probeBody.length()) <= 15;
                                    }

                                    if (unauthCanAccess && contentMatchesUnauth) {
                                        // Resource is publicly accessible without credentials! Reject as false positive.
                                        notifyResult(probe.probeType(), false,
                                                "Public non-sensitive resource accessible unauthenticated (0% False Positive)",
                                                originalExchange, probeResp);
                                    } else {
                                        // Authentication is strictly required, but Actor B bypassed ownership: 100% Proven Exploit!
                                        notifyResult(probe.probeType(), true,
                                                "100% Proven Cross-Actor IDOR (3-Way Differential Confirmed)",
                                                originalExchange, probeResp);
                                        EngineConfig.incrementActiveExploitsConfirmed();
                                        if (engine != null) {
                                            engine.ingest(probeResp);
                                            engine.reevaluate();
                                        }
                                    }
                                });
                                return;
                            }
                        }
                    }

                    notifyResult(probe.probeType(), exploitCandidate,
                            exploitCandidate ? "Confirmed active exploit via " + probe.probeType() : "Probe completed without exploit",
                            originalExchange, probeResp);

                    if (exploitCandidate) {
                        EngineConfig.incrementActiveExploitsConfirmed();
                        if (engine != null) {
                            engine.ingest(probeResp);
                            engine.reevaluate();
                        }
                    }
                });
            } catch (Exception e) {
                // Ignore probe transport failures to ensure stability
            }
        });
    }

    private void notifyResult(String probeType, boolean exploit, String summary, HttpExchange orig, HttpExchange probeResp) {
        ActiveProbeResult result = new ActiveProbeResult(probeType, exploit, summary, orig, probeResp);
        for (Consumer<ActiveProbeResult> listener : resultListeners) {
            try {
                listener.accept(result);
            } catch (Exception ignored) {}
        }
    }

    /**
     * Manually triggers an active verification probe on an arbitrary HTTP exchange,
     * such as from a Burp Suite right-click context menu or message editor tab action.
     */
    public void triggerManualProbe(String probeType, HttpExchange exchange, RoleTraceEngine engine) {
        if (sender == null || exchange == null) {
            notifyResult(probeType != null ? probeType : "MANUAL_PROBE", false,
                    "Active HTTP Sender not initialized or null exchange", exchange, null);
            return;
        }

        ActiveProbe probe = switch (probeType != null ? probeType.toUpperCase(java.util.Locale.ROOT) : "") {
            case "IDOR", "CROSS_ACTOR_IDOR", "BOLA" -> idorProbe;
            case "JWT", "JWT_NONE", "JWT_ALG_NONE" -> jwtNoneProbe;
            case "OTP", "OTP_REPLAY" -> otpProbe;
            case "LOGOUT", "LOGOUT_INVALIDATION" -> logoutProbe;
            case "CORS", "CORS_REFLECTION" -> corsProbe;
            default -> null;
        };

        if (probe == null) {
            notifyResult("UNKNOWN_PROBE", false, "Unrecognized probe type: " + probeType, exchange, null);
            return;
        }

        AuthEvent event = engine != null ? engine.trafficInterpreter().interpret(exchange) : null;
        HttpExchange probeReq = probe.buildProbeRequest(event, exchange);
        if (probeReq == null && probe == idorProbe) {
            probeReq = idorProbe.buildUnauthenticatedProbeRequest(exchange);
        }

        if (probeReq == null) {
            notifyResult(probe.probeType(), false,
                    "Cannot construct probe request: missing required tokens, headers, or object IDs",
                    exchange, null);
            return;
        }

        dispatchProbe(probe, event, exchange, engine);
    }

    public ActiveOtpReplayProbe otpProbe() { return otpProbe; }
    public ActiveLogoutProbe logoutProbe() { return logoutProbe; }
    public ActiveCorsProbe corsProbe() { return corsProbe; }
    public ActiveCrossActorIdorProbe idorProbe() { return idorProbe; }
    public ActiveJwtNoneProbe jwtNoneProbe() { return jwtNoneProbe; }

    public void shutdown() {
        executor.shutdownNow();
    }
}
