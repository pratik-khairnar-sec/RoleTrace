package com.roletrace.prober;

import com.roletrace.core.model.AuthEvent;
import com.roletrace.core.model.HttpExchange;

/**
 * Standard interface for autonomous active verification probes.
 */
public interface ActiveProbe {

    /** Identifier for the probe type (e.g. OTP_REPLAY, LOGOUT_INVALIDATION). */
    String probeType();

    /** Checks whether the observed event and exchange match the criteria for this probe. */
    boolean shouldProbe(AuthEvent event, HttpExchange exchange);

    /** Constructs the probe request HTTP exchange to be dispatched. */
    HttpExchange buildProbeRequest(AuthEvent event, HttpExchange exchange);

    /** Analyzes the server's probe response to verify whether an active exploit succeeded. */
    boolean verifyExploit(HttpExchange originalExchange, HttpExchange probeResponse);
}
