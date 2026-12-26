package com.roletrace.prober;

import com.roletrace.core.model.HttpExchange;

/**
 * Result record representing the outcome of an autonomous probe.
 */
public record ActiveProbeResult(
    String probeType,
    boolean exploitConfirmed,
    String description,
    HttpExchange originalExchange,
    HttpExchange probeExchange
) {}
