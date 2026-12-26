package com.roletrace.core.model;

/**
 * How strong the evidence behind a finding is. RoleTrace only ever emits CONFIRMED or LIKELY
 * findings for hard invariant violations backed by direct request/response evidence; HEURISTIC
 * is reserved for patterns that are suspicious but need human confirmation (e.g. apparent
 * missing rate-limiting inferred from response timing/status alone).
 */
public enum Confidence {
    HEURISTIC,
    LIKELY,
    CONFIRMED
}
