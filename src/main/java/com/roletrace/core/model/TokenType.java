package com.roletrace.core.model;

/**
 * Classification of an extracted artifact (token, credential, identifier) from an HTTP exchange.
 *
 * <p>v2 additions: RESOURCE_ID for IDOR/BOLA detection, API_KEY for key-based auth tracking.</p>
 */
public enum TokenType {
    SESSION_COOKIE,
    BEARER_TOKEN,
    OTP_CODE,
    RESET_TOKEN,
    RECOVERY_TOKEN,
    CSRF_TOKEN,
    REFRESH_TOKEN,
    /** A numeric or UUID object identifier observed in a URL path segment (e.g. /api/accounts/42). */
    RESOURCE_ID,
    /** An API key sent via Authorization header or query parameter. */
    API_KEY,
    UNKNOWN
}
