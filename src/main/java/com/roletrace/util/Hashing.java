package com.roletrace.util;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/**
 * Produces stable, non-reversible fingerprints for sensitive artifacts (session cookies,
 * bearer tokens, OTP codes, reset tokens) so that RoleTrace can track identity and reuse
 * of a secret WITHOUT ever persisting or displaying the raw secret value.
 *
 * A per-run random salt is used so fingerprints cannot be correlated across separate
 * RoleTrace sessions/exports, and cannot be reversed via rainbow tables even for short
 * low-entropy values such as 4-6 digit OTP codes.
 */
public final class Hashing {

    private static final String RUN_SALT = java.util.UUID.randomUUID().toString();

    private Hashing() { }

    public static String fingerprint(String rawValue) {
        if (rawValue == null) return "null";
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update(RUN_SALT.getBytes(StandardCharsets.UTF_8));
            byte[] hash = digest.digest(rawValue.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < 10 && i < hash.length; i++) {
                sb.append(String.format("%02x", hash[i]));
            }
            return sb.toString();
        } catch (NoSuchAlgorithmException e) {
            // SHA-256 is guaranteed present on every JVM; this is unreachable in practice.
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    /**
     * Deterministic, unsalted full 64-character lowercase SHA-256 hex digest.
     * Use ONLY for non-secret structural keys (e.g. finding deduplication fingerprints
     * and tamper-evident audit hash chains) that must remain verifiable across sessions.
     * For secrets/tokens/OTPs, use {@link #fingerprint(String)} instead.
     */
    public static String sha256Hex(String rawValue) {
        String input = rawValue == null ? "" : rawValue;
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(input.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder(64);
            for (byte b : hash) {
                sb.append(String.format("%02x", b));
            }
            return sb.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    /** Redacts a raw secret for safe display/reporting, keeping only a short non-identifying prefix. */
    public static String redactForDisplay(String rawValue) {
        if (rawValue == null || rawValue.isEmpty()) return "<empty>";
        int keep = Math.min(3, rawValue.length());
        return rawValue.substring(0, keep) + "***REDACTED(" + fingerprint(rawValue) + ")";
    }
}
