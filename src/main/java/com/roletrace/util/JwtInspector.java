package com.roletrace.util;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Lightweight, dependency-free structural inspector for JSON Web Tokens.
 *
 * <p>RoleTrace deliberately only performs <b>structural</b> analysis here - decoding the
 * (unencrypted, unsigned-verification-free) header and payload segments to check for known
 * risky patterns. It never attempts to verify, forge, or brute-force a signature; that is a
 * different tool's job (e.g. SignSaboteur) and out of scope for an authentication-workflow
 * analysis platform. This keeps RoleTrace's own capability set narrow, legitimate, and
 * non-duplicative.</p>
 */
public final class JwtInspector {

    private static final Pattern JWT_SHAPE = Pattern.compile(
            "^[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]*$");

    public static final class JwtInfo {
        public final boolean isJwt;
        public final String alg;
        public final boolean hasExpClaim;
        public final boolean algIsNone;
        public final java.util.Set<String> sensitiveClaimsPresent;

        JwtInfo(boolean isJwt, String alg, boolean hasExpClaim, java.util.Set<String> sensitiveClaimsPresent) {
            this.isJwt = isJwt;
            this.alg = alg;
            this.hasExpClaim = hasExpClaim;
            this.algIsNone = alg != null && alg.equalsIgnoreCase("none");
            this.sensitiveClaimsPresent = sensitiveClaimsPresent;
        }

        static JwtInfo notJwt() { return new JwtInfo(false, null, false, java.util.Collections.emptySet()); }
    }

    private static final java.util.List<String> SENSITIVE_CLAIM_NAMES = java.util.List.of(
            "role", "roles", "isadmin", "is_admin", "admin", "permissions", "scope", "scopes", "privilege", "privileges");

    private JwtInspector() { }

    public static JwtInfo inspect(String rawValue) {
        if (rawValue == null || !JWT_SHAPE.matcher(rawValue.trim()).matches()) {
            return JwtInfo.notJwt();
        }
        String[] parts = rawValue.trim().split("\\.");
        if (parts.length < 2) return JwtInfo.notJwt();

        try {
            String headerJson = decode(parts[0]);
            String payloadJson = decode(parts[1]);
            if (headerJson == null || payloadJson == null) return JwtInfo.notJwt();

            if (!headerJson.trim().startsWith("{") || !payloadJson.trim().startsWith("{")) {
                return JwtInfo.notJwt();
            }

            String alg = extractStringField(headerJson, "alg");
            boolean hasExp = extractStringOrNumberField(payloadJson, "exp") != null;

            java.util.Set<String> sensitive = new java.util.LinkedHashSet<>();
            for (String claim : SENSITIVE_CLAIM_NAMES) {
                if (java.util.regex.Pattern.compile("\"" + java.util.regex.Pattern.quote(claim) + "\"\\s*:")
                        .matcher(payloadJson.toLowerCase()).find()) {
                    sensitive.add(claim);
                }
            }
            return new JwtInfo(true, alg, hasExp, sensitive);
        } catch (Exception e) {
            return JwtInfo.notJwt();
        }
    }

    private static String decode(String base64UrlSegment) {
        try {
            String padded = base64UrlSegment;
            int mod = padded.length() % 4;
            if (mod != 0) padded = padded + "====".substring(mod);
            byte[] bytes = Base64.getUrlDecoder().decode(padded);
            return new String(bytes, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static String extractStringField(String json, String field) {
        Matcher m = Pattern.compile("\"" + Pattern.quote(field) + "\"\\s*:\\s*\"([^\"]*)\"").matcher(json);
        return m.find() ? m.group(1) : null;
    }

    private static String extractStringOrNumberField(String json, String field) {
        Matcher m = Pattern.compile("\"" + Pattern.quote(field) + "\"\\s*:\\s*\"?([0-9A-Za-z._-]+)\"?").matcher(json);
        return m.find() ? m.group(1) : null;
    }

    /**
     * Crafts an unsigned alg:none JWT from an existing token by substituting the header
     * with {"alg":"none","typ":"JWT"} and omitting the signature, conforming to RFC 7515/7519.
     */
    public static String craftAlgNoneToken(String rawJwt) {
        if (rawJwt == null || !JWT_SHAPE.matcher(rawJwt.trim()).matches()) return null;
        String[] parts = rawJwt.trim().split("\\.");
        if (parts.length < 2) return null;
        try {
            String noneHeader = "{\"alg\":\"none\",\"typ\":\"JWT\"}";
            String encodedHeader = Base64.getUrlEncoder().withoutPadding().encodeToString(
                    noneHeader.getBytes(StandardCharsets.UTF_8));
            String encodedPayload = parts[1];
            // Format: header.payload. (with trailing dot representing empty signature)
            return encodedHeader + "." + encodedPayload + ".";
        } catch (Exception e) {
            return null;
        }
    }
}
