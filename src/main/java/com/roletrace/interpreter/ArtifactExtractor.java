package com.roletrace.interpreter;

import com.roletrace.core.model.HttpExchange;
import com.roletrace.core.model.TokenType;
import com.roletrace.util.Hashing;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Extracts candidate token/secret artifacts (session cookies, bearer tokens, OTP codes,
 * reset/recovery tokens, CSRF tokens) from an {@link HttpExchange}'s cookies, headers, and
 * JSON/form body, using configurable field-name patterns.
 *
 * <p>This is intentionally a set of transparent, explainable heuristics (field-name matching
 * and structural patterns) rather than a black box, so every extraction can be justified to a
 * reviewer - matching RoleTrace's "explainable, evidence-backed" design goal.</p>
 */
public final class ArtifactExtractor {

    /** One raw extraction result, prior to being registered with the Token Lifecycle Tracker. */
    public static final class ExtractedArtifact {
        public final TokenType type;
        public final String rawValue;
        public final String fieldName;

        public ExtractedArtifact(TokenType type, String rawValue, String fieldName) {
            this.type = type;
            this.rawValue = rawValue;
            this.fieldName = fieldName;
        }

        public String fingerprint() { return Hashing.fingerprint(rawValue); }
        public String redacted() { return Hashing.redactForDisplay(rawValue); }
    }

    private static final Pattern JSON_FIELD = Pattern.compile(
            "\"([A-Za-z0-9_\\-]+)\"\\s*:\\s*\"([^\"]{1,512})\"");
    private static final Pattern FORM_FIELD = Pattern.compile(
            "([A-Za-z0-9_\\-]+)=([^&]{1,512})");
    private static final Pattern SET_COOKIE = Pattern.compile(
            "^\\s*([A-Za-z0-9_\\-]+)=([^;]+)");
    private static final Pattern OTP_LIKE_VALUE = Pattern.compile("^\\d{4,8}$");

    private static final Pattern KNOWN_TRACKER_PATTERN = Pattern.compile(
            "(?i)^(_ga|_gid|_gat|_fbp|_fbc|_hj.*|cf_clearance|__cf_bm|__cfuvid|ajs_.*|intercom.*|amplitude.*|mp_.*|datadog.*|optimizely.*|theme|lang|locale|dark_mode|cookie_consent|notice_banner|visited|timezone|screen_width|currency|guest_id|device_id|s_fid|s_cc|s_sq|twid|personalization_id|ct0|bcookie|bscookie|lidc|attribution_id|client_id|visitor_id|s_vi|_derived_|mbox|_octo|ghcc|cpu_bucket|preferred_color_mode|dotcom_user|color_mode|tz|logged_in|datadome)$");

    private static final List<String> SESSION_FIELD_HINTS = List.of(
            "sessionid", "session_id", "session", "sid", "jsessionid", "phpsessid",
            "connect.sid", "laravel_session", "asp.net_sessionid", "__host-", "__secure-",
            "auth_token", "authtoken", "access_token", "accesstoken", "id_token", "user_session",
            "jwt", "token");
    private static final List<String> OTP_FIELD_HINTS = List.of(
            "otp", "otpcode", "otp_code", "verificationcode", "verification_code",
            "2facode", "2fa_code", "mfacode", "mfa_code", "totp", "sms_code", "smscode");
    private static final List<String> REFRESH_FIELD_HINTS = List.of(
            "refreshtoken", "refresh_token", "refresh-token");
    private static final List<String> RESET_FIELD_HINTS = List.of(
            "resettoken", "reset_token", "password_reset", "resetcode", "reset_code", "pwd_reset",
            "password_reset_token", "reset_key");
    private static final List<String> RECOVERY_FIELD_HINTS = List.of(
            "recoverytoken", "recovery_token", "recoverycode", "recovery_code");
    private static final List<String> CSRF_FIELD_HINTS = List.of(
            "csrf", "csrftoken", "csrf_token", "xsrf-token", "x-csrf-token");

    public List<ExtractedArtifact> extractFromRequest(HttpExchange ex) {
        List<ExtractedArtifact> found = new ArrayList<>();
        extractHeaders(ex.requestHeaders(), found);
        extractBodyFields(ex.requestBody(), ex.path(), found);
        return found;
    }

    public List<ExtractedArtifact> extractFromResponse(HttpExchange ex) {
        List<ExtractedArtifact> found = new ArrayList<>();
        String setCookie = ex.responseHeader("Set-Cookie");
        if (setCookie != null) {
            for (String cookiePart : setCookie.split("\\n")) {
                Matcher m = SET_COOKIE.matcher(cookiePart);
                if (m.find()) {
                    String name = m.group(1);
                    String value = m.group(2);
                    TokenType type = classifyCookie(name, value);
                    if (type != TokenType.UNKNOWN) {
                        found.add(new ExtractedArtifact(type, value, name));
                    }
                }
            }
        }
        extractBodyFields(ex.responseBody(), ex.path(), found);
        return found;
    }

    private void extractHeaders(Map<String, String> headers, List<ExtractedArtifact> found) {
        for (Map.Entry<String, String> e : headers.entrySet()) {
            String name = e.getKey();
            String value = e.getValue();
            if (name.equalsIgnoreCase("Authorization") && value != null) {
                if (value.regionMatches(true, 0, "Bearer ", 0, 7)) {
                    found.add(new ExtractedArtifact(TokenType.BEARER_TOKEN, value.substring(7).trim(), name));
                }
            } else if (name.equalsIgnoreCase("Cookie") && value != null) {
                for (String pair : value.split(";")) {
                    String[] kv = pair.trim().split("=", 2);
                    if (kv.length == 2) {
                        TokenType type = classifyCookie(kv[0], kv[1]);
                        if (type != TokenType.UNKNOWN) {
                            found.add(new ExtractedArtifact(type, kv[1], kv[0]));
                        }
                    }
                }
            } else if (matchesAny(name, REFRESH_FIELD_HINTS)) {
                found.add(new ExtractedArtifact(TokenType.REFRESH_TOKEN, value, name));
            } else if (matchesAny(name, CSRF_FIELD_HINTS)) {
                found.add(new ExtractedArtifact(TokenType.CSRF_TOKEN, value, name));
            }
        }
    }

    private void extractBodyFields(String body, String path, List<ExtractedArtifact> found) {
        if (body == null || body.isEmpty()) return;
        boolean isResetEndpoint = path != null && (path.toLowerCase().contains("reset")
                || path.toLowerCase().contains("forgot") || path.toLowerCase().contains("recovery"));
        String trimmed = body.trim();
        if (trimmed.startsWith("{")) {
            Matcher m = JSON_FIELD.matcher(body);
            while (m.find()) {
                classifyAndAdd(m.group(1), m.group(2), isResetEndpoint, found);
            }
        } else {
            Matcher m = FORM_FIELD.matcher(body);
            while (m.find()) {
                classifyAndAdd(m.group(1), decodeUrl(m.group(2)), isResetEndpoint, found);
            }
        }
    }

    private void classifyAndAdd(String fieldName, String value, boolean isResetEndpoint, List<ExtractedArtifact> found) {
        if (fieldName == null || value == null || value.isBlank()) return;
        String lower = fieldName.toLowerCase();

        // 1. Strict OTP Code Classification: Value must be 4-8 digits, and field name must be an OTP hint or non-status code
        boolean isNumericOtp = OTP_LIKE_VALUE.matcher(value.trim()).matches();
        boolean isOtpField = matchesAny(lower, OTP_FIELD_HINTS)
            || ((lower.equals("code") || lower.equals("user_code") || lower.equals("security_code") || lower.equals("auth_code") || lower.equals("verification"))
                && !lower.contains("status") && !lower.contains("error") && !lower.contains("country") && !lower.contains("postal")
                && !lower.contains("currency") && !lower.contains("http") && !lower.contains("result") && !lower.contains("response")
                && !lower.contains("zip") && !lower.contains("product") && !lower.contains("item") && !lower.contains("color") && !lower.contains("lang"));

        if (isNumericOtp && isOtpField) {
            found.add(new ExtractedArtifact(TokenType.OTP_CODE, value.trim(), fieldName));
        } else if (matchesAny(lower, RECOVERY_FIELD_HINTS)) {
            found.add(new ExtractedArtifact(TokenType.RECOVERY_TOKEN, value, fieldName));
        } else if (matchesAny(lower, REFRESH_FIELD_HINTS)) {
            found.add(new ExtractedArtifact(TokenType.REFRESH_TOKEN, value, fieldName));
        } else if (matchesAny(lower, RESET_FIELD_HINTS) || (isResetEndpoint && (lower.equals("token") || lower.equals("code")))) {
            found.add(new ExtractedArtifact(TokenType.RESET_TOKEN, value, fieldName));
        } else if (matchesAny(lower, CSRF_FIELD_HINTS)) {
            found.add(new ExtractedArtifact(TokenType.CSRF_TOKEN, value, fieldName));
        } else if (matchesAny(lower, SESSION_FIELD_HINTS)) {
            found.add(new ExtractedArtifact(TokenType.SESSION_COOKIE, value, fieldName));
        }
    }

    private TokenType classifyCookie(String name, String value) {
        if (name == null || name.isBlank()) return TokenType.UNKNOWN;
        if (KNOWN_TRACKER_PATTERN.matcher(name).matches()) {
            return TokenType.UNKNOWN; // Known analytics/marketing/CDN tracking cookie
        }
        String lower = name.toLowerCase();
        if (matchesAny(lower, REFRESH_FIELD_HINTS)) return TokenType.REFRESH_TOKEN;
        if (matchesAny(lower, CSRF_FIELD_HINTS)) return TokenType.CSRF_TOKEN;
        if (matchesAny(lower, SESSION_FIELD_HINTS)) return TokenType.SESSION_COOKIE;

        // For non-standard cookie names, only classify as SESSION_COOKIE if high entropy (>2.8) and length >= 16
        if (value != null && value.length() >= 16 && com.roletrace.util.Entropy.bitsPerCharacter(value) >= 2.8) {
            return TokenType.SESSION_COOKIE;
        }
        return TokenType.UNKNOWN;
    }

    private boolean matchesAny(String candidate, List<String> hints) {
        String lower = candidate.toLowerCase();
        for (String h : hints) {
            if (h.length() <= 3) {
                if (lower.equals(h) || lower.startsWith(h + "_") || lower.startsWith(h + "-")
                        || lower.endsWith("_" + h) || lower.endsWith("-" + h)) {
                    return true;
                }
            } else {
                if (lower.contains(h)) return true;
            }
        }
        return false;
    }

    private String decodeUrl(String v) {
        try {
            return java.net.URLDecoder.decode(v, "UTF-8");
        } catch (Exception e) {
            return v;
        }
    }
}
