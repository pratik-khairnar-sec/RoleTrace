package com.roletrace.interpreter;

import com.roletrace.core.model.*;
import com.roletrace.tracker.TokenLifecycleTracker;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Classifies raw {@link HttpExchange}s into {@link AuthEvent}s.
 *
 * <p><b>Design note on actor attribution:</b> correctly attributing an HTTP request to a
 * logical "actor" (a specific test identity/session) purely from passive traffic is an
 * inherently heuristic problem - two different browser tabs can share the same client IP,
 * and a single user can hold several concurrent session tokens. RoleTrace resolves this the
 * same transparent way rather than pretending to solve it perfectly:</p>
 * <ol>
 *   <li>If the request carries an explicit {@code X-RoleTrace-Actor} header (set by the tester,
 *       e.g. via a Burp match/replace rule per Repeater tab), that value is used directly.</li>
 *   <li>Otherwise, the fingerprint of the current session/bearer token on the request is used
 *       as the actor id, so the same session is always mapped to the same actor.</li>
 *   <li>Otherwise, falls back to a single {@code "unattributed"} actor bucket.</li>
 * </ol>
 * <p>This is documented in the README as a known limitation with a concrete mitigation, rather
 * than silently guessing and presenting the guess as fact.</p>
 */
public final class TrafficInterpreter {

    private static final Pattern LOGIN_PATH = Pattern.compile(
            "(?i)(/login|/signin|/sign-in|/auth/login|/session|/authenticate)");
    private static final Pattern OTP_PATH = Pattern.compile(
            "(?i)(/otp|/2fa|/mfa|/verify|/verify-code|/totp|/challenge)");
    private static final Pattern RESET_REQUEST_PATH = Pattern.compile(
            "(?i)(/forgot-password|/forgot_password|/password/forgot|/reset-password/request|/request-reset)");
    private static final Pattern RESET_CONFIRM_PATH = Pattern.compile(
            "(?i)(/reset-password|/reset_password|/password/reset)");
    private static final Pattern RECOVERY_PATH = Pattern.compile(
            "(?i)(/account/recover|/recovery|/account-recovery)");
    private static final Pattern LOGOUT_PATH = Pattern.compile(
            "(?i)(/logout|/signout|/sign-out)");
    private static final Pattern PASSWORD_CHANGE_PATH = Pattern.compile(
            "(?i)(/change-password|/change_password|/account/password)");
    private static final Pattern REFRESH_PATH = Pattern.compile(
            "(?i)(/token/refresh|/refresh-token|/oauth/token)");

    private final ArtifactExtractor extractor = new ArtifactExtractor();
    private final TokenLifecycleTracker tracker;
    private final Map<String, String> actorAliases = new java.util.concurrent.ConcurrentHashMap<>();

    public TrafficInterpreter(TokenLifecycleTracker tracker) {
        this.tracker = tracker;
    }

    public void registerActorAlias(String rawFingerprintOrToken, String alias) {
        if (rawFingerprintOrToken != null && alias != null) {
            actorAliases.put(rawFingerprintOrToken, alias);
        }
    }

    public void registerActorAliasForExchange(HttpExchange ex, String alias) {
        if (ex == null || alias == null) return;
        List<ArtifactExtractor.ExtractedArtifact> artifacts = extractor.extractFromRequest(ex);
        for (ArtifactExtractor.ExtractedArtifact a : artifacts) {
            if (a.type == TokenType.BEARER_TOKEN || a.type == TokenType.SESSION_COOKIE) {
                actorAliases.put(a.fingerprint(), alias);
                actorAliases.put("actor-" + a.fingerprint(), alias);
            }
        }
    }

    public Map<String, String> actorAliases() {
        return Collections.unmodifiableMap(actorAliases);
    }

    public AuthEvent interpret(HttpExchange ex) {
        return interpret(ex, FlowState.ANONYMOUS);
    }

    public AuthEvent interpret(HttpExchange ex, FlowState currentStateForActor) {
        String actorId = resolveActorId(ex);
        boolean carriesSessionCredential = extractor.extractFromRequest(ex).stream()
                .anyMatch(a -> a.type == TokenType.SESSION_COOKIE || a.type == TokenType.BEARER_TOKEN);
        Classification c = classify(ex, currentStateForActor, carriesSessionCredential);

        List<TokenArtifact> observed = new ArrayList<>();
        for (ArtifactExtractor.ExtractedArtifact a : extractor.extractFromRequest(ex)) {
            observed.add(tracker.observeUse(a, actorId, ex.timestampMillis(), currentStateForActor));
        }
        for (ArtifactExtractor.ExtractedArtifact a : extractor.extractFromResponse(ex)) {
            observed.add(tracker.observeIssuance(a, actorId, ex.timestampMillis(), c.resultingState));
        }

        return new AuthEvent(
                "evt-" + ex.exchangeId(),
                c.type,
                ex,
                actorId,
                observed,
                c.resultingState,
                c.confidence
        );
    }

    /** Public so callers (e.g. {@code RoleTraceEngine}) can look up an exchange's current flow state before interpreting it. */
    public String resolveActorId(HttpExchange ex) {
        String explicit = ex.requestHeader("X-RoleTrace-Actor");
        if (explicit != null && !explicit.isBlank()) return explicit;

        List<ArtifactExtractor.ExtractedArtifact> artifacts = extractor.extractFromRequest(ex);

        // 1. Highest priority: Explicit Authorization Bearer token
        for (ArtifactExtractor.ExtractedArtifact a : artifacts) {
            if (a.type == TokenType.BEARER_TOKEN) {
                String alias = actorAliases.get(a.fingerprint());
                if (alias != null) return alias;
                alias = actorAliases.get("actor-" + a.fingerprint());
                if (alias != null) return alias;
                return "actor-" + a.fingerprint();
            }
        }

        // 2. Second priority: Explicit high-confidence session cookies
        ArtifactExtractor.ExtractedArtifact fallbackCookie = null;
        for (ArtifactExtractor.ExtractedArtifact a : artifacts) {
            if (a.type == TokenType.SESSION_COOKIE) {
                String nameLower = a.fieldName.toLowerCase();
                if (nameLower.contains("session") || nameLower.contains("sid") || nameLower.contains("auth")
                        || nameLower.contains("jwt") || nameLower.contains("token") || nameLower.startsWith("__host") || nameLower.startsWith("__secure")) {
                    String alias = actorAliases.get(a.fingerprint());
                    if (alias != null) return alias;
                    alias = actorAliases.get("actor-" + a.fingerprint());
                    if (alias != null) return alias;
                    return "actor-" + a.fingerprint();
                }
                if (fallbackCookie == null) fallbackCookie = a;
            }
        }

        if (fallbackCookie != null) {
            String alias = actorAliases.get(fallbackCookie.fingerprint());
            if (alias != null) return alias;
            alias = actorAliases.get("actor-" + fallbackCookie.fingerprint());
            if (alias != null) return alias;
            return "actor-" + fallbackCookie.fingerprint();
        }

        return "unattributed";
    }

    private static final class Classification {
        AuthEventType type;
        FlowState resultingState;
        double confidence;

        Classification(AuthEventType type, FlowState resultingState, double confidence) {
            this.type = type;
            this.resultingState = resultingState;
            this.confidence = confidence;
        }
    }

    public static boolean isApplicationError(HttpExchange ex) {
        if (ex == null) return false;
        if (ex.statusCode() >= 400) return true;
        String body = ex.responseBody();
        if (body == null || body.isBlank()) return false;
        String lower = body.toLowerCase();

        // Detect business logic errors returned under HTTP 200 (SPAs, Next.js, GraphQL)
        if (lower.contains("\"error\":") || lower.contains("\"errors\":") || lower.contains("\"err\":")) {
            if (lower.contains("unauthorized") || lower.contains("unauthenticated")
                    || lower.contains("forbidden") || lower.contains("access denied")
                    || lower.contains("invalid") || lower.contains("failed")
                    || lower.contains("expired") || lower.contains("incorrect")
                    || lower.contains("not found") || lower.contains("not permitted")
                    || lower.contains("wrong code") || lower.contains("bad credentials")) {
                return true;
            }
        }
        if (lower.contains("\"success\":false") || lower.contains("\"success\": false")
                || lower.contains("\"status\":\"error\"") || lower.contains("\"status\": \"error\"")
                || lower.contains("\"status\":\"fail\"") || lower.contains("\"status\": \"fail\"")
                || lower.contains("\"status\":401") || lower.contains("\"status\": 401")
                || lower.contains("\"status\":403") || lower.contains("\"status\": 403")
                || lower.contains("\"statusCode\":401") || lower.contains("\"statusCode\": 401")
                || lower.contains("\"statusCode\":403") || lower.contains("\"statusCode\": 403")
                || lower.contains("\"authenticated\":false") || lower.contains("\"authenticated\": false")
                || lower.contains("\"authorized\":false") || lower.contains("\"authorized\": false")) {
            return true;
        }
        return false;
    }

    private Classification classify(HttpExchange ex, FlowState current, boolean carriesSessionCredential) {
        String path = ex.path() == null ? "" : ex.path();
        boolean appError = isApplicationError(ex);
        boolean ok = ex.statusCode() >= 200 && ex.statusCode() < 300 && !appError;
        boolean redirect = ex.statusCode() >= 300 && ex.statusCode() < 400;
        boolean clientErr = (ex.statusCode() >= 400 && ex.statusCode() < 500) || appError;
        boolean success = ok || redirect;

        if (LOGOUT_PATH.matcher(path).find()) {
            return new Classification(AuthEventType.LOGOUT, FlowState.SESSION_TERMINATED, 0.9);
        }
        if (PASSWORD_CHANGE_PATH.matcher(path).find() && !"GET".equalsIgnoreCase(ex.method())) {
            return new Classification(AuthEventType.PASSWORD_CHANGE,
                    success ? FlowState.AUTHENTICATED : current, success ? 0.85 : 0.5);
        }
        if (RESET_CONFIRM_PATH.matcher(path).find() && !"GET".equalsIgnoreCase(ex.method())) {
            return new Classification(AuthEventType.PASSWORD_RESET_CONFIRM,
                    success ? FlowState.ANONYMOUS : FlowState.PASSWORD_RESET_PENDING, success ? 0.85 : 0.6);
        }
        if (RESET_REQUEST_PATH.matcher(path).find()) {
            return new Classification(AuthEventType.PASSWORD_RESET_REQUEST,
                    FlowState.PASSWORD_RESET_PENDING, 0.8);
        }
        if (RECOVERY_PATH.matcher(path).find()) {
            AuthEventType t = "GET".equalsIgnoreCase(ex.method())
                    ? AuthEventType.ACCOUNT_RECOVERY_REQUEST : AuthEventType.ACCOUNT_RECOVERY_CONFIRM;
            return new Classification(t, FlowState.RECOVERY_PENDING, 0.75);
        }
        boolean isStaticScriptOrBotChallenge = path.contains("/cdn-cgi/") || path.contains("challenge-platform")
                || path.endsWith(".js") || path.endsWith(".css");
        String pLower = path.toLowerCase();
        boolean isNonOtpVerify = pLower.contains("email") || pLower.contains("payment")
                || pLower.contains("captcha") || pLower.contains("subscription") || pLower.contains("webhook");
        if (OTP_PATH.matcher(path).find() && !isStaticScriptOrBotChallenge && !isNonOtpVerify) {
            if ("GET".equalsIgnoreCase(ex.method())) {
                return new Classification(AuthEventType.OTP_CHALLENGE_ISSUED, FlowState.OTP_PENDING, 0.7);
            }
            if (success) {
                return new Classification(AuthEventType.OTP_SUCCESS, FlowState.AUTHENTICATED, 0.85);
            }
            if (clientErr) {
                return new Classification(AuthEventType.OTP_FAILURE, FlowState.OTP_PENDING, 0.85);
            }
            return new Classification(AuthEventType.OTP_SUBMIT, FlowState.OTP_PENDING, 0.6);
        }
        if (REFRESH_PATH.matcher(path).find()) {
            return new Classification(AuthEventType.TOKEN_REFRESH,
                    success ? FlowState.AUTHENTICATED : current, success ? 0.8 : 0.5);
        }
        if (LOGIN_PATH.matcher(path).find() && !"GET".equalsIgnoreCase(ex.method())) {
            if (success) {
                boolean hasOtpSignal = ex.responseBody() != null &&
                        (ex.responseBody().toLowerCase().contains("otp") || ex.responseBody().toLowerCase().contains("2fa")
                                || ex.responseBody().toLowerCase().contains("mfa"));
                FlowState next = hasOtpSignal ? FlowState.OTP_PENDING : FlowState.AUTHENTICATED;
                AuthEventType type = hasOtpSignal ? AuthEventType.LOGIN_SUCCESS : AuthEventType.SESSION_ESTABLISHED;
                return new Classification(type, next, 0.85);
            }
            if (clientErr) {
                return new Classification(AuthEventType.LOGIN_FAILURE, FlowState.ANONYMOUS, 0.85);
            }
            return new Classification(AuthEventType.LOGIN_ATTEMPT, FlowState.CREDENTIALS_SUBMITTED, 0.6);
        }
        // Fallback: an unmatched path is classified as an authenticated request whenever the
        // request itself carries a session/bearer credential and succeeded - this is direct
        // evidence of being authenticated regardless of what the flow graph currently believes.
        // Relying only on `current == AUTHENTICATED` would create a blind spot for exactly the
        // vulnerability class several invariants target: once the graph believes a session died
        // (e.g. right after a LOGOUT or PASSWORD_CHANGE event), a still-working credential on a
        // later request would otherwise never be reclassified as AUTHENTICATED_REQUEST, and the
        // invariant checking for that reuse would have nothing to compare against.
        if (carriesSessionCredential && success) {
            return new Classification(AuthEventType.AUTHENTICATED_REQUEST, FlowState.AUTHENTICATED, 0.75);
        }
        if (current == FlowState.AUTHENTICATED && !appError) {
            return new Classification(AuthEventType.AUTHENTICATED_REQUEST, FlowState.AUTHENTICATED, 0.3);
        }
        if (!carriesSessionCredential && success && isApiOrPrivilegedPath(path) && !isPublicCatalogRoute(path)) {
            return new Classification(AuthEventType.UNAUTHENTICATED_RESOURCE_ACCESS, FlowState.ANONYMOUS, 0.6);
        }
        return new Classification(AuthEventType.UNKNOWN, current, 0.1);
    }

    private static final Pattern PUBLIC_CATALOG_PATTERN = Pattern.compile(
        "(?i)/(?:products?|articles?|posts?|blogs?|catalog|categories|news|faq|items?|plans?|tiers?|public|announcements?|features?|pricing|docs?|help|legal|terms|privacy)/"
    );

    private static boolean isPublicCatalogRoute(String path) {
        if (path == null) return false;
        return PUBLIC_CATALOG_PATTERN.matcher(path).find();
    }

    private static boolean isApiOrPrivilegedPath(String path) {
        if (path == null) return false;
        String lower = path.toLowerCase();
        return lower.contains("/api/") || lower.matches(".*/v\\d+/.*")
                || lower.contains("/internal/") || lower.contains("/admin/") || lower.contains("/debug/");
    }
}
