package com.roletrace.invariants.builtin;

import com.roletrace.core.model.*;
import com.roletrace.graph.FlowGraph;
import com.roletrace.invariants.Invariant;
import com.roletrace.tracker.TokenLifecycleTracker;

import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * INVARIANT: a session cookie issued after authentication must carry {@code HttpOnly},
 * {@code Secure}, and an explicit {@code SameSite} attribute.
 *
 * <p>Rationale: missing {@code HttpOnly} lets any XSS on the origin read the cookie directly;
 * missing {@code Secure} lets it be sent over a downgraded/plaintext HTTP connection; a missing
 * or {@code SameSite=None} attribute widens the CSRF surface {@code CsrfMissingOnStateChangeInvariant}
 * checks for explicit tokens on.</p>
 */
public final class InsecureCookieFlagsInvariant implements Invariant {

    private static final Pattern SET_COOKIE_LINE = Pattern.compile(
            "(?i)^\\s*([A-Za-z0-9_\\-]+)=[^;]+((?:;[^;]*)*)$");

    private static final Set<String> NON_SESSION_COOKIE_NAMES = Set.of(
            "theme", "dark", "light", "lang", "language", "locale", "consent", "cookieconsent",
            "banner", "dismiss", "tab", "mode", "tz", "timezone", "view", "_ga", "_gid", "_gat",
            "crisp", "intercom", "optimizely", "analytics");

    private static final List<String> SESSION_COOKIE_HINTS = List.of(
            "sid", "session", "token", "auth", "jwt", "id", "connect.sid", "phpsessid",
            "jsessionid", "laravel_session", "asp.net_sessionid");

    @Override public String id() { return "ROLETRACE-INSECURE-COOKIE-FLAGS"; }
    @Override public String title() { return "Session cookie missing a security attribute (HttpOnly / Secure / SameSite)"; }
    @Override public String cwe() { return "CWE-614: Sensitive Cookie Without 'Secure' Attribute (and CWE-1004 HttpOnly)"; }
    @Override public String owaspCategory() { return "OWASP ASVS V3.4 Cookie-based Session Management / OWASP Top 10 A05:2021"; }

    @Override
    public List<Finding> evaluate(FlowGraph graph, TokenLifecycleTracker tracker) {
        List<Finding> findings = new ArrayList<>();
        Set<String> checkedCookieNames = new HashSet<>();

        for (AuthEvent event : graph.eventLog()) {
            String setCookie = event.exchange().responseHeader("Set-Cookie");
            if (setCookie == null) continue;

            for (String part : setCookie.split("\\n")) {
                Matcher m = SET_COOKIE_LINE.matcher(part.trim());
                if (!m.find()) continue;
                String name = m.group(1);
                if (!checkedCookieNames.add(name)) continue;

                // Eliminate false positives on non-sensitive client UI/preference cookies
                if (!isLikelySessionCookie(name, part)) continue;

                String lower = part.toLowerCase();
                List<String> missing = new ArrayList<>();
                if (!lower.contains("httponly")) missing.add("HttpOnly");
                if (!lower.contains("secure")) missing.add("Secure");
                if (!lower.contains("samesite")) missing.add("SameSite");
                if (missing.isEmpty()) continue;

                List<Evidence> evidence = new ArrayList<>();
                evidence.add(new Evidence("Set-Cookie for '" + name + "' missing: " + String.join(", ", missing),
                        event.exchange(), part.trim()));

                findings.add(new Finding(
                        id(), title(),
                        "The session cookie '" + name + "' issued to actor '" + graph.actorId() + "' is missing "
                                + String.join(", ", missing) + ". " + missingAttributeImpact(missing),
                        missing.size() >= 2 ? Severity.HIGH : Severity.MEDIUM, Confidence.CONFIRMED,
                        graph.actorId(), event.resultingState(), evidence, cwe(), owaspCategory(),
                        "Set all three attributes on every session cookie: HttpOnly (blocks JavaScript access), "
                                + "Secure (HTTPS-only transmission), and an explicit SameSite=Lax or Strict."
                ));
            }
        }
        return findings;
    }

    private String missingAttributeImpact(List<String> missing) {
        StringBuilder sb = new StringBuilder();
        if (missing.contains("HttpOnly")) sb.append("Without HttpOnly, any XSS on the origin can read the cookie directly via JavaScript. ");
        if (missing.contains("Secure")) sb.append("Without Secure, the cookie can be sent over a downgraded plaintext connection. ");
        if (missing.contains("SameSite")) sb.append("Without SameSite, the browser's default cross-site cookie behavior applies, widening CSRF exposure. ");
        return sb.toString().trim();
    }

    private static boolean isLikelySessionCookie(String name, String part) {
        if (name == null || name.isBlank()) return false;
        String lowerName = name.toLowerCase();
        if (NON_SESSION_COOKIE_NAMES.contains(lowerName)) return false;
        for (String hint : SESSION_COOKIE_HINTS) {
            if (lowerName.contains(hint)) return true;
        }
        // If the cookie value looks like high-entropy session data (length >= 16)
        int eq = part.indexOf('=');
        int semi = part.indexOf(';');
        if (eq > 0) {
            String val = (semi > eq) ? part.substring(eq + 1, semi).trim() : part.substring(eq + 1).trim();
            if (val.length() >= 16 && !val.contains(" ") && (val.matches("^[a-zA-Z0-9_\\-\\.~+/=]+$"))) {
                return true;
            }
        }
        return false;
    }
}
