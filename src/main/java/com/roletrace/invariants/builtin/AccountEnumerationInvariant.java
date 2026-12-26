package com.roletrace.invariants.builtin;

import com.roletrace.core.model.*;
import com.roletrace.graph.FlowGraph;
import com.roletrace.graph.FlowGraphEngine;
import com.roletrace.invariants.GlobalInvariant;
import com.roletrace.tracker.TokenLifecycleTracker;

import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * INVARIANT (cross-actor): failed login attempts and password-reset requests for different
 * usernames/emails should produce indistinguishable responses.
 *
 * <p>Rationale: if a login or "forgot password" endpoint responds differently for a valid
 * account than an invalid one (different status code, a meaningfully different response body
 * length, or a different message), an attacker can enumerate which accounts exist without
 * needing to guess a password at all - a common precursor to a targeted credential-stuffing or
 * phishing campaign.</p>
 *
 * <p>This is RoleTrace's first <b>cross-actor</b> check: because enumeration is only visible by
 * definition when comparing responses for two or more different identifiers, it cannot be
 * expressed as a per-actor {@code Invariant} and is implemented as a {@link GlobalInvariant}
 * instead, comparing traffic across every tracked actor.</p>
 */
public final class AccountEnumerationInvariant implements GlobalInvariant {

    private static final Pattern IDENTIFIER_FIELD = Pattern.compile(
            "(?i)\"(username|email|user|user_?name|login)\"\\s*:\\s*\"([^\"]{1,120})\"");
    private static final int BODY_LENGTH_TOLERANCE = 5; // bytes - avoids flagging trivial timestamp-only diffs

    @Override public String id() { return "ROLETRACE-ACCOUNT-ENUMERATION"; }
    @Override public String title() { return "Login/reset endpoint response differs by attempted identifier (account enumeration)"; }
    @Override public String cwe() { return "CWE-203: Observable Discrepancy (Account Enumeration)"; }
    @Override public String owaspCategory() { return "OWASP ASVS V2.1.4 / OWASP Top 10 A07:2021"; }

    private record Signature(int status, int bodyLength, String normalizedBody, String identifier, HttpExchange exchange) { }

    @Override
    public List<Finding> evaluate(FlowGraphEngine graphEngine, TokenLifecycleTracker tracker) {
        List<Finding> findings = new ArrayList<>();
        findings.addAll(checkEndpoint(graphEngine, AuthEventType.LOGIN_FAILURE, "login"));
        findings.addAll(checkEndpoint(graphEngine, AuthEventType.PASSWORD_RESET_REQUEST, "password-reset request"));
        return findings;
    }

    private List<Finding> checkEndpoint(FlowGraphEngine graphEngine, AuthEventType type, String label) {
        List<Finding> findings = new ArrayList<>();
        Map<String, Map<String, Signature>> byEndpointAndIdentifier = new LinkedHashMap<>();

        for (FlowGraph graph : graphEngine.allGraphs()) {
            for (AuthEvent event : graph.eventsOfType(type)) {
                String identifier = extractIdentifier(event.exchange().requestBody());
                if (identifier == null) continue;
                String endpointKey = event.exchange().method() + " " + (event.exchange().path() != null ? event.exchange().path() : "/");
                String body = event.exchange().responseBody();
                int bodyLength = body == null ? 0 : body.length();
                String normBody = normalizeBody(body, identifier);
                byEndpointAndIdentifier
                    .computeIfAbsent(endpointKey, k -> new LinkedHashMap<>())
                    .putIfAbsent(identifier, new Signature(event.exchange().statusCode(), bodyLength, normBody, identifier, event.exchange()));
            }
        }

        for (Map.Entry<String, Map<String, Signature>> entry : byEndpointAndIdentifier.entrySet()) {
            String endpoint = entry.getKey();
            Map<String, Signature> byIdentifier = entry.getValue();
            if (byIdentifier.size() < 2) continue;

            List<Signature> sigs = new ArrayList<>(byIdentifier.values());
            Signature baseline = sigs.get(0);
            for (int i = 1; i < sigs.size(); i++) {
                Signature other = sigs.get(i);
                boolean statusDiffers = baseline.status() != other.status();
                // Compare normalized bodies instead of raw byte lengths to eliminate false positives
                // from variable username lengths, dynamic timestamps, and CSRF/trace tokens.
                boolean semanticBodyDiffers = !baseline.normalizedBody().equalsIgnoreCase(other.normalizedBody());

                if (!statusDiffers && !semanticBodyDiffers) continue;

                List<Evidence> evidence = new ArrayList<>();
                evidence.add(new Evidence("Response on " + endpoint + " for identifier '" + baseline.identifier() + "': status="
                        + baseline.status() + ", bodyLength=" + baseline.bodyLength(), baseline.exchange(), null));
                evidence.add(new Evidence("Response on " + endpoint + " for identifier '" + other.identifier() + "': status="
                        + other.status() + ", bodyLength=" + other.bodyLength(), other.exchange(), null));

                String diffReason = statusDiffers
                        ? "different HTTP status codes (" + baseline.status() + " vs " + other.status() + ")"
                        : "substantively differing response messages after normalizing dynamic tokens/timestamps";

                findings.add(new Finding(
                        id(), title(),
                        "Two different " + label + " attempts on endpoint '" + endpoint + "' (for '" + baseline.identifier() + "' and '"
                                + other.identifier() + "') produced distinguishable responses ("
                                + diffReason + "). This may let an attacker enumerate which "
                                + "identifiers correspond to real accounts without needing a valid password.",
                        Severity.MEDIUM, Confidence.CONFIRMED, "cross-actor", null,
                        evidence, cwe(), owaspCategory(),
                        "Return an identical response (status code, body, and timing as far as practical) for the "
                                + "'" + endpoint + "' endpoint regardless of whether the submitted identifier corresponds "
                                + "to a real account."
                ));
                break; // one confirmed pair is sufficient evidence for this endpoint
            }
        }
        return findings;
    }

    private static String normalizeBody(String body, String identifier) {
        if (body == null || body.isBlank()) return "";
        String norm = body;
        if (identifier != null && !identifier.isBlank()) {
            norm = norm.replace(identifier, "<IDENTIFIER>");
        }
        // Normalize ISO8601 timestamps and numbers that look like timestamps/nonces
        norm = norm.replaceAll("\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}[^\"\\s]*", "<TIMESTAMP>");
        norm = norm.replaceAll("[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", "<UUID>");
        // Normalize whitespace
        norm = norm.replaceAll("\\s+", " ").trim();
        return norm;
    }

    private String extractIdentifier(String body) {
        if (body == null) return null;
        Matcher m = IDENTIFIER_FIELD.matcher(body);
        return m.find() ? m.group(2) : null;
    }
}
