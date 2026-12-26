package com.roletrace.core.model;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.UUID;

/**
 * An evidence-backed authentication-security finding produced by a violated
 * {@code com.roletrace.invariants.Invariant}. Captures comprehensive pentest metadata,
 * including root cause, step-by-step PoC, CVSS ratings, full HTTP request/response evidence,
 * and remediation guidance.
 */
public final class Finding {

    private final String findingId = UUID.randomUUID().toString();
    private final String invariantId;
    private final String title;
    private final String description;
    private final Severity severity;
    private final Confidence confidence;
    private final String actorId;
    private final FlowState affectedState;
    private final List<Evidence> evidence = new ArrayList<>();
    private final String cwe;
    private final String owasp;
    private final String remediation;
    private final long detectedAtMillis = System.currentTimeMillis();
    private String chainId;

    public Finding(String invariantId, String title, String description, Severity severity,
                    Confidence confidence, String actorId, FlowState affectedState,
                    List<Evidence> evidence, String cwe, String owasp, String remediation) {
        this.invariantId = invariantId;
        this.title = title;
        this.description = description;
        this.severity = severity;
        this.confidence = confidence;
        this.actorId = actorId;
        this.affectedState = affectedState;
        this.evidence.addAll(evidence);
        this.cwe = cwe;
        this.owasp = owasp;
        this.remediation = remediation;
    }

    public String findingId()                 { return findingId; }
    public String invariantId()               { return invariantId; }
    public String title()                     { return title; }
    public String description()               { return description; }
    public Severity severity()                 { return severity; }
    public Confidence confidence()             { return confidence; }
    public String actorId()                   { return actorId; }
    public FlowState affectedState()          { return affectedState; }
    public List<Evidence> evidence()          { return Collections.unmodifiableList(evidence); }
    public String cwe()                       { return cwe; }
    public String owasp()                     { return owasp; }
    public String remediation()               { return remediation; }
    public long detectedAtMillis()            { return detectedAtMillis; }
    public String chainId()                   { return chainId; }
    public void assignChainId(String chainId) { this.chainId = chainId; }

    /** Returns primary target host/domain extracted from evidence traffic or URL. */
    public String targetHost() {
        for (Evidence e : evidence) {
            if (e.url() != null && !e.url().isBlank()) {
                try {
                    java.net.URI uri = java.net.URI.create(e.url());
                    if (uri.getHost() != null && !uri.getHost().isBlank()) {
                        int port = uri.getPort();
                        return (port > 0 && port != 80 && port != 443) ? uri.getHost() + ":" + port : uri.getHost();
                    }
                } catch (Exception ignored) {}
            }
            if (e.requestHeaders() != null && e.requestHeaders().containsKey("Host")) {
                return e.requestHeaders().get("Host");
            }
        }
        return "target.local";
    }

    /** Returns HTTP method of primary evidence exchange (e.g. GET, POST). */
    public String primaryMethod() {
        return evidence.isEmpty() ? "GET" : evidence.get(0).method();
    }

    /** Returns request path of primary evidence exchange. */
    public String primaryPath() {
        return evidence.isEmpty() ? "/" : evidence.get(0).path();
    }

    /** Returns HTTP response status code of primary evidence exchange. */
    public String primaryStatusCode() {
        return evidence.isEmpty() ? "—" : String.valueOf(evidence.get(0).statusCode());
    }

    /** Returns formatted raw HTTP request text of primary evidence. */
    public String primaryRequest() {
        return evidence.isEmpty() ? "" : evidence.get(0).formattedRequest();
    }

    /** Returns formatted raw HTTP response text of primary evidence. */
    public String primaryResponse() {
        return evidence.isEmpty() ? "" : evidence.get(0).formattedResponse();
    }

    /** Returns estimated CVSS v3.1 base score based on severity and finding type. */
    public double cvssScore() {
        return switch (severity) {
            case CRITICAL -> 9.8;
            case HIGH     -> 8.5;
            case MEDIUM   -> 6.5;
            case LOW      -> 3.7;
            case INFO     -> 0.0;
        };
    }

    /** Returns estimated CVSS v3.1 vector string. */
    public String cvssVector() {
        return switch (severity) {
            case CRITICAL -> "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H";
            case HIGH     -> "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N";
            case MEDIUM   -> "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:U/C:L/I:L/A:N";
            case LOW      -> "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N";
            case INFO     -> "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N";
        };
    }

    /** Returns step-by-step reproduction Proof of Concept (PoC) sequence. */
    public String pocSteps() {
        String lowerTitle = title.toLowerCase();
        if (lowerTitle.contains("otp replay") || lowerTitle.contains("otp single-use")) {
            return "1. Authenticate with valid primary credentials to trigger an OTP challenge.\n"
                 + "2. Intercept the OTP verification HTTP POST request in Burp Proxy.\n"
                 + "3. Submit the valid OTP code once and record the HTTP 200 response with session token.\n"
                 + "4. Without requesting a new code, replay the identical verification POST in Burp Repeater.\n"
                 + "5. Confirm the server accepts the reused OTP again (HTTP 200 OK) and grants a new session.";
        } else if (lowerTitle.contains("idor") || lowerTitle.contains("bola") || lowerTitle.contains("authorization")) {
            return "1. Authenticate as Victim (Actor A) and note accessible object identifier (e.g. /api/accounts/101).\n"
                 + "2. Authenticate as Attacker (Actor B) in a separate session.\n"
                 + "3. Send an HTTP request targeting Actor A's resource identifier while presenting Actor B's session.\n"
                 + "4. Verify the server returns HTTP 200 OK with Actor A's private data, confirming cross-tenant access.";
        } else if (lowerTitle.contains("client trust") || lowerTitle.contains("status")) {
            return "1. Intercept the client-side authentication transition or OTP submission.\n"
                 + "2. Tamper with the request payload by altering status fields (e.g. {\"status\":\"VERIFIED\"}).\n"
                 + "3. Forward to the server and inspect the response.\n"
                 + "4. Observe that the server blindly trusts the client-asserted state without cryptographic validation.";
        } else if (lowerTitle.contains("fixation")) {
            return "1. Send a GET request to obtain a pre-login session cookie.\n"
                 + "2. Submit valid login credentials in a POST request carrying the pre-existing session cookie.\n"
                 + "3. Inspect the response headers: observe that Set-Cookie is missing or retains the same value.\n"
                 + "4. An adversary who pre-sets this cookie on a victim browser can hijack the session post-login.";
        } else if (lowerTitle.contains("host header") || lowerTitle.contains("poisoning")) {
            return "1. Trigger the password reset workflow (POST /api/auth/reset-password).\n"
                 + "2. Add or modify the HTTP Host header: 'Host: evil-attacker.com' or 'X-Forwarded-Host: evil-attacker.com'.\n"
                 + "3. Observe if the generated password reset link includes the attacker-controlled host.\n"
                 + "4. The victim clicking the link delivers their private reset token directly to the attacker.";
        } else if (lowerTitle.contains("jwt") || lowerTitle.contains("token")) {
            return "1. Capture the issued JWT bearer token from an authenticated response.\n"
                 + "2. Decode the header and payload, modify payload claims (e.g., \"role\": \"admin\").\n"
                 + "3. Set \"alg\": \"none\" in the header, strip the signature, and submit to an authorized endpoint.\n"
                 + "4. Observe if the backend accepts the unsigned token without signature verification.";
        } else if (lowerTitle.contains("cors")) {
            return "1. Send an HTTP request to the vulnerable endpoint with 'Origin: https://evil-attacker.com' or 'Origin: null'.\n"
                 + "2. Inspect the HTTP response headers in Burp Repeater.\n"
                 + "3. Verify 'Access-Control-Allow-Origin' reflects the untrusted origin or '*' alongside 'Access-Control-Allow-Credentials: true'.\n"
                 + "4. Host an exploit HTML page using fetch() with credentials: 'include' to exfiltrate private victim data.";
        } else {
            return "1. Intercept the target authentication request in Burp Suite Proxy / Repeater.\n"
                 + "2. Observe the missing invariant validation or anomalous state transition.\n"
                 + "3. Replay or tamper with the request parameters as documented in the evidence snippet.\n"
                 + "4. Verify the unauthorized condition or broken state persists in the application response.";
        }
    }

    /** Returns deep technical root cause analysis. */
    public String rootCause() {
        return "Invariant violation detected in state machine for actor '" + actorId + "'. "
             + "The application fails to enforce deterministic state constraints during "
             + affectedState + " transition. Specific violation: " + description;
    }

    @Override
    public String toString() {
        return "[" + severity + "/" + confidence + "] " + title + " (actor=" + actorId
                + ", " + cwe + ", evidence=" + evidence.size() + ")";
    }
}
