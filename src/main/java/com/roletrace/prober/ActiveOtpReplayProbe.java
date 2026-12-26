package com.roletrace.prober;

import com.roletrace.core.model.AuthEvent;
import com.roletrace.core.model.AuthEventType;
import com.roletrace.core.model.HttpExchange;
import com.roletrace.core.model.TokenArtifact;
import com.roletrace.core.model.TokenType;

import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Autonomous active probe for OTP Replay vulnerabilities.
 *
 * <p>When a legitimate OTP verification succeeds, this probe immediately and asynchronously
 * replays the exact same verification request. If the server accepts the already-consumed OTP
 * code a second time (HTTP 2xx / 302 without error messages), it provides 100% active, empirical
 * proof of an OTP replay flaw (CWE-294).</p>
 */
public final class ActiveOtpReplayProbe implements ActiveProbe {

    private final Set<String> probedOtpFingerprints = ConcurrentHashMap.newKeySet();

    @Override
    public String probeType() {
        return "OTP_REPLAY";
    }

    @Override
    public boolean shouldProbe(AuthEvent event, HttpExchange exchange) {
        if (event == null || exchange == null) return false;
        // Trigger on OTP success
        if (event.type() != AuthEventType.OTP_SUCCESS) return false;

        String otpCode = extractOtpFingerprint(event);
        if (otpCode == null || otpCode.isBlank()) return false;

        // Ensure we only replay each OTP once to avoid spamming the target
        return probedOtpFingerprints.add(otpCode);
    }

    @Override
    public HttpExchange buildProbeRequest(AuthEvent event, HttpExchange exchange) {
        return exchange.toBuilder()
                .exchangeId(java.util.UUID.randomUUID().toString())
                .timestampMillis(Math.max(System.currentTimeMillis(), exchange.timestampMillis() + 50))
                .toolSource("RoleTrace_ACTIVE_PROBE")
                .requestHeader("X-RoleTrace-Probe", "OTP-REPLAY")
                .build();
    }

    @Override
    public boolean verifyExploit(HttpExchange originalExchange, HttpExchange probeResponse) {
        if (probeResponse == null) return false;
        int status = probeResponse.statusCode();

        // Must return success or redirect
        if ((status < 200 || status >= 300) && status != 302) {
            return false;
        }

        if (com.roletrace.interpreter.TrafficInterpreter.isApplicationError(probeResponse)) {
            return false;
        }

        String body = probeResponse.responseBody();
        if (body != null && !body.isBlank()) {
            String lower = body.toLowerCase(Locale.ROOT);
            if (lower.contains("invalid") || lower.contains("expired") || lower.contains("already used")
                    || lower.contains("already consumed") || lower.contains("\"error\":") || lower.contains("otp mismatch")) {
                return false;
            }
        }
        return true;
    }

    private String extractOtpFingerprint(AuthEvent event) {
        for (TokenArtifact artifact : event.observedArtifacts()) {
            if (artifact.type() == TokenType.OTP_CODE) {
                return artifact.fingerprint();
            }
        }
        return null;
    }
}
