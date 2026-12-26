package com.roletrace.tracker;

import com.roletrace.core.model.FlowState;
import com.roletrace.core.model.TokenArtifact;
import com.roletrace.interpreter.ArtifactExtractor;

import java.util.Collection;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Central registry of every {@link TokenArtifact} RoleTrace has observed, keyed by a
 * non-reversible fingerprint of its raw value. Provides the "has this exact secret been seen
 * before, and what has happened to it since" lookup that the Invariant Engine depends on
 * (e.g. "was this OTP already consumed?", "was this session cookie already invalidated by a
 * logout/password-change event, and is it now being reused?").
 *
 * Thread-safe: Burp delivers concurrent traffic.
 */
public final class TokenLifecycleTracker {

    private final Map<String, TokenArtifact> byFingerprint = new ConcurrentHashMap<>();

    /** Called when a token is observed being *issued* (e.g. Set-Cookie, a JSON token field in a response). */
    public TokenArtifact observeIssuance(ArtifactExtractor.ExtractedArtifact extracted, String actorId,
                                          long atMillis, FlowState issuedInState) {
        String fp = extracted.fingerprint();
        return byFingerprint.computeIfAbsent(fp, k -> {
            TokenArtifact a = new TokenArtifact(UUID.randomUUID().toString(), extracted.type, fp, extracted.redacted(),
                    atMillis, issuedInState, actorId);
            a.enrichFromRawValue(extracted.rawValue);
            return a;
        });
    }

    /** Called when a token is observed being *used* (e.g. sent in a Cookie/Authorization header, or submitted as an OTP/reset value). */
    public TokenArtifact observeUse(ArtifactExtractor.ExtractedArtifact extracted, String actorId,
                                     long atMillis, FlowState stateAtUse) {
        String fp = extracted.fingerprint();
        TokenArtifact artifact = byFingerprint.computeIfAbsent(fp, k -> {
            TokenArtifact a = new TokenArtifact(UUID.randomUUID().toString(), extracted.type, fp, extracted.redacted(),
                    atMillis, stateAtUse, actorId);
            a.enrichFromRawValue(extracted.rawValue);
            return a;
        });
        artifact.recordUse(atMillis);
        return artifact;
    }

    public TokenArtifact byFingerprint(String fingerprint) {
        return byFingerprint.get(fingerprint);
    }

    public void invalidate(String fingerprint, long atMillis, String reason) {
        TokenArtifact a = byFingerprint.get(fingerprint);
        if (a != null) a.markInvalidated(atMillis, reason);
    }

    public Collection<TokenArtifact> all() {
        return byFingerprint.values();
    }
}
