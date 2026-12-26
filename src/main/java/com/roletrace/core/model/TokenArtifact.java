package com.roletrace.core.model;

import java.util.ArrayList;
import java.util.List;

/**
 * Represents one tracked secret artifact (a session cookie value, a bearer token, an OTP code,
 * a password-reset token, etc.) across its whole lifecycle.
 *
 * <p>Only a non-reversible fingerprint of the raw value is stored ({@link #fingerprint}),
 * never the raw secret itself, per RoleTrace's data-handling rules.</p>
 */
public final class TokenArtifact {

    private final String artifactId;
    private final TokenType type;
    private final String fingerprint;
    private final String redactedPreview;
    private final long issuedAtMillis;
    private final FlowState issuedInState;
    private String boundActorId;

    private long lastUsedAtMillis;
    private int useCount = 0;
    private boolean invalidated = false;
    private long invalidatedAtMillis = -1;
    private String invalidationReason;
    private final List<Long> useTimestamps = new ArrayList<>();

    // Structural/statistical metadata computed ONCE from the raw value at first observation,
    // then retained as plain numbers/flags - never the raw value itself.
    private double estimatedEntropyBits = -1;
    private boolean purelyNumeric = false;
    private boolean looksLikeTimestamp = false;
    private boolean isJwt = false;
    private String jwtAlg;
    private boolean jwtAlgNone = false;
    private boolean jwtHasExpClaim = true; // default true (no finding) until proven otherwise for a real JWT
    private int rawLength = -1;
    private java.util.Set<String> jwtSensitiveClaims = java.util.Collections.emptySet();

    public TokenArtifact(String artifactId, TokenType type, String fingerprint, String redactedPreview,
                          long issuedAtMillis, FlowState issuedInState, String boundActorId) {
        this.artifactId = artifactId;
        this.type = type;
        this.fingerprint = fingerprint;
        this.redactedPreview = redactedPreview;
        this.issuedAtMillis = issuedAtMillis;
        this.issuedInState = issuedInState;
        this.boundActorId = boundActorId;
        this.lastUsedAtMillis = issuedAtMillis;
    }

    /** Called once, immediately after construction, by the tracker - computes structural stats from the raw value without retaining it. */
    public void enrichFromRawValue(String rawValue) {
        this.estimatedEntropyBits = com.roletrace.util.Entropy.estimatedTotalBits(rawValue);
        this.purelyNumeric = com.roletrace.util.Entropy.isPurelyNumeric(rawValue);
        this.looksLikeTimestamp = com.roletrace.util.Entropy.looksLikeTimestamp(rawValue);
        this.rawLength = rawValue == null ? 0 : rawValue.length();
        com.roletrace.util.JwtInspector.JwtInfo jwt = com.roletrace.util.JwtInspector.inspect(rawValue);
        this.isJwt = jwt.isJwt;
        this.jwtAlg = jwt.alg;
        this.jwtAlgNone = jwt.algIsNone;
        this.jwtHasExpClaim = jwt.isJwt ? jwt.hasExpClaim : true;
        this.jwtSensitiveClaims = jwt.isJwt ? jwt.sensitiveClaimsPresent : java.util.Collections.emptySet();
    }

    public int rawLength() { return rawLength; }
    public java.util.Set<String> jwtSensitiveClaims() { return jwtSensitiveClaims; }

    public double estimatedEntropyBits() { return estimatedEntropyBits; }
    public boolean isPurelyNumeric() { return purelyNumeric; }
    public boolean looksLikeTimestamp() { return looksLikeTimestamp; }
    public boolean isJwt() { return isJwt; }
    public String jwtAlg() { return jwtAlg; }
    public boolean jwtAlgNone() { return jwtAlgNone; }
    public boolean jwtHasExpClaim() { return jwtHasExpClaim; }

    public String artifactId() { return artifactId; }
    public TokenType type() { return type; }
    public String fingerprint() { return fingerprint; }
    public String redactedPreview() { return redactedPreview; }
    public long issuedAtMillis() { return issuedAtMillis; }
    public FlowState issuedInState() { return issuedInState; }
    public String boundActorId() { return boundActorId; }
    public void rebindActor(String actorId) { this.boundActorId = actorId; }

    public long lastUsedAtMillis() { return lastUsedAtMillis; }
    public int useCount() { return useCount; }
    public boolean isInvalidated() { return invalidated; }
    public long invalidatedAtMillis() { return invalidatedAtMillis; }
    public String invalidationReason() { return invalidationReason; }
    public List<Long> useTimestamps() { return useTimestamps; }

    public void recordUse(long atMillis) {
        this.useCount++;
        this.lastUsedAtMillis = atMillis;
        this.useTimestamps.add(atMillis);
    }

    public void markInvalidated(long atMillis, String reason) {
        this.invalidated = true;
        this.invalidatedAtMillis = atMillis;
        this.invalidationReason = reason;
    }

    @Override
    public String toString() {
        return "TokenArtifact{" + type + " fp=" + fingerprint + " uses=" + useCount
                + " invalidated=" + invalidated + " actor=" + boundActorId + "}";
    }
}
