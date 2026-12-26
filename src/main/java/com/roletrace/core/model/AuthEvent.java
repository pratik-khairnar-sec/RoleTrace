package com.roletrace.core.model;

import java.util.Collections;
import java.util.List;

/**
 * A single classified authentication-relevant event: an {@link HttpExchange} that the
 * Traffic Interpreter has recognized as meaning something specific in the authentication
 * workflow (a login attempt, an OTP submission, a password-reset confirmation, etc.),
 * together with the token artifacts it observed and the actor it is attributed to.
 */
public final class AuthEvent {

    private final String eventId;
    private final AuthEventType type;
    private final HttpExchange exchange;
    private final String actorId;
    private final List<TokenArtifact> observedArtifacts;
    private final FlowState resultingState;
    private final double classificationConfidence;

    public AuthEvent(String eventId, AuthEventType type, HttpExchange exchange, String actorId,
                      List<TokenArtifact> observedArtifacts, FlowState resultingState,
                      double classificationConfidence) {
        this.eventId = eventId;
        this.type = type;
        this.exchange = exchange;
        this.actorId = actorId;
        this.observedArtifacts = Collections.unmodifiableList(observedArtifacts);
        this.resultingState = resultingState;
        this.classificationConfidence = classificationConfidence;
    }

    public String eventId() { return eventId; }
    public AuthEventType type() { return type; }
    public HttpExchange exchange() { return exchange; }
    public String actorId() { return actorId; }
    public List<TokenArtifact> observedArtifacts() { return observedArtifacts; }
    public FlowState resultingState() { return resultingState; }
    public double classificationConfidence() { return classificationConfidence; }

    @Override
    public String toString() {
        return "AuthEvent{" + type + " actor=" + actorId + " state=" + resultingState
                + " path=" + exchange.path() + " conf=" + classificationConfidence + "}";
    }
}
