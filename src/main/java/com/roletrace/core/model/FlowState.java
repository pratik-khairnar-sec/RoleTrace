package com.roletrace.core.model;

/**
 * A node in the Authentication Flow Graph: a meaningful security state an actor
 * (session/user under test) can be in during an authentication workflow.
 */
public enum FlowState {
    ANONYMOUS,
    CREDENTIALS_SUBMITTED,
    OTP_PENDING,
    AUTHENTICATED,
    PASSWORD_RESET_PENDING,
    RECOVERY_PENDING,
    SESSION_TERMINATED
}
