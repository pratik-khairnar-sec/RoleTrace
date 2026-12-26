package com.roletrace.core.model;

/**
 * Classification of an {@link HttpExchange} into a meaningful step of an authentication
 * or authorization workflow. This is the vocabulary the Traffic Interpreter emits and
 * everything downstream (flow graph, token tracker, invariants) reasons about.
 *
 * <p>v2 additions: IDOR/BOLA-class events for Broken Object Level Authorization detection.</p>
 */
public enum AuthEventType {
    // ---- Authentication flow events (v1) ----
    LOGIN_ATTEMPT,
    LOGIN_SUCCESS,
    LOGIN_FAILURE,
    OTP_CHALLENGE_ISSUED,
    OTP_SUBMIT,
    OTP_SUCCESS,
    OTP_FAILURE,
    SESSION_ESTABLISHED,
    AUTHENTICATED_REQUEST,
    LOGOUT,
    PASSWORD_RESET_REQUEST,
    PASSWORD_RESET_CONFIRM,
    PASSWORD_CHANGE,
    ACCOUNT_RECOVERY_REQUEST,
    ACCOUNT_RECOVERY_CONFIRM,
    TOKEN_REFRESH,

    // ---- Authorization / IDOR events (v2) ----
    /** A request to a resource path containing an object identifier (e.g. /api/users/42). */
    RESOURCE_ACCESS,
    /** A resource access that returned a success without a valid session credential being present. */
    UNAUTHENTICATED_RESOURCE_ACCESS,
    /** A resource access where the path ID matched one previously accessed by a different actor. */
    CROSS_ACTOR_RESOURCE_ACCESS,
    /** An admin-only or privileged endpoint accessed by a non-admin actor successfully. */
    PRIVILEGE_ESCALATION_CANDIDATE,
    /** A POST/PUT/PATCH body contains fields that should not be user-modifiable (mass assignment). */
    MASS_ASSIGNMENT_CANDIDATE,

    UNKNOWN
}
