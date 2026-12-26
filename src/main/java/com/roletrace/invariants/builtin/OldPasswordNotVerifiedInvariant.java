package com.roletrace.invariants.builtin;

import com.roletrace.core.model.*;
import com.roletrace.graph.FlowGraph;
import com.roletrace.invariants.Invariant;
import com.roletrace.tracker.TokenLifecycleTracker;

import java.util.*;
import java.util.regex.Pattern;

/**
 * INVARIANT: a password-change request must require and (implicitly, by including the field at
 * all) be positioned to verify the user's current/old password before accepting a new one.
 *
 * <p>Rationale: if a password can be changed with only a {@code newPassword} field and no
 * {@code oldPassword}/{@code currentPassword} check, then any request-forgery or session-
 * hijacking primitive (even a short-lived one, e.g. a stolen XHR context) is immediately
 * upgradeable to a full, silent account takeover, because there's nothing the attacker needs to
 * know beyond an active session.</p>
 *
 * <p>This is a structural check on the request body only - RoleTrace cannot see server-side
 * verification logic, so a CONFIRMED finding here means "no old-password field was even sent",
 * which is the strongest signal obtainable passively; report at LIKELY since a small number of
 * legitimate flows (e.g. a freshly-OTP-verified step-up session) intentionally skip it.</p>
 */
public final class OldPasswordNotVerifiedInvariant implements Invariant {

    private static final Pattern OLD_PASSWORD_JSON = Pattern.compile(
            "(?i)\"(?:old_?pass(?:word)?|current_?pass(?:word)?|existing_?pass(?:word)?|previous_?password)\"\\s*:");
    private static final Pattern OLD_PASSWORD_FORM = Pattern.compile(
            "(?i)(?:^|[&?])(?:old_?pass(?:word)?|current_?pass(?:word)?|existing_?pass(?:word)?|previous_?password)=");

    @Override public String id() { return "ROLETRACE-PW-CHANGE-NO-OLD-PASSWORD"; }
    @Override public String title() { return "Password change accepted without current-password verification"; }
    @Override public String cwe() { return "CWE-620: Unverified Password Change"; }
    @Override public String owaspCategory() { return "OWASP ASVS V2.1.9 / OWASP Top 10 A07:2021"; }

    @Override
    public List<Finding> evaluate(FlowGraph graph, TokenLifecycleTracker tracker) {
        List<Finding> findings = new ArrayList<>();
        for (AuthEvent event : graph.eventsOfType(AuthEventType.PASSWORD_CHANGE)) {
            if (event.exchange().statusCode() < 200 || event.exchange().statusCode() >= 300) continue;
            String body = event.exchange().requestBody();
            if (body == null) continue;
            // Check both JSON and application/x-www-form-urlencoded bodies
            if (OLD_PASSWORD_JSON.matcher(body).find() || OLD_PASSWORD_FORM.matcher(body).find()) continue;

            List<Evidence> evidence = new ArrayList<>();
            evidence.add(new Evidence("Successful password change with no old/current-password field in the request body",
                    event.exchange(), null));

            findings.add(new Finding(
                    id(), title(),
                    "A password change for actor '" + graph.actorId() + "' succeeded with no "
                            + "old/current-password field present in the request body, based on the field names "
                            + "RoleTrace recognizes. If the server genuinely does not require re-authentication of "
                            + "the current password, any authenticated request-forgery or hijacking primitive can "
                            + "silently take over the account.",
                    Severity.HIGH, Confidence.LIKELY, graph.actorId(), event.resultingState(),
                    evidence, cwe(), owaspCategory(),
                    "Require and server-side verify the current password (or an equivalent recent step-up "
                            + "factor) before accepting any password change."
            ));
        }
        return findings;
    }
}
