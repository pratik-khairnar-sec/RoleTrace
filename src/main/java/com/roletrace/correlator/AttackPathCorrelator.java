package com.roletrace.correlator;

import com.roletrace.core.model.Finding;

import java.util.*;

/**
 * Links individually-confirmed {@link Finding}s belonging to the same actor into realistic,
 * explainable attack chains — instead of leaving the tester to manually connect dozens of
 * isolated alerts.
 *
 * <p>v2: 5 new chain rules covering IDOR-to-ATO, JWT-confusion-to-privilege-escalation,
 * OTP-brute-force-to-account-takeover, and weak-reset-chain paths.</p>
 */
public final class AttackPathCorrelator {

    public List<AttackChain> correlate(List<Finding> findings) {
        List<AttackChain>            chains  = new ArrayList<>();
        Map<String, List<Finding>>   byActor = new LinkedHashMap<>();
        List<Finding>                globalFindings = new ArrayList<>();

        for (Finding f : findings) {
            String actor = f.actorId();
            if (actor == null || "cross-actor".equalsIgnoreCase(actor) || "global".equalsIgnoreCase(actor)) {
                globalFindings.add(f);
            } else if (actor.contains(" / ")) {
                // Cross-actor findings (e.g. IDOR: actorA / actorB) belong to both actors
                for (String part : actor.split(" / ")) {
                    byActor.computeIfAbsent(part.trim(), k -> new ArrayList<>()).add(f);
                }
            } else {
                byActor.computeIfAbsent(actor, k -> new ArrayList<>()).add(f);
            }
        }

        // If there are actors, enrich each actor's finding pool with global findings
        // If there are no individual actors yet, run global chains in a "cross-actor" bucket
        if (byActor.isEmpty() && !globalFindings.isEmpty()) {
            byActor.put("cross-actor", new ArrayList<>(globalFindings));
        } else {
            for (List<Finding> actorList : byActor.values()) {
                actorList.addAll(globalFindings);
            }
        }

        for (Map.Entry<String, List<Finding>> entry : byActor.entrySet()) {
            String        actorId       = entry.getKey();
            List<Finding> actorFindings = entry.getValue();

            // ---- v1 Chains ----
            tryChain(chains, actorId, actorFindings,
                "ROLETRACE-SESSION-FIXATION",
                "ROLETRACE-SESSION-NOT-KILLED-ON-PW-CHANGE",
                "Session Fixation + Persistent Session → Account Takeover: An attacker who fixates a " +
                "victim's pre-login session identifier not only inherits an authenticated session the " +
                "moment the victim logs in, but retains that access even after the victim changes their " +
                "password — eliminating the only recovery action the victim could take.");

            tryChain(chains, actorId, actorFindings,
                "ROLETRACE-TOKEN-IN-URL",
                "ROLETRACE-RESET-TOKEN-REUSABLE",
                "Token-in-URL + Reusable Reset Token → Persistent Password Reset Control: A reset token " +
                "exposed in the URL (browser history, logs, Referer) that is also reusable gives an " +
                "attacker who obtains that logged token an indefinite ability to reset the account — not " +
                "just a single-use window.");

            tryChain(chains, actorId, actorFindings,
                "ROLETRACE-POSSIBLE-MISSING-RATE-LIMIT",
                "ROLETRACE-OTP-REPLAY",
                "No Rate Limit + OTP Replay → 2FA Bypass: Unlimited OTP guessing combined with replay " +
                "acceptance means an attacker can both brute-force AND reuse any captured code, " +
                "rendering 2FA completely ineffective.");

            // ---- v2 Chains ----

            // Chain 4: IDOR + No Auth → Full Data Exposure
            tryChain(chains, actorId, actorFindings,
                "ROLETRACE-IDOR-CANDIDATE",
                "ROLETRACE-UNAUTH-RESOURCE-ACCESS",
                "IDOR Surface + Unauthenticated Access → Mass Data Exposure without Account: Sequential " +
                "object IDs exposed in API paths combined with missing authentication middleware means an " +
                "anonymous attacker can enumerate ALL user records by iterating IDs — no account or " +
                "credentials required. This is P1-severity in any bug bounty program.");

            // Chain 5: Weak Reset Token + Reset Not Invalidated → Full ATO
            tryChain(chains, actorId, actorFindings,
                "ROLETRACE-WEAK-RESET-TOKEN",
                "ROLETRACE-RESET-TOKEN-NOT-INVALIDATED-ON-NEW-REQUEST",
                "Weak Reset Token + Token Not Invalidated → Account Takeover via Brute-force: A short " +
                "(brute-forceable) reset token that is also not invalidated when a new reset is requested " +
                "allows an attacker to brute-force the token space without time pressure — multiple valid " +
                "tokens remain active simultaneously, and the narrow window restriction is eliminated.");

            // Chain 6: OTP Brute-force Confirmed + Weak OTP Length → Complete 2FA Elimination
            tryChain(chains, actorId, actorFindings,
                "ROLETRACE-OTP-BRUTE-FORCE-WINDOW",
                "ROLETRACE-WEAK-OTP-LENGTH",
                "Confirmed OTP Brute-force + 4-digit OTP → Trivial 2FA Bypass: The server accepted " +
                "a correct OTP after multiple failures with no lockout, AND the OTP has only 4 digits " +
                "(10,000 possible values). Together these confirm that an attacker can bypass 2FA for " +
                "any account in under 10 minutes of automated guessing — reducing 2FA to a UX obstacle " +
                "rather than a security control.");

            // Chain 7: JWT Confusion + BFLA → Admin Privilege Escalation
            tryChain(chains, actorId, actorFindings,
                "ROLETRACE-JWT-ALGORITHM-CONFUSION-SURFACE",
                "ROLETRACE-BFLA",
                "JWT Algorithm Confusion + Broken Function Level Auth → Forged Admin Token: If the server " +
                "accepts a JWT with alg:none (or HS256 when RS256 is expected) AND also fails to enforce " +
                "role checks on admin endpoints, an attacker can forge a JWT claiming role=admin and " +
                "access every privileged function — a complete authentication and authorization bypass " +
                "leading to full administrative access.");

            // Chain 8: Cross-Actor IDOR + Session Not Killed → Persistent IDOR
            tryChain(chains, actorId, actorFindings,
                "ROLETRACE-CROSS-ACTOR-IDOR",
                "ROLETRACE-LOGOUT-DOES-NOT-INVALIDATE-SESSION",
                "Confirmed IDOR + Session Survives Logout → Persistent Unauthorized Data Access: " +
                "Cross-actor IDOR confirms that object ownership is not enforced server-side. " +
                "Combined with sessions that survive logout, an attacker's session remains valid " +
                "indefinitely, giving them a permanent standing ability to access any user's data " +
                "by ID-substitution — even after the victim 'logs them out'.");

            // Chain 9: Full ATO Kill Chain — the money chain
            tryThreeWayChain(chains, actorId, actorFindings,
                "ROLETRACE-ACCOUNT-ENUMERATION",
                "ROLETRACE-WEAK-RESET-TOKEN",
                "ROLETRACE-RESET-TOKEN-REUSABLE",
                "🔴 FULL ACCOUNT TAKEOVER KILL CHAIN: Account Enumeration → Weak Reset Token → Reuse:\n" +
                "Step 1 — Account Enumeration identifies valid usernames/emails via differential responses.\n" +
                "Step 2 — Password reset requested for the target; server returns a weak (brute-forceable) token.\n" +
                "Step 3 — Token is brute-forced; once found, it can be reused indefinitely.\n" +
                "RESULT: Complete account takeover of any enumerable user account, zero authentication " +
                "required, no victim interaction needed. This is P1 Critical in every major bug bounty program.");

            // Chain 10: Client-Side Secret + Hidden Admin Route → Full Infrastructure Compromise
            tryChain(chains, actorId, actorFindings,
                "ROLETRACE-IDOR-CANDIDATE",
                "ROLETRACE-BFLA",
                "IDOR Object Enumeration + Broken Function Level Authorization → Full Data Breach:\n" +
                "Step 1 — Attacker discovers sequential/predictable object IDs in API paths (e.g. /api/users/42).\n" +
                "Step 2 — Administrative endpoints (e.g. /api/admin/export, /api/management/users) are accessible " +
                "without privilege verification.\n" +
                "RESULT: Attacker combines ID enumeration with unrestricted admin access to exfiltrate ALL user " +
                "data, modify records, and perform unauthorized administrative actions — P1 Critical.");

            // Chain 11: Leaked OTP in response + OTP Replay → Full 2FA Bypass (from File Analyzer)
            tryChain(chains, actorId, actorFindings,
                "ROLETRACE-OTP-REPLAY",
                "ROLETRACE-WEAK-OTP-LENGTH",
                "OTP Replay + Weak OTP Length → Trivially Exploitable 2FA:\n" +
                "Step 1 — The OTP code is only 4 digits (10,000 possibilities) with no rate limiting.\n" +
                "Step 2 — Successfully verified OTP codes can be replayed indefinitely.\n" +
                "RESULT: An attacker can brute-force the 4-digit OTP in seconds AND reuse any captured " +
                "code multiple times — completely nullifying the 2FA security layer.");

            // Chain 12: CORS Misconfiguration + Session Token → Cross-Site Data Theft
            tryChain(chains, actorId, actorFindings,
                "ROLETRACE-CORS-CREDENTIAL-LEAK",
                "ROLETRACE-INSECURE-COOKIE-FLAGS",
                "CORS Wildcard + Missing Cookie Flags → Cross-Site Session Theft:\n" +
                "Step 1 — Server reflects arbitrary Origin with Access-Control-Allow-Credentials: true.\n" +
                "Step 2 — Session cookies lack Secure, HttpOnly, or SameSite flags.\n" +
                "RESULT: Attacker hosts a malicious page that makes credentialed fetch() requests to the " +
                "target API, exfiltrating the victim's private data and session tokens in real-time " +
                "— no user interaction beyond visiting the attacker's page.");

            // Chain 13: Mass Assignment + BFLA -> Full Admin Takeover
            tryChain(chains, actorId, actorFindings,
                "ROLETRACE-MASS-ASSIGNMENT",
                "ROLETRACE-BFLA",
                "Mass Assignment + Broken Function Level Authorization → Immediate Administrative Takeover:\n" +
                "Step 1 — Attacker self-assigns elevated roles or permissions (e.g. role=admin) via unvalidated mass assignment.\n" +
                "Step 2 — Attacker accesses privileged administrative functions without server-side permission verification.\n" +
                "RESULT: Trivial privilege escalation to root/administrator across all tenant operations — P1 Critical.");

            // Chain 14: GraphQL Schema Introspection + Object BOLA -> Mass Database Exfiltration
            tryChain(chains, actorId, actorFindings,
                "ROLETRACE-GRAPHQL-INTROSPECTION",
                "ROLETRACE-IDOR-CANDIDATE",
                "GraphQL Schema Introspection + Object Identifier Exposure → Automated Mass Entity Exfiltration:\n" +
                "Step 1 — GraphQL introspection reveals private types, internal queries, and hidden mutations.\n" +
                "Step 2 — Parameterized object IDs enable continuous cross-tenant entity querying.\n" +
                "RESULT: Attackers can programmatically dump entire customer databases and execute internal administrative mutations.");

            // Chain 15: Path Normalization / Reverse Proxy Bypass + BFLA -> Gateway Auth Bypass Kill Chain
            tryChain(chains, actorId, actorFindings,
                "ROLETRACE-PATH-NORMALIZATION-BYPASS",
                "ROLETRACE-BFLA",
                "Path Normalization Discrepancy + Broken Function Level Authorization → Gateway Perimeter Bypass:\n" +
                "Step 1 — Attacker smuggles path traversal artifacts (..;/) or proxy headers (X-Original-URL) past the gateway.\n" +
                "Step 2 — Internal backend routes request to privileged administrative endpoints without method-level auth.\n" +
                "RESULT: Total bypass of reverse proxy perimeter access controls, exposing internal administrative panels — P1 Critical.");

            // Chain 16: Multi-Tenant Boundary Violation + Cross-Actor IDOR -> Enterprise Multi-Tenant Data Exfiltration
            tryChain(chains, actorId, actorFindings,
                "ROLETRACE-MULTI-TENANT-ISOLATION-BYPASS",
                "ROLETRACE-CROSS-ACTOR-IDOR",
                "Multi-Tenant Header Tampering + Cross-Actor BOLA → Complete Enterprise Multi-Tenant Breach:\n" +
                "Step 1 — Target API accepts client-controlled tenant context headers (e.g. X-Tenant-Id, X-Org-Id) without cryptographic validation.\n" +
                "Step 2 — Attacker pairs foreign tenant context with cross-actor object identifiers to query unauthorized tenant records.\n" +
                "RESULT: Complete horizontal privilege escalation across organization boundaries, exposing confidential multi-tenant records — P1 Critical.");
        }

        return chains;
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    private void tryChain(List<AttackChain> chains, String actorId, List<Finding> actorFindings,
                           String invariantIdA, String invariantIdB, String narrative) {
        Finding a = findByInvariant(actorFindings, invariantIdA);
        Finding b = findByInvariant(actorFindings, invariantIdB);
        if (a != null && b != null) {
            chains.add(new AttackChain(actorId, List.of(a, b), narrative));
        }
    }

    private void tryThreeWayChain(List<AttackChain> chains, String actorId, List<Finding> actorFindings,
                                   String invA, String invB, String invC, String narrative) {
        Finding a = findByInvariant(actorFindings, invA);
        Finding b = findByInvariant(actorFindings, invB);
        Finding c = findByInvariant(actorFindings, invC);
        if (a != null && b != null && c != null) {
            chains.add(new AttackChain(actorId, List.of(a, b, c), narrative));
        }
    }

    private Finding findByInvariant(List<Finding> findings, String invariantId) {
        for (Finding f : findings) {
            if (f.invariantId().equals(invariantId) || matchesAlias(f.invariantId(), invariantId)) {
                return f;
            }
        }
        return null;
    }

    private boolean matchesAlias(String actualId, String targetId) {
        if ("ROLETRACE-JWT-ALGORITHM-CONFUSION-SURFACE".equals(targetId) && "ROLETRACE-JWT-ALG-CONFUSION".equals(actualId)) return true;
        if ("ROLETRACE-JWT-ALG-CONFUSION".equals(targetId) && "ROLETRACE-JWT-ALGORITHM-CONFUSION-SURFACE".equals(actualId)) return true;
        if ("ROLETRACE-CORS-CREDENTIAL-LEAK".equals(targetId) && "ROLETRACE-CORS-MISCONFIGURATION".equals(actualId)) return true;
        if ("ROLETRACE-CORS-MISCONFIGURATION".equals(targetId) && "ROLETRACE-CORS-CREDENTIAL-LEAK".equals(actualId)) return true;
        if ("ROLETRACE-IDOR-CANDIDATE".equals(targetId) && "ROLETRACE-CROSS-ACTOR-IDOR".equals(actualId)) return true;
        return false;
    }
}
