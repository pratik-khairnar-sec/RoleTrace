package com.roletrace.enterprise;

import com.roletrace.core.model.Finding;
import com.roletrace.core.model.Severity;

import java.time.Instant;
import java.time.LocalDate;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;

/**
 * Module 20: Enterprise CI/CD release gate returning PASS / WARN / FAIL
 * against configurable severity budgets, SLA breaches, and expired suppressions.
 */
public final class SecurityReleaseGate {

    public enum Verdict { PASS, WARN, FAIL }

    public record Policy(int maxCritical, int maxHigh, int maxMedium, boolean failOnSlaBreach, boolean failOnExpiredSuppression) {
        public static Policy strictEnterprise() { return new Policy(0, 0, 5, true, true); }
        public static Policy balanced()         { return new Policy(0, 2, 15, false, true); }
    }

    public record GateDecision(Verdict verdict, String reason) {}

    private SecurityReleaseGate() {}

    public static GateDecision evaluate(
        List<Finding> findings,
        Policy policy,
        SlaTracker sla,
        SuppressionRuleEngine suppressions,
        LocalDate today
    ) {
        List<Finding> active = suppressions != null ? suppressions.filterActive(findings, today) : findings;
        List<Finding> unique = FindingDeduplicator.deduplicate(active);

        Map<Severity, Integer> counts = new EnumMap<>(Severity.class);
        for (Severity s : Severity.values()) counts.put(s, 0);
        for (Finding f : unique) counts.merge(f.severity(), 1, Integer::sum);

        int crit = counts.get(Severity.CRITICAL);
        int high = counts.get(Severity.HIGH);
        int med  = counts.get(Severity.MEDIUM);

        if (crit > policy.maxCritical()) return new GateDecision(Verdict.FAIL, "Critical findings (" + crit + ") exceed budget (" + policy.maxCritical() + ").");
        if (high > policy.maxHigh())     return new GateDecision(Verdict.FAIL, "High findings (" + high + ") exceed budget (" + policy.maxHigh() + ").");
        if (policy.failOnSlaBreach() && sla != null && sla.countBreaches(unique, Instant.now()) > 0) {
            return new GateDecision(Verdict.FAIL, "One or more findings breached remediation SLA.");
        }
        if (policy.failOnExpiredSuppression() && suppressions != null && !suppressions.expiredRules(today).isEmpty()) {
            return new GateDecision(Verdict.WARN, "Expired suppression rules require re-review.");
        }
        if (med > policy.maxMedium()) return new GateDecision(Verdict.WARN, "Medium findings (" + med + ") exceed advisory budget (" + policy.maxMedium() + ").");
        return new GateDecision(Verdict.PASS, "All security policy budgets satisfied.");
    }
}
