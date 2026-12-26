package com.roletrace.enterprise;

import com.roletrace.core.model.Finding;

import java.time.LocalDate;
import java.util.*;

/**
 * Module 15: Enterprise false-positive / risk-acceptance registry requiring owner,
 * ticket ID, justification, and auto-expiry date. Expired rules stop suppressing automatically.
 */
public final class SuppressionRuleEngine {

    public record SuppressionRule(
        String fingerprint,
        String owner,
        String ticketId,
        String reason,
        LocalDate expiresOn
    ) {
        public boolean isActiveOn(LocalDate date) {
            return expiresOn != null && !date.isAfter(expiresOn);
        }
    }

    private final Map<String, SuppressionRule> rules = new LinkedHashMap<>();

    public synchronized void addRule(SuppressionRule rule) {
        if (rule.owner() == null || rule.owner().isBlank()) throw new IllegalArgumentException("owner required");
        if (rule.ticketId() == null || rule.ticketId().isBlank()) throw new IllegalArgumentException("ticketId required");
        if (rule.expiresOn() == null) throw new IllegalArgumentException("expiresOn required");
        rules.put(rule.fingerprint(), rule);
    }

    public synchronized List<Finding> filterActive(List<Finding> findings, LocalDate today) {
        List<Finding> out = new ArrayList<>();
        for (Finding f : findings) {
            SuppressionRule rule = rules.get(FindingDeduplicator.fingerprint(f));
            if (rule == null || !rule.isActiveOn(today)) out.add(f);
        }
        return out;
    }

    public synchronized List<SuppressionRule> expiredRules(LocalDate today) {
        List<SuppressionRule> expired = new ArrayList<>();
        for (SuppressionRule r : rules.values()) {
            if (!r.isActiveOn(today)) expired.add(r);
        }
        return expired;
    }

    public synchronized int size() { return rules.size(); }
}
