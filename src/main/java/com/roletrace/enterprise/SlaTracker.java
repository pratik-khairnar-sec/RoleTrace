package com.roletrace.enterprise;

import com.roletrace.core.model.Finding;
import com.roletrace.core.model.Severity;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;

/**
 * Module 9: Enterprise remediation SLA policy & breach tracking
 * (default: CRITICAL=24h, HIGH=7d, MEDIUM=30d, LOW=90d, INFO=180d).
 */
public final class SlaTracker {

    public record SlaStatus(String findingId, Severity severity, Instant dueAt, long remainingHours, boolean breached) {}

    private final Map<Severity, Long> hoursBySeverity = new EnumMap<>(Severity.class);

    public SlaTracker() {
        hoursBySeverity.put(Severity.CRITICAL, 24L);
        hoursBySeverity.put(Severity.HIGH,     24L * 7);
        hoursBySeverity.put(Severity.MEDIUM,   24L * 30);
        hoursBySeverity.put(Severity.LOW,      24L * 90);
        hoursBySeverity.put(Severity.INFO,     24L * 180);
    }

    public void setHours(Severity severity, long hours) {
        hoursBySeverity.put(severity, Math.max(1L, hours));
    }

    public long hoursFor(Severity severity) {
        return hoursBySeverity.getOrDefault(severity, 24L * 30);
    }

    public SlaStatus evaluate(Finding f, Instant now) {
        Instant detected = Instant.ofEpochMilli(f.detectedAtMillis());
        Instant due = detected.plus(hoursFor(f.severity()), ChronoUnit.HOURS);
        long rem = ChronoUnit.HOURS.between(now, due);
        return new SlaStatus(f.findingId(), f.severity(), due, rem, now.isAfter(due));
    }

    public long countBreaches(List<Finding> findings, Instant now) {
        return findings.stream().filter(f -> evaluate(f, now).breached()).count();
    }
}
