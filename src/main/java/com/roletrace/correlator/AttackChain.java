package com.roletrace.correlator;

import com.roletrace.core.model.Finding;
import com.roletrace.core.model.Severity;

import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

/**
 * A correlated sequence of individually-confirmed {@link Finding}s that together describe a
 * realistic end-to-end attack narrative, rather than a flat list of unrelated alerts.
 */
public final class AttackChain {

    private final String chainId = UUID.randomUUID().toString();
    private final String actorId;
    private final List<Finding> steps = new ArrayList<>();
    private final String narrative;

    public AttackChain(String actorId, List<Finding> steps, String narrative) {
        this.actorId = actorId;
        this.steps.addAll(steps);
        this.narrative = narrative;
        for (Finding f : steps) f.assignChainId(chainId);
    }

    public String chainId() { return chainId; }
    public String actorId() { return actorId; }
    public List<Finding> steps() { return List.copyOf(steps); }
    public String narrative() { return narrative; }

    public Severity overallSeverity() {
        Severity worst = Severity.INFO;
        for (Finding f : steps) {
            if (f.severity().ordinal() > worst.ordinal()) worst = f.severity();
        }
        // A confirmed multi-step chain is at least as impactful as its worst single step, and
        // commonly worse because it demonstrates a realistic path rather than an isolated issue.
        if (steps.size() > 1 && worst.ordinal() < Severity.CRITICAL.ordinal()) {
            return Severity.values()[Math.min(worst.ordinal() + 1, Severity.CRITICAL.ordinal())];
        }
        return worst;
    }

    @Override
    public String toString() {
        StringBuilder sb = new StringBuilder("AttackChain[" + actorId + ", severity=" + overallSeverity() + "]\n");
        sb.append("  ").append(narrative).append("\n");
        int i = 1;
        for (Finding f : steps) {
            sb.append("  Step ").append(i++).append(": ").append(f.title())
                    .append(" [").append(f.severity()).append("/").append(f.confidence()).append("]\n");
        }
        return sb.toString();
    }
}
