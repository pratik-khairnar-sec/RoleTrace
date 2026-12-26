package com.roletrace.invariants;

import com.roletrace.core.model.Finding;
import com.roletrace.graph.FlowGraph;
import com.roletrace.tracker.TokenLifecycleTracker;

import java.util.List;

/**
 * A security-invariant check: a property that should always hold true in a secure
 * authentication implementation. Each invariant inspects one actor's {@link FlowGraph}
 * (its full event history and state transitions) plus the global {@link TokenLifecycleTracker}
 * and returns zero or more evidence-backed {@link Finding}s where real observed behavior
 * contradicts the invariant.
 *
 * <p>Implementations must only emit a finding when they have direct, concrete evidence
 * (specific request/response exchanges) - this is what keeps RoleTrace's false-positive
 * rate low, per its design goals.</p>
 */
public interface Invariant {
    String id();
    String title();
    String cwe();
    String owaspCategory();

    /** Evaluates this invariant against a single actor's flow graph. */
    List<Finding> evaluate(FlowGraph graph, TokenLifecycleTracker tracker);
}
