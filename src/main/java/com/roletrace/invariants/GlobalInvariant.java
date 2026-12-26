package com.roletrace.invariants;

import com.roletrace.core.model.Finding;
import com.roletrace.graph.FlowGraphEngine;
import com.roletrace.tracker.TokenLifecycleTracker;

import java.util.List;

/**
 * A global security invariant check that operates across ALL tracked actors simultaneously.
 *
 * <p>Global invariants are needed for attack classes that require comparing traffic across
 * multiple sessions — the canonical example being Cross-Actor IDOR, where you need to see
 * that Actor A's object ID was also successfully accessed by Actor B.</p>
 *
 * <p>Contract: implementations must only emit findings when they have direct evidence from
 * at least two distinct actors, just as per-actor invariants must have direct exchange evidence.</p>
 */
public interface GlobalInvariant {
    String id();
    String title();
    String cwe();
    String owaspCategory();

    /** Evaluates this invariant across the full multi-actor graph engine. */
    List<Finding> evaluate(FlowGraphEngine graphEngine, TokenLifecycleTracker tracker);
}
