package com.roletrace.graph;

import com.roletrace.core.model.AuthEvent;
import com.roletrace.core.model.FlowState;

import java.util.*;

/**
 * The Authentication Flow Graph for one actor (one tracked session/identity under test).
 *
 * <p>Nodes are {@link FlowState} values that have actually been observed; edges are the
 * {@link AuthEvent}s that caused a transition from one state to another. This is what
 * powers the visual "Flow Graph" panel in the Burp UI, and is also the structure the
 * Invariant Engine walks when checking state-transition properties.</p>
 */
public final class FlowGraph {

    /** A single observed transition: fromState --event--> toState. */
    public static final class Edge {
        public final FlowState from;
        public final FlowState to;
        public final AuthEvent event;

        Edge(FlowState from, FlowState to, AuthEvent event) {
            this.from = from;
            this.to = to;
            this.event = event;
        }

        @Override
        public String toString() {
            return from + " --[" + event.type() + "]--> " + to;
        }
    }

    private final String actorId;
    private final Set<FlowState> visitedStates = EnumSet.noneOf(FlowState.class);
    private final List<Edge> edges = new ArrayList<>();
    private final List<AuthEvent> eventLog = new ArrayList<>();
    private FlowState currentState = FlowState.ANONYMOUS;

    public FlowGraph(String actorId) {
        this.actorId = actorId;
        this.visitedStates.add(FlowState.ANONYMOUS);
    }

    public String actorId() { return actorId; }
    public FlowState currentState() { return currentState; }
    public Set<FlowState> visitedStates() { return Collections.unmodifiableSet(visitedStates); }
    public List<Edge> edges() { return Collections.unmodifiableList(edges); }
    public List<AuthEvent> eventLog() { return Collections.unmodifiableList(eventLog); }

    public synchronized void applyEvent(AuthEvent event) {
        FlowState from = this.currentState;
        FlowState to = event.resultingState();
        eventLog.add(event);
        if (to != null && to != from) {
            edges.add(new Edge(from, to, event));
            visitedStates.add(to);
            this.currentState = to;
        } else if (to != null) {
            // Self-loop: still record as an edge for evidence purposes (e.g. repeated OTP_FAILURE).
            edges.add(new Edge(from, to, event));
        }
    }

    /** Returns true if this actor's graph ever reached {@code state} at any point in time. */
    public boolean everReached(FlowState state) {
        return visitedStates.contains(state);
    }

    /** Returns all events of a given type observed for this actor, in chronological order. */
    public List<AuthEvent> eventsOfType(com.roletrace.core.model.AuthEventType type) {
        List<AuthEvent> result = new ArrayList<>();
        for (AuthEvent e : eventLog) {
            if (e.type() == type) result.add(e);
        }
        return result;
    }

    @Override
    public String toString() {
        StringBuilder sb = new StringBuilder("FlowGraph[actor=" + actorId + ", current=" + currentState + "]\n");
        for (Edge e : edges) sb.append("  ").append(e).append("\n");
        return sb.toString();
    }
}
